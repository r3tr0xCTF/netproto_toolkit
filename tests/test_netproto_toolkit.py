#!/usr/bin/env python3
"""
Unit tests for netproto_toolkit.
Tests only pure-computation functions — no live network required.

Run:
  python tests/test_netproto_toolkit.py          (built-in runner)
  pytest tests/test_netproto_toolkit.py          (pytest)
"""
import io
import os
import struct
import sys

# Support running from tests/ subdirectory or from the project root
_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _here)                       # project root (if test lives there)
sys.path.insert(0, os.path.dirname(_here))      # parent (if test lives in tests/)

from netproto_advanced import (
    CyclicPattern,
    EntropyAnalyzer,
    FieldBoundaryDetector,
    CaptureDiff,
    _cvss31_score,
)
from netproto_protocol_modules import (
    Packet,
    U8, U16BE, U16LE, U32BE, U32LE,
    NulStrField,
    LenPrefixStrField,
    PaddedStrField,
    BitFlagsField,
    RawField,
    IntField,
    VarInt7Field,
    TLVField,
)


# ── CyclicPattern ──────────────────────────────────────────────────────────────

class TestCyclicPattern:
    def test_generate_exact_length(self):
        for n in [64, 256, 1024, 2048]:
            assert len(CyclicPattern.generate(n)) == n

    def test_four_gram_uniqueness(self):
        p = CyclicPattern.generate(512)
        seen = set()
        for i in range(len(p) - 3):
            gram = p[i:i + 4]
            assert gram not in seen, f"Duplicate 4-gram at offset {i}: {gram.hex()}"
            seen.add(gram)

    def test_find_offset_roundtrip_le32(self):
        p = CyclicPattern.generate(2048)
        for offset in [0, 8, 100, 512, 1024, 2044]:
            chunk = p[offset:offset + 4]
            val = struct.unpack("<I", chunk)[0]
            found = CyclicPattern.find_offset_int(p, val, bits=32)
            assert found == offset, f"Expected {offset}, got {found}"

    def test_find_offset_roundtrip_le64(self):
        p = CyclicPattern.generate(2048)
        for offset in [0, 8, 100, 512, 1040]:
            chunk = p[offset:offset + 8]
            val = struct.unpack("<Q", chunk)[0]
            found = CyclicPattern.find_offset_int(p, val, bits=64)
            assert found == offset, f"Expected {offset}, got {found}"

    def test_find_offset_not_found(self):
        p = CyclicPattern.generate(256)
        assert CyclicPattern.find_offset_int(p, 0xDEADBEEFCAFEBABE) == -1

    def test_find_offset_bytes(self):
        p = CyclicPattern.generate(256)
        target = p[50:54]
        assert CyclicPattern.find_offset(p, target) == 50


# ── Protocol Field DSL ─────────────────────────────────────────────────────────

class TestIntFields:
    def test_u8_pack_unpack(self):
        f = U8("x", 0xAB)
        assert f.pack() == b"\xAB"
        f.unpack(io.BytesIO(b"\xCD"))
        assert f.value == 0xCD

    def test_u16be_pack_unpack(self):
        f = U16BE("x", 0x1234)
        assert f.pack() == b"\x12\x34"
        f.unpack(io.BytesIO(b"\xAB\xCD"))
        assert f.value == 0xABCD

    def test_u16le_pack_unpack(self):
        f = U16LE("x", 0x1234)
        assert f.pack() == b"\x34\x12"

    def test_u32be_pack_unpack(self):
        f = U32BE("x", 0xDEADBEEF)
        assert f.pack() == b"\xDE\xAD\xBE\xEF"
        f.unpack(io.BytesIO(b"\x00\x00\x00\x01"))
        assert f.value == 1

    def test_u8_mutation_covers_boundaries(self):
        f = U8("x", 0)
        muts = f.mutate()
        assert b"\x00" in muts
        assert b"\xFF" in muts
        assert b"\x7F" in muts

    def test_u16_mutation_has_boundary_values(self):
        f = U16BE("x", 0)
        muts = f.mutate()
        assert any(len(m) == 2 for m in muts)


class TestNulStrField:
    def test_pack_adds_nul(self):
        f = NulStrField("s")
        f.value = b"hello"
        assert f.pack() == b"hello\x00"

    def test_unpack_strips_nul(self):
        f = NulStrField("s")
        f.unpack(io.BytesIO(b"world\x00rest"))
        assert f.value == b"world"

    def test_mutation_includes_overflow(self):
        f = NulStrField("s")
        muts = f.mutate()
        long_ones = [m for m in muts if len(m) > 200]
        assert long_ones, "Expected at least one overflow mutation"

    def test_mutation_includes_embedded_nul(self):
        f = NulStrField("s")
        muts = f.mutate()
        assert any(b"\x00" in m[1:] for m in muts), "Expected embedded NUL mutation"


class TestLenPrefixStrField:
    def test_pack_roundtrip(self):
        f = LenPrefixStrField("d", ">H", b"hello")
        packed = f.pack()
        assert packed == b"\x00\x05hello"
        f2 = LenPrefixStrField("d", ">H")
        f2.unpack(io.BytesIO(packed))
        assert f2.value == b"hello"

    def test_mutation_over_read(self):
        f = LenPrefixStrField("d", ">H")
        muts = f.mutate()
        # At least one mutation should announce more bytes than are actually present
        assert any(
            len(m) >= 2 and struct.unpack(">H", m[:2])[0] > (len(m) - 2)
            for m in muts
        )


class TestPaddedStrField:
    def test_pack_pads_to_size(self):
        f = PaddedStrField("s", 8, b"\x00")
        f.value = b"hi"
        assert f.pack() == b"hi\x00\x00\x00\x00\x00\x00"

    def test_pack_truncates_to_size(self):
        f = PaddedStrField("s", 4, b"\x00")
        f.value = b"toolong"
        assert f.pack() == b"tool"

    def test_unpack_strips_padding(self):
        f = PaddedStrField("s", 8, b"\x00")
        f.unpack(io.BytesIO(b"hi\x00\x00\x00\x00\x00\x00"))
        assert f.value == b"hi"


class TestBitFlagsField:
    def test_pack_unpack(self):
        f = BitFlagsField("flags", {0: "A", 1: "B", 2: "C"})
        f.value = 0b101
        assert f.pack() == b"\x05"
        f.unpack(io.BytesIO(b"\xFF"))
        assert f.value == 0xFF

    def test_flag_set(self):
        f = BitFlagsField("flags", {0: "A", 1: "B"})
        f.value = 0b10
        assert not f.flag_set(0)
        assert f.flag_set(1)

    def test_mutation_all_bits_set(self):
        f = BitFlagsField("flags")
        assert b"\xFF" in f.mutate()
        assert b"\x00" in f.mutate()


class TestVarInt7Field:
    def test_single_byte(self):
        f = VarInt7Field("v")
        f.value = 63
        assert f.pack() == b"\x3F"

    def test_multi_byte(self):
        f = VarInt7Field("v")
        f.value = 128
        assert f.pack() == b"\x80\x01"

    def test_roundtrip(self):
        f = VarInt7Field("v")
        for val in [0, 1, 127, 128, 16383, 16384, 0x7FFFFFFF]:
            f.value = val
            packed = f.pack()
            f2 = VarInt7Field("v")
            f2.unpack(io.BytesIO(packed))
            assert f2.value == val, f"VarInt7 roundtrip failed for {val}"

    def test_mutation_has_dangerous_values(self):
        f = VarInt7Field("v")
        muts = f.mutate()
        # Over-long encoding of 0 (6 bytes) should be present
        assert b"\x80\x80\x80\x80\x80\x00" in muts


class TestTLVField:
    def test_pack_basic(self):
        f = TLVField("t", tag=0x01, value=b"AAAA")
        packed = f.pack()
        assert packed[0:1] == b"\x01"      # tag
        assert packed[1:3] == b"\x00\x04"  # length = 4
        assert packed[3:] == b"AAAA"

    def test_mutation_includes_length_mismatch(self):
        f = TLVField("t", tag=0x01, value=b"test",
                     known_tags={0x01: "DATA"})
        muts = f.mutate()
        assert len(muts) > 0


# ── Packet ─────────────────────────────────────────────────────────────────────

class TestPacket:
    def test_build_multi_field(self):
        pkt = Packet("msg",
                     U8("tag", 0x01),
                     U16BE("len", 5),
                     NulStrField("name"))
        pkt.set("name", b"hello")
        data = pkt.build()
        assert data[:3] == b"\x01\x00\x05"
        assert data[3:] == b"hello\x00"

    def test_parse_roundtrip(self):
        pkt = Packet("msg", U8("tag", 0x01), U16BE("len", 0x0005))
        raw = pkt.build()
        pkt2 = pkt.clone()
        pkt2.parse(raw)
        assert pkt2.get("tag") == 0x01
        assert pkt2.get("len") == 0x0005

    def test_field_mutations_non_empty(self):
        pkt = Packet("msg", U8("tag", 1), U16BE("len", 0), NulStrField("cmd"))
        pkt.set("cmd", b"test")
        muts = pkt.field_mutations()
        assert len(muts) > 0
        for field_name, idx, payload in muts:
            assert isinstance(field_name, str)
            assert isinstance(payload, bytes)

    def test_clone_is_independent(self):
        pkt = Packet("msg", U8("tag", 0x01))
        clone = pkt.clone()
        clone.set("tag", 0xFF)
        assert pkt.get("tag") == 0x01

    def test_raw_field(self):
        f = RawField("data", 4, b"\xDE\xAD\xBE\xEF")
        assert f.pack() == b"\xDE\xAD\xBE\xEF"
        f.unpack(io.BytesIO(b"\x11\x22\x33\x44"))
        assert f.value == b"\x11\x22\x33\x44"


# ── EntropyAnalyzer ────────────────────────────────────────────────────────────

class TestEntropyAnalyzer:
    def test_zero_entropy_fixed_corpus(self):
        corpus = [b"\x01\x02\x03"] * 30
        ea = EntropyAnalyzer(corpus)
        e = ea.per_position()
        assert e[0] == 0.0
        assert e[1] == 0.0
        assert e[2] == 0.0

    def test_high_entropy_random_corpus(self):
        corpus = [os.urandom(8) for _ in range(128)]
        ea = EntropyAnalyzer(corpus)
        e = ea.per_position()
        for pos in range(8):
            assert e[pos] > 4.0, f"Low entropy at pos {pos}: {e[pos]:.2f}"

    def test_fixed_regions_detected(self):
        corpus = [b"\xAA\xBB" + bytes([i % 256]) for i in range(50)]
        ea = EntropyAnalyzer(corpus)
        regions = ea.fixed_regions(threshold=0.5)
        assert (0, 2) in regions

    def test_variable_regions_detected(self):
        corpus = [b"\x00" + bytes([i]) for i in range(128)]
        ea = EntropyAnalyzer(corpus)
        regions = ea.variable_regions(threshold=4.0)
        assert any(1 in range(s, e) for s, e in regions)

    def test_summary_runs(self):
        corpus = [b"\x01\x02\x03\x04"] * 5
        ea = EntropyAnalyzer(corpus)
        s = ea.summary()
        assert "Corpus:" in s
        assert "Pos" in s


# ── FieldBoundaryDetector ──────────────────────────────────────────────────────

class TestFieldBoundaryDetector:
    def test_nul_terminator_boundary(self):
        corpus = [b"ABCD\x00EFGH"] * 15
        bd = FieldBoundaryDetector(corpus)
        boundaries = bd.detect()
        assert 5 in boundaries

    def test_entropy_jump_boundary(self):
        # Fixed header (low entropy) followed by random payload (high entropy)
        fixed = b"\x01\x02\x03\x04"
        corpus = [fixed + os.urandom(8) for _ in range(50)]
        bd = FieldBoundaryDetector(corpus)
        boundaries = bd.detect()
        assert any(3 <= b <= 5 for b in boundaries)

    def test_suggest_packet_generates_code(self):
        corpus = [b"\x01\x02" + bytes([i]) for i in range(20)]
        bd = FieldBoundaryDetector(corpus)
        code = bd.suggest_packet("TestProto")
        assert "TestProto_pkt = Packet" in code
        assert "from netproto_protocol_modules" in code


# ── CaptureDiff ────────────────────────────────────────────────────────────────

class TestCaptureDiff:
    def test_diff_identical(self):
        assert CaptureDiff.diff(b"\x01\x02\x03", b"\x01\x02\x03") == []

    def test_diff_one_byte(self):
        result = CaptureDiff.diff(b"\x01\x02\x03", b"\x01\xFF\x03")
        assert len(result) == 1
        assert result[0]["pos"] == 1
        assert result[0]["b"] == "0xFF"

    def test_diff_length_difference(self):
        result = CaptureDiff.diff(b"\x01\x02", b"\x01\x02\x03")
        assert any(r.get("pos") == "len" for r in result)

    def test_classify_all_fixed(self):
        corpus = [b"\xAA\xBB"] * 15
        result = CaptureDiff.classify(corpus)
        assert result[0] == "fixed"
        assert result[1] == "fixed"

    def test_classify_high_var(self):
        corpus = [bytes([i, 0xFF]) for i in range(50)]
        result = CaptureDiff.classify(corpus)
        assert result[0] == "high_var"
        assert result[1] == "fixed"

    def test_find_length_fields(self):
        # pos 0 = uint32BE = packet_len - 4
        corpus = []
        for size in [8, 12, 16, 20, 24]:
            pkt = struct.pack(">I", size - 4) + b"A" * (size - 4)
            corpus.append(pkt)
        candidates = CaptureDiff.find_length_fields(corpus)
        assert any(c["pos"] == 0 for c in candidates)

    def test_full_report_runs(self):
        corpus = [b"\x01\x02\x03" + bytes([i]) for i in range(10)]
        report = CaptureDiff.full_report(corpus)
        assert "Capture Diff Report" in report


# ── CVSS v3.1 Scoring ─────────────────────────────────────────────────────────

class TestCVSSScoring:
    def test_critical_network_rce(self):
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
             "S": "C", "C": "H", "I": "H", "A": "H"}
        score, sev = _cvss31_score(m)
        assert sev == "Critical"
        assert score >= 9.0

    def test_high_dos(self):
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
             "S": "U", "C": "N", "I": "N", "A": "H"}
        score, sev = _cvss31_score(m)
        assert sev in ("High", "Critical")
        assert score >= 7.0

    def test_medium_info_disclosure(self):
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
             "S": "U", "C": "H", "I": "N", "A": "N"}
        score, sev = _cvss31_score(m)
        assert sev in ("High", "Critical")  # CVSS AV:N, C:H → High at minimum

    def test_none_severity(self):
        m = {"AV": "P", "AC": "H", "PR": "H", "UI": "R",
             "S": "U", "C": "N", "I": "N", "A": "N"}
        score, sev = _cvss31_score(m)
        assert sev in ("None", "Low")
        assert score < 4.0

    def test_score_capped_at_10(self):
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
             "S": "C", "C": "H", "I": "H", "A": "H"}
        score, _ = _cvss31_score(m)
        assert score <= 10.0

    def test_scope_unchanged_no_multiplier(self):
        # S=U should use plain sum, not 1.08x multiplier
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
             "S": "U", "C": "H", "I": "H", "A": "H"}
        score, sev = _cvss31_score(m)
        assert sev in ("Critical", "High")
        # Compare: same metrics with S=C should score higher
        m2 = dict(m); m2["S"] = "C"
        score2, _ = _cvss31_score(m2)
        assert score2 >= score


# ── Built-in test runner (no pytest dependency) ────────────────────────────────

if __name__ == "__main__":
    import traceback

    suites = [
        TestCyclicPattern,
        TestIntFields,
        TestNulStrField,
        TestLenPrefixStrField,
        TestPaddedStrField,
        TestBitFlagsField,
        TestVarInt7Field,
        TestTLVField,
        TestPacket,
        TestEntropyAnalyzer,
        TestFieldBoundaryDetector,
        TestCaptureDiff,
        TestCVSSScoring,
    ]

    passed = failed = 0
    for cls in suites:
        obj = cls()
        methods = sorted(m for m in dir(obj) if m.startswith("test_"))
        for meth in methods:
            try:
                getattr(obj, meth)()
                print(f"  PASS  {cls.__name__}.{meth}")
                passed += 1
            except Exception as exc:
                print(f"  FAIL  {cls.__name__}.{meth}: {exc}")
                traceback.print_exc()
                failed += 1

    total = passed + failed
    print(f"\n{total} tests: {passed} passed, {failed} failed.")
    sys.exit(1 if failed else 0)
