"""Acceptance tests for the streaming concatenated-7z recovery entry point.

Exercises ``py7zr.stream_receiver`` (stdlib-only) against hand-built archives
from :mod:`volume_receiver_helpers` and the repository's real ``tests/data``
fixtures.  The same file is runnable directly (``python3 tests/test_stream_recovery.py``)
without pytest.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import random
import struct
import subprocess
import sys
import tempfile
import zlib

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_WORKSPACE = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _WORKSPACE not in sys.path:
    sys.path.insert(0, _WORKSPACE)

import volume_receiver_helpers as sb  # noqa: E402


def _load_sr():
    try:
        from py7zr import stream_receiver as _sr  # noqa: F401
        return _sr
    except Exception:  # pragma: no cover - minimal environment fallback
        target = os.path.join(_WORKSPACE, "py7zr", "stream_receiver.py")
        spec = importlib.util.spec_from_file_location("stream_receiver_standalone", target)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["stream_receiver_standalone"] = mod
        spec.loader.exec_module(mod)
        return mod


sr = _load_sr()

DATA = os.path.join(_HERE, "data")
PASS = lambda seed, n: bytes((i * 31 + seed * 7 + (i >> 3)) & 0xFF for i in range(n))


# ---------------------------------------------------------------------------
# Fixture stream builders (mirror the acceptance scenario in the task)
# ---------------------------------------------------------------------------


def build_simple_archive(*, codec="LZMA2", seed=1, n=5000, encoded_header=True):
    return sb.build_7z(
        ["dir1"],
        [sb.GroupSpec(codec=codec, files=[
            sb.FileSpec("dir1/a.bin", PASS(seed, n)),
            sb.FileSpec("dir1/b.txt", b"line\n" * 100),
        ])],
        encoded_header=encoded_header,
    ).data


def build_acceptance_parts():
    """Good outer w/ complete inner; bad-tail outer w/ complete inner; good3."""
    inner_good = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("inner/data.bin", PASS(7, 4096))])],
        encoded_header=False,
    ).data
    outer_good = sb.build_7z(
        ["outer"],
        [
            sb.GroupSpec(codec="COPY", files=[sb.FileSpec("outer/inner.7z", inner_good)]),
            sb.GroupSpec(codec="LZMA2", files=[sb.FileSpec("outer/payload.txt", b"outer good\n" * 50)]),
        ],
        encoded_header=True,
    ).data

    inner_in_bad = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("sub/x.bin", PASS(9, 2048))])],
        encoded_header=True,
    ).data
    outer_bad = sb.build_7z(
        ["badouter"],
        [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("bo/inner.7z", inner_in_bad)])],
        encoded_header=True,
    )
    ob = bytearray(outer_bad.data)
    # Corrupt a byte inside the terminal NextHeader so its CRC fails at the
    # very end of the outer package (the inner COPY member stays untouched).
    nh_abs = outer_bad.layout["header_abs"]
    nh_size = outer_bad.layout["next_header_size"]
    ob[nh_abs + nh_size - 3] ^= 0xFF
    outer_bad_corrupt = bytes(ob)

    good3 = sb.build_7z(
        [], [sb.GroupSpec(codec="LZMA2", files=[sb.FileSpec("g3.bin", PASS(31, 8000))])],
        encoded_header=True,
    ).data

    noise_marker = b"\x00\x00\x00\x00" + sr.MAGIC_7Z + b"\xde\xad\xbe\xef" + b"garbage" * 20
    plain_noise = b"PLAIN NOISE WITHOUT MARKER " * 3

    stream = (
        plain_noise + b"\n" + noise_marker + b"\n"
        + outer_good + b"|NOISE-BETWEEN|"
        + outer_bad_corrupt + b"|NOISE2|"
        + good3 + b"TAIL"
    )

    st_noise_magic = stream.index(sr.MAGIC_7Z, stream.index(noise_marker))
    st_og = stream.index(outer_good)
    st_ig = st_og + outer_good.index(inner_good)
    st_ob = stream.index(outer_bad_corrupt)
    st_ib = st_ob + outer_bad_corrupt.index(inner_in_bad)
    st_g3 = stream.index(good3)

    expected = {
        "stream": stream,
        "outer_good": outer_good,
        "inner_good": inner_good,
        "outer_bad": outer_bad_corrupt,
        "inner_in_bad": inner_in_bad,
        "good3": good3,
        "noise_marker": noise_marker,
        "st_noise": st_noise_magic,
        "st_og": st_og, "end_og": st_og + len(outer_good),
        "st_ig": st_ig, "end_ig": st_ig + len(inner_good),
        "st_ob": st_ob, "end_ob": st_ob + len(outer_bad_corrupt),
        "st_ib": st_ib, "end_ib": st_ib + len(inner_in_bad),
        "st_g3": st_g3, "end_g3": st_g3 + len(good3),
    }
    return expected


def chunk_plans(blob: bytes):
    """Yield (plan_name, chunks) covering boundary strategies."""
    yield "whole", [blob]
    for size in (1, 2, 3, 4, 5, 7, 8, 13, 16, 31, 64, 128, 257, 1024, 4096):
        yield f"fixed-{size}", [blob[i:i + size] for i in range(0, len(blob), size)]

    rnd = random.Random(20261208)
    for count in (10, 60, 200):
        if len(blob) > 2:
            cuts = sorted(rnd.sample(range(1, len(blob)), min(count, len(blob) - 1)))
            chunks, prev = [], 0
            for cut in cuts:
                chunks.append(blob[prev:cut])
                prev = cut
            chunks.append(blob[prev:])
            yield f"random-{count}", chunks

    # Byte-at-a-time for a prefix + larger remainder is covered by fixed-1.
    # A plan whose cuts land on every key boundary of the acceptance stream is
    # built by the scenario test itself.


def signature(result: sr.RecoveryResult):
    return (
        [(p.start, p.end, hashlib.sha256(p.data).hexdigest(), tuple(p.codecs), p.crcs_checked)
         for p in result.packages],
        [(r.start, r.end, r.reason) for r in result.rejections],
        [(e.kind, e.start, e.end) for e in result.events],
    )


def run_plan(blob, chunks, **kwargs):
    rx = sr.StreamRecoveryReceiver(**kwargs)
    streamed = []
    for chunk in chunks:
        streamed.extend(rx.feed(chunk))
    streamed.extend(rx.finish())
    return rx, rx.result(), streamed


# ---------------------------------------------------------------------------
# Basic delivery
# ---------------------------------------------------------------------------


def test_single_archive_with_noise_prefix_and_suffix():
    archive = build_simple_archive()
    prefix = b"\x00\x11\x22 noise prefix "
    suffix = b" trailing noise \x99\x88"
    blob = prefix + archive + suffix

    result = sr.recover_capture(blob)
    assert len(result.packages) == 1
    assert result.rejections == []
    pkg = result.packages[0]
    assert pkg.start == len(prefix)
    assert pkg.end == len(prefix) + len(archive)
    assert pkg.length == len(archive)
    assert pkg.data == archive
    assert blob[pkg.start:pkg.end] == archive
    assert pkg.codecs == ("LZMA2",)  # one LZMA2 group (two files, solid group)
    assert pkg.groups == 1
    assert pkg.crcs_checked >= 3
    assert result.positions() == [(len(prefix), len(prefix) + len(archive))]
    assert result.package_bytes() == [archive]


def test_empty_and_plain_noise_streams_report_nothing():
    assert sr.recover_capture(b"").packages == []
    noise = b"just some ordinary bytes without any marker\n" * 100
    res = sr.recover_capture(noise)
    assert res.packages == [] and res.rejections == []
    # A magic split across the final boundary with no header still reports.
    split_tail = b"xxxx" + sr.MAGIC_7Z
    res2 = sr.recover_capture(split_tail)
    # Full magic is present at offset 4 but fewer than 32 header bytes follow.
    assert len(res2.rejections) == 1
    assert res2.rejections[0].start == 4
    assert res2.rejections[0].reason == sr.RejectReason.HEADER_TRUNCATED


# ---------------------------------------------------------------------------
# The mandated acceptance scenario + batch determinism
# ---------------------------------------------------------------------------


def test_acceptance_scenario_selection():
    ex = build_acceptance_parts()
    res = sr.recover_capture(ex["stream"])

    # Delivered in capture-start order: good outer; inner of the BAD outer;
    # the trailing independent good package.  The good outer's own inner is
    # suppressed by the earliest-starting verified outer.
    assert [(p.start, p.end) for p in res.packages] == [
        (ex["st_og"], ex["end_og"]),
        (ex["st_ib"], ex["end_ib"]),
        (ex["st_g3"], ex["end_g3"]),
    ]
    assert [p.data for p in res.packages] == [
        ex["outer_good"], ex["inner_in_bad"], ex["good3"],
    ]
    assert res.packages[0].start == ex["st_og"]
    # The good outer's nested inner must not appear as a delivery.
    assert all(p.start != ex["st_ig"] for p in res.packages)

    # Rejections: the garbage marker candidate (a bad header, reported at its
    # magic start) and the tail-CRC-failed outer.
    assert [r.start for r in res.rejections] == [ex["st_noise"], ex["st_ob"]]
    assert res.rejections[0].reason in (
        sr.RejectReason.BAD_VERSION, sr.RejectReason.START_HEADER_CRC)
    assert res.rejections[1].reason == sr.RejectReason.NEXT_HEADER_CRC
    assert all(r.message for r in res.rejections)
    ob_rej = next(r for r in res.rejections if r.start == ex["st_ob"])
    assert "CRC" in ob_rej.message
    # The suppressed good-inner-of-good-outer is recorded internally, not as
    # a rejection or delivery.
    suppressed_starts = {s["start"] for s in res.suppressed}
    assert ex["st_ig"] in suppressed_starts
    assert all(s["covering_start"] == ex["st_og"] for s in res.suppressed if s["start"] == ex["st_ig"])


def test_all_batch_strategies_yield_identical_results():
    ex = build_acceptance_parts()
    blob = ex["stream"]
    canonical_rx, canonical, canonical_streamed = run_plan(blob, [blob])
    canon_sig = signature(canonical)

    for name, chunks in chunk_plans(blob):
        rx, res, streamed = run_plan(blob, chunks)
        assert signature(res) == canon_sig, f"strategy {name} diverged"
        # Events returned incrementally, concatenated, equal the master order.
        assert [(e.kind, e.start, e.end) for e in streamed] == \
            [(e.kind, e.start, e.end) for e in res.events], f"event order {name}"
        assert rx.packages == res.packages and rx.rejections == res.rejections
        assert rx.finished is True
        # Idempotent finish.
        assert rx.finish() == []

    # Explicit key-boundary plan: cut exactly at inner completion points so the
    # sub-packages are fully received BEFORE their outer's tail arrives.
    key_cuts = sorted({
        ex["st_noise"] + 6 + 32,          # noise candidate header complete
        ex["st_ig"] + len(ex["inner_good"]),   # good outer's inner complete
        ex["st_og"] + len(ex["outer_good"]),    # good outer complete
        ex["st_ib"] + len(ex["inner_in_bad"]),  # bad outer's inner complete
        ex["st_ob"] + len(ex["outer_bad"]),      # bad outer complete
        ex["st_g3"] + len(ex["good3"]),         # good3 complete
        len(blob),
    })
    chunks, prev = [], 0
    for cut in key_cuts:
        if cut > prev:
            chunks.append(blob[prev:cut])
            prev = cut
    rx, res, streamed = run_plan(blob, chunks)
    assert signature(res) == canon_sig


def test_inner_completing_first_does_not_leak_early():
    """Feed up to the good outer's inner end; inner must stay gated."""
    ex = build_acceptance_parts()
    blob = ex["stream"]
    inner_end = ex["st_ig"] + len(ex["inner_good"])
    rx = sr.StreamRecoveryReceiver()

    # Feed everything up to (and including) the good outer's nested inner end.
    events = rx.feed(blob[:inner_end])
    # The garbage marker before the outer has already settled as a rejection.
    assert [e.start for e in events if e.kind == "rejection"] == [ex["st_noise"]]
    # No package may have been emitted yet: the good outer is still pending and
    # is the earlier-starting overlap authority.
    assert rx.packages == []
    assert all(e.kind != "package" for e in events)

    # Feed the remainder in one batch; final arbitration matches one-shot.
    rx.feed(blob[inner_end:])
    rx.finish()
    res = rx.result()
    one_shot = sr.recover_capture(blob)
    assert signature(res) == signature(one_shot)


def test_truncated_outer_whose_end_exceeds_eof_still_delivers_inner():
    ex = build_acceptance_parts()
    outer = ex["outer_good"]            # good outer containing complete inner_good
    inner = ex["inner_good"]
    inner_off = outer.index(inner)
    inner_end = inner_off + len(inner)
    assert inner_end < len(outer)
    # Cut halfway through the outer's remaining tail (later group + directory):
    # the inner is fully retained, the outer's declared end is beyond EOF.
    cut = inner_end + max(1, (len(outer) - inner_end) // 2)
    truncated = outer[:cut]
    assert cut < len(outer)

    plans = [("one", [truncated])] + [(n, c) for n, c in chunk_plans(truncated)
                                      if n.startswith("fixed-") and int(n.split("-")[1]) <= 64]
    for name, chunks in plans:
        rx, res, streamed = run_plan(truncated, chunks)
        assert len(res.packages) == 1, name
        pkg = res.packages[0]
        assert pkg.data == inner, name
        assert pkg.start == inner_off and pkg.end == inner_end, name
        assert len(res.rejections) == 1, name
        rej = res.rejections[0]
        assert rej.start == 0, name
        assert rej.reason in (sr.RejectReason.DECLARED_END_BEYOND_EOF,
                              sr.RejectReason.PACKAGE_TRUNCATED)
        assert rej.end is not None and rej.end == len(outer) > len(truncated), name


def test_good_outer_suppresses_even_corrupt_inner_report():
    # Build a corrupt-tail inner, then embed those exact bytes in a valid
    # outer COPY group.  The outer verifies and wins the overlap; the inner's
    # own rejection must be suppressed entirely.
    bad_inner_arch = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("k.bin", PASS(5, 100))])],
        encoded_header=True,
    )
    bi = bytearray(bad_inner_arch.data)
    bi[bad_inner_arch.layout["header_abs"] + 2] ^= 0xFF
    corrupt_inner = bytes(bi)

    outer = sb.build_7z(
        ["o"], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("o/inner.7z", corrupt_inner)])],
        encoded_header=True,
    ).data
    res = sr.recover_capture(outer)
    assert len(res.packages) == 1
    assert res.packages[0].data == outer
    assert res.rejections == []
    assert any(s["start"] == outer.index(corrupt_inner) for s in res.suppressed)


# ---------------------------------------------------------------------------
# Early delivery before EOF
# ---------------------------------------------------------------------------


def test_verified_package_is_delivered_before_finish():
    archive = build_simple_archive(seed=3, n=1234)
    rx = sr.StreamRecoveryReceiver()
    cut = len(archive) // 2
    first = rx.feed(archive[:cut])
    assert all(e.kind != "package" for e in first)
    # Feed the second half; the package completes and verifies in this call,
    # well before finish().
    events = rx.feed(archive[cut:])
    assert any(isinstance(e, sr.PackageDelivery) and e.data == archive for e in events)
    assert len(rx.packages) == 1
    assert rx.finish() == []
    assert rx.result().finished is True


def test_callback_and_poll_delivery():
    ex = build_acceptance_parts()
    got_pkgs, got_rejs = [], []
    rx = sr.StreamRecoveryReceiver(
        on_package=got_pkgs.append, on_rejection=got_rejs.append,
    )
    chunks = [ex["stream"][i:i + 97] for i in range(0, len(ex["stream"]), 97)]
    for ch in chunks:
        rx.feed(ch)
    rx.finish()
    res = rx.result()
    assert [p.data for p in got_pkgs] == [p.data for p in res.packages]
    assert [r.start for r in got_rejs] == [r.start for r in res.rejections]
    polled = rx.poll()
    assert len(polled) == len(res.events)
    assert rx.poll() == []


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


def _inflate_declared_size(archive: bytes, new_total: int) -> bytes:
    b = bytearray(archive)
    nhs = struct.unpack_from("<Q", b, 20)[0]
    nho_new = new_total - 32 - nhs
    struct.pack_into("<Q", b, 12, nho_new)
    struct.pack_into("<I", b, 8, zlib.crc32(bytes(b[12:32])) & 0xFFFFFFFF)
    return bytes(b)


def test_max_package_size_cap_rejects_and_keeps_later_package():
    good = build_simple_archive(seed=4, n=2000)
    lying = _inflate_declared_size(good, 5_000_000)
    later = build_simple_archive(seed=5, n=1000)
    blob = lying + b"??" + later

    res = sr.recover_capture(blob, max_package_size=1_000_000)
    assert [(p.start, p.data == later) for p in res.packages] == [(len(lying) + 2, True)]
    assert len(res.rejections) == 1
    rej = res.rejections[0]
    assert rej.start == 0
    assert rej.reason == sr.RejectReason.PACKAGE_TOO_LARGE
    assert "max_package_size" in rej.message

    # Boundary equality is allowed (declared size exactly at the cap).
    ok_eq = sr.recover_capture(good, max_package_size=len(good))
    assert len(ok_eq.packages) == 1 and ok_eq.rejections == []
    over_one = sr.recover_capture(good, max_package_size=len(good) - 1)
    assert over_one.packages == []
    assert over_one.rejections[0].reason == sr.RejectReason.PACKAGE_TOO_LARGE


def test_lying_huge_header_resolves_at_eof_with_later_package():
    good = build_simple_archive(seed=6, n=1500)
    lying = _inflate_declared_size(good, 9_000_000)
    later = build_simple_archive(seed=7, n=800)
    blob = lying + later
    # No size cap: the lying candidate stays pending until EOF, then is a
    # truncation rejection; the later independently verified package survives.
    res = sr.recover_capture(blob)
    assert [p.data for p in res.packages] == [later]
    assert res.rejections[0].start == 0
    assert res.rejections[0].reason in (
        sr.RejectReason.DECLARED_END_BEYOND_EOF, sr.RejectReason.PACKAGE_TRUNCATED)


def test_max_decode_bytes_cap():
    archive = sb.build_7z(
        [],
        [sb.GroupSpec(codec="LZMA2", files=[
            sb.FileSpec("a.bin", PASS(11, 5000)),
            sb.FileSpec("b.bin", PASS(12, 2000)),
        ])],
        encoded_header=True,
    ).data
    planned = 7000
    assert sr.recover_capture(archive, max_decode_bytes=planned).packages != []
    over = sr.recover_capture(archive, max_decode_bytes=planned - 1)
    assert over.packages == []
    assert over.rejections[0].reason == sr.RejectReason.DECODE_LIMIT_EXCEEDED
    assert "7000" in over.rejections[0].message

    # Capped candidate does not block a following small package.  The small
    # archive decodes to 200 (a.bin) + 500 (b.txt) = 700 bytes.
    small = build_simple_archive(seed=8, n=200)
    res = sr.recover_capture(archive + small, max_decode_bytes=3000)
    assert [p.data for p in res.packages] == [small]
    assert any(r.reason == sr.RejectReason.DECODE_LIMIT_EXCEEDED for r in res.rejections)


# ---------------------------------------------------------------------------
# Corruption classification and isolation
# ---------------------------------------------------------------------------


def test_next_header_crc_failure_reported_with_start():
    arch = sb.build_7z([], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("a", b"x" * 100)])],
                      encoded_header=True)
    b = bytearray(arch.data)
    b[arch.layout["header_abs"] + arch.layout["next_header_size"] - 1] ^= 0x01
    res = sr.recover_capture(bytes(b))
    assert res.packages == []
    assert res.rejections[0].start == 0
    assert res.rejections[0].reason == sr.RejectReason.NEXT_HEADER_CRC


def test_pack_crc_failure_classified():
    arch = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("a", PASS(21, 500))])],
        encoded_header=True, include_pack_crc=True, include_folder_crc=True,
    )
    b = bytearray(arch.data)
    g0 = arch.layout["group_abs"][0]
    b[g0 + 10] ^= 0xFF
    good = build_simple_archive(seed=9, n=300)
    res = sr.recover_capture(bytes(b) + b"noise" + good)
    assert [p.data for p in res.packages] == [good]
    reasons = [r.reason for r in res.rejections]
    assert sr.RejectReason.PACK_CRC in reasons


def test_folder_crc_failure_without_pack_crc():
    arch = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("a", PASS(22, 800))])],
        encoded_header=True, include_pack_crc=False, include_folder_crc=True,
    )
    b = bytearray(arch.data)
    b[arch.layout["group_abs"][0] + 5] ^= 0xFF
    res = sr.recover_capture(bytes(b))
    assert res.packages == []
    assert res.rejections[0].reason == sr.RejectReason.FOLDER_CRC


def test_substream_crc_failure_classified():
    arch = sb.build_7z(
        [], [sb.GroupSpec(codec="COPY", files=[
            sb.FileSpec("a", PASS(23, 300)), sb.FileSpec("b", PASS(24, 300))])],
        encoded_header=True, include_pack_crc=False, include_folder_crc=False,
    )
    b = bytearray(arch.data)
    g0 = arch.layout["group_abs"][0]
    # First file occupies the first 300 bytes of the COPY group.
    b[g0 + 7] ^= 0xFF
    res = sr.recover_capture(bytes(b))
    assert res.packages == []
    assert res.rejections[0].reason == sr.RejectReason.SUBSTREAM_CRC


def test_truncated_compressed_group_reported():
    arch = sb.build_7z(
        [], [sb.GroupSpec(codec="LZMA2", files=[sb.FileSpec("a", PASS(25, 9000))])],
        encoded_header=True, include_pack_crc=False, truncate_group=0,
    )
    res = sr.recover_capture(arch.data)
    assert res.packages == []
    assert res.rejections[0].reason in (
        sr.RejectReason.GROUP_TRUNCATED, sr.RejectReason.GROUP_INVALID_CODING)


def test_many_bad_markers_do_not_stall_recovery():
    good = build_simple_archive(seed=10, n=2000)
    parts = []
    marker_starts = []
    pos = 0
    blob = b""
    for i in range(6):
        fake = sr.MAGIC_7Z + bytes([0, 4]) + os.urandom(24) + b"\x00" * 40
        # Ensure the fake marker's StartHeaderCRC is wrong (random fields).
        marker_starts.append(len(blob) + len(b"noise-%d-" % i))
        blob += b"noise-%d-" % i + fake + b"\n"
    blob += good
    res = sr.recover_capture(blob)
    assert [p.data for p in res.packages] == [good]
    # Every marker candidate produced exactly one rejection at its magic start.
    rej_starts = sorted(r.start for r in res.rejections)
    expected_magic_starts = sorted(blob.index(sr.MAGIC_7Z, s) for s in marker_starts)
    assert rej_starts == expected_magic_starts
    for r in res.rejections:
        assert r.reason in {
            sr.RejectReason.BAD_VERSION, sr.RejectReason.START_HEADER_CRC,
            sr.RejectReason.MALFORMED_DIRECTORY, sr.RejectReason.VALIDATION_ERROR,
            sr.RejectReason.HEADER_TRUNCATED, sr.RejectReason.PACKAGE_TRUNCATED,
            sr.RejectReason.DECLARED_END_BEYOND_EOF,
        }


# ---------------------------------------------------------------------------
# Real repository fixtures
# ---------------------------------------------------------------------------


IN_SCOPE_FIXTURES = [
    "test_1.7z", "test_2.7z", "test_3.7z", "test_5.7z", "test_6.7z",
    "test_folder.7z", "copy.7z", "copy_2.7z", "lzma2_1.7z", "lzma_1.7z",
    "solid.7z", "umlaut-solid.7z", "umlaut-non_solid.7z", "lzma2delta_1.7z",
    "symlink.7z", "symlink_2.7z", "read_reset.7z", "zerosize.7z", "empty.7z",
    "github_14.7z", "github_14_multi.7z", "bugzilla_4.7z",
    "hidden_linux_folder.7z", "hidden_linux_file.7z", "longpath.7z",
    "lzma2_bcj_arm.7z", "lzma2bcj.7z", "root_path_arcname.7z", "test_multiple.7z",
]


def test_real_in_scope_fixtures_recover_byte_exact():
    for name in IN_SCOPE_FIXTURES:
        path = os.path.join(DATA, name)
        if not os.path.exists(path):
            continue
        blob = open(path, "rb").read()
        res = sr.recover_capture(blob)
        assert len(res.packages) == 1, f"{name}: packages={res.packages} rejections={res.rejections}"
        pkg = res.packages[0]
        assert (pkg.start, pkg.end) == (0, len(blob)), name
        assert pkg.data == blob, name
        assert res.rejections == [], f"{name}: {[(r.reason, r.message) for r in res.rejections]}"


def test_real_corrupt_fixtures_are_rejected_not_crashing():
    for name, expected_reason in [
        ("crc_corrupted.7z", sr.RejectReason.SUBSTREAM_CRC),
        ("data_corrupted.7z", None),
    ]:
        path = os.path.join(DATA, name)
        if not os.path.exists(path):
            continue
        res = sr.recover_capture(open(path, "rb").read())
        assert res.packages == []
        assert len(res.rejections) == 1
        if expected_reason is not None:
            assert res.rejections[0].reason == expected_reason


def test_concatenated_real_fixtures_with_noise():
    a = open(os.path.join(DATA, "copy.7z"), "rb").read()
    b = open(os.path.join(DATA, "lzma2_1.7z"), "rb").read()
    blob = b"PREFIX-NOISE" + a + b"@@gap@@" + b + b"SUFFIX"
    res = sr.recover_capture(blob)
    assert [(p.start, p.end) for p in res.packages] == [
        (len(b"PREFIX-NOISE"), len(b"PREFIX-NOISE") + len(a)),
        (len(b"PREFIX-NOISE") + len(a) + len(b"@@gap@@"),
         len(b"PREFIX-NOISE") + len(a) + len(b"@@gap@@") + len(b)),
    ]
    assert [p.data for p in res.packages] == [a, b]


# ---------------------------------------------------------------------------
# API / packaging / CLI
# ---------------------------------------------------------------------------


def test_root_shim_module_is_usable():
    import stream_receiver as shim  # noqa: F401  (resolved via /workspace on sys.path)
    assert shim.StreamRecoveryReceiver is sr.StreamRecoveryReceiver or \
        shim.StreamRecoveryReceiver.__name__ == "StreamRecoveryReceiver"
    res = shim.recover_capture(b"")
    assert res.packages == [] and res.rejections == []
    assert shim.MAGIC_7Z == sr.MAGIC_7Z


def test_functional_batch_entrypoints_and_aliases():
    ex = build_acceptance_parts()
    blob = ex["stream"]
    chunks = [blob[i:i + 123] for i in range(0, len(blob), 123)]

    r1 = sr.recover_batches(iter(chunks))
    r2 = sr.recover_stream(iter(chunks))
    r3 = sr.recover_stream(blob)
    r4 = sr.extract_packages(blob)
    assert signature(r1) == signature(sr.recover_capture(blob))
    assert signature(r2) == signature(r1)
    assert [p.data for p in r3.packages] == [p.data for p in r1.packages]
    assert [p.data for p in r4] == [p.data for p in r1.packages]

    events = list(sr.iter_capture_events(chunks))
    assert [(e.kind, e.start) for e in events] == \
        [(e.kind, e.start) for e in r1.events]

    # Class aliases share behaviour.
    assert sr.CaptureReceiver is sr.StreamRecoveryReceiver
    assert sr.StreamScanner is sr.StreamRecoveryReceiver
    rx = sr.CaptureReceiver(max_package_size=10**9)
    assert isinstance(rx, sr.StreamRecoveryReceiver)
    rx.close()


def test_record_mapping_and_dict_access():
    arch = build_simple_archive()
    pkg = sr.recover_capture(arch).packages[0]
    assert pkg["start"] == pkg.start and pkg["end"] == pkg.end
    assert pkg["data"] is pkg.data
    assert pkg["size"] == len(arch)
    d = pkg.as_dict()
    assert d["start"] == pkg.start
    assert d["end"] == pkg.end
    assert d["length"] == len(arch) and "data" not in d
    d2 = pkg.as_dict(include_data=True)
    assert d2["data"] == arch

    ex = build_acceptance_parts()
    rej = sr.recover_capture(ex["stream"]).rejections[0]
    assert rej["start"] == rej.start and rej["reason"] == rej.reason
    assert rej["error"] == rej.message
    assert rej.as_dict()["reason"] == rej.reason
    report = sr.RecoveryResult(packages=[pkg]).to_json()
    assert '"package_count": 1' in report


def test_cli_recovers_and_writes_report(tmp_path=None):
    tmp = tempfile.mkdtemp(prefix="sr_test_") if tmp_path is None else str(tmp_path)
    cap = os.path.join(tmp, "capture.bin")
    arch = build_simple_archive(seed=12, n=3000)
    with open(cap, "wb") as fh:
        fh.write(b"noise!" + arch)
    out_dir = os.path.join(tmp, "out")
    report = os.path.join(tmp, "report.json")

    rc = sr._main([cap, "--out", out_dir, "--report", report])
    assert rc == 0
    written = [f for f in os.listdir(out_dir) if f.endswith(".7z")]
    assert len(written) == 1
    with open(os.path.join(out_dir, written[0]), "rb") as fh:
        assert fh.read() == arch
    import json
    rep = json.load(open(report, encoding="utf-8"))
    assert rep["package_count"] == 1 and rep["rejection_count"] == 0

    # Subprocess execution of the script directly (no package __init__ needed).
    script = os.path.join(_WORKSPACE, "py7zr", "stream_receiver.py")
    proc = subprocess.run(
        [sys.executable, script, cap, "--report", os.path.join(tmp, "r2.json")],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "delivered=1 rejected=0" in proc.stdout


def test_feed_after_finish_raises():
    rx = sr.StreamRecoveryReceiver()
    rx.finish()
    with pytest.raises(sr.ReceiverClosedError):
        rx.feed(b"x")
    rx.close()


# ---------------------------------------------------------------------------
# Standalone runner (no pytest required)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import traceback

    os.environ.setdefault("PYTHONPATH", _WORKSPACE)
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    passed = 0
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}")
            traceback.print_exc()
        else:
            passed += 1
            print(f"PASS {name}")
    print(f"\n{passed}/{len(tests)} tests passed, {failures} failed")
    sys.exit(1 if failures else 0)
