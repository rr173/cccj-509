"""Tests for the split-volume reception / partial-archive download entry point.

These tests exercise ``py7zr.volume_receiver`` against hand-built multi-group
COPY/LZMA2 archives (via :mod:`volume_receiver_helpers`) and the repository's
real split fixture ``tests/data/archive.7z.001/.002``.

The receiver module is standard-library only; the loader below prefers the
installed/package submodule and falls back to loading the source file directly
so the tests remain runnable in a minimal environment.
"""
import io
import os
import sys
import zlib
from concurrent.futures import ThreadPoolExecutor

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_WORKSPACE = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _WORKSPACE not in sys.path:
    sys.path.insert(0, _WORKSPACE)

import volume_receiver_helpers as sb  # noqa: E402


def _load_receiver():
    try:
        from py7zr import volume_receiver as _vr  # noqa: F401
        return _vr
    except Exception:  # pragma: no cover - minimal environment fallback
        import importlib.util

        target = os.path.join(_WORKSPACE, "py7zr", "volume_receiver.py")
        spec = importlib.util.spec_from_file_location("volume_receiver_standalone", target)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


vr = _load_receiver()

DATA = os.path.join(_HERE, "data")


def pat(seed: int, n: int) -> bytes:
    return bytes((i * 31 + seed * 7 + (i >> 3)) & 0xFF for i in range(n))


def make_headline_archive(*, encoded_header=True, include_crc=True):
    """Four-volume layout:
       vol1 = signature + G0 (map group, fully in vol1)
       vol2 = first half of G1
       vol3 = second half of G1 + G2 (independent good group)
       vol4 = compressed directory (header payload + NextHeader)
    """
    g0 = sb.GroupSpec(codec="LZMA2", files=[
        sb.FileSpec("survey/map_area1.tif", pat(11, 5000)),
        sb.FileSpec("survey/notes.txt", b"survey notes\n" * 40),
    ])
    g1 = sb.GroupSpec(codec="LZMA2", files=[
        sb.FileSpec("blocks/a.bin", pat(22, 12000)),
        sb.FileSpec("blocks/b.bin", pat(33, 9000)),
    ])
    g2 = sb.GroupSpec(codec="COPY", files=[
        sb.FileSpec("handover/readme.txt", b"independent group bytes\n" * 60),
    ])
    built = sb.build_7z(
        ["survey", "blocks", "handover"], [g0, g1, g2],
        encoded_header=encoded_header,
        include_pack_crc=include_crc,
        include_folder_crc=include_crc,
    )
    lay = built.layout
    g0_end = lay["group_abs"][0] + lay["group_sizes"][0]
    g1_abs = lay["group_abs"][1]
    g1_end = g1_abs + lay["group_sizes"][1]
    main_end = lay["main_data_end"]
    assert g0_end == g1_abs
    assert lay["group_abs"][2] + lay["group_sizes"][2] == main_end

    cut1 = g0_end
    cut2 = g1_abs + max(1, lay["group_sizes"][1] // 2)
    cut3 = main_end
    chunks, pos = [], 0
    for s in [cut1, cut2 - cut1, cut3 - cut2]:
        chunks.append(built.data[pos:pos + s])
        pos += s
    chunks.append(built.data[pos:])
    manifest = {i + 1: len(c) for i, c in enumerate(chunks)}
    assert len(chunks) == 4
    assert cut1 >= lay["group_abs"][0] + lay["group_sizes"][0]
    assert g1_abs < cut2 < g1_end
    assert cut3 == main_end
    built.volumes = chunks
    built.manifest = manifest
    return built


def new_receiver(built, numbers=()):
    rx = vr.VolumeReceiver(manifest=built.manifest)
    for n in numbers:
        rx.receive(n, built.volumes[n - 1])
    return rx


# ---------------------------------------------------------------------------
# Registry / length validation
# ---------------------------------------------------------------------------


def test_manifest_coercion_styles():
    assert vr.VolumeReceiver({1: 10, 2: 20}).total_size() == 30
    r2 = vr.VolumeReceiver([10, 20, 30])
    assert r2.volume_info(3).size == 30
    r3 = vr.VolumeReceiver([(1, 100), (4, 400)])
    assert r3.volume_numbers() == [1, 4] and r3.total_size() == 500


def test_length_mismatch_rejected_and_not_stored():
    rx = vr.VolumeReceiver(manifest={1: 100, 2: 200})
    with pytest.raises(vr.VolumeLengthMismatchError) as ei:
        rx.receive(1, b"x" * 99)
    assert (ei.value.number, ei.value.expected, ei.value.actual) == (1, 100, 99)
    assert rx.received_numbers() == []
    with pytest.raises(vr.VolumeLengthMismatchError):
        rx.receive(1, b"x" * 100, size=99)
    rx.receive(1, b"x" * 100)
    assert rx.received_numbers() == [1]


def test_rejected_replacement_keeps_existing_good_volume():
    rx = vr.VolumeReceiver(manifest={1: 10})
    rx.receive(1, b"0123456789")
    with pytest.raises(vr.VolumeLengthMismatchError):
        rx.receive(1, b"bad")
    assert rx.volume_info(1).actual_size == 10
    assert rx.withdraw(1) is True
    assert rx.withdraw(1) is False


def test_parse_volume_number_and_directory_scan(tmp_path):
    assert vr.parse_volume_number("survey.7z.001") == 1
    assert vr.parse_volume_number("survey.7z.042") == 42
    assert vr.parse_volume_number("volume_3.bin") == 3
    assert vr.parse_volume_number("no_numbers") is None
    d = tmp_path / "vols"
    d.mkdir()
    (d / "bundle.7z.001").write_bytes(b"a" * 5)
    (d / "bundle.7z.002").write_bytes(b"bb" * 3)
    rx = vr.VolumeReceiver(manifest={1: 5, 2: 6})
    assert rx.receive_directory(str(d)) == [1, 2]
    assert rx.is_complete()


def test_volumes_constructor_and_path_reception(tmp_path):
    rx = vr.VolumeReceiver(volumes={1: b"hello", 2: b"world!"})
    assert rx.is_complete() and rx.total_size() == 11
    p = tmp_path / "v9.bin"
    p.write_bytes(b"abcdef")
    rx2 = vr.VolumeReceiver(manifest={9: 6})
    info = rx2.receive(9, path=str(p))
    assert info.actual_size == 6 and info.source.startswith("path:")
    rx3 = vr.VolumeReceiver(manifest={1: 4})
    assert rx3.receive(1, io.BytesIO(b"wxyz")).actual_size == 4


# ---------------------------------------------------------------------------
# Full reception
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("encoded_header", [True, False])
def test_full_archive_all_members_verified(encoded_header):
    built = make_headline_archive(encoded_header=encoded_header)
    rx = new_receiver(built, [1, 2, 3, 4])
    assert rx.is_complete()
    members = rx.list_members()
    paths = [m.path for m in members]
    for expected in ["survey/map_area1.tif", "survey/notes.txt",
                     "blocks/a.bin", "blocks/b.bin", "handover/readme.txt"]:
        assert expected in paths
    assert {m.path for m in members if m.is_dir} >= {"survey", "blocks", "handover"}
    by_path = {m.path: m for m in members}
    assert by_path["survey/map_area1.tif"].group_index == 0
    assert by_path["blocks/a.bin"].group_index == 1
    assert by_path["handover/readme.txt"].group_index == 2
    assert by_path["handover/readme.txt"].codec == "COPY"
    assert by_path["blocks/a.bin"].codec == "LZMA2"
    for name, data in built.originals.items():
        res = rx.request(name)
        assert res.status == "ready", (name, res.status, res.error)
        assert res.read() == data
        assert res.open().read() == data
        assert rx.read_bytes(name) == data
    with pytest.raises(vr.MemberNotFoundError):
        rx.open("does/not/exist.dat")


def test_download_to_path_and_filelike(tmp_path):
    built = make_headline_archive()
    rx = new_receiver(built, [1, 2, 3, 4])
    target = tmp_path / "out" / "map.tif"
    assert rx.download("survey/map_area1.tif", str(target)) == len(built.originals["survey/map_area1.tif"])
    assert target.read_bytes() == built.originals["survey/map_area1.tif"]
    buf = io.BytesIO()
    rx.download("handover/readme.txt", buf)
    assert buf.getvalue() == built.originals["handover/readme.txt"]
    dest = rx.extract_member("survey/notes.txt", str(tmp_path / "ext"))
    assert open(dest, "rb").read() == built.originals["survey/notes.txt"]


def test_report_overview_partial():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 3, 4])
    rep = rx.report()
    assert rep["directory_status"] == "ready"
    statuses = {m["path"]: m["status"] for m in rep["members"]}
    assert statuses["survey/map_area1.tif"] == "ready"
    assert statuses["handover/readme.txt"] == "ready"
    assert statuses["blocks/a.bin"] == "waiting"
    assert 2 in rep["missing_volumes"]


# ---------------------------------------------------------------------------
# Headline partial-volume scenario
# ---------------------------------------------------------------------------


def test_headline_missing_middle_volume_map_still_delivered():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 3, 4])
    assert rx.missing_volumes() == [2]

    res = rx.request("survey/map_area1.tif")
    assert res.status == "ready", res.error
    assert res.read() == built.originals["survey/map_area1.tif"]
    assert rx.open("survey/map_area1.tif").read() == built.originals["survey/map_area1.tif"]
    assert rx.read_bytes("survey/notes.txt") == built.originals["survey/notes.txt"]
    assert rx.request("handover/readme.txt").status == "ready"

    for name in ["blocks/a.bin", "blocks/b.bin"]:
        r = rx.request(name)
        assert r.status == "waiting", (name, r.status, r.error)
        assert r.missing_volumes == [2]
        assert r.group_index == 1
        with pytest.raises(vr.WaitingForVolumes) as ei:
            rx.open(name)
        assert ei.value.missing_volumes == [2]


def test_missing_header_or_first_volume():
    built = make_headline_archive()
    rx4 = new_receiver(built, [1, 2, 3])
    r = rx4.request("survey/map_area1.tif")
    assert r.status == "waiting" and 4 in r.missing_volumes

    rx1 = new_receiver(built, [2, 3, 4])
    r = rx1.request("survey/map_area1.tif")
    assert r.status == "waiting" and 1 in r.missing_volumes


def test_out_of_order_arrival_then_complete():
    built = make_headline_archive()
    rx = vr.VolumeReceiver(manifest=built.manifest)
    for n in [4, 1, 3]:
        rx.receive(n, built.volumes[n - 1])
    assert rx.missing_volumes() == [2]
    assert rx.request("survey/map_area1.tif").status == "ready"
    rx.receive(2, built.volumes[1])
    assert rx.is_complete()
    for name, data in built.originals.items():
        assert rx.read_bytes(name) == data


# ---------------------------------------------------------------------------
# Withdraw / replace + snapshot stream semantics
# ---------------------------------------------------------------------------


def test_paused_stream_survives_withdraw_and_other_download():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 2, 3, 4])

    stream = rx.open("survey/map_area1.tif")
    promised = stream.verified_size
    prefix = stream.read(123)
    assert len(prefix) == 123

    assert rx.withdraw(2) is True
    assert rx.missing_volumes() == [2]
    r = rx.request("blocks/a.bin")
    assert r.status == "waiting" and r.missing_volumes == [2]

    other = rx.open("handover/readme.txt")
    assert other.read() == built.originals["handover/readme.txt"]

    full = prefix + stream.read()
    assert len(full) == promised == len(built.originals["survey/map_area1.tif"])
    assert full == built.originals["survey/map_area1.tif"]

    rx.receive(2, built.volumes[1])
    assert rx.missing_volumes() == []
    r2 = rx.request("blocks/a.bin")
    assert r2.status == "ready", r2.error
    assert r2.read() == built.originals["blocks/a.bin"]

    stream.seek(0)
    assert stream.read() == built.originals["survey/map_area1.tif"]


def test_withdraw_map_volume_then_readd():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 2, 3, 4])
    st = rx.open("survey/notes.txt")
    head = st.read(10)
    assert head == built.originals["survey/notes.txt"][:10]
    rx.withdraw(1)
    r = rx.request("survey/notes.txt")
    assert r.status == "waiting" and 1 in r.missing_volumes
    assert st.read() == built.originals["survey/notes.txt"][10:]
    rx.receive(1, built.volumes[0])
    assert rx.read_bytes("survey/notes.txt") == built.originals["survey/notes.txt"]


def test_concurrent_readers():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 2, 3, 4])
    names = list(built.originals)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda n: rx.read_bytes(n) == built.originals[n], names * 4))
    assert all(results)


# ---------------------------------------------------------------------------
# Corruption / isolation / recovery
# ---------------------------------------------------------------------------


def test_bad_magic_is_corrupt():
    built = make_headline_archive()
    bad1 = bytearray(built.volumes[0])
    bad1[0] ^= 0xFF
    rx = vr.VolumeReceiver(manifest=built.manifest)
    rx.receive(1, bytes(bad1))
    r = rx.request("survey/map_area1.tif")
    assert r.status == "corrupt" and isinstance(r.error, vr.BadMagicError)
    with pytest.raises(vr.BadMagicError):
        rx.open("survey/map_area1.tif")


def test_bad_next_header_crc_is_header_corrupt():
    built = make_headline_archive()
    rx = vr.VolumeReceiver(manifest=built.manifest)
    for n in [1, 2, 3]:
        rx.receive(n, built.volumes[n - 1])
    bad4 = bytearray(built.volumes[3])
    bad4[-5] ^= 0xFF
    rx.receive(4, bytes(bad4))
    assert rx.request("survey/map_area1.tif").status == "corrupt"
    assert isinstance(rx.request("survey/map_area1.tif").error, vr.HeaderCorruptError)
    assert rx.request("handover/readme.txt").status == "corrupt"


def test_truncated_group_stream_is_group_corrupt_and_isolated():
    built = sb.build_7z(
        ["survey"],
        [
            sb.GroupSpec(codec="COPY", files=[sb.FileSpec("g0/ok.txt", b"good group zero\n" * 10)]),
            sb.GroupSpec(codec="LZMA2", files=[
                sb.FileSpec("g1/first.bin", pat(5, 8000)),
                sb.FileSpec("g1/second.bin", pat(6, 8000)),
            ]),
            sb.GroupSpec(codec="COPY", files=[sb.FileSpec("g2/ok.txt", b"good group two\n" * 10)]),
        ],
        encoded_header=True,
        truncate_group=1,
    )
    rx = vr.VolumeReceiver(manifest=built.manifest)
    rx.receive(1, built.volumes[0])
    assert rx.read_bytes("g0/ok.txt") == built.originals["g0/ok.txt"]
    assert rx.read_bytes("g2/ok.txt") == built.originals["g2/ok.txt"]
    r1 = rx.request("g1/first.bin")
    assert r1.status == "corrupt"
    assert isinstance(r1.error, vr.GroupCorruptError) and r1.error.group_index == 1
    assert r1.error.kind in ("truncated", "invalid_coding", "length", "crc", "folder_crc")
    assert rx.request("g1/second.bin").status == "corrupt"
    with pytest.raises(vr.GroupCorruptError):
        rx.open("g1/first.bin")


def test_corrupted_volume_group_isolation_then_reresubmit():
    built = make_headline_archive()
    rx = new_receiver(built, [1, 2, 3, 4])
    bad2 = bytearray(built.volumes[1])
    bad2[50] ^= 0x01
    rx.withdraw(2)
    rx.receive(2, bytes(bad2))
    assert rx.request("survey/map_area1.tif").status == "ready"
    assert rx.request("handover/readme.txt").status == "ready"
    r = rx.request("blocks/a.bin")
    assert r.status == "corrupt" and isinstance(r.error, vr.GroupCorruptError) and r.group_index == 1
    assert rx.request("blocks/b.bin").status == "corrupt"
    rx.withdraw(2)
    rx.receive(2, built.volumes[1])
    assert rx.request("blocks/a.bin").status == "ready"
    assert rx.read_bytes("blocks/a.bin") == built.originals["blocks/a.bin"]
    assert rx.read_bytes("blocks/b.bin") == built.originals["blocks/b.bin"]


def test_crc_failure_on_copy_group():
    built = sb.build_7z(
        [],
        [sb.GroupSpec(codec="COPY", files=[sb.FileSpec("f.txt", b"abcdefghij" * 100)])],
        encoded_header=False, include_pack_crc=False, include_folder_crc=False,
    )
    rx = vr.VolumeReceiver(manifest=built.manifest)
    bad = bytearray(built.volumes[0])
    bad[32 + 5] ^= 0xFF
    rx.receive(1, bytes(bad))
    r = rx.request("f.txt")
    assert r.status == "corrupt" and isinstance(r.error, vr.GroupCorruptError)
    assert r.error.kind in ("crc", "folder_crc")


def test_process_reuse_cycles():
    built = make_headline_archive()
    for _ in range(3):
        rx = vr.VolumeReceiver(manifest=built.manifest)
        rx.receive(1, built.volumes[0])
        assert rx.request("survey/map_area1.tif").status == "waiting"
        for n in [2, 3, 4]:
            rx.receive(n, built.volumes[n - 1])
        assert rx.read_bytes("survey/map_area1.tif") == built.originals["survey/map_area1.tif"]
        rx.close()
    a = new_receiver(built, [1, 3, 4])
    b = new_receiver(built, [1, 2, 3, 4])
    assert a.request("blocks/a.bin").status == "waiting"
    assert b.request("blocks/a.bin").status == "ready"
    a.close()
    b.close()


# ---------------------------------------------------------------------------
# Real repository fixtures
# ---------------------------------------------------------------------------


def test_bundled_split_fixture_partial_and_full():
    v1 = open(os.path.join(DATA, "archive.7z.001"), "rb").read()
    v2 = open(os.path.join(DATA, "archive.7z.002"), "rb").read()
    rx = vr.VolumeReceiver(manifest={1: len(v1), 2: len(v2)})
    rx.receive(1, v1)
    assert rx.request("mingw64/include/SZconfig.h").status == "waiting"
    rx.receive(2, v2)
    count = 0
    for m in rx.list_members():
        if m.is_dir:
            continue
        data = rx.read_bytes(m.path)
        assert len(data) == m.size
        assert (zlib.crc32(data) & 0xFFFFFFFF) == m.crc32
        count += 1
    assert count == 12


@pytest.mark.parametrize("fname,expect", [
    ("copy.7z", ["test1.txt", "test/test2.txt", "test"]),
    ("lzma2_1.7z", ["setup.py", "setup.cfg", "scripts/py7zr", "scripts"]),
    ("zerosize.7z", ["one/one", "one/zero", "one"]),
    ("test_folder.7z", []),
    ("empty.7z", []),
])
def test_repo_single_volume_fixtures(fname, expect):
    data = open(os.path.join(DATA, fname), "rb").read()
    rx = vr.VolumeReceiver(manifest={1: len(data)})
    rx.receive(1, data)
    paths = rx.list_paths()
    for p in expect:
        assert p in paths, (fname, p, paths)
    for m in rx.list_members():
        if m.is_dir or m.group_index is None:
            continue
        got = rx.read_bytes(m.path)
        assert len(got) == m.size
        if m.crc32 is not None:
            assert (zlib.crc32(got) & 0xFFFFFFFF) == m.crc32, fname + " " + m.path


def test_copy_fixture_known_content():
    data = open(os.path.join(DATA, "copy.7z"), "rb").read()
    rx = vr.VolumeReceiver(manifest={1: len(data)})
    rx.receive(1, data)
    assert rx.read_bytes("test1.txt") == b"This file is located in the root."
