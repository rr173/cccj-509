"""Minimal but spec-correct 7z archive builder for receiver tests.

Builds unencrypted archives with arbitrary COPY/LZMA2 folders (groups),
multiple substreams (files) per group, directory entries, optional LZMA2
compressed directory, and all CRCs the format can carry.
"""
from __future__ import annotations

import lzma
import struct
import zlib
from dataclasses import dataclass, field


def crc32(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


class W:
    """7z property byte writer."""

    def __init__(self) -> None:
        self.b = bytearray()

    def u8(self, x: int) -> "W":
        self.b.append(int(x) & 0xFF)
        return self

    def u32(self, x: int) -> "W":
        self.b += struct.pack("<I", int(x) & 0xFFFFFFFF)
        return self

    def u64real(self, x: int) -> "W":
        self.b += struct.pack("<Q", int(x) & 0xFFFFFFFFFFFFFFFF)
        return self

    def u64(self, value: int) -> "W":
        value = int(value)
        if value < 0x80:
            self.u8(value)
            return self
        if value > 0xFFFFFFFFFFFFFF:
            self.u8(0xFF)
            self.u64real(value)
            return self
        byte_length = (value.bit_length() + 7) // 8
        ba = value.to_bytes(byte_length, "little")
        high = ba[-1]
        if high < (2 << (8 - byte_length - 1)):
            hb = high
            for i in range(byte_length - 1):
                hb |= 0x80 >> i
            self.u8(hb)
            self.b += ba[: byte_length - 1]
        else:
            mask = 0x80
            for _ in range(byte_length):
                mask |= 0x80 >> _
            self.u8(mask)
            self.b += ba
        return self

    def raw(self, data: bytes) -> "W":
        self.b += bytes(data)
        return self

    def bitmap(self, flags: list[bool]) -> "W":
        out = bytearray((len(flags) + 7) // 8)
        for i, f in enumerate(flags):
            if f:
                out[i // 8] |= 1 << (7 - i % 8)
        self.b += out
        return self

    def boolvec(self, flags: list[bool], all_defined: bool = True) -> "W":
        if all_defined and all(flags):
            self.u8(0x01)
        elif all_defined:
            self.u8(0x00)
            self.bitmap(flags)
        else:
            self.bitmap(flags)
        return self

    def utf16(self, s: str) -> "W":
        self.b += s.encode("utf-16-le") + b"\x00\x00"
        return self

    def bytes(self) -> bytes:
        return bytes(self.b)


MAGIC = bytes.fromhex("377abcaf271c")
PID_END = 0x00
PID_HEADER = 0x01
PID_MAIN_STREAMS = 0x04
PID_FILES_INFO = 0x05
PID_PACK_INFO = 0x06
PID_UNPACK_INFO = 0x07
PID_SUBSTREAMS = 0x08
PID_SIZE = 0x09
PID_CRC = 0x0A
PID_FOLDER = 0x0B
PID_CODERS_UNPACK_SIZE = 0x0C
PID_NUM_UNPACK_STREAM = 0x0D
PID_EMPTY_STREAM = 0x0E
PID_NAME = 0x11
PID_ATTRIBUTES = 0x15
PID_ENCODED_HEADER = 0x17

METHOD_COPY = b"\x00"
METHOD_LZMA2 = b"\x21"


@dataclass
class FileSpec:
    name: str
    data: bytes = b""
    is_dir: bool = False


@dataclass
class GroupSpec:
    codec: str = "COPY"  # "COPY" or "LZMA2"
    files: list[FileSpec] = field(default_factory=list)
    lzma_dict_size: int = 1 << 20


@dataclass
class BuiltArchive:
    data: bytes
    volumes: list[bytes]
    manifest: dict[int, int]
    layout: dict
    originals: dict[str, bytes]
    directories: list[str]


def _lzma2_props_and_stream(concat: bytes, dict_size: int) -> tuple[bytes, bytes]:
    spec = {"id": lzma.FILTER_LZMA2, "dict_size": dict_size}
    props = lzma._encode_filter_properties(spec)  # type: ignore[attr-defined]
    comp = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=[spec])
    packed = comp.compress(concat) + comp.flush()
    return props, packed


def _write_folder_struct(w: W, method: bytes, props: bytes | None) -> None:
    """Write one Folder structure (coders + bind pairs + packed indices)."""
    w.u64(1)  # num coders
    flags = len(method) & 0x0F
    if props is not None:
        flags |= 0x20
    w.u8(flags).raw(method)
    if props is not None:
        w.u64(len(props)).raw(props)
    # simple coder: no bind pairs, no packed indices


def _write_coders_unpack_sizes(w: W, sizes: list[int]) -> None:
    w.u8(PID_CODERS_UNPACK_SIZE)
    for size in sizes:
        w.u64(size)


def build_7z(
    directories: list[str],
    groups: list[GroupSpec],
    *,
    encoded_header: bool = True,
    volume_sizes: list[int] | None = None,
    include_pack_crc: bool = True,
    include_folder_crc: bool = True,
    truncate_group: int | None = None,
    bad_header_crc: bool = False,
) -> BuiltArchive:
    # ---- encode group payloads -------------------------------------------------
    group_packeds: list[bytes] = []
    group_props: list[bytes | None] = []
    group_methods: list[bytes] = []
    group_concats: list[bytes] = []
    group_file_crcs: list[list[int]] = []
    group_file_sizes: list[list[int]] = []
    for gi, g in enumerate(groups):
        concat = b"".join(f.data for f in g.files)
        group_concats.append(concat)
        group_file_crcs.append([crc32(f.data) for f in g.files])
        group_file_sizes.append([len(f.data) for f in g.files])
        if g.codec.upper() == "COPY":
            group_methods.append(METHOD_COPY)
            group_props.append(None)
            packed = concat
        elif g.codec.upper() == "LZMA2":
            method = METHOD_LZMA2
            props, packed = _lzma2_props_and_stream(concat, g.lzma_dict_size)
            group_methods.append(method)
            group_props.append(props)
        else:
            raise ValueError(f"unsupported builder codec {g.codec}")
        if truncate_group == gi:
            packed = packed[: max(1, len(packed) // 2)]
        group_packeds.append(packed)

    # ---- data region ----------------------------------------------------------
    body = bytearray(32)  # placeholder signature header
    group_abs: list[int] = []
    for packed in group_packeds:
        group_abs.append(len(body))
        body += packed
    main_data_end = len(body)

    # ---- FilesInfo (all entries in order: directories then group files) --------
    entries: list[FileSpec] = []
    for d in directories:
        entries.append(FileSpec(name=d.rstrip("/") + "/", data=b"", is_dir=True))
    for g in groups:
        entries.extend(g.files)
    num_entries = len(entries)

    files_w = W()
    files_w.u8(PID_FILES_INFO).u64(num_entries)
    empty_flags = [e.is_dir for e in entries]
    if any(empty_flags):
        files_w.u8(PID_EMPTY_STREAM).u64((num_entries + 7) // 8).boolvec(empty_flags, all_defined=False)
    # Names
    name_payload = W().u8(0)  # external flag
    for e in entries:
        name_payload.utf16(e.name.rstrip("/") if e.is_dir else e.name)
    name_bytes = name_payload.bytes()
    files_w.u8(PID_NAME).u64(len(name_bytes)).raw(name_bytes)
    # Attributes
    attr_payload = W().boolvec([True] * num_entries, all_defined=True).u8(0)
    for e in entries:
        attr_payload.u32(0x00000010 if e.is_dir else 0x00000020)
    attr_bytes = attr_payload.bytes()
    files_w.u8(PID_ATTRIBUTES).u64(len(attr_bytes)).raw(attr_bytes)
    files_w.u8(PID_END)
    files_block = files_w.bytes()

    # ---- StreamsInfo (main) ---------------------------------------------------
    streams_w = W().u8(PID_MAIN_STREAMS)
    # PackInfo
    pi = W().u8(PID_PACK_INFO).u64(0).u64(len(groups)).u8(PID_SIZE)
    for p in group_packeds:
        pi.u64(len(p))
    if include_pack_crc:
        pi.u8(PID_CRC).boolvec([True] * len(groups), all_defined=True)
        for p in group_packeds:
            pi.u32(crc32(p))
    pi.u8(PID_END)
    streams_w.raw(pi.bytes())
    # UnpackInfo
    ui = W().u8(PID_UNPACK_INFO).u8(PID_FOLDER).u64(len(groups)).u8(0)
    for gi, g in enumerate(groups):
        _write_folder_struct(ui, group_methods[gi], group_props[gi])
    _write_coders_unpack_sizes(ui, [len(c) for c in group_concats])
    if include_folder_crc:
        ui.u8(PID_CRC).boolvec([True] * len(groups), all_defined=True)
        for concat in group_concats:
            ui.u32(crc32(concat))
    ui.u8(PID_END)
    streams_w.raw(ui.bytes())
    # SubstreamsInfo
    si = W().u8(PID_SUBSTREAMS)
    si.u8(PID_NUM_UNPACK_STREAM)
    for g in groups:
        si.u64(len(g.files))
    si.u8(PID_SIZE)
    for gi, g in enumerate(groups):
        sizes = group_file_sizes[gi]
        for s in sizes[:-1]:
            si.u64(s)
        # last is implicit
    # CRC property: entries only for folders that are multi-substream OR lack folder crc.
    crc_entries: list[int] = []
    for gi, g in enumerate(groups):
        if len(g.files) == 1 and include_folder_crc:
            continue  # reused from UnpackInfo folder CRC
        crc_entries.extend(group_file_crcs[gi])
    if crc_entries:
        si.u8(PID_CRC).boolvec([True] * len(crc_entries), all_defined=True)
        for c in crc_entries:
            si.u32(c)
    si.u8(PID_END)
    streams_w.raw(si.bytes())
    streams_w.u8(PID_END)  # StreamsInfo END
    streams_block = streams_w.bytes()

    # ---- Raw Header -----------------------------------------------------------
    raw_header = W().u8(PID_HEADER).raw(streams_block).raw(files_block).u8(PID_END).bytes()

    # ---- NextHeader (encoded or raw) + signature ------------------------------
    if encoded_header:
        hprops, hpacked = _lzma2_props_and_stream(raw_header, 1 << 20)
        hp_abs = len(body)
        body += hpacked
        nh = W().u8(PID_ENCODED_HEADER)
        # Header PackInfo
        hp = W().u8(PID_PACK_INFO).u64(hp_abs - 32).u64(1).u8(PID_SIZE).u64(len(hpacked)).u8(PID_END)
        nh.raw(hp.bytes())
        # Header UnpackInfo (one LZMA2 folder with folder CRC = raw header crc)
        hu = W().u8(PID_UNPACK_INFO).u8(PID_FOLDER).u64(1).u8(0)
        _write_folder_struct(hu, METHOD_LZMA2, hprops)
        _write_coders_unpack_sizes(hu, [len(raw_header)])
        hu.u8(PID_CRC).boolvec([True], all_defined=True).u32(crc32(raw_header))
        hu.u8(PID_END)
        nh.raw(hu.bytes())
        nh.u8(PID_END)  # StreamsInfo END
        next_header = nh.bytes()
        header_abs = len(body)
        body += next_header
        next_header_offset = header_abs - 32
        next_header_crc = crc32(next_header)
    else:
        next_header = raw_header
        header_abs = len(body)
        body += next_header
        next_header_offset = header_abs - 32
        next_header_crc = crc32(next_header)
        if bad_header_crc:
            next_header_crc ^= 0xFFFFFFFF

    # Signature
    sig = bytearray(32)
    sig[0:6] = MAGIC
    sig[6] = 0
    sig[7] = 4
    struct.pack_into("<Q", sig, 12, next_header_offset)
    struct.pack_into("<Q", sig, 20, len(next_header))
    struct.pack_into("<I", sig, 28, next_header_crc & 0xFFFFFFFF)
    struct.pack_into("<I", sig, 8, crc32(bytes(sig[12:32])))
    body[0:32] = sig

    archive = bytes(body)

    # ---- split into volumes ----------------------------------------------------
    if volume_sizes is None:
        volumes = [archive]
        manifest = {1: len(archive)}
        cuts = [len(archive)]
    else:
        volumes = []
        manifest = {}
        cuts = []
        pos = 0
        for i, size in enumerate(volume_sizes, start=1):
            chunk = archive[pos:pos + size]
            if not chunk:
                break
            volumes.append(chunk)
            manifest[i] = len(chunk)
            pos += len(chunk)
            cuts.append(pos)
        if pos < len(archive):
            volumes.append(archive[pos:])
            manifest[len(volumes)] = len(archive) - pos
            cuts.append(len(archive))

    originals: dict[str, bytes] = {}
    for e in entries:
        if not e.is_dir:
            originals[e.name] = e.data

    layout = {
        "group_abs": group_abs,
        "group_sizes": [len(p) for p in group_packeds],
        "main_data_end": main_data_end,
        "header_abs": header_abs,
        "next_header_size": len(next_header),
        "cuts": cuts,
        "archive_size": len(archive),
    }
    return BuiltArchive(
        data=archive, volumes=volumes, manifest=manifest, layout=layout,
        originals=originals, directories=directories,
    )


def write_volume_files(built: BuiltArchive, out_dir: str, prefix: str = "survey.7z") -> list[str]:
    import os
    paths = []
    for i, chunk in enumerate(built.volumes, start=1):
        p = os.path.join(out_dir, f"{prefix}.{i:03d}")
        with open(p, "wb") as fh:
            fh.write(chunk)
        paths.append(p)
    return paths
