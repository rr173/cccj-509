#!/usr/bin/env python3
#
# py7zr.volume_receiver
#
# 分卷 7z 接收与按成员下载入口 (split-volume 7z reception and member download).
#
# 本模块只依赖 Python 标准库，直接解析 7z 容器，不经过 py7zr 的多卷入口，
# 因此在只有部分分卷到达（例如四卷中第二卷缺失）时，仍可：
#   * 登记/接收/撤回/补交各卷（按编号 + 登记字节数校验长度）；
#   * 解析位于末卷的归档目录（7z header），得到全部成员、压缩组(folder)、
#     子流边界与 CRC；
#   * 对每个请求判断其目录/压缩组所需字节是否齐备，不齐则返回 waiting 及
#     当前可确定的缺卷号；
#   * 字节齐备时，校验压缩组结构、解码长度与 7z 携带的 CRC，全部通过才
#     交付原文件字节；损坏按压缩组隔离；
#   * open() 返回的文件流在打开时即持有已核验的完整字节快照，之后撤卷/补卷
#     不影响暂停中的旧流继续读完。
#
# 支持范围：未加密的 COPY(0x00) 与 LZMA2(0x21) 压缩组；同时顺带支持
# 标准库 lzma 可解的单编码 LZMA(0x030101) 以及原生 BCJ/DELTA 级联
# （用于读取历史测试夹具）。加密、PPMd/BZip2/Deflate/Zstd/Brotli 等
# 非本范围编码会给出明确的 unsupported 结果。
#
import io
import lzma
import os
import re
import struct
import threading
import zlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, BinaryIO, Iterable, Mapping

__all__ = [
    "VolumeReceiver",
    "SplitVolumeReceiver",
    "VolumeReception",
    "Partial7zReceiver",
    "Receiver",
    "ArchiveReceiver",
    "SplitArchiveReceiver",
    "MultiVolumeReceiver",
    "MultiVolumeArchiveReceiver",
    "VolumeManager",
    "VolumeDownloader",
    "open_receiver",
    "create_volume_receiver",
    "open_volume_directory",
    "parse_volume_number",
    "Status",
    "RequestStatus",
    "STATUS_READY",
    "STATUS_WAITING",
    "STATUS_CORRUPT",
    "STATUS_UNSUPPORTED",
    "STATUS_NOT_FOUND",
    "VolumeInfo",
    "MemberInfo",
    "RequestResult",
    "VerifiedStream",
    "VolumeReceiverError",
    "ManifestError",
    "VolumeLengthMismatchError",
    "LengthMismatch",
    "WaitingForVolumes",
    "MissingVolumes",
    "ArchiveCorruptError",
    "BadMagicError",
    "HeaderCorruptError",
    "GroupCorruptError",
    "UnsupportedMemberError",
    "MemberNotFoundError",
]

# ---------------------------------------------------------------------------
# 7z format constants
# ---------------------------------------------------------------------------

MAGIC_7Z = bytes.fromhex("377abcaf271c")
SIGNATURE_SIZE = 32

# Property ids (7zPropertyID)
PID_END = 0x00
PID_HEADER = 0x01
PID_MAIN_STREAMS_INFO = 0x04
PID_FILES_INFO = 0x05
PID_PACK_INFO = 0x06
PID_UNPACK_INFO = 0x07
PID_SUBSTREAMS_INFO = 0x08
PID_SIZE = 0x09
PID_CRC = 0x0A
PID_FOLDER = 0x0B
PID_CODERS_UNPACK_SIZE = 0x0C
PID_NUM_UNPACK_STREAM = 0x0D
PID_EMPTY_STREAM = 0x0E
PID_EMPTY_FILE = 0x0F
PID_NAME = 0x11
PID_ATTRIBUTES = 0x15
PID_ENCODED_HEADER = 0x17
PID_DUMMY = 0x19

# Method ids
METHOD_COPY = b"\x00"
METHOD_DELTA = b"\x03"
METHOD_BCJ_X86 = b"\x04"
METHOD_BCJ_PPC = b"\x05"
METHOD_BCJ_IA64 = b"\x06"
METHOD_BCJ_ARM = b"\x07"
METHOD_BCJ_ARMT = b"\x08"
METHOD_BCJ_SPARC = b"\x09"
METHOD_LZMA = b"\x03\x01\x01"
METHOD_LZMA2 = b"\x21"
METHOD_P7Z_BCJ_X86 = b"\x03\x03\x01\x03"
METHOD_P7Z_BCJ_PPC = b"\x03\x03\x02\x05"
METHOD_P7Z_BCJ_IA64 = b"\x03\x03\x04\x01"
METHOD_P7Z_BCJ_ARM = b"\x03\x03\x05\x01"
METHOD_P7Z_BCJ_ARMT = b"\x03\x03\x07\x01"
METHOD_P7Z_BCJ_SPARC = b"\x03\x03\x08\x05"

# Windows file attribute directory bit (7z stores Win32 attributes in low 16)
WIN_ATTR_DIRECTORY = 0x10
POSIX_S_IFDIR = 0o040000


class Status(str, Enum):
    """Outcome status of a member request."""

    READY = "ready"
    WAITING = "waiting"
    CORRUPT = "corrupt"
    UNSUPPORTED = "unsupported"
    NOT_FOUND = "not_found"


# Convenience alias
RequestStatus = Status


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VolumeReceiverError(Exception):
    """Base class for all volume-receiver errors."""


class ManifestError(VolumeReceiverError):
    """The volume registry/manifest is inconsistent with the archive."""


class VolumeLengthMismatchError(VolumeReceiverError):
    """A handed volume's byte length does not match the registered length."""

    def __init__(self, number: int, expected: int, actual: int, *, source: str | None = None):
        self.number = number
        self.expected = expected
        self.actual = actual
        self.source = source
        super().__init__(
            f"volume {number}: length mismatch: registry expects {expected} bytes, "
            f"hand-off provides {actual} bytes"
            + (f" ({source})" if source else "")
        )


# Alias used by some callers
LengthMismatch = VolumeLengthMismatchError


class WaitingForVolumes(VolumeReceiverError):
    """Required byte ranges are not fully present; reports determinable missing numbers."""

    def __init__(
        self,
        missing: Iterable[int],
        *,
        path: str | None = None,
        group_index: int | None = None,
        all_missing: Iterable[int] | None = None,
        detail: str | None = None,
    ):
        self.missing_volumes: list[int] = sorted({int(n) for n in missing})
        self.all_missing_volumes: list[int] = sorted(
            {int(n) for n in (all_missing if all_missing is not None else self.missing_volumes)}
        )
        self.path = path
        self.group_index = group_index
        self.detail = detail
        scope = f"member {path!r}" if path else ("archive directory" if group_index is None else f"group {group_index}")
        msg = f"waiting for volume(s) {self.missing_volumes} for {scope}"
        if detail:
            msg += f": {detail}"
        super().__init__(msg)

    # Short aliases
    @property
    def missing(self) -> list[int]:
        return self.missing_volumes

    @property
    def missing_numbers(self) -> list[int]:
        return self.missing_volumes


MissingVolumes = WaitingForVolumes


class ArchiveCorruptError(VolumeReceiverError):
    """Base class for explicit corruption results."""

    def __init__(
        self,
        message: str,
        *,
        group_index: int | None = None,
        kind: str = "corrupt",
        path: str | None = None,
        expected: int | None = None,
        actual: int | None = None,
    ):
        self.group_index = group_index
        self.kind = kind
        self.path = path
        self.expected = expected
        self.actual = actual
        super().__init__(message)


class BadMagicError(ArchiveCorruptError):
    """Volume 1 does not start with the 7z signature."""

    def __init__(self, found: bytes):
        self.found = found
        super().__init__(
            f"bad 7z magic: expected {MAGIC_7Z.hex()}, found {found[:6].hex()!r}",
            kind="bad_magic",
        )


class HeaderCorruptError(ArchiveCorruptError):
    """The archive directory (signature header / NextHeader / encoded header) is corrupt."""

    def __init__(self, message: str, *, kind: str = "header_corrupt"):
        super().__init__(message, group_index=None, kind=kind)


class GroupCorruptError(ArchiveCorruptError):
    """A single compression group (folder) failed structure/length/checksum validation."""

    def __init__(
        self,
        group_index: int,
        message: str,
        *,
        kind: str = "group_corrupt",
        path: str | None = None,
        expected: int | None = None,
        actual: int | None = None,
    ):
        super().__init__(
            f"compression group {group_index} corrupt ({kind}): {message}",
            group_index=group_index,
            kind=kind,
            path=path,
            expected=expected,
            actual=actual,
        )


class UnsupportedMemberError(VolumeReceiverError):
    """The member uses a codec/cascade outside the supported unencrypted COPY/LZMA2 scope."""

    def __init__(self, message: str, *, group_index: int | None = None, method: str | None = None,
                 path: str | None = None):
        self.group_index = group_index
        self.method = method
        self.path = path
        super().__init__(message)


class MemberNotFoundError(VolumeReceiverError):
    """No regular file/directory with the given archive-internal path."""

    def __init__(self, path: str, available: Iterable[str] | None = None):
        self.path = path
        self.available = list(available or [])
        hint = ""
        if self.available:
            sample = ", ".join(self.available[:8])
            hint = f"; known paths include: {sample}" + (" ..." if len(self.available) > 8 else "")
        super().__init__(f"member not found in archive: {path!r}{hint}")


# ---------------------------------------------------------------------------
# Public data records
# ---------------------------------------------------------------------------


@dataclass
class VolumeInfo:
    """Registration/reception state of one numbered volume."""

    number: int
    size: int  # registered byte count (the authoritative contiguous slice length)
    received: bool
    actual_size: int | None = None
    source: str | None = None  # "bytes", "memoryview", or a file path

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "size": self.size,
            "received": self.received,
            "actual_size": self.actual_size,
            "source": self.source,
        }


@dataclass
class MemberInfo:
    """Metadata for one archive member (regular file or directory)."""

    path: str
    name: str
    is_dir: bool
    size: int
    group_index: int | None
    substream_index: int | None
    crc32: int | None
    codec: str | None
    required_volumes: list[int] = field(default_factory=list)
    attributes: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "is_dir": self.is_dir,
            "size": self.size,
            "group_index": self.group_index,
            "substream_index": self.substream_index,
            "crc32": None if self.crc32 is None else f"0x{self.crc32:08x}",
            "codec": self.codec,
            "required_volumes": list(self.required_volumes),
            "attributes": self.attributes,
        }


class VerifiedStream(io.BytesIO):
    """Binary stream over a member's fully verified byte snapshot.

    The snapshot is private to the stream: withdrawing or replacing volumes
    after the stream was opened cannot change the bytes it serves.
    """

    def __init__(self, data: bytes, member: MemberInfo | None = None):
        super().__init__(data)
        self.member: MemberInfo | None = member
        self.path: str | None = member.path if member is not None else None
        self.verified_size: int = len(data)

    def read_all(self) -> bytes:
        pos = self.tell()
        try:
            self.seek(0)
            return self.read()
        finally:
            self.seek(pos)


@dataclass
class RequestResult:
    """Outcome of :meth:`VolumeReceiver.request`.

    ``status`` is one of :class:`Status`.  For ``ready`` results the verified
    original bytes are held in the result and can be obtained with
    :meth:`read` or turned into a stream with :meth:`open`.
    """

    status: str
    path: str
    missing_volumes: list[int] = field(default_factory=list)
    all_missing_volumes: list[int] = field(default_factory=list)
    group_index: int | None = None
    member: MemberInfo | None = None
    error: BaseException | None = None
    _snapshot: bytes | None = field(default=None, repr=False, compare=False)

    @property
    def ok(self) -> bool:
        return self.status == Status.READY.value

    @property
    def ready(self) -> bool:
        return self.ok

    @property
    def is_waiting(self) -> bool:
        return self.status == Status.WAITING.value

    @property
    def is_corrupt(self) -> bool:
        return self.status == Status.CORRUPT.value

    @property
    def is_unsupported(self) -> bool:
        return self.status == Status.UNSUPPORTED.value

    @property
    def is_not_found(self) -> bool:
        return self.status == Status.NOT_FOUND.value

    # Alias for the missing-number list
    @property
    def missing(self) -> list[int]:
        return self.missing_volumes

    def read(self) -> bytes:
        """Return the verified member bytes (ready only)."""
        if self.status != Status.READY.value or self._snapshot is None:
            if self.error is not None:
                raise self.error
            raise VolumeReceiverError(f"request for {self.path!r} is not ready (status={self.status})")
        return self._snapshot

    def open(self) -> VerifiedStream:
        """Return a binary stream over the verified snapshot (ready only)."""
        if self.status != Status.READY.value or self._snapshot is None:
            if self.error is not None:
                raise self.error
            raise VolumeReceiverError(f"request for {self.path!r} is not ready (status={self.status})")
        return VerifiedStream(self._snapshot, self.member)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "path": self.path,
            "missing_volumes": list(self.missing_volumes),
            "all_missing_volumes": list(self.all_missing_volumes),
            "group_index": self.group_index,
            "member": self.member.as_dict() if self.member is not None else None,
            "error": None if self.error is None else f"{type(self.error).__name__}: {self.error}",
        }


# ---------------------------------------------------------------------------
# Low-level 7z binary cursor
# ---------------------------------------------------------------------------


class _Cursor:
    """Little-endian 7z property cursor over an in-memory bytes buffer."""

    __slots__ = ("b", "p", "limit")

    def __init__(self, b: bytes, pos: int = 0):
        self.b = b
        self.p = pos
        self.limit = len(b)

    def remaining(self) -> int:
        return self.limit - self.p

    def read(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("negative read")
        end = self.p + n
        if end > self.limit:
            raise EOFError(f"need {n} bytes at offset {self.p}, only {self.limit - self.p} remain")
        r = self.b[self.p:end]
        self.p = end
        return r

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def u64_real(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def u64(self) -> int:
        """Decode the 7z variable-length UINT64 encoding."""
        first = self.u8()
        if first == 0xFF:
            return self.u64_real()
        table = (
            (0b01111111, 0),
            (0b10111111, 1),
            (0b11011111, 2),
            (0b11101111, 3),
            (0b11110111, 4),
            (0b11111011, 5),
            (0b11111101, 6),
            (0b11111110, 7),
        )
        mask = 0x80
        vlen = 8
        for bound, length in table:
            if first <= bound:
                vlen = length
                break
            mask >>= 1
        if vlen == 0:
            return first & (mask - 1)
        value = int.from_bytes(self.read(vlen), "little")
        return value + ((first & (mask - 1)) << (vlen * 8))

    def bool_vector(self, count: int, check_all: bool = False) -> list[bool]:
        if check_all:
            all_defined = self.u8()
            if all_defined != 0:
                return [True] * count
        result: list[bool] = []
        byte = 0
        mask = 0
        for _ in range(count):
            if mask == 0:
                byte = self.u8()
                mask = 0x80
            result.append(bool(byte & mask))
            mask >>= 1
        return result

    def utf16_name(self) -> str:
        out = bytearray()
        while True:
            chunk = self.read(2)
            if chunk == b"\x00\x00":
                break
            out.extend(chunk)
        return out.decode("utf-16-le").replace("\\", "/")


# ---------------------------------------------------------------------------
# Parsed structure model
# ---------------------------------------------------------------------------


@dataclass
class _Coder:
    method: bytes
    properties: bytes | None
    num_in: int = 1
    num_out: int = 1

    @property
    def method_hex(self) -> str:
        return self.method.hex()


@dataclass
class _Folder:
    index: int
    coders: list[_Coder]
    unpack_sizes: list[int]  # one size per coder output stream, in coder order
    crc_defined: bool = False
    crc: int | None = None
    # filled from PackInfo / SubstreamsInfo:
    pack_index: int = -1
    pack_abs: int = 0
    pack_size: int = 0
    pack_crc: int | None = None
    num_substreams: int = 1
    sub_sizes: list[int] = field(default_factory=list)
    sub_crcs: list[int | None] = field(default_factory=list)
    sub_crc_defined: list[bool] = field(default_factory=list)

    @property
    def total_unpack_size(self) -> int:
        return self.unpack_sizes[-1] if self.unpack_sizes else 0

    @property
    def codec_name(self) -> str:
        return _method_display(self.coders)


@dataclass
class _Member:
    info: MemberInfo
    folder_index: int | None
    sub_index: int | None  # index within the folder's substream list


@dataclass
class _ArchiveModel:
    version_major: int
    version_minor: int
    start_crc_ok: bool
    next_header_offset: int
    next_header_size: int
    next_header_crc: int
    header_abs: int
    archive_total: int
    header_encoded: bool
    header_crc_ok: bool | None
    pack_pos: int
    pack_sizes: list[int]
    pack_defined: list[bool]
    pack_crcs: list[int | None]  # aligned to pack stream index
    folders: list[_Folder]
    members: list[_Member]
    by_path: dict[str, _Member]
    has_main_streams: bool


def _method_display(coders: list[_Coder]) -> str:
    if len(coders) == 1:
        m = coders[0].method
        return {
            METHOD_COPY: "COPY",
            METHOD_LZMA2: "LZMA2",
            METHOD_LZMA: "LZMA",
            METHOD_DELTA: "DELTA",
            METHOD_BCJ_X86: "BCJ/X86",
            METHOD_BCJ_PPC: "BCJ/PPC",
            METHOD_BCJ_IA64: "BCJ/IA64",
            METHOD_BCJ_ARM: "BCJ/ARM",
            METHOD_BCJ_ARMT: "BCJ/ARMThumb",
            METHOD_BCJ_SPARC: "BCJ/SPARC",
            METHOD_P7Z_BCJ_X86: "BCJ/X86",
            METHOD_P7Z_BCJ_PPC: "BCJ/PPC",
            METHOD_P7Z_BCJ_IA64: "BCJ/IA64",
            METHOD_P7Z_BCJ_ARM: "BCJ/ARM",
            METHOD_P7Z_BCJ_ARMT: "BCJ/ARMThumb",
            METHOD_P7Z_BCJ_SPARC: "BCJ/SPARC",
        }.get(m, f"0x{m.hex()}")
    return "+".join(_method_display([c]) for c in coders)


def _lzma_filter_for(coder: _Coder) -> dict[str, Any] | None:
    """Map a 7z coder to a stdlib lzma raw filter spec, or None if unsupported."""
    m = coder.method
    fid: int | None = None
    if m == METHOD_LZMA2:
        fid = lzma.FILTER_LZMA2
    elif m == METHOD_LZMA:
        fid = lzma.FILTER_LZMA1
    elif m == METHOD_DELTA:
        fid = lzma.FILTER_DELTA
    elif m in (METHOD_BCJ_X86, METHOD_P7Z_BCJ_X86):
        fid = lzma.FILTER_X86
    elif m in (METHOD_BCJ_PPC, METHOD_P7Z_BCJ_PPC):
        fid = lzma.FILTER_POWERPC
    elif m in (METHOD_BCJ_IA64, METHOD_P7Z_BCJ_IA64):
        fid = lzma.FILTER_IA64
    elif m in (METHOD_BCJ_ARM, METHOD_P7Z_BCJ_ARM):
        fid = lzma.FILTER_ARM
    elif m in (METHOD_BCJ_ARMT, METHOD_P7Z_BCJ_ARMT):
        fid = lzma.FILTER_ARMTHUMB
    elif m in (METHOD_BCJ_SPARC, METHOD_P7Z_BCJ_SPARC):
        fid = lzma.FILTER_SPARC
    elif m == METHOD_COPY:
        fid = getattr(lzma, "FILTER_COPY", None)
    if fid is None:
        return None
    if coder.properties:
        try:
            return lzma._decode_filter_properties(fid, coder.properties)  # type: ignore[attr-defined]
        except (ValueError, lzma.LZMAError):
            return {"id": fid}
    return {"id": fid}


def _folder_decodable(folder: _Folder) -> tuple[bool, str | None]:
    """Return (supported, reason).  Scope: unencrypted COPY/LZMA2, plus native
    stdlib chains (LZMA/LZMA2 + BCJ/DELTA) for robustness."""
    if any(c.method.startswith(b"\x06\xf1") for c in folder.coders):
        return False, "encrypted (7zAES) members are outside the unencrypted scope"
    if len(folder.coders) == 1 and folder.coders[0].method == METHOD_COPY:
        return True, None
    specs: list[dict[str, Any]] = []
    for coder in folder.coders:
        spec = _lzma_filter_for(coder)
        if spec is None:
            return False, f"unsupported compression method 0x{coder.method.hex()}"
        specs.append(spec)
    # For a coder chain the raw decoder wants filters in reverse coder order
    # (each coder's spec is prepended while walking coders in order), matching
    # py7zr's filter construction.
    if len(folder.coders) > 1:
        specs = list(reversed(specs))
    return True, None


# ---------------------------------------------------------------------------
# Header structure parsing (operates on bytes already assembled from volumes)
# ---------------------------------------------------------------------------


def _parse_pack_info(c: _Cursor) -> dict[str, Any]:
    pack_pos = c.u64()
    num_streams = c.u64()
    sizes: list[int] = []
    defined: list[bool] = [False] * num_streams
    crcs: list[int | None] = [None] * num_streams
    pid = c.u8()
    if pid == PID_SIZE:
        sizes = [c.u64() for _ in range(num_streams)]
        pid = c.u8()
        if pid == PID_CRC:
            flags = c.bool_vector(num_streams, check_all=True)
            for i, flag in enumerate(flags):
                defined[i] = flag
                if flag:
                    crcs[i] = c.u32()
            pid = c.u8()
    if pid != PID_END:
        raise ValueError(f"PackInfo: expected END(0x00), got 0x{pid:02x} at {c.p}")
    return {"pack_pos": pack_pos, "num": num_streams, "sizes": sizes, "defined": defined, "crcs": crcs}


def _parse_folder(c: _Cursor) -> _Folder:
    num_coders = c.u64()
    coders: list[_Coder] = []
    for _ in range(num_coders):
        flags = c.u8()
        method_size = flags & 0x0F
        is_complex = bool(flags & 0x10)
        has_attributes = bool(flags & 0x20)
        if method_size > 0:
            method = c.read(method_size)
        else:
            method = b"\x00"
        if is_complex:
            num_in = c.u64()
            num_out = c.u64()
        else:
            num_in = num_out = 1
        properties = None
        if has_attributes:
            prop_len = c.u64()
            properties = c.read(prop_len)
        coders.append(_Coder(method=method, properties=properties, num_in=num_in, num_out=num_out))
    num_bind_pairs = sum(cd.num_out for cd in coders) - 1
    for _ in range(num_bind_pairs):
        c.u64()  # incoder index
        c.u64()  # outcoder index
    total_in = sum(cd.num_in for cd in coders)
    num_packed = total_in - num_bind_pairs
    if num_packed != 1:
        # Complex multi-stream folders: consume packed indices; not in scope.
        for _ in range(num_packed):
            c.u64()
    return _Folder(index=-1, coders=coders, unpack_sizes=[])


def _parse_unpack_info(c: _Cursor) -> list[_Folder]:
    if c.u8() != PID_FOLDER:
        raise ValueError("UnpackInfo: expected FOLDER(0x0b) id")
    num_folders = c.u64()
    external = c.u8()
    if external != 0:
        raise ValueError("external folder data streams are not supported")
    folders = [_parse_folder(c) for _ in range(num_folders)]
    if c.u8() != PID_CODERS_UNPACK_SIZE:
        raise ValueError("UnpackInfo: expected CODERS_UNPACK_SIZE(0x0c) id")
    for folder in folders:
        for coder in folder.coders:
            for _ in range(coder.num_out):
                folder.unpack_sizes.append(c.u64())
    pid = c.u8()
    if pid == PID_CRC:
        flags = c.bool_vector(num_folders, check_all=True)
        for i, folder in enumerate(folders):
            folder.crc_defined = flags[i]
            if flags[i]:
                folder.crc = c.u32()
        pid = c.u8()
    if pid != PID_END:
        raise ValueError(f"UnpackInfo: expected END, got 0x{pid:02x}")
    for i, folder in enumerate(folders):
        folder.index = i
    return folders


def _parse_substreams(c: _Cursor, folders: list[_Folder]) -> None:
    num_folders = len(folders)
    num_per = [1] * num_folders
    pid = c.u8()
    if pid == PID_NUM_UNPACK_STREAM:
        num_per = [c.u64() for _ in range(num_folders)]
        pid = c.u8()
    for i, folder in enumerate(folders):
        folder.num_substreams = num_per[i]
    if pid == PID_SIZE:
        for i, folder in enumerate(folders):
            explicit_total = 0
            sizes: list[int] = []
            for _j in range(num_per[i] - 1):
                size = c.u64()
                sizes.append(size)
                explicit_total += size
            sizes.append(folder.total_unpack_size - explicit_total)
            folder.sub_sizes = sizes
        pid = c.u8()
    else:
        for i, folder in enumerate(folders):
            if num_per[i] == 1:
                folder.sub_sizes = [folder.total_unpack_size]
            else:
                raise ValueError(f"folder {i}: {num_per[i]} substreams but no SIZE property")
    # CRC digests
    if pid == PID_CRC:
        # Entries exist for substreams that are not covered by a single folder CRC.
        entry_folder_subs: list[tuple[int, int]] = []
        for i, folder in enumerate(folders):
            ns = num_per[i]
            if ns == 1 and folder.crc_defined and folder.crc is not None:
                folder.sub_crcs = [folder.crc]
                folder.sub_crc_defined = [True]
            else:
                for j in range(ns):
                    entry_folder_subs.append((i, j))
        flags = c.bool_vector(len(entry_folder_subs), check_all=True)
        crc_values: list[int | None] = []
        for flag in flags:
            crc_values.append(c.u32() if flag else None)
        for (fi, sj), crc in zip(entry_folder_subs, crc_values):
            folder = folders[fi]
            while len(folder.sub_crcs) <= sj:
                folder.sub_crcs.append(None)
                folder.sub_crc_defined.append(False)
            folder.sub_crcs[sj] = crc
            folder.sub_crc_defined[sj] = crc is not None
        pid = c.u8()
    else:
        for folder in folders:
            folder.sub_crcs = [None] * num_per[folder.index]
            folder.sub_crc_defined = [False] * num_per[folder.index]
    if pid != PID_END:
        raise ValueError(f"SubstreamsInfo: expected END, got 0x{pid:02x}")


def _parse_streams_info(c: _Cursor) -> dict[str, Any]:
    pid = c.u8()
    pack = None
    folders: list[_Folder] = []
    if pid == PID_PACK_INFO:
        pack = _parse_pack_info(c)
        pid = c.u8()
    if pid == PID_UNPACK_INFO:
        folders = _parse_unpack_info(c)
        pid = c.u8()
    if pid == PID_SUBSTREAMS_INFO:
        if not folders:
            raise ValueError("SubstreamsInfo without UnpackInfo")
        _parse_substreams(c, folders)
        pid = c.u8()
    else:
        # No SubstreamsInfo property: the format default is one substream per
        # folder covering the whole decoded folder output.
        for folder in folders:
            folder.num_substreams = 1
            folder.sub_sizes = [folder.total_unpack_size]
            if folder.crc_defined and folder.crc is not None:
                folder.sub_crcs = [folder.crc]
                folder.sub_crc_defined = [True]
            else:
                folder.sub_crcs = [None]
                folder.sub_crc_defined = [False]
    if pid != PID_END:
        raise ValueError(f"StreamsInfo: expected END, got 0x{pid:02x}")
    return {"pack": pack, "folders": folders}


def _parse_files_info(c: _Cursor) -> list[dict[str, Any]]:
    num_files = c.u64()
    files: list[dict[str, Any]] = [{"empty_stream": False} for _ in range(num_files)]
    while True:
        prop = c.u8()
        if prop == PID_END:
            break
        size = c.u64()
        buf = _Cursor(c.read(size))
        if prop == PID_DUMMY:
            continue
        if prop == PID_EMPTY_STREAM:
            flags = buf.bool_vector(num_files, check_all=False)
            for f, flag in zip(files, flags):
                f["empty_stream"] = flag
        elif prop == PID_EMPTY_FILE:
            empty_count = sum(1 for f in files if f["empty_stream"])
            flags = buf.bool_vector(empty_count, check_all=False)
            it = iter(flags)
            for f in files:
                if f["empty_stream"]:
                    f["empty_file"] = next(it)
        elif prop == PID_NAME:
            external = buf.u8()
            if external != 0:
                raise ValueError("external name data is not supported")
            for f in files:
                f["name"] = buf.utf16_name()
        elif prop == PID_ATTRIBUTES:
            defined = buf.bool_vector(num_files, check_all=True)
            external = buf.u8()
            if external != 0:
                raise ValueError("external attributes data is not supported")
            for f, flag in zip(files, defined):
                f["attributes"] = buf.u32() if flag else None
        elif prop in (0x12, 0x13, 0x14):  # creation / access / write times
            defined = buf.bool_vector(num_files, check_all=True)
            buf.u8()  # external flag
            for f, flag in zip(files, defined):
                if flag:
                    f[f"time_{prop:02x}"] = buf.u64_real()
        else:
            # Unknown property: its payload was already consumed by c.read(size).
            pass
    return files


def _parse_header_body(raw: bytes) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None]:
    """Parse a decoded/raw Header (must start with PID_HEADER)."""
    c = _Cursor(raw)
    if c.u8() != PID_HEADER:
        raise ValueError("decoded header does not start with kHeader(0x01)")
    pid = c.u8()
    streams = None
    files = None
    if pid == PID_MAIN_STREAMS_INFO:
        streams = _parse_streams_info(c)
        pid = c.u8()
    if pid == PID_FILES_INFO:
        files = _parse_files_info(c)
        pid = c.u8()
    if pid != PID_END:
        raise ValueError(f"Header: expected END, got 0x{pid:02x}")
    return streams, files


def normalize_path(path: str) -> str:
    """Normalize an archive-internal path for lookup."""
    if path is None:
        return ""
    p = str(path).replace("\\", "/")
    while p.startswith("/"):
        p = p[1:]
    if p.startswith("./"):
        p = p[2:]
    # Collapse repeated slashes (archive names are normally clean).
    while "//" in p:
        p = p.replace("//", "/")
    return p.rstrip("/") if p != "/" else "/"


def _is_directory_attr(attr: int | None, name: str) -> bool:
    if attr is not None:
        if attr & WIN_ATTR_DIRECTORY:
            return True
        posix_mode = (attr >> 16) & 0xFFFF
        if posix_mode and (posix_mode & 0o170000) == POSIX_S_IFDIR:
            return True
    return name.endswith("/")


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


class _DecodeFailure(Exception):
    def __init__(self, kind: str, message: str):
        self.kind = kind
        super().__init__(message)


def _decode_raw_folder(folder: _Folder, packed: bytes, expected_total: int) -> bytes:
    """Decode one folder's packed stream and return exactly expected_total bytes.

    Raises :class:`_DecodeFailure` with kind 'truncated' or 'invalid_coding'.
    """
    supported, reason = _folder_decodable(folder)
    if not supported:
        raise UnsupportedMemberError(
            f"group {folder.index}: {reason}", group_index=folder.index,
            method=folder.codec_name,
        )
    if len(folder.coders) == 1 and folder.coders[0].method == METHOD_COPY:
        if len(packed) < expected_total:
            raise _DecodeFailure("truncated", f"COPY stream has {len(packed)} bytes, need {expected_total}")
        return bytes(packed[:expected_total])

    specs: list[dict[str, Any]] = []
    for coder in folder.coders:
        spec = _lzma_filter_for(coder)
        if spec is None:
            raise UnsupportedMemberError(
                f"group {folder.index}: unsupported method 0x{coder.method.hex()}",
                group_index=folder.index, method=coder.method_hex,
            )
        specs.append(spec)
    if len(folder.coders) > 1:
        specs = list(reversed(specs))

    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=specs)
    except (ValueError, lzma.LZMAError) as exc:
        raise _DecodeFailure("invalid_coding", f"cannot build decoder: {exc}") from exc

    out = bytearray()
    pos = 0
    block = 1 << 20
    try:
        while len(out) < expected_total:
            chunk = packed[pos:pos + block]
            pos += len(chunk)
            try:
                part = dec.decompress(chunk, max_length=expected_total - len(out))
            except lzma.LZMAError as exc:
                msg = str(exc)
                kind = "truncated" if "ended" in msg or "truncat" in msg.lower() else "invalid_coding"
                raise _DecodeFailure(kind, f"LZMA decode error: {msg}") from exc
            if part:
                out.extend(part)
            if len(out) >= expected_total:
                break
            if dec.eof:
                break
            if pos >= len(packed) and not part:
                break
    except _DecodeFailure:
        raise
    except Exception as exc:  # defensive: any decoder surprise is corruption
        raise _DecodeFailure("invalid_coding", f"decode failed: {type(exc).__name__}: {exc}") from exc

    if len(out) != expected_total:
        raise _DecodeFailure(
            "truncated" if len(out) < expected_total else "length",
            f"decoded {len(out)} bytes but group declares {expected_total}",
        )
    return bytes(out)


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Volume storage
# ---------------------------------------------------------------------------


class _Volume:
    __slots__ = ("number", "expected_size", "data", "path", "handle", "actual_size", "source")

    def __init__(self, number: int, expected_size: int, *, data: bytes | None = None,
                 path: str | None = None, actual_size: int | None = None):
        self.number = number
        self.expected_size = expected_size
        self.data = data
        self.path = path
        self.handle: BinaryIO | None = None
        self.actual_size = actual_size if actual_size is not None else (
            len(data) if data is not None else os.path.getsize(path)  # type: ignore[arg-type]
        )
        self.source = "bytes" if data is not None else f"path:{path}"

    def read_at(self, local_offset: int, length: int) -> bytes:
        if length == 0:
            return b""
        if self.data is not None:
            chunk = self.data[local_offset:local_offset + length]
            if len(chunk) != length:
                raise ArchiveCorruptError(
                    f"volume {self.number}: short read at offset {local_offset}: "
                    f"wanted {length}, got {len(chunk)} (volume truncated)",
                    group_index=None, kind="volume_truncated",
                )
            return chunk
        if self.handle is None:
            self.handle = open(self.path, "rb")  # type: ignore[arg-type]
        self.handle.seek(local_offset)
        chunk = self.handle.read(length)
        if len(chunk) != length:
            raise ArchiveCorruptError(
                f"volume {self.number}: short read at offset {local_offset}: "
                f"wanted {length}, got {len(chunk)} (volume file truncated)",
                group_index=None, kind="volume_truncated",
            )
        return chunk

    def close(self) -> None:
        if self.handle is not None:
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None


# ---------------------------------------------------------------------------
# Group evaluation outcome
# ---------------------------------------------------------------------------


@dataclass
class _GroupOutcome:
    status: str  # "ready" | "waiting" | "corrupt" | "unsupported"
    missing: list[int] = field(default_factory=list)
    error: BaseException | None = None
    pieces: list[bytes] | None = None


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


class VolumeReceiver:
    """Repeatedly-callable, process-local split-volume reception and download entry.

    Typical usage::

        rx = VolumeReceiver(manifest={1: 25000, 2: 27337, 3: 30000, 4: 18000})
        rx.receive(1, open("survey.7z.001", "rb").read())
        rx.receive(3, path="survey.7z.003")
        rx.receive(4, path="survey.7z.004")
        result = rx.request("map/测区图.tif")
        if result.status == "ready":
            data = result.read()            # fully verified original bytes
            stream = result.open()          # independent snapshot stream
        elif result.status == "waiting":
            print("missing volumes:", result.missing_volumes)
        else:
            print(result.status, result.error)

    The receiver is thread-safe for its registration/state operations; a stream
    returned by :meth:`open` owns a verified snapshot and remains readable after
    later :meth:`withdraw`/:meth:`receive` calls.
    """

    def __init__(
        self,
        manifest: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]] | None = None,
        *,
        sizes: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]] | None = None,
        volumes: Mapping[int, bytes | bytearray | memoryview] | None = None,
        auto_register: bool = True,
    ):
        self._lock = threading.RLock()
        self._manifest: dict[int, int] = {}
        self._volumes: dict[int, _Volume] = {}
        self._generation = 0
        self._model_cache: tuple[int, _ArchiveModel] | None = None
        self._group_cache: dict[int, _GroupOutcome] = {}
        self._closed = False
        self._auto_register = auto_register
        if manifest is not None:
            self.register_manifest(manifest)
        if sizes is not None:
            self.register_manifest(sizes)
        if volumes is not None:
            # Convenience: {volume_number: volume_bytes}; register lengths first.
            self.register_manifest({int(n): len(bytes(d)) for n, d in volumes.items()})
            for num, data in volumes.items():
                self.receive(int(num), bytes(data))

    # ----- construction / registry ----------------------------------------

    @staticmethod
    def _coerce_manifest(
        manifest: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]],
    ) -> dict[int, int]:
        if isinstance(manifest, Mapping):
            return {int(k): int(v) for k, v in manifest.items()}
        items = list(manifest)
        out: dict[int, int] = {}
        if items and isinstance(items[0], (tuple, list)):
            for pair in items:
                num, size = pair[0], pair[1]
                out[int(num)] = int(size)
        else:
            for idx, size in enumerate(items, start=1):
                out[idx] = int(size)
        return out

    def register_manifest(
        self,
        manifest: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]],
    ) -> "VolumeReceiver":
        """Register (or extend) the expected ``{volume_number: byte_count}`` registry."""
        new_sizes = self._coerce_manifest(manifest)
        with self._lock:
            for num, size in new_sizes.items():
                if size < 0:
                    raise ManifestError(f"volume {num}: negative size {size}")
                old = self._manifest.get(num)
                if old is not None and old != size:
                    raise ManifestError(
                        f"volume {num}: conflicting registered sizes {old} != {size}"
                    )
                self._manifest[num] = size
            # Validate already-stored volumes against the authoritative registry.
            for num, vol in list(self._volumes.items()):
                expected = self._manifest.get(num)
                if expected is not None and vol.actual_size != expected:
                    # Registry changed under a stored volume: reject the stored copy.
                    vol.close()
                    del self._volumes[num]
                    self._invalidate_locked()
                    raise VolumeLengthMismatchError(num, expected, vol.actual_size)
            self._invalidate_locked()
        return self

    # Backward/fluent aliases
    register = register_manifest
    set_manifest = register_manifest
    declare_volumes = register_manifest

    def _invalidate_locked(self) -> None:
        self._generation += 1
        self._model_cache = None
        self._group_cache.clear()

    # ----- reception / withdrawal ----------------------------------------

    def receive(
        self,
        number: int | None = None,
        data: bytes | bytearray | memoryview | BinaryIO | str | os.PathLike[str] | None = None,
        *,
        path: str | os.PathLike[str] | None = None,
        size: int | None = None,
    ) -> VolumeInfo:
        """Hand over one volume.

        ``number`` is the 1-based volume number.  The payload may be given as
        bytes-like, a binary file-like, or a path (via ``data`` as a string/path
        or the ``path`` keyword).  When ``number`` is omitted and a path is
        supplied, the number is parsed from a trailing ``.NNN``/``.NN`` suffix.

        Length is checked against the registry (and an explicit ``size``).
        Mismatched hand-offs raise :class:`VolumeLengthMismatchError` and are
        not stored (an existing good copy of the same number is preserved).
        """
        with self._lock:
            if self._closed:
                raise VolumeReceiverError("receiver is closed")
            source_path: str | None = None
            payload_bytes: bytes | None = None
            file_obj: BinaryIO | None = None

            if path is not None:
                source_path = os.fspath(path)
                if number is None:
                    number = parse_volume_number(source_path)
            elif isinstance(data, (str, os.PathLike)):
                source_path = os.fspath(data)
                if number is None:
                    number = parse_volume_number(source_path)
            elif data is not None:
                if isinstance(data, (bytes, bytearray, memoryview)):
                    payload_bytes = bytes(data)
                elif hasattr(data, "read"):
                    file_obj = data  # type: ignore[assignment]
                else:
                    raise TypeError(f"unsupported volume payload type: {type(data)!r}")

            if number is None:
                raise VolumeReceiverError(
                    "volume number is required (pass number= or a path with a .NNN suffix)"
                )
            number = int(number)
            if number < 1:
                raise VolumeReceiverError(f"volume numbers are 1-based, got {number}")

            if payload_bytes is None and source_path is None and file_obj is not None:
                payload_bytes = file_obj.read()
                if not isinstance(payload_bytes, bytes):
                    payload_bytes = bytes(payload_bytes)

            if source_path is not None:
                try:
                    actual = os.path.getsize(source_path)
                except OSError as exc:
                    raise VolumeReceiverError(f"cannot stat volume path {source_path!r}: {exc}") from exc
            else:
                assert payload_bytes is not None
                actual = len(payload_bytes)

            if size is not None and int(size) != actual:
                raise VolumeLengthMismatchError(number, int(size), actual, source=source_path)

            expected = self._manifest.get(number)
            if expected is None:
                if not self._auto_register:
                    raise VolumeReceiverError(
                        f"volume {number} has no registered byte count and auto_register is disabled"
                    )
                expected = actual
                self._manifest[number] = expected

            if actual != expected:
                # Reject before touching the existing stored copy.
                raise VolumeLengthMismatchError(number, expected, actual, source=source_path)

            old = self._volumes.pop(number, None)
            if old is not None:
                old.close()

            if source_path is not None:
                vol = _Volume(number, expected, path=source_path, actual_size=actual)
            else:
                vol = _Volume(number, expected, data=payload_bytes, actual_size=actual)
            self._volumes[number] = vol
            self._invalidate_locked()
            return VolumeInfo(number=number, size=expected, received=True,
                              actual_size=actual, source=vol.source)

    # Convenience aliases for hand-over vocabulary
    add_volume = receive
    submit_volume = receive
    hand_over = receive
    deliver_volume = receive
    receive_volume = receive
    put_volume = receive

    def receive_directory(self, directory: str | os.PathLike[str]) -> list[int]:
        """Receive every ``*.7z.NNN`` / ``*.NNN`` volume file found in ``directory``."""
        directory = os.fspath(directory)
        numbers: list[int] = []
        for name in sorted(os.listdir(directory)):
            full = os.path.join(directory, name)
            if not os.path.isfile(full):
                continue
            num = parse_volume_number(name)
            if num is None:
                continue
            self.receive(num, path=full)
            numbers.append(num)
        return sorted(numbers)

    scan_directory = receive_directory
    load_directory = receive_directory

    def withdraw(self, number: int) -> bool:
        """Withdraw (remove) volume ``number`` by id.  Idempotent; returns whether it was present."""
        with self._lock:
            vol = self._volumes.pop(int(number), None)
            if vol is None:
                return False
            vol.close()
            self._invalidate_locked()
            return True

    remove_volume = withdraw
    revoke_volume = withdraw
    take_back = withdraw
    delete_volume = withdraw

    def replace(self, number: int, data: Any = None, **kwargs: Any) -> VolumeInfo:
        """Withdraw then re-submit a volume (same as :meth:`receive` over an existing id)."""
        self.withdraw(number)
        return self.receive(number, data, **kwargs)

    # ----- state introspection --------------------------------------------

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def volume_numbers(self) -> list[int]:
        with self._lock:
            return sorted(self._manifest)

    def received_numbers(self) -> list[int]:
        with self._lock:
            return sorted(self._volumes)

    def missing_volumes(self) -> list[int]:
        """All registered-but-not-currently-received volume numbers."""
        with self._lock:
            return sorted(n for n in self._manifest if n not in self._volumes)

    missing_numbers = missing_volumes

    def is_complete(self) -> bool:
        with self._lock:
            return all(n in self._volumes for n in self._manifest) and bool(self._manifest)

    def volume_info(self, number: int) -> VolumeInfo:
        with self._lock:
            num = int(number)
            expected = self._manifest.get(num)
            vol = self._volumes.get(num)
            if expected is None and vol is None:
                raise KeyError(f"volume {num} is not registered")
            return VolumeInfo(
                number=num,
                size=expected if expected is not None else vol.expected_size,  # type: ignore[union-attr]
                received=vol is not None,
                actual_size=vol.actual_size if vol is not None else None,
                source=vol.source if vol is not None else None,
            )

    def volumes(self) -> list[VolumeInfo]:
        with self._lock:
            return [self.volume_info(n) for n in sorted(self._manifest)]

    def total_size(self) -> int | None:
        with self._lock:
            return sum(self._manifest.values()) if self._manifest else None

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for vol in self._volumes.values():
                vol.close()
            self._volumes.clear()
            self._model_cache = None
            self._group_cache.clear()

    def __enter__(self) -> "VolumeReceiver":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # ----- byte-range view over the contiguous volume slices --------------

    def _boundaries_locked(self) -> dict[int, int]:
        starts: dict[int, int] = {}
        cursor = 0
        for num in sorted(self._manifest):
            starts[num] = cursor
            cursor += self._manifest[num]
        return starts

    def _range_segments_locked(self, offset: int, length: int):
        """Yield (number, local_offset, segment_length) covering [offset, offset+length)."""
        if length < 0 or offset < 0:
            raise ValueError("bad range")
        starts = self._boundaries_locked()
        end = offset + length
        total = sum(self._manifest.values())
        if end > total:
            raise ArchiveCorruptError(
                f"archive range [{offset}, {end}) extends beyond registered total {total}",
                kind="range_out_of_manifest",
            )
        for num in sorted(self._manifest):
            start = starts[num]
            size = self._manifest[num]
            v_end = start + size
            if v_end <= offset:
                continue
            if start >= end:
                break
            seg_start = max(offset, start)
            seg_end = min(end, v_end)
            yield num, seg_start - start, seg_end - seg_start

    def _missing_for_range_locked(self, offset: int, length: int) -> list[int]:
        missing: set[int] = set()
        for num, _lo, _n in self._range_segments_locked(offset, length):
            if num not in self._volumes:
                missing.add(num)
        return sorted(missing)

    def _read_abs_locked(self, offset: int, length: int) -> bytes:
        parts: list[bytes] = []
        missing: set[int] = set()
        for num, local_off, seg_len in self._range_segments_locked(offset, length):
            vol = self._volumes.get(num)
            if vol is None:
                missing.add(num)
                continue
            parts.append(vol.read_at(local_off, seg_len))
        if missing:
            raise WaitingForVolumes(
                sorted(missing),
                all_missing=self.missing_volumes(),
                detail=f"need archive bytes [{offset}, {offset + length})",
            )
        return b"".join(parts)

    # ----- model loading ---------------------------------------------------

    def _load_model_locked(self) -> _ArchiveModel:
        if self._model_cache is not None and self._model_cache[0] == self._generation:
            return self._model_cache[1]
        if self._closed:
            raise VolumeReceiverError("receiver is closed")
        if not self._manifest:
            raise WaitingForVolumes([], detail="no volume registry has been provided")

        first_num = min(self._manifest)
        if first_num not in self._volumes:
            raise WaitingForVolumes(
                self.missing_volumes(),
                all_missing=self.missing_volumes(),
                detail=f"volume {first_num} (holding the 7z signature) is not received",
            )

        # Signature header (32 bytes at archive offset 0).
        sig = self._read_abs_locked(0, SIGNATURE_SIZE)
        if sig[:6] != MAGIC_7Z:
            raise BadMagicError(sig[:8])
        version_major = sig[6]
        version_minor = sig[7]
        start_crc = struct.unpack_from("<I", sig, 8)[0]
        next_header_offset = struct.unpack_from("<Q", sig, 12)[0]
        next_header_size = struct.unpack_from("<Q", sig, 20)[0]
        next_header_crc = struct.unpack_from("<I", sig, 28)[0]
        start_crc_ok = (_crc32(sig[12:32]) == start_crc)
        if not start_crc_ok:
            raise HeaderCorruptError(
                f"start header CRC mismatch: stored 0x{start_crc:08x}, "
                f"calculated 0x{_crc32(sig[12:32]):08x}",
                kind="start_header_crc",
            )
        header_abs = SIGNATURE_SIZE + next_header_offset
        archive_total = header_abs + next_header_size
        manifest_total = sum(self._manifest.values())
        if manifest_total != archive_total:
            raise ManifestError(
                f"registry total {manifest_total} bytes does not match 7z signature "
                f"declared archive size {archive_total} "
                f"(nextHeaderOffset={next_header_offset}, nextHeaderSize={next_header_size})"
            )

        header_crc_ok: bool | None = None
        header_encoded = False
        streams: dict[str, Any] | None = None
        files: list[dict[str, Any]] | None = None

        if next_header_size > 0:
            nh = self._read_abs_locked(header_abs, next_header_size)
            header_crc_ok = (_crc32(nh) == next_header_crc)
            if not header_crc_ok:
                raise HeaderCorruptError(
                    f"NextHeader CRC mismatch: stored 0x{next_header_crc:08x}, "
                    f"calculated 0x{_crc32(nh):08x}",
                    kind="next_header_crc",
                )
            try:
                top = nh[0]
                if top == PID_HEADER:
                    _streams, _files = _parse_header_body(nh)
                    streams, files = _streams, _files
                elif top == PID_ENCODED_HEADER:
                    header_encoded = True
                    hc = _Cursor(nh)
                    hc.u8()  # EncodedHeader id
                    enc_streams = _parse_streams_info(hc)
                    enc_pack = enc_streams["pack"]
                    enc_folders = enc_streams["folders"]
                    if len(enc_folders) != 1 or enc_pack is None or enc_pack["num"] < 1:
                        raise ValueError("encoded header must contain one folder/pack stream")
                    hfolder = enc_folders[0]
                    hp_abs = SIGNATURE_SIZE + enc_pack["pack_pos"]
                    hp_size = enc_pack["sizes"][0]
                    hpacked = self._read_abs_locked(hp_abs, hp_size)
                    try:
                        hraw = _decode_raw_folder(hfolder, hpacked, hfolder.total_unpack_size)
                    except _DecodeFailure as exc:
                        raise HeaderCorruptError(
                            f"compressed directory failed validation ({exc.kind}): {exc}",
                            kind=f"directory_{exc.kind}",
                        ) from exc
                    if hfolder.crc_defined and hfolder.crc is not None:
                        if _crc32(hraw) != hfolder.crc:
                            raise HeaderCorruptError(
                                f"compressed directory CRC mismatch: stored 0x{hfolder.crc:08x}, "
                                f"calculated 0x{_crc32(hraw):08x}",
                                kind="directory_crc",
                            )
                    _streams, _files = _parse_header_body(hraw)
                    streams, files = _streams, _files
                else:
                    raise HeaderCorruptError(f"unexpected NextHeader id 0x{top:02x}", kind="bad_directory_id")
            except WaitingForVolumes:
                raise
            except (ArchiveCorruptError, UnsupportedMemberError, ManifestError):
                raise
            except Exception as exc:
                raise HeaderCorruptError(
                    f"malformed archive directory: {type(exc).__name__}: {exc}",
                    kind="malformed_directory",
                ) from exc
        else:
            # Empty archive: signature only, no NextHeader.
            streams, files = None, []

        model = self._build_model_locked(
            version_major=version_major,
            version_minor=version_minor,
            start_crc_ok=start_crc_ok,
            next_header_offset=next_header_offset,
            next_header_size=next_header_size,
            next_header_crc=next_header_crc,
            header_abs=header_abs,
            archive_total=archive_total,
            header_encoded=header_encoded,
            header_crc_ok=header_crc_ok,
            streams=streams,
            files=files or [],
        )
        self._model_cache = (self._generation, model)
        return model

    def _build_model_locked(
        self,
        *,
        version_major: int,
        version_minor: int,
        start_crc_ok: bool,
        next_header_offset: int,
        next_header_size: int,
        next_header_crc: int,
        header_abs: int,
        archive_total: int,
        header_encoded: bool,
        header_crc_ok: bool | None,
        streams: dict[str, Any] | None,
        files: list[dict[str, Any]],
    ) -> _ArchiveModel:
        pack = streams["pack"] if streams else None
        folders = streams["folders"] if streams else []
        has_main = pack is not None and bool(folders)

        pack_pos = pack["pack_pos"] if pack else 0
        pack_sizes = pack["sizes"] if pack else []
        pack_defined = pack["defined"] if pack else []
        pack_crcs = pack["crcs"] if pack else []

        # Align pack CRCs to global pack-stream indices (parser stores None slots already).
        for fi, folder in enumerate(folders):
            if fi < len(pack_sizes):
                folder.pack_index = fi
                cum = sum(pack_sizes[:fi])
                folder.pack_abs = SIGNATURE_SIZE + pack_pos + cum
                folder.pack_size = pack_sizes[fi]
                folder.pack_crc = pack_crcs[fi] if fi < len(pack_crcs) else None
            else:
                folder.pack_index = -1

        members: list[_Member] = []
        by_path: dict[str, _Member] = {}
        folder_cursor = 0
        sub_cursor = 0  # substream index within current folder
        for f in files:
            raw_name = f.get("name")
            if raw_name is None:
                continue  # unnamed entry; cannot be requested by path
            path = normalize_path(raw_name)
            empty_stream = bool(f.get("empty_stream", False))
            empty_file = bool(f.get("empty_file", False))
            attr = f.get("attributes")
            if empty_stream:
                is_dir = (not empty_file) and _is_directory_attr(attr, raw_name)
            else:
                is_dir = _is_directory_attr(attr, raw_name)

            if empty_stream:
                info = MemberInfo(
                    path=path, name=path.rstrip("/").split("/")[-1] or path,
                    is_dir=is_dir, size=0, group_index=None, substream_index=None,
                    crc32=None, codec=None, required_volumes=[], attributes=attr,
                )
                member = _Member(info=info, folder_index=None, sub_index=None)
                members.append(member)
                by_path.setdefault(path, member)
                continue

            # Data member: assign to the next substream of the current folder.
            if not has_main or folder_cursor >= len(folders):
                # Entries present but no usable streams info -> record as undeliverable.
                info = MemberInfo(
                    path=path, name=path.split("/")[-1], is_dir=False, size=0,
                    group_index=None, substream_index=None, crc32=None, codec=None,
                    required_volumes=[], attributes=attr,
                )
                member = _Member(info=info, folder_index=None, sub_index=None)
                members.append(member)
                by_path.setdefault(path, member)
                continue

            folder = folders[folder_cursor]
            sub_index = sub_cursor
            if sub_index >= len(folder.sub_sizes):
                # Defensive: advance folder accounting.
                folder_cursor += 1
                sub_cursor = 0
                if folder_cursor >= len(folders):
                    continue
                folder = folders[folder_cursor]
                sub_index = 0
            size = folder.sub_sizes[sub_index] if sub_index < len(folder.sub_sizes) else 0
            crc = folder.sub_crcs[sub_index] if sub_index < len(folder.sub_crcs) else None
            # Volume numbers covering this group's packed byte range (independent
            # of whether those volumes are currently received).
            covering = sorted({n for n, _lo, _ln in self._range_segments_locked(
                folder.pack_abs, folder.pack_size)})
            info = MemberInfo(
                path=path, name=path.split("/")[-1], is_dir=False, size=size,
                group_index=folder.index, substream_index=sub_index,
                crc32=crc, codec=folder.codec_name, required_volumes=covering,
                attributes=attr,
            )
            member = _Member(info=info, folder_index=folder.index, sub_index=sub_index)
            members.append(member)
            by_path.setdefault(path, member)

            sub_cursor += 1
            num_sub = len(folder.sub_sizes) or folder.num_substreams or 1
            if sub_cursor >= num_sub:
                folder_cursor += 1
                sub_cursor = 0

        return _ArchiveModel(
            version_major=version_major, version_minor=version_minor,
            start_crc_ok=start_crc_ok, next_header_offset=next_header_offset,
            next_header_size=next_header_size, next_header_crc=next_header_crc,
            header_abs=header_abs, archive_total=archive_total,
            header_encoded=header_encoded, header_crc_ok=header_crc_ok,
            pack_pos=pack_pos, pack_sizes=pack_sizes, pack_defined=pack_defined,
            pack_crcs=pack_crcs, folders=folders, members=members, by_path=by_path,
            has_main_streams=has_main,
        )

    # ----- public metadata -------------------------------------------------

    def model(self) -> _ArchiveModel:
        """Load and return the parsed archive model (raises waiting/corrupt errors)."""
        with self._lock:
            return self._load_model_locked()

    def list_members(self) -> list[MemberInfo]:
        """List all archive members (metadata from the directory).

        Works as long as the directory bytes are available, even if some member
        groups still lack volumes.
        """
        with self._lock:
            return [m.info for m in self._load_model_locked().members]

    def list_paths(self) -> list[str]:
        return [m.path for m in self.list_members()]

    names = list_paths

    def get_member(self, path: str) -> MemberInfo | None:
        with self._lock:
            model = self._load_model_locked()
            m = model.by_path.get(normalize_path(path))
            return m.info if m is not None else None

    def report(self) -> dict[str, Any]:
        """Clerk-facing status report: registry, missing volumes and per-member state."""
        with self._lock:
            vol_report = [v.as_dict() for v in self.volumes()]
            missing_all = self.missing_volumes()
            try:
                model = self._load_model_locked()
            except WaitingForVolumes as exc:
                return {
                    "volumes": vol_report,
                    "missing_volumes": missing_all,
                    "directory_status": Status.WAITING.value,
                    "directory_missing": exc.missing_volumes,
                    "members": [],
                    "error": str(exc),
                }
            except ArchiveCorruptError as exc:
                return {
                    "volumes": vol_report,
                    "missing_volumes": missing_all,
                    "directory_status": Status.CORRUPT.value,
                    "error": f"{type(exc).__name__}: {exc}",
                    "members": [],
                }
            except UnsupportedMemberError as exc:
                return {
                    "volumes": vol_report,
                    "missing_volumes": missing_all,
                    "directory_status": Status.UNSUPPORTED.value,
                    "error": str(exc),
                    "members": [],
                }
            members: list[dict[str, Any]] = []
            for m in model.members:
                res = self._evaluate_locked(m.info.path, model=model)
                members.append(res.as_dict())
            return {
                "volumes": vol_report,
                "missing_volumes": missing_all,
                "directory_status": Status.READY.value,
                "archive_total": model.archive_total,
                "header_encoded": model.header_encoded,
                "members": members,
            }

    # ----- request / download ---------------------------------------------

    def request(self, path: str) -> RequestResult:
        """Request a regular file by archive-internal path.

        Never raises for the expected waiting/corrupt/unsupported/not-found
        conditions; inspect :attr:`RequestResult.status`.  Use :meth:`open` or
        :meth:`read_bytes` when exceptions are preferred.
        """
        norm = normalize_path(path)
        with self._lock:
            try:
                model = self._load_model_locked()
            except WaitingForVolumes as exc:
                return RequestResult(
                    status=Status.WAITING.value, path=norm,
                    missing_volumes=exc.missing_volumes,
                    all_missing_volumes=exc.all_missing_volumes,
                    error=exc,
                )
            except HeaderCorruptError as exc:
                return RequestResult(
                    status=Status.CORRUPT.value, path=norm,
                    group_index=None, error=exc,
                )
            except ArchiveCorruptError as exc:
                return RequestResult(
                    status=Status.CORRUPT.value, path=norm,
                    group_index=exc.group_index, error=exc,
                )
            except UnsupportedMemberError as exc:
                return RequestResult(
                    status=Status.UNSUPPORTED.value, path=norm,
                    group_index=exc.group_index, error=exc,
                )
            except ManifestError as exc:
                # Registry setup problem: surface as corrupt-ish explicit error.
                return RequestResult(
                    status=Status.CORRUPT.value, path=norm, error=exc,
                )

            member = model.by_path.get(norm)
            if member is None:
                err = MemberNotFoundError(norm, [m.info.path for m in model.members])
                return RequestResult(
                    status=Status.NOT_FOUND.value, path=norm, error=err,
                    all_missing_volumes=self.missing_volumes(),
                )
            return self._evaluate_locked(norm, model=model, member=member)

    def status(self, path: str) -> RequestResult:
        """Alias for :meth:`request`."""
        return self.request(path)

    def _evaluate_locked(
        self,
        norm: str,
        *,
        model: _ArchiveModel | None = None,
        member: _Member | None = None,
    ) -> RequestResult:
        if model is None:
            model = self._load_model_locked()
        if member is None:
            member = model.by_path.get(norm)
            if member is None:
                err = MemberNotFoundError(norm, [m.info.path for m in model.members])
                return RequestResult(status=Status.NOT_FOUND.value, path=norm, error=err)
        info = member.info
        all_missing = self.missing_volumes()

        # Directory entries and empty streams deliver zero bytes.
        if info.group_index is None:
            if info.is_dir or info.size == 0:
                snap = b""
                return RequestResult(
                    status=Status.READY.value, path=norm, member=info,
                    all_missing_volumes=all_missing, _snapshot=snap,
                )
            err = ArchiveCorruptError(
                f"member {norm!r} has no compression group but carries data",
                kind="missing_group", path=norm,
            )
            return RequestResult(status=Status.CORRUPT.value, path=norm, error=err,
                                 all_missing_volumes=all_missing)

        folder = model.folders[info.group_index]
        outcome = self._group_outcome_locked(folder)
        if outcome.status == Status.WAITING.value:
            err = WaitingForVolumes(
                outcome.missing, path=norm, group_index=folder.index,
                all_missing=all_missing,
            )
            return RequestResult(
                status=Status.WAITING.value, path=norm,
                missing_volumes=outcome.missing, all_missing_volumes=all_missing,
                group_index=folder.index, member=info, error=err,
            )
        if outcome.status == Status.UNSUPPORTED.value:
            return RequestResult(
                status=Status.UNSUPPORTED.value, path=norm,
                group_index=folder.index, member=info, error=outcome.error,
                all_missing_volumes=all_missing,
            )
        if outcome.status == Status.CORRUPT.value:
            err = outcome.error or GroupCorruptError(folder.index, "group validation failed")
            return RequestResult(
                status=Status.CORRUPT.value, path=norm,
                group_index=folder.index, member=info, error=err,
                all_missing_volumes=all_missing,
            )

        assert outcome.pieces is not None and member.sub_index is not None
        if member.sub_index >= len(outcome.pieces):
            err = GroupCorruptError(
                folder.index,
                f"substream {member.sub_index} out of range (group has {len(outcome.pieces)})",
                kind="substream_range", path=norm,
            )
            return RequestResult(status=Status.CORRUPT.value, path=norm,
                                 group_index=folder.index, member=info, error=err)
        snapshot = bytes(outcome.pieces[member.sub_index])
        # Final per-member length sanity (structure already defines it).
        if info.size and len(snapshot) != info.size:
            err = GroupCorruptError(
                folder.index,
                f"member length {len(snapshot)} != directory size {info.size}",
                kind="length", path=norm, expected=info.size, actual=len(snapshot),
            )
            return RequestResult(status=Status.CORRUPT.value, path=norm,
                                 group_index=folder.index, member=info, error=err)
        return RequestResult(
            status=Status.READY.value, path=norm, member=info,
            all_missing_volumes=all_missing, _snapshot=snapshot,
        )

    def _group_outcome_locked(self, folder: _Folder) -> _GroupOutcome:
        cached = self._group_cache.get(folder.index)
        if cached is not None:
            return cached

        covering_missing = self._missing_for_range_locked(folder.pack_abs, folder.pack_size)
        if covering_missing:
            outcome = _GroupOutcome(status=Status.WAITING.value, missing=covering_missing)
            self._group_cache[folder.index] = outcome
            return outcome

        supported, reason = _folder_decodable(folder)
        if not supported:
            err = UnsupportedMemberError(
                f"group {folder.index}: {reason}", group_index=folder.index,
                method=folder.codec_name,
            )
            outcome = _GroupOutcome(status=Status.UNSUPPORTED.value, error=err)
            self._group_cache[folder.index] = outcome
            return outcome

        try:
            packed = self._read_abs_locked(folder.pack_abs, folder.pack_size)
        except WaitingForVolumes as exc:
            outcome = _GroupOutcome(status=Status.WAITING.value, missing=exc.missing_volumes)
            self._group_cache[folder.index] = outcome
            return outcome
        except ArchiveCorruptError as exc:
            outcome = _GroupOutcome(status=Status.CORRUPT.value, error=exc)
            self._group_cache[folder.index] = outcome
            return outcome

        # Packed-stream checksum (7z PackInfo CRC) when carried.
        if folder.pack_crc is not None:
            actual_pack_crc = _crc32(packed)
            if actual_pack_crc != folder.pack_crc:
                err = GroupCorruptError(
                    folder.index,
                    f"packed stream CRC mismatch: stored 0x{folder.pack_crc:08x}, "
                    f"calculated 0x{actual_pack_crc:08x}",
                    kind="pack_crc", expected=folder.pack_crc, actual=actual_pack_crc,
                )
                outcome = _GroupOutcome(status=Status.CORRUPT.value, error=err)
                self._group_cache[folder.index] = outcome
                return outcome

        try:
            decoded = _decode_raw_folder(folder, packed, folder.total_unpack_size)
        except UnsupportedMemberError as exc:
            outcome = _GroupOutcome(status=Status.UNSUPPORTED.value, error=exc)
            self._group_cache[folder.index] = outcome
            return outcome
        except _DecodeFailure as exc:
            err = GroupCorruptError(
                folder.index, f"{exc.kind}: {exc}", kind=exc.kind,
                expected=folder.total_unpack_size,
            )
            outcome = _GroupOutcome(status=Status.CORRUPT.value, error=err)
            self._group_cache[folder.index] = outcome
            return outcome
        except ArchiveCorruptError as exc:
            outcome = _GroupOutcome(status=Status.CORRUPT.value, error=exc)
            self._group_cache[folder.index] = outcome
            return outcome

        # Folder-level checksum (UnpackInfo CRC) when carried.
        if folder.crc_defined and folder.crc is not None:
            actual_crc = _crc32(decoded)
            if actual_crc != folder.crc:
                err = GroupCorruptError(
                    folder.index,
                    f"folder CRC mismatch: stored 0x{folder.crc:08x}, calculated 0x{actual_crc:08x}",
                    kind="folder_crc", expected=folder.crc, actual=actual_crc,
                )
                outcome = _GroupOutcome(status=Status.CORRUPT.value, error=err)
                self._group_cache[folder.index] = outcome
                return outcome

        # Slice substreams and verify each carried per-member CRC.
        sizes = folder.sub_sizes
        if sum(sizes) != len(decoded):
            err = GroupCorruptError(
                folder.index,
                f"substream sizes sum {sum(sizes)} != decoded length {len(decoded)}",
                kind="length", expected=sum(sizes), actual=len(decoded),
            )
            outcome = _GroupOutcome(status=Status.CORRUPT.value, error=err)
            self._group_cache[folder.index] = outcome
            return outcome

        pieces: list[bytes] = []
        offset = 0
        for j, size in enumerate(sizes):
            piece = decoded[offset:offset + size]
            offset += size
            expected_crc = folder.sub_crcs[j] if j < len(folder.sub_crcs) else None
            defined = folder.sub_crc_defined[j] if j < len(folder.sub_crc_defined) else (expected_crc is not None)
            if defined and expected_crc is not None:
                actual_crc = _crc32(piece)
                if actual_crc != expected_crc:
                    err = GroupCorruptError(
                        folder.index,
                        f"substream {j} CRC mismatch: stored 0x{expected_crc:08x}, "
                        f"calculated 0x{actual_crc:08x}",
                        kind="crc", expected=expected_crc, actual=actual_crc,
                    )
                    outcome = _GroupOutcome(status=Status.CORRUPT.value, error=err)
                    self._group_cache[folder.index] = outcome
                    return outcome
            pieces.append(piece)

        outcome = _GroupOutcome(status=Status.READY.value, pieces=pieces)
        self._group_cache[folder.index] = outcome
        return outcome

    # ----- strict convenience API ------------------------------------------

    def open(self, path: str) -> VerifiedStream:
        """Open a verified binary stream for ``path``.

        Raises :class:`MemberNotFoundError`, :class:`WaitingForVolumes`,
        :class:`ArchiveCorruptError` (including :class:`GroupCorruptError`) or
        :class:`UnsupportedMemberError` when the member is not deliverable.
        The returned stream serves a private verified snapshot.
        """
        result = self.request(path)
        if result.status != Status.READY.value:
            if result.error is not None:
                raise result.error
            raise VolumeReceiverError(f"cannot open {path!r}: status={result.status}")
        return result.open()

    def read_bytes(self, path: str) -> bytes:
        """Return the fully verified original bytes of ``path`` (strict)."""
        return self.open(path).read()

    # Common aliases
    read_file = read_bytes
    get_file = read_bytes
    fetch = read_bytes
    download_bytes = read_bytes
    extract_bytes = read_bytes
    read = read_bytes
    get = read_bytes

    # Short vocabulary aliases for reception/withdrawal.
    def add(self, number: int, data: Any = None, **kwargs: Any) -> VolumeInfo:
        """Short alias for :meth:`receive`."""
        return self.receive(number, data, **kwargs)

    def remove(self, number: int) -> bool:
        """Short alias for :meth:`withdraw`."""
        return self.withdraw(number)

    def fetch_stream(self, path: str) -> VerifiedStream:
        """Alias for :meth:`open`."""
        return self.open(path)

    def extract(self, path: str, dest_dir: str | os.PathLike[str] | None = None) -> bytes | str:
        """Return verified bytes when ``dest_dir`` is None; otherwise extract the
        member under ``dest_dir`` and return the destination path."""
        if dest_dir is None:
            return self.read_bytes(path)
        return self.extract_member(path, dest_dir)

    def download(self, path: str, target: str | os.PathLike[str] | BinaryIO) -> int:
        """Download ``path`` to a filesystem path or binary file-like object.

        Returns the number of bytes written.  Verification happens before any
        byte is written.
        """
        data = self.read_bytes(path)
        if isinstance(target, (str, os.PathLike)):
            target_path = os.fspath(target)
            parent = os.path.dirname(target_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(target_path, "wb") as fh:
                fh.write(data)
        elif hasattr(target, "write"):
            target.write(data)  # type: ignore[union-attr]
        else:
            raise TypeError(f"unsupported download target: {type(target)!r}")
        return len(data)

    save = download
    write_to = download

    def extract_member(self, path: str, dest_dir: str | os.PathLike[str]) -> str:
        """Extract one member under ``dest_dir`` preserving its archive path."""
        dest = os.path.join(os.fspath(dest_dir), normalize_path(path))
        self.download(path, dest)
        return dest


# ---------------------------------------------------------------------------
# Module-level helpers / aliases
# ---------------------------------------------------------------------------


def open_receiver(
    manifest: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]] | None = None,
    **kwargs: Any,
) -> VolumeReceiver:
    """Create a :class:`VolumeReceiver` (functional entry point)."""
    return VolumeReceiver(manifest, **kwargs)


create_volume_receiver = open_receiver


def open_volume_directory(
    directory: str | os.PathLike[str],
    manifest: Mapping[int, int] | Iterable[int] | Iterable[tuple[int, int]] | None = None,
    **kwargs: Any,
) -> VolumeReceiver:
    """Create a receiver, register the manifest and receive every ``.NNN`` volume
    file found in ``directory``."""
    rx = VolumeReceiver(manifest, **kwargs)
    rx.receive_directory(directory)
    return rx


def parse_volume_number(filename: str) -> int | None:
    """Parse a 1-based volume number from a volume file name.

    Recognizes ``archive.7z.001``, ``archive.7z.001``-style suffixes and
    trailing numeric components such as ``survey_3.bin``.
    """
    name = os.path.basename(filename)
    # Last dot component that is purely digits: .001 / .02 / .4
    if "." in name:
        ext = name.rsplit(".", 1)[1]
        if ext.isdigit():
            return int(ext)
    # Fallback: last run of digits in the stem (e.g. volume_3, part-12).
    numbers = re.findall(r"\d+", name)
    if numbers:
        return int(numbers[-1])
    return None


# Plain string status constants for callers that compare against literals.
STATUS_READY = Status.READY.value
STATUS_WAITING = Status.WAITING.value
STATUS_CORRUPT = Status.CORRUPT.value
STATUS_UNSUPPORTED = Status.UNSUPPORTED.value
STATUS_NOT_FOUND = Status.NOT_FOUND.value

# Alternative class names for callers that prefer other vocabulary.
SplitVolumeReceiver = VolumeReceiver
VolumeReception = VolumeReceiver
Partial7zReceiver = VolumeReceiver
Receiver = VolumeReceiver
ArchiveReceiver = VolumeReceiver
SplitArchiveReceiver = VolumeReceiver
MultiVolumeReceiver = VolumeReceiver
MultiVolumeArchiveReceiver = VolumeReceiver
VolumeManager = VolumeReceiver
VolumeDownloader = VolumeReceiver
