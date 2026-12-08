#!/usr/bin/env python3
#
# py7zr.stream_receiver
#
# 同一条捕获字节流中的 7z 包串联恢复入口 (streaming recovery of concatenated
# 7z packets from a noisy capture byte stream).
#
# 场景：现场采集器把一串 7z 包写进同一条字节流；故障时流中可能混入噪声、
# 坏包、写了一半的包，甚至一个归档里原样存放另一个完整 7z（区间重叠）。
#
# 本模块只依赖 Python 标准库，直接按 7z 容器格式逐候选核验，不依赖调用方
# 提供包位置/长度或可回读输入：
#
#   rx = StreamRecoveryReceiver(max_package_size=..., max_decode_bytes=...)
#   for batch in capture_batches:      # 分批边界与归档边界无关，任意切分
#       events = rx.feed(batch)        # 已确定且核验通过的包可立即取到
#   events = rx.finish()               # 明确通知输入结束，收尾截断候选
#   result = rx.result()
#   for pkg in result.packages:        # 按捕获起点排序的独立 7z 原始字节
#       pkg.data / pkg.start / pkg.end
#   for rej in result.rejections:      # 带 7z 标记但核验失败的候选
#       rej.start / rej.reason / rej.message
#
# 语义要点（与验收约定一一对应）：
#   * 仅当包边界（签名头声明的完整区间）、目录（NextHeader CRC、明文/压缩
#     目录解析及其 CRC）、全部压缩组的编码/长度/已有 CRC 全部通过，候选才
#     会被交付；
#   * 带 7z 魔数的候选若坏头、超过 max_package_size、压缩数据非法/截断、
#     CRC 不符、解码总量超过 max_decode_bytes，均产生带候选起点的明确拒绝；
#     单个候选失败被隔离，绝不影响后续合法包，接收器不会停滞；
#   * 无 7z 标记的普通噪声不产生任何记录；
#   * 候选区间重叠时，以起点最早且完整核验通过的包为准；落在该包覆盖字节
#     内的其他候选既不交付也不报告（包括先于外层核验完成的内层候选）；
#   * 外层直到末尾校验才失败、或其宣称末尾超过实际输入结束时，其内部通过
#     全包核验的候选仍会交付；
#   * 所有取舍只取决于已接收字节与格式事实，与分批方式、子包先收齐的顺序
#     无关：任意分批策略得到的交付包、位置与拒绝结果完全一致。
#
# 支持范围：未加密的标准 7z，成员压缩为 COPY(0x00) 或 LZMA2(0x21)；
# 解析器同时接受标准库 lzma 可解的单编码 LZMA 与原生 BCJ/DELTA 级联
# （用于读取历史夹具）。加密 7zAES、PPMd/BZip2/Deflate/Zstd 等不在范围
# 内的编码会给出明确的 unsupported_codec 拒绝。
#
import json
import lzma
import os
import struct
import threading
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Sequence

__all__ = [
    # primary entry points
    "StreamRecoveryReceiver",
    "recover_capture",
    "recover_batches",
    "recover_stream",
    "recover_capture_file",
    "recover_file",
    "scan_capture",
    "scan_stream",
    "extract_packages",
    "iter_capture_events",
    "recover",
    "recover_7z",
    "recover_sevenz",
    "recover_7z_stream",
    "recover_capture_stream",
    "scan_capture_stream",
    "recover_packets",
    "find_7z_packages",
    "parse_capture",
    "read_recovered_packages",
    # result / record types
    "RecoveryResult",
    "PackageDelivery",
    "CandidateRejection",
    "RecoveryEvent",
    "RejectReason",
    # errors
    "StreamRecoveryError",
    "ReceiverClosedError",
    # constants
    "MAGIC_7Z",
    "SIGNATURE_SIZE",
    # alias class names for callers that prefer other vocabulary
    "StreamReceiver",
    "StreamRecovery",
    "CaptureReceiver",
    "CaptureStreamReceiver",
    "CaptureRecoveryReceiver",
    "CaptureRecovery",
    "SevenZStreamReceiver",
    "SevenZStreamRecovery",
    "SevenZipStreamScanner",
    "SevenZStreamScanner",
    "StreamScanner",
    "StreamRecoveryScanner",
    "RecoveryScanner",
    "PacketRecoveryReceiver",
    "PacketStreamReceiver",
    "PacketScanner",
    "RecoveryReceiver",
    "ArchiveStreamReceiver",
    "ArchiveRecoveryReceiver",
    "ConcatSevenZReceiver",
    "Concatenated7zReceiver",
    "ConcatenatedStreamReceiver",
    "MultiPackageReceiver",
    "CaptureScanner",
]

# ---------------------------------------------------------------------------
# 7z format constants
# ---------------------------------------------------------------------------

MAGIC_7Z = bytes.fromhex("377abcaf271c")  # "7z\xBC\xAF\x27\x1C"
MAGIC_LEN = 6
SIGNATURE_SIZE = 32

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
METHOD_7ZAES_PREFIX = b"\x06\xf1"
# Full 4-byte BCJ method ids as written by 7-Zip / py7zr in real archives.
METHOD_P7Z_BCJ_X86 = b"\x03\x03\x01\x03"
METHOD_P7Z_BCJ_PPC = b"\x03\x03\x02\x05"
METHOD_P7Z_BCJ_IA64 = b"\x03\x03\x04\x01"
METHOD_P7Z_BCJ_ARM = b"\x03\x03\x05\x01"
METHOD_P7Z_BCJ_ARMT = b"\x03\x03\x07\x01"
METHOD_P7Z_BCJ_SPARC = b"\x03\x03\x08\x05"


class RejectReason:
    """Stable machine-readable rejection reason codes."""

    BAD_SIGNATURE = "bad_signature"
    BAD_VERSION = "bad_version"
    START_HEADER_CRC = "start_header_crc"
    HEADER_TRUNCATED = "truncated_signature_header"
    PACKAGE_TRUNCATED = "truncated_package"
    DECLARED_END_BEYOND_EOF = "declared_end_beyond_eof"
    PACKAGE_TOO_LARGE = "package_too_large"
    DECODE_LIMIT_EXCEEDED = "decode_limit_exceeded"
    NEXT_HEADER_CRC = "next_header_crc"
    BAD_DIRECTORY_ID = "bad_directory_id"
    MALFORMED_DIRECTORY = "malformed_directory"
    MALFORMED_STREAMS = "malformed_streams"
    DIRECTORY_TRUNCATED = "directory_truncated"
    DIRECTORY_CRC = "directory_crc"
    DIRECTORY_DECODE = "directory_decode"
    UNSUPPORTED_CODEC = "unsupported_codec"
    PACK_CRC = "pack_crc"
    GROUP_TRUNCATED = "group_truncated"
    GROUP_INVALID_CODING = "group_invalid_coding"
    GROUP_LENGTH = "group_length"
    FOLDER_CRC = "folder_crc"
    SUBSTREAM_CRC = "substream_crc"
    VALIDATION_ERROR = "validation_error"


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Public records
# ---------------------------------------------------------------------------


@dataclass
class PackageDelivery:
    """One independently recovered, fully verified 7z packet.

    ``data`` is the exact contiguous slice of the capture stream belonging to
    the packet (the original 7z bytes, starting with the 7z magic).  The
    half-open interval ``[start, end)`` gives its position in the capture
    stream; ``end - start == len(data)``.
    """

    start: int
    end: int
    data: bytes
    seq: int = -1
    codecs: tuple[str, ...] = field(default_factory=tuple)
    groups: int = 0
    decoded_size: int = 0
    crcs_checked: int = 0
    header_encoded: bool = False
    files: int = 0
    note: str | None = None

    kind: str = "package"

    @property
    def length(self) -> int:
        return self.end - self.start

    size = length  # alias: pkg.size == package byte length

    @property
    def raw(self) -> bytes:
        return self.data

    @property
    def bytes(self) -> bytes:  # type: ignore[override]
        return self.data

    @property
    def start_offset(self) -> int:
        return self.start

    @property
    def end_offset(self) -> int:
        return self.end

    @property
    def offset(self) -> int:
        return self.start

    @property
    def position(self) -> tuple[int, int]:
        return (self.start, self.end)

    def range(self) -> tuple[int, int]:
        """Return ``(start, end)`` capture positions."""
        return (self.start, self.end)

    def as_dict(self, *, include_data: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "kind": self.kind,
            "seq": self.seq,
            "start": self.start,
            "end": self.end,
            "start_offset": self.start,
            "end_offset": self.end,
            "length": self.length,
            "size": self.length,
            "codecs": list(self.codecs),
            "groups": self.groups,
            "decoded_size": self.decoded_size,
            "crcs_checked": self.crcs_checked,
            "header_encoded": self.header_encoded,
            "files": self.files,
        }
        if include_data:
            d["data"] = self.data
        if self.note is not None:
            d["note"] = self.note
        return d

    # Common vocabulary aliases for the raw packet bytes / positions.
    @property
    def payload(self) -> bytes:
        return self.data

    @property
    def content(self) -> bytes:
        return self.data

    @property
    def blob(self) -> bytes:
        return self.data

    @property
    def packet_bytes(self) -> bytes:
        return self.data

    @property
    def begin(self) -> int:
        return self.start

    @property
    def stop(self) -> int:
        return self.end

    @property
    def byte_start(self) -> int:
        return self.start

    @property
    def byte_end(self) -> int:
        return self.end

    def __getitem__(self, key: str) -> Any:
        if key in ("start", "start_offset", "offset"):
            return self.start
        if key in ("end", "end_offset"):
            return self.end
        if key in ("length", "size"):
            return self.length
        if key in ("data", "raw", "bytes"):
            return self.data
        if key == "position" or key == "range":
            return (self.start, self.end)
        raise KeyError(key)


@dataclass
class CandidateRejection:
    """A magic-marked candidate that could not be delivered.

    Always carries the candidate's capture start and an explicit reason
    code/message.  ``end`` is the candidate's declared (or known) end when the
    signature header could be parsed.
    """

    start: int
    reason: str
    message: str
    end: int | None = None
    declared_size: int | None = None
    stream_length: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    kind: str = "rejection"

    @property
    def code(self) -> str:
        return self.reason

    @property
    def error(self) -> str:
        return self.message

    @property
    def error_message(self) -> str:
        return self.message

    @property
    def candidate_start(self) -> int:
        return self.start

    @property
    def offset(self) -> int:
        return self.start

    @property
    def start_offset(self) -> int:
        return self.start

    @property
    def end_offset(self) -> int | None:
        return self.end

    @property
    def position(self) -> tuple[int, int | None]:
        return (self.start, self.end)

    def as_dict(self, *, include_data: bool = False) -> dict[str, Any]:  # noqa: ARG002
        return {
            "kind": self.kind,
            "start": self.start,
            "start_offset": self.start,
            "end": self.end,
            "end_offset": self.end,
            "declared_size": self.declared_size,
            "stream_length": self.stream_length,
            "reason": self.reason,
            "code": self.reason,
            "message": self.message,
            "error": self.message,
            "detail": dict(self.detail),
        }

    def __getitem__(self, key: str) -> Any:
        if key in ("start", "start_offset"):
            return self.start
        if key in ("end", "end_offset"):
            return self.end
        if key in ("reason", "code"):
            return self.reason
        if key in ("message", "error"):
            return self.message
        raise KeyError(key)


# Unified event record type: every settled event is one of the two records.
RecoveryEvent = PackageDelivery | CandidateRejection


@dataclass
class RecoveryResult:
    """Final (or current) outcome of a :class:`StreamRecoveryReceiver` run."""

    packages: list[PackageDelivery] = field(default_factory=list)
    rejections: list[CandidateRejection] = field(default_factory=list)
    events: list[RecoveryEvent] = field(default_factory=list)
    stream_length: int = 0
    finished: bool = False
    suppressed: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.packages)

    # Vocabulary aliases.
    @property
    def packets(self) -> list[PackageDelivery]:
        return self.packages

    @property
    def delivered(self) -> list[PackageDelivery]:
        return self.packages

    @property
    def items(self) -> list[RecoveryEvent]:
        return self.events

    @property
    def records(self) -> list[RecoveryEvent]:
        return self.events

    @property
    def errors(self) -> list[CandidateRejection]:
        return self.rejections

    @property
    def failures(self) -> list[CandidateRejection]:
        return self.rejections

    def package_bytes(self) -> list[bytes]:
        """All delivered raw 7z byte strings in capture order."""
        return [p.data for p in self.packages]

    def positions(self) -> list[tuple[int, int]]:
        """``(start, end)`` positions of delivered packages in capture order."""
        return [(p.start, p.end) for p in self.packages]

    def starts(self) -> list[int]:
        return [p.start for p in self.packages]

    def rejection_starts(self) -> list[int]:
        return [r.start for r in self.rejections]

    def as_dict(self, *, include_data: bool = False) -> dict[str, Any]:
        return {
            "stream_length": self.stream_length,
            "finished": self.finished,
            "package_count": len(self.packages),
            "rejection_count": len(self.rejections),
            "packages": [p.as_dict(include_data=include_data) for p in self.packages],
            "rejections": [r.as_dict() for r in self.rejections],
            "suppressed": list(self.suppressed),
        }

    def to_json(self, *, include_data: bool = False, indent: int = 2) -> str:
        return json.dumps(self.as_dict(include_data=include_data), ensure_ascii=False, indent=indent)

    def write_report(self, path: str | os.PathLike[str], *, include_data: bool = False) -> str:
        path = os.fspath(path)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.to_json(include_data=include_data))
            fh.write("\n")
        return path


# ---------------------------------------------------------------------------
# Exceptions (only for caller-side usage errors; per-candidate failures are
# always reported as CandidateRejection records)
# ---------------------------------------------------------------------------


class StreamRecoveryError(Exception):
    """Base class for stream-recovery usage errors."""


class ReceiverClosedError(StreamRecoveryError):
    """Bytes were fed after the receiver already received end-of-input."""


# ---------------------------------------------------------------------------
# Low-level 7z property cursor
# ---------------------------------------------------------------------------


class _Cursor:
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
    unpack_sizes: list[int]
    crc_defined: bool = False
    crc: int | None = None
    pack_index: int = -1
    pack_abs: int = 0  # package-relative offset of the packed stream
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


_METHOD_NAMES = {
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
}


def _method_display(coders: list[_Coder]) -> str:
    if len(coders) == 1:
        return _METHOD_NAMES.get(coders[0].method, f"0x{coders[0].method.hex()}")
    return "+".join(_method_display([c]) for c in coders)


def _lzma_filter_spec(coder: _Coder) -> dict[str, Any] | None:
    m = coder.method
    fid: int | None = None
    if m == METHOD_LZMA2:
        fid = lzma.FILTER_LZMA2
    elif m == METHOD_LZMA:
        fid = lzma.FILTER_LZMA1
    elif m == METHOD_DELTA:
        fid = lzma.FILTER_DELTA
    elif m == METHOD_BCJ_SPARC or m == METHOD_P7Z_BCJ_SPARC:
        fid = lzma.FILTER_SPARC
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


def _folder_supported(folder: _Folder) -> tuple[bool, str | None]:
    if any(c.method.startswith(METHOD_7ZAES_PREFIX) for c in folder.coders):
        return False, "encrypted (7zAES) members are outside the unencrypted scope"
    if len(folder.coders) == 1 and folder.coders[0].method == METHOD_COPY:
        return True, None
    for coder in folder.coders:
        if _lzma_filter_spec(coder) is None:
            return False, f"unsupported compression method 0x{coder.method.hex()}"
    return True, None


class _DecodeFailure(Exception):
    def __init__(self, kind: str, message: str):
        self.kind = kind
        super().__init__(message)


def _decode_folder(folder: _Folder, packed: bytes, expected_total: int) -> bytes:
    """Decode one folder's packed stream; return exactly expected_total bytes."""
    supported, reason = _folder_supported(folder)
    if not supported:
        raise _DecodeFailure("unsupported", reason or "unsupported codec")

    if len(folder.coders) == 1 and folder.coders[0].method == METHOD_COPY:
        if len(packed) < expected_total:
            raise _DecodeFailure(
                "truncated",
                f"COPY stream has {len(packed)} bytes, need {expected_total}",
            )
        return bytes(packed[:expected_total])

    specs: list[dict[str, Any]] = []
    for coder in folder.coders:
        spec = _lzma_filter_spec(coder)
        if spec is None:
            raise _DecodeFailure("unsupported", f"unsupported method 0x{coder.method.hex()}")
        specs.append(spec)
    # Raw decoder wants filters in reverse coder order.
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
                kind = "truncated" if ("ended" in msg or "truncat" in msg.lower()) else "invalid_coding"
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
        kind = "truncated" if len(out) < expected_total else "length"
        raise _DecodeFailure(
            kind,
            f"decoded {len(out)} bytes but group declares {expected_total}",
        )
    return bytes(out)


# ---------------------------------------------------------------------------
# Header structure parsing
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
    return {"pack_pos": pack_pos, "num": num_streams, "sizes": sizes,
            "defined": defined, "crcs": crcs}


def _parse_folder(c: _Cursor) -> _Folder:
    num_coders = c.u64()
    coders: list[_Coder] = []
    for _ in range(num_coders):
        flags = c.u8()
        method_size = flags & 0x0F
        is_complex = bool(flags & 0x10)
        has_attributes = bool(flags & 0x20)
        method = c.read(method_size) if method_size > 0 else b"\x00"
        if is_complex:
            num_in = c.u64()
            num_out = c.u64()
        else:
            num_in = num_out = 1
        properties = None
        if has_attributes:
            prop_len = c.u64()
            properties = c.read(prop_len)
        coders.append(_Coder(method=method, properties=properties,
                             num_in=num_in, num_out=num_out))
    num_bind_pairs = sum(cd.num_out for cd in coders) - 1
    for _ in range(num_bind_pairs):
        c.u64()  # incoder index
        c.u64()  # outcoder index
    total_in = sum(cd.num_in for cd in coders)
    num_packed = total_in - num_bind_pairs
    if num_packed != 1:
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
                raise ValueError(
                    f"folder {i}: {num_per[i]} substreams but no SIZE property"
                )
    if pid == PID_CRC:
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
        else:
            # Unknown property: payload already consumed by c.read(size).
            pass
    return files


def _parse_header_body(raw: bytes) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    c = _Cursor(raw)
    if c.u8() != PID_HEADER:
        raise ValueError("header does not start with kHeader(0x01)")
    pid = c.u8()
    streams = None
    files: list[dict[str, Any]] = []
    if pid == PID_MAIN_STREAMS_INFO:
        streams = _parse_streams_info(c)
        pid = c.u8()
    if pid == PID_FILES_INFO:
        files = _parse_files_info(c)
        pid = c.u8()
    if pid != PID_END:
        raise ValueError(f"Header: expected END, got 0x{pid:02x}")
    return streams, files


# ---------------------------------------------------------------------------
# Full-candidate verification
# ---------------------------------------------------------------------------


class _CandidateReject(Exception):
    def __init__(self, reason: str, message: str, **detail: Any):
        self.reason = reason
        self.message = message
        self.detail = detail
        super().__init__(message)


@dataclass
class _VerificationSummary:
    header_encoded: bool
    groups: int
    codecs: list[str]
    decoded_size: int
    crcs_checked: int
    files: int


def _verify_archive(
    raw: bytes,
    hdr: dict[str, int],
    max_decode_bytes: int | None,
) -> _VerificationSummary:
    """Validate the complete package slice.

    Raises :class:`_CandidateReject` with a stable reason on any failure.
    On success returns a summary of what was verified.
    """
    nho = int(hdr["next_header_offset"])
    nhs = int(hdr["next_header_size"])
    nhcrc = int(hdr["next_header_crc"])
    declared = SIGNATURE_SIZE + nho + nhs
    if len(raw) < declared:
        raise _CandidateReject(
            RejectReason.PACKAGE_TRUNCATED,
            f"package slice has {len(raw)} bytes but signature declares {declared}",
        )
    raw = raw[:declared]

    crcs_checked = 0
    header_encoded = False
    streams: dict[str, Any] | None = None
    files: list[dict[str, Any]] = []

    if nhs == 0:
        if _crc32(b"") != nhcrc:
            raise _CandidateReject(
                RejectReason.NEXT_HEADER_CRC,
                f"empty NextHeader CRC mismatch: stored 0x{nhcrc:08x}, "
                f"calculated 0x{_crc32(b''):08x}",
            )
        crcs_checked += 1
    else:
        nh_start = SIGNATURE_SIZE + nho
        nh = raw[nh_start:nh_start + nhs]
        if len(nh) != nhs:
            raise _CandidateReject(
                RejectReason.PACKAGE_TRUNCATED,
                f"NextHeader range [{nh_start}, {nh_start + nhs}) is not fully inside "
                f"the declared package boundary {declared}",
            )
        actual_nh_crc = _crc32(nh)
        if actual_nh_crc != nhcrc:
            raise _CandidateReject(
                RejectReason.NEXT_HEADER_CRC,
                f"NextHeader CRC mismatch at package tail: stored 0x{nhcrc:08x}, "
                f"calculated 0x{actual_nh_crc:08x}; the directory/terminal segment is corrupt",
            )
        crcs_checked += 1

        top = nh[0]
        try:
            if top == PID_HEADER:
                streams, files = _parse_header_body(nh)
            elif top == PID_ENCODED_HEADER:
                header_encoded = True
                hc = _Cursor(nh)
                hc.u8()  # EncodedHeader property id
                enc = _parse_streams_info(hc)
                enc_pack = enc["pack"]
                enc_folders = enc["folders"]
                if enc_pack is None or len(enc_folders) != 1 or enc_pack["num"] < 1:
                    raise ValueError("encoded header must contain exactly one folder/pack stream")
                hf = enc_folders[0]
                if not enc_pack["sizes"]:
                    raise ValueError("encoded header pack has no size")
                hp_off = SIGNATURE_SIZE + int(enc_pack["pack_pos"])
                hp_size = int(enc_pack["sizes"][0])
                if hp_off < 0 or hp_off + hp_size > declared:
                    raise _CandidateReject(
                        RejectReason.DIRECTORY_TRUNCATED,
                        f"compressed directory bytes [{hp_off}, {hp_off + hp_size}) "
                        f"outside package boundary [0, {declared})",
                    )
                hpacked = raw[hp_off:hp_off + hp_size]
                if len(hpacked) != hp_size:
                    raise _CandidateReject(
                        RejectReason.DIRECTORY_TRUNCATED,
                        f"compressed directory packed stream truncated: need {hp_size}, "
                        f"got {len(hpacked)}",
                    )
                if enc_pack["defined"] and enc_pack["defined"][0] and enc_pack["crcs"][0] is not None:
                    if _crc32(hpacked) != enc_pack["crcs"][0]:
                        raise _CandidateReject(
                            RejectReason.PACK_CRC,
                            "compressed directory packed-stream CRC mismatch",
                        )
                    crcs_checked += 1
                try:
                    hraw = _decode_folder(hf, hpacked, hf.total_unpack_size)
                except _DecodeFailure as exc:
                    reason = (
                        RejectReason.UNSUPPORTED_CODEC
                        if exc.kind == "unsupported"
                        else f"{RejectReason.DIRECTORY_DECODE}:{exc.kind}"
                    )
                    raise _CandidateReject(
                        RejectReason.DIRECTORY_DECODE if exc.kind != "unsupported"
                        else RejectReason.UNSUPPORTED_CODEC,
                        f"compressed directory failed validation ({exc.kind}): {exc}",
                    ) from exc
                if hf.crc_defined and hf.crc is not None:
                    actual = _crc32(hraw)
                    if actual != hf.crc:
                        raise _CandidateReject(
                            RejectReason.DIRECTORY_CRC,
                            f"compressed directory CRC mismatch: stored 0x{hf.crc:08x}, "
                            f"calculated 0x{actual:08x}",
                        )
                    crcs_checked += 1
                streams, files = _parse_header_body(hraw)
            else:
                raise _CandidateReject(
                    RejectReason.BAD_DIRECTORY_ID,
                    f"unexpected NextHeader property id 0x{top:02x} (expected 0x01 Header "
                    f"or 0x17 EncodedHeader)",
                )
        except _CandidateReject:
            raise
        except (EOFError, ValueError, struct.error, lzma.LZMAError, IndexError) as exc:
            raise _CandidateReject(
                RejectReason.MALFORMED_DIRECTORY,
                f"malformed 7z directory: {type(exc).__name__}: {exc}",
            ) from exc

    main_pack = streams["pack"] if streams is not None else None
    main_folders = streams["folders"] if streams is not None else []

    if main_pack is not None:
        pack_sizes: list[int] = list(main_pack["sizes"])
        pack_defined: list[bool] = list(main_pack["defined"])
        pack_crcs: list[int | None] = list(main_pack["crcs"])
        if len(pack_sizes) != len(main_folders):
            raise _CandidateReject(
                RejectReason.MALFORMED_STREAMS,
                f"PackInfo declares {len(pack_sizes)} packed streams but UnpackInfo declares "
                f"{len(main_folders)} folders; complex multi-packed-stream folders are outside "
                f"the supported COPY/LZMA2 scope",
            )

        planned_decode = sum(f.total_unpack_size for f in main_folders)
        if max_decode_bytes is not None and planned_decode > int(max_decode_bytes):
            raise _CandidateReject(
                RejectReason.DECODE_LIMIT_EXCEEDED,
                f"package declares {planned_decode} total decoded bytes across "
                f"{len(main_folders)} compression group(s), which exceeds the per-package "
                f"decode limit {int(max_decode_bytes)}",
                planned_decode=planned_decode,
                limit=int(max_decode_bytes),
            )

        pack_pos = int(main_pack["pack_pos"])
        cumulative = 0
        decoded_total = 0
        codecs: list[str] = []
        for i, folder in enumerate(main_folders):
            off = SIGNATURE_SIZE + pack_pos + cumulative
            psize = int(pack_sizes[i])
            cumulative += psize
            if off < 0 or off + psize > declared:
                raise _CandidateReject(
                    RejectReason.GROUP_TRUNCATED,
                    f"compression group {i}: packed range [{off}, {off + psize}) is outside "
                    f"package boundary [0, {declared})",
                )
            packed = raw[off:off + psize]
            if len(packed) != psize:
                raise _CandidateReject(
                    RejectReason.GROUP_TRUNCATED,
                    f"compression group {i}: packed data truncated (need {psize}, got {len(packed)})",
                )

            if i < len(pack_defined) and pack_defined[i] and i < len(pack_crcs) and pack_crcs[i] is not None:
                actual = _crc32(packed)
                if actual != pack_crcs[i]:
                    raise _CandidateReject(
                        RejectReason.PACK_CRC,
                        f"compression group {i}: packed-stream CRC mismatch: "
                        f"stored 0x{pack_crcs[i]:08x}, calculated 0x{actual:08x}",
                    )
                crcs_checked += 1

            supported, why = _folder_supported(folder)
            if not supported:
                raise _CandidateReject(
                    RejectReason.UNSUPPORTED_CODEC,
                    f"compression group {i} ({folder.codec_name}): {why}",
                )

            try:
                decoded = _decode_folder(folder, packed, folder.total_unpack_size)
            except _DecodeFailure as exc:
                reason = (
                    RejectReason.UNSUPPORTED_CODEC
                    if exc.kind == "unsupported"
                    else (RejectReason.GROUP_TRUNCATED if exc.kind == "truncated"
                          else RejectReason.GROUP_INVALID_CODING)
                )
                raise _CandidateReject(
                    reason,
                    f"compression group {i} ({folder.codec_name}) {exc.kind}: {exc}",
                ) from exc

            decoded_total += len(decoded)
            codecs.append(folder.codec_name)

            if folder.crc_defined and folder.crc is not None:
                actual = _crc32(decoded)
                if actual != folder.crc:
                    raise _CandidateReject(
                        RejectReason.FOLDER_CRC,
                        f"compression group {i}: folder CRC mismatch: stored 0x{folder.crc:08x}, "
                        f"calculated 0x{actual:08x}",
                    )
                crcs_checked += 1

            sub_sizes = folder.sub_sizes or [folder.total_unpack_size]
            if sum(sub_sizes) != len(decoded):
                raise _CandidateReject(
                    RejectReason.GROUP_LENGTH,
                    f"compression group {i}: substream sizes sum {sum(sub_sizes)} != "
                    f"decoded length {len(decoded)}",
                )
            cursor = 0
            for j, sub_size in enumerate(sub_sizes):
                piece = decoded[cursor:cursor + sub_size]
                cursor += sub_size
                defined = (
                    j < len(folder.sub_crc_defined) and folder.sub_crc_defined[j]
                    and j < len(folder.sub_crcs) and folder.sub_crcs[j] is not None
                )
                if defined:
                    expected_crc = folder.sub_crcs[j]
                    assert expected_crc is not None
                    actual = _crc32(piece)
                    if actual != expected_crc:
                        raise _CandidateReject(
                            RejectReason.SUBSTREAM_CRC,
                            f"compression group {i} substream {j}: CRC mismatch: "
                            f"stored 0x{expected_crc:08x}, calculated 0x{actual:08x}",
                        )
                    crcs_checked += 1
    else:
        decoded_total = 0
        codecs = []

    return _VerificationSummary(
        header_encoded=header_encoded,
        groups=len(main_folders),
        codecs=codecs,
        decoded_size=decoded_total,
        crcs_checked=crcs_checked,
        files=len(files),
    )


# ---------------------------------------------------------------------------
# Internal candidate state
# ---------------------------------------------------------------------------


class _Candidate:
    __slots__ = (
        "start", "buf", "have", "header", "declared_len", "abs_end",
        "outcome", "reason", "message", "summary", "raw",
        "settled", "disposition", "just_created", "detail",
    )

    def __init__(self, start: int):
        self.start = start
        self.buf = bytearray()          # stream[start:have]
        self.have = start              # absolute offset covered by buf
        self.header: dict[str, int] | None = None
        self.declared_len: int | None = None
        self.abs_end: int | None = None
        self.outcome: str | None = None   # None | "verified" | "rejected"
        self.reason: str | None = None
        self.message: str | None = None
        self.detail: dict[str, Any] = {}
        self.summary: _VerificationSummary | None = None
        self.raw: bytes | None = None
        self.settled = False
        self.disposition: str | None = None  # delivered | rejected | suppressed
        self.just_created = False


# ---------------------------------------------------------------------------
# Main streaming entry point
# ---------------------------------------------------------------------------

EventCallback = Callable[[RecoveryEvent], None]


class StreamRecoveryReceiver:
    """Batch-feed recovery receiver for concatenated/noisy 7z captures.

    Basic usage::

        rx = StreamRecoveryReceiver(max_package_size=64 * 1024 * 1024,
                                     max_decode_bytes=256 * 1024 * 1024)
        for batch in capture_batches:
            for event in rx.feed(batch):
                ...  # PackageDelivery or CandidateRejection, in capture order
        for event in rx.finish():
            ...
        result = rx.result()

    Batch boundaries have no relation to archive boundaries: batches may split
    the magic, header, compressed groups or directory anywhere.  The caller
    never supplies positions, lengths or a re-readable input.

    A verified standalone packet is emitted as soon as its final bytes have
    been fed (before ``finish``).  Candidates nested inside an earlier-starting
    unresolved candidate are held until the outer candidate's fate is known, so
    that overlap arbitration is independent of batch boundaries and of the
    order in which inner packets happen to complete.
    """

    def __init__(
        self,
        max_package_size: int | None = None,
        max_decode_bytes: int | None = None,
        *,
        max_packet_size: int | None = None,  # alias
        max_archive_size: int | None = None,  # alias
        max_size: int | None = None,          # alias
        max_package_bytes: int | None = None,  # alias
        max_bytes: int | None = None,         # alias
        max_decoded_bytes: int | None = None,  # alias
        max_decode_size: int | None = None,   # alias
        max_unpack_bytes: int | None = None,   # alias
        decode_limit: int | None = None,       # alias
        on_event: EventCallback | None = None,
        on_package: Callable[[PackageDelivery], None] | None = None,
        on_rejection: Callable[[CandidateRejection], None] | None = None,
    ) -> None:
        cap = max_package_size if max_package_size is not None else (
            max_packet_size if max_packet_size is not None else (
                max_archive_size if max_archive_size is not None else (
                    max_package_bytes if max_package_bytes is not None else (
                        max_size if max_size is not None else max_bytes))))
        decode_cap = max_decode_bytes if max_decode_bytes is not None else (
            max_decoded_bytes if max_decoded_bytes is not None else (
                max_decode_size if max_decode_size is not None else (
                    max_unpack_bytes if max_unpack_bytes is not None else decode_limit)))
        if cap is not None and int(cap) < 0:
            raise StreamRecoveryError("max_package_size must be non-negative")
        if decode_cap is not None and int(decode_cap) < 0:
            raise StreamRecoveryError("max_decode_bytes must be non-negative")
        self.max_package_size: int | None = None if cap is None else int(cap)
        self.max_decode_bytes: int | None = None if decode_cap is None else int(decode_cap)
        self._on_event = on_event
        self._on_package = on_package
        self._on_rejection = on_rejection

        self._lock = threading.RLock()
        self._carry = b""
        self._stream_len = 0
        self._candidates: dict[int, _Candidate] = {}
        self._order: list[int] = []

        self.packages: list[PackageDelivery] = []
        self.rejections: list[CandidateRejection] = []
        self.events: list[RecoveryEvent] = []
        self.suppressed: list[dict[str, Any]] = []
        self.callback_errors: list[BaseException] = []

        self._poll_cursor = 0
        self._finished = False
        self._closed = False

    # ----- ingestion ------------------------------------------------------

    def feed(self, data: bytes | bytearray | memoryview) -> list[RecoveryEvent]:
        """Receive one arbitrary capture batch.

        Returns the records (deliveries/rejections) that became publicly
        settled by this batch, in capture order.  May be called any number of
        times; batch sizes and boundaries are unrestricted.
        """
        if isinstance(data, memoryview):
            data = data.tobytes()
        elif not isinstance(data, (bytes, bytearray)):
            if hasattr(data, "read"):
                raise TypeError(
                    "feed() expects a bytes-like batch; read file-like objects yourself "
                    "or use recover_capture_file()"
                )
            raise TypeError(f"unsupported capture batch type: {type(data)!r}")
        data = bytes(data)

        with self._lock:
            if self._closed:
                raise ReceiverClosedError("receiver is closed")
            if self._finished:
                raise ReceiverClosedError(
                    "feed() called after finish(); input end was already notified"
                )
            if data:
                self._ingest_locked(data)
            events = self._reconcile_locked()
        self._dispatch_callbacks(events)
        return events

    # vocabulary aliases
    push = feed
    push_data = feed
    write = feed
    write_bytes = feed
    receive = feed
    add = feed
    add_data = feed
    add_bytes = feed
    add_chunk = feed
    push_chunk = feed
    feed_chunk = feed
    receive_bytes = feed
    process_chunk = feed
    ingest = feed
    submit = feed
    put = feed
    feed_bytes = feed
    append = feed
    send = feed

    def _ingest_locked(self, data: bytes) -> None:
        total_before = self._stream_len
        n = len(data)
        carry = self._carry
        combined = carry + data
        comb_base = total_before - len(carry)

        # 1) Find every complete magic occurrence in carry+data.  Searching the
        #    retained tail makes markers split across batches discoverable.
        new_candidates: list[_Candidate] = []
        search_from = 0
        while True:
            hit = combined.find(MAGIC_7Z, search_from)
            if hit < 0:
                break
            abs_start = comb_base + hit
            candidate = self._candidates.get(abs_start)
            if candidate is None:
                candidate = _Candidate(abs_start)
                # Seed with everything available from the marker to batch end
                # (combined covers [comb_base, total_before+n)).
                candidate.buf = bytearray(combined[hit:])
                candidate.have = total_before + n
                candidate.just_created = True
                self._candidates[abs_start] = candidate
                self._order.append(abs_start)
                new_candidates.append(candidate)
            search_from = hit + 1

        # 2) Fan the fresh batch out to candidates that already existed.  New
        #    candidates were seeded with the batch bytes (via combined slice).
        new_ids = {id(c) for c in new_candidates}
        for start in self._order:
            c = self._candidates[start]
            if id(c) in new_ids:
                continue
            if c.outcome is not None:
                continue
            c.buf.extend(data)
            c.have = total_before + n

        for c in new_candidates:
            c.just_created = False

        # 3) Retain at most MAGIC_LEN-1 trailing bytes for cross-batch matches.
        tail_len = MAGIC_LEN - 1
        self._carry = bytes(combined[-tail_len:]) if len(combined) >= tail_len else bytes(combined)
        self._stream_len = total_before + n

        # 4) Advance every candidate whose header/body may now be complete.
        for start in self._order:
            self._advance_locked(self._candidates[start])

    def _reject_candidate(
        self,
        c: _Candidate,
        reason: str,
        message: str,
        *,
        end: int | None = None,
        declared_size: int | None = None,
        **detail: Any,
    ) -> None:
        c.outcome = "rejected"
        c.reason = reason
        c.message = message
        if end is not None:
            c.abs_end = end
        if declared_size is not None:
            c.declared_len = declared_size
        c.detail.update(detail)
        c.buf = bytearray()  # failure terminal: release accumulated bytes

    def _advance_locked(self, c: _Candidate) -> None:
        if c.outcome is not None:
            return

        if c.header is None:
            if len(c.buf) < SIGNATURE_SIZE:
                return
            sig = bytes(c.buf[:SIGNATURE_SIZE])
            if sig[:MAGIC_LEN] != MAGIC_7Z:
                # Defensive: candidates are only created at real magic matches.
                self._reject_candidate(
                    c, RejectReason.BAD_SIGNATURE,
                    f"candidate at offset {c.start} does not start with the 7z magic",
                )
                return
            version_major = sig[6]
            version_minor = sig[7]
            start_crc = struct.unpack_from("<I", sig, 8)[0]
            next_header_offset = struct.unpack_from("<Q", sig, 12)[0]
            next_header_size = struct.unpack_from("<Q", sig, 20)[0]
            next_header_crc = struct.unpack_from("<I", sig, 28)[0]
            start_crc_ok = _crc32(sig[12:32]) == start_crc
            c.header = {
                "version_major": version_major,
                "version_minor": version_minor,
                "start_crc": start_crc,
                "next_header_offset": next_header_offset,
                "next_header_size": next_header_size,
                "next_header_crc": next_header_crc,
            }
            c.declared_len = SIGNATURE_SIZE + next_header_offset + next_header_size
            c.abs_end = c.start + c.declared_len

            # Integrity of the 20-byte header body must be established before
            # its offset/size fields are trusted as a candidate boundary.
            if not start_crc_ok:
                c.declared_len = None
                c.abs_end = None
                self._reject_candidate(
                    c, RejectReason.START_HEADER_CRC,
                    f"candidate at offset {c.start}: StartHeader CRC mismatch: stored "
                    f"0x{start_crc:08x}, calculated 0x{_crc32(sig[12:32]):08x} "
                    f"(bad/corrupt signature header; declared length not trusted)",
                )
                return
            if version_major != 0:
                self._reject_candidate(
                    c, RejectReason.BAD_VERSION,
                    f"candidate at offset {c.start}: unsupported 7z version "
                    f"{version_major}.{version_minor} (only major version 0 is supported)",
                    declared_size=c.declared_len, end=c.abs_end,
                )
                return
            if self.max_package_size is not None and c.declared_len > self.max_package_size:
                self._reject_candidate(
                    c, RejectReason.PACKAGE_TOO_LARGE,
                    f"candidate at offset {c.start}: declared package size {c.declared_len} "
                    f"bytes (end {c.abs_end}) exceeds the configured per-package limit "
                    f"max_package_size={self.max_package_size}; candidate rejected",
                    declared_size=c.declared_len, end=c.abs_end,
                    limit=self.max_package_size,
                )
                return

        assert c.declared_len is not None and c.abs_end is not None
        if len(c.buf) < c.declared_len:
            return  # still waiting for the declared boundary

        raw = bytes(c.buf[:c.declared_len])
        try:
            summary = _verify_archive(raw, c.header or {}, self.max_decode_bytes)
        except _CandidateReject as exc:
            self._reject_candidate(
                c, exc.reason,
                f"candidate at offset {c.start}: {exc.message}",
                end=c.abs_end, declared_size=c.declared_len, **exc.detail,
            )
            return
        except Exception as exc:  # isolate any unexpected parser/decoder surprise
            self._reject_candidate(
                c, RejectReason.VALIDATION_ERROR,
                f"candidate at offset {c.start}: validation failed with "
                f"{type(exc).__name__}: {exc}",
                end=c.abs_end, declared_size=c.declared_len,
            )
            return

        c.outcome = "verified"
        c.summary = summary
        c.raw = raw
        c.buf = bytearray()  # the record owns the raw snapshot now

    # ----- end of input ---------------------------------------------------

    def finish(self) -> list[RecoveryEvent]:
        """Notify the receiver that no more capture bytes will arrive.

        Pending candidates are finalised as truncation rejections and the
        overlap arbitration is flushed.  Idempotent: repeated calls return
        ``[]``.
        """
        with self._lock:
            if self._finished:
                return []
            self._finished = True
            self._finalize_pending_locked()
            events = self._reconcile_locked()
        self._dispatch_callbacks(events)
        return events

    eof = finish
    end = finish
    end_input = finish
    end_of_input = finish
    notify_end = finish
    notify_eof = finish
    signal_eof = finish
    finish_input = finish
    finalize = finish
    complete = finish
    stop = finish
    close_input = finish

    def close(self) -> None:
        """Finish reception (if not already) and mark the receiver closed."""
        with self._lock:
            if not self._finished:
                self._finalize_pending_locked()
                self._finished = True
                events = self._reconcile_locked()
            else:
                events = []
            self._closed = True
        self._dispatch_callbacks(events)

    def __enter__(self) -> "StreamRecoveryReceiver":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _finalize_pending_locked(self) -> None:
        for start in self._order:
            c = self._candidates[start]
            if c.outcome is not None:
                continue
            if c.header is None:
                have = len(c.buf)
                self._reject_candidate(
                    c, RejectReason.HEADER_TRUNCATED,
                    f"candidate at offset {c.start}: end of input reached after only "
                    f"{have} byte(s) of the 32-byte 7z signature header (truncated header)",
                    end=None, declared_size=None, available=have,
                )
            else:
                missing = (c.abs_end or self._stream_len) - self._stream_len
                reason = RejectReason.DECLARED_END_BEYOND_EOF
                self._reject_candidate(
                    c, reason,
                    f"candidate at offset {c.start}: signature declares end "
                    f"{c.abs_end} (package size {c.declared_len}) but the capture ends at "
                    f"{self._stream_len}; declared end is {max(0, missing)} byte(s) beyond "
                    f"the actual input (truncated package)",
                    end=c.abs_end, declared_size=c.declared_len,
                    stream_length=self._stream_len, missing=max(0, missing),
                )

    # ----- arbitration / settlement --------------------------------------

    def _reconcile_locked(self) -> list[RecoveryEvent]:
        """Settle candidates in capture-start order.

        Rules implemented here (and nowhere else, so batch boundaries cannot
        affect the outcome):

        * a candidate whose start lies inside an already delivered winner's
          interval is suppressed silently (no delivery, no rejection);
        * a verified candidate is only emitted once no earlier, still
          unsettled candidate can still overlap its start — this deferral is
          what makes nested completion order irrelevant;
        * terminal rejections settle as rejection records in start order.
        """
        ordered = [self._candidates[s] for s in self._order]
        new_events: list[RecoveryEvent] = []

        for c in ordered:
            if c.settled:
                continue

            # (a) Covered by an earlier fully verified winning package.
            winner: PackageDelivery | None = None
            for pkg in self.packages:
                if pkg.start <= c.start < pkg.end:
                    winner = pkg
                    break
            if winner is not None:
                c.settled = True
                c.disposition = "suppressed"
                self.suppressed.append({
                    "start": c.start,
                    "end": c.abs_end,
                    "reason": "inside_verified_package",
                    "covering_start": winner.start,
                    "covering_end": winner.end,
                    "reason_code": (c.reason if c.outcome == "rejected" else None),
                })
                continue

            # (b) Wait for any earlier unsettled candidate whose declared
            #     interval may still cover this candidate's start.
            blocked = False
            for e in ordered:
                if e.start >= c.start:
                    break
                if e.settled:
                    continue
                e_end = e.abs_end
                if e_end is None or e_end > c.start:
                    blocked = True
                    break
            if blocked:
                continue

            # (c) Settle this candidate now, in capture order.
            if c.outcome == "rejected":
                rec = CandidateRejection(
                    start=c.start,
                    end=c.abs_end,
                    reason=c.reason or RejectReason.VALIDATION_ERROR,
                    message=c.message or "candidate rejected",
                    declared_size=c.declared_len,
                    stream_length=self._stream_len,
                    detail=dict(c.detail),
                )
                c.settled = True
                c.disposition = "rejected"
                self.rejections.append(rec)
                self.events.append(rec)
                new_events.append(rec)
            elif c.outcome == "verified" and c.raw is not None and c.summary is not None:
                pkg = PackageDelivery(
                    start=c.start,
                    end=c.abs_end if c.abs_end is not None else c.start + len(c.raw),
                    data=c.raw,
                    seq=len(self.packages),
                    codecs=tuple(c.summary.codecs),
                    groups=c.summary.groups,
                    decoded_size=c.summary.decoded_size,
                    crcs_checked=c.summary.crcs_checked,
                    header_encoded=c.summary.header_encoded,
                    files=c.summary.files,
                )
                c.settled = True
                c.disposition = "delivered"
                self.packages.append(pkg)
                self.events.append(pkg)
                new_events.append(pkg)
            # outcome is None (still waiting for bytes): leave unsettled.

        return new_events

    def _dispatch_callbacks(self, events: list[RecoveryEvent]) -> None:
        for ev in events:
            try:
                if self._on_event is not None:
                    self._on_event(ev)
                if isinstance(ev, PackageDelivery) and self._on_package is not None:
                    self._on_package(ev)
                if isinstance(ev, CandidateRejection) and self._on_rejection is not None:
                    self._on_rejection(ev)
            except Exception as exc:  # caller callback must not stall reception
                self.callback_errors.append(exc)

    # ----- result access --------------------------------------------------

    @property
    def stream_length(self) -> int:
        with self._lock:
            return self._stream_len

    @property
    def finished(self) -> bool:
        with self._lock:
            return self._finished

    def poll(self) -> list[RecoveryEvent]:
        """Return events settled since the previous :meth:`poll` call."""
        with self._lock:
            new = self.events[self._poll_cursor:]
            self._poll_cursor = len(self.events)
            return list(new)

    def drain(self) -> list[RecoveryEvent]:
        """Alias for :meth:`poll` (subscription-style drain)."""
        return self.poll()

    def result(self) -> RecoveryResult:
        """Return a snapshot :class:`RecoveryResult` of current state."""
        with self._lock:
            return RecoveryResult(
                packages=list(self.packages),
                rejections=list(self.rejections),
                events=list(self.events),
                stream_length=self._stream_len,
                finished=self._finished,
                suppressed=list(self.suppressed),
            )

    get_result = result
    get_results = result
    snapshot = result
    collect = result

    @property
    def delivered(self) -> list[PackageDelivery]:
        with self._lock:
            return list(self.packages)

    @property
    def rejected_candidates(self) -> list[CandidateRejection]:
        with self._lock:
            return list(self.rejections)

    def get_packages(self) -> list[PackageDelivery]:
        with self._lock:
            return list(self.packages)

    def get_rejections(self) -> list[CandidateRejection]:
        with self._lock:
            return list(self.rejections)

    def get_events(self) -> list[RecoveryEvent]:
        with self._lock:
            return list(self.events)

    def __iter__(self) -> Iterator[RecoveryEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        with self._lock:
            return len(self.events)


# ---------------------------------------------------------------------------
# Functional entry points
# ---------------------------------------------------------------------------


def _build_receiver(
    max_package_size: int | None,
    max_decode_bytes: int | None,
    on_event: EventCallback | None,
    on_package: Callable[[PackageDelivery], None] | None,
    on_rejection: Callable[[CandidateRejection], None] | None,
) -> StreamRecoveryReceiver:
    return StreamRecoveryReceiver(
        max_package_size=max_package_size,
        max_decode_bytes=max_decode_bytes,
        on_event=on_event,
        on_package=on_package,
        on_rejection=on_rejection,
    )


def recover_capture(
    data: bytes | bytearray | memoryview,
    *,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
    on_event: EventCallback | None = None,
    on_package: Callable[[PackageDelivery], None] | None = None,
    on_rejection: Callable[[CandidateRejection], None] | None = None,
) -> RecoveryResult:
    """Recover every verifiable 7z packet from one complete capture byte string.

    This is the one-shot convenience entry: it feeds all bytes as a single
    batch and then signals end-of-input.  For streaming batch reception use
    :class:`StreamRecoveryReceiver` directly.
    """
    rx = _build_receiver(max_package_size, max_decode_bytes,
                         on_event, on_package, on_rejection)
    rx.feed(data)
    rx.finish()
    return rx.result()


def recover_batches(
    batches: Iterable[bytes | bytearray | memoryview],
    *,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
    on_event: EventCallback | None = None,
    on_package: Callable[[PackageDelivery], None] | None = None,
    on_rejection: Callable[[CandidateRejection], None] | None = None,
) -> RecoveryResult:
    """Feed an iterable of arbitrarily bounded capture batches and finish."""
    rx = _build_receiver(max_package_size, max_decode_bytes,
                         on_event, on_package, on_rejection)
    for batch in batches:
        rx.feed(batch)
    rx.finish()
    return rx.result()


def recover_stream(
    source: bytes | bytearray | memoryview | Iterable[bytes] | None = None,
    *,
    data: bytes | bytearray | memoryview | None = None,
    batches: Iterable[bytes] | None = None,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
    on_event: EventCallback | None = None,
    on_package: Callable[[PackageDelivery], None] | None = None,
    on_rejection: Callable[[CandidateRejection], None] | None = None,
) -> RecoveryResult:
    """Flexible functional entry.

    Accepts either a single bytes-like capture (``recover_stream(blob)`` /
    ``recover_stream(data=blob)``) or an iterable of batches
    (``recover_stream(batches=iter_of_chunks)``).
    """
    if data is not None:
        return recover_capture(
            data, max_package_size=max_package_size, max_decode_bytes=max_decode_bytes,
            on_event=on_event, on_package=on_package, on_rejection=on_rejection,
        )
    if batches is not None:
        return recover_batches(
            batches, max_package_size=max_package_size, max_decode_bytes=max_decode_bytes,
            on_event=on_event, on_package=on_package, on_rejection=on_rejection,
        )
    if source is None:
        raise StreamRecoveryError("recover_stream requires capture bytes or batches")
    if isinstance(source, (bytes, bytearray, memoryview)):
        return recover_capture(
            source, max_package_size=max_package_size, max_decode_bytes=max_decode_bytes,
            on_event=on_event, on_package=on_package, on_rejection=on_rejection,
        )
    return recover_batches(
        source, max_package_size=max_package_size, max_decode_bytes=max_decode_bytes,
        on_event=on_event, on_package=on_package, on_rejection=on_rejection,
    )


def recover_capture_file(
    path: str | os.PathLike[str],
    *,
    chunk_size: int = 1 << 20,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
    on_event: EventCallback | None = None,
    on_package: Callable[[PackageDelivery], None] | None = None,
    on_rejection: Callable[[CandidateRejection], None] | None = None,
) -> RecoveryResult:
    """Stream a capture file from disk in ``chunk_size`` batches and recover."""
    rx = _build_receiver(max_package_size, max_decode_bytes,
                         on_event, on_package, on_rejection)
    with open(os.fspath(path), "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            rx.feed(chunk)
    rx.finish()
    return rx.result()


recover_file = recover_capture_file
scan_capture = recover_capture
scan_stream = recover_stream


def extract_packages(
    data: bytes | bytearray | memoryview,
    *,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
) -> list[PackageDelivery]:
    """Return just the delivered :class:`PackageDelivery` records."""
    return recover_capture(
        data,
        max_package_size=max_package_size,
        max_decode_bytes=max_decode_bytes,
    ).packages


def iter_capture_events(
    batches: Iterable[bytes],
    *,
    max_package_size: int | None = None,
    max_decode_bytes: int | None = None,
) -> Iterator[RecoveryEvent]:
    """Yield settled events as batches are fed, then the final flush."""
    rx = _build_receiver(max_package_size, max_decode_bytes, None, None, None)
    for batch in batches:
        yield from rx.feed(batch)
    yield from rx.finish()


# ---------------------------------------------------------------------------
# Alias class names
# ---------------------------------------------------------------------------

StreamReceiver = StreamRecoveryReceiver
StreamRecovery = StreamRecoveryReceiver
CaptureReceiver = StreamRecoveryReceiver
CaptureStreamReceiver = StreamRecoveryReceiver
CaptureRecoveryReceiver = StreamRecoveryReceiver
CaptureRecovery = StreamRecoveryReceiver
SevenZStreamReceiver = StreamRecoveryReceiver
SevenZStreamRecovery = StreamRecoveryReceiver
SevenZipStreamScanner = StreamRecoveryReceiver
SevenZStreamScanner = StreamRecoveryReceiver
StreamScanner = StreamRecoveryReceiver
StreamRecoveryScanner = StreamRecoveryReceiver
RecoveryScanner = StreamRecoveryReceiver
PacketRecoveryReceiver = StreamRecoveryReceiver
PacketStreamReceiver = StreamRecoveryReceiver
PacketScanner = StreamRecoveryReceiver
RecoveryReceiver = StreamRecoveryReceiver
ArchiveStreamReceiver = StreamRecoveryReceiver
ArchiveRecoveryReceiver = StreamRecoveryReceiver
ConcatSevenZReceiver = StreamRecoveryReceiver
Concatenated7zReceiver = StreamRecoveryReceiver
ConcatenatedStreamReceiver = StreamRecoveryReceiver
MultiPackageReceiver = StreamRecoveryReceiver
CaptureScanner = StreamRecoveryReceiver

# Short functional aliases.
recover = recover_capture
recover_7z = recover_capture
recover_sevenz = recover_capture
recover_7z_stream = recover_stream
recover_capture_stream = recover_capture
scan_capture_stream = recover_capture
recover_packets = extract_packages
find_7z_packages = extract_packages
parse_capture = recover_capture
read_recovered_packages = extract_packages


# ---------------------------------------------------------------------------
# Command line helper: python -m py7zr.stream_receiver CAPTURE [options]
# ---------------------------------------------------------------------------


def _main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="py7zr.stream_receiver",
        description="Recover concatenated/noisy 7z packets from a capture byte stream.",
    )
    parser.add_argument("capture", help="capture file path, or '-' to read stdin")
    parser.add_argument("--out", dest="out_dir", default=None,
                        help="directory to write recovered raw .7z packets into")
    parser.add_argument("--report", default=None, help="write JSON report to this path")
    parser.add_argument("--max-package-size", type=int, default=None,
                        help="reject candidates declaring more than this many bytes")
    parser.add_argument("--max-decode-bytes", type=int, default=None,
                        help="reject candidates whose groups decode to more bytes")
    parser.add_argument("--chunk-size", type=int, default=1 << 20)
    args = parser.parse_args(argv)

    if args.out_dir:
        os.makedirs(args.out_dir, exist_ok=True)

    if args.capture == "-":
        rx = StreamRecoveryReceiver(
            max_package_size=args.max_package_size,
            max_decode_bytes=args.max_decode_bytes,
        )
        while True:
            chunk = os.read(0, args.chunk_size)
            if not chunk:
                break
            rx.feed(chunk)
        rx.finish()
        result = rx.result()
    else:
        result = recover_capture_file(
            args.capture,
            chunk_size=args.chunk_size,
            max_package_size=args.max_package_size,
            max_decode_bytes=args.max_decode_bytes,
        )

    if args.out_dir:
        for pkg in result.packages:
            name = f"packet_{pkg.seq:04d}_start_{pkg.start}_end_{pkg.end}.7z"
            with open(os.path.join(args.out_dir, name), "wb") as fh:
                fh.write(pkg.data)

    if args.report:
        result.write_report(args.report)

    print(f"stream_length={result.stream_length}")
    print(f"delivered={len(result.packages)} rejected={len(result.rejections)} "
          f"suppressed={len(result.suppressed)}")
    for pkg in result.packages:
        print(f"  PACKAGE seq={pkg.seq} start={pkg.start} end={pkg.end} "
              f"size={pkg.length} codecs={','.join(pkg.codecs) or '-'}")
    for rej in result.rejections:
        print(f"  REJECT  start={rej.start} end={rej.end} reason={rej.reason} "
              f"message={rej.message}")
    for sup in result.suppressed:
        print(f"  SUPPRESS start={sup['start']} covered_by={sup['covering_start']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
