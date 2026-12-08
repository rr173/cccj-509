#!/usr/bin/env python
#
#    Pure python p7zr implementation
#    Copyright (C) 2019-2021 Hiroshi Miura
#
#    This library is free software; you can redistribute it and/or
#    modify it under the terms of the GNU Lesser General Public
#    License as published by the Free Software Foundation; either
#    version 2.1 of the License, or (at your option) any later version.
#
#    This library is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
#    Lesser General Public License for more details.
#
#    You should have received a copy of the GNU Lesser General Public
#    License along with this library; if not, write to the Free Software
#    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA

from py7zr.exceptions import Bad7zFile, DecompressionError, PasswordRequired, UnsupportedCompressionMethodError
from py7zr.io import Py7zIO, WriterFactory
from py7zr.properties import (
    CHECK_CRC32,
    CHECK_CRC64,
    CHECK_NONE,
    CHECK_SHA256,
    FILTER_ARM,
    FILTER_ARMTHUMB,
    FILTER_BROTLI,
    FILTER_BZIP2,
    FILTER_COPY,
    FILTER_CRYPTO_AES256_SHA256,
    FILTER_DEFLATE,
    FILTER_DELTA,
    FILTER_IA64,
    FILTER_LZMA,
    FILTER_LZMA2,
    FILTER_POWERPC,
    FILTER_PPMD,
    FILTER_SPARC,
    FILTER_X86,
    FILTER_ZSTD,
    PRESET_DEFAULT,
    PRESET_EXTREME,
)
try:  # the full py7zr engine needs third-party codec/volume deps; the
    # stdlib-only receiver modules below must remain importable in a minimal
    # environment (e.g. acceptance harnesses that only exercise recovery).
    from py7zr.py7zr import ArchiveInfo, FileInfo, SevenZipFile, is_7zfile, pack_7zarchive, unpack_7zarchive
except ImportError:  # pragma: no cover - minimal environment without optional deps
    ArchiveInfo = FileInfo = SevenZipFile = None  # type: ignore[assignment]

    def is_7zfile(*_args, **_kwargs):  # type: ignore[misc]
        raise ImportError("py7zr engine dependencies are not installed")

    def pack_7zarchive(*_args, **_kwargs):  # type: ignore[misc]
        raise ImportError("py7zr engine dependencies are not installed")

    def unpack_7zarchive(*_args, **_kwargs):  # type: ignore[misc]
        raise ImportError("py7zr engine dependencies are not installed")


from py7zr.version import __version__
from py7zr.volume_receiver import (
    MemberInfo,
    MemberNotFoundError,
    Partial7zReceiver,
    RequestResult,
    RequestStatus,
    Receiver,
    SplitVolumeReceiver,
    Status,
    VolumeInfo,
    VolumeLengthMismatchError,
    VolumeReceiver,
    VolumeReceiverError,
    VolumeReception,
    WaitingForVolumes,
    ArchiveCorruptError,
    BadMagicError,
    HeaderCorruptError,
    GroupCorruptError,
    UnsupportedMemberError,
    ManifestError,
    VerifiedStream,
    open_receiver,
)
from py7zr.stream_receiver import (
    StreamRecoveryReceiver,
    StreamReceiver,
    CaptureReceiver,
    CaptureStreamReceiver,
    CaptureRecoveryReceiver,
    SevenZStreamReceiver,
    SevenZipStreamScanner,
    SevenZStreamScanner,
    StreamScanner,
    PacketRecoveryReceiver,
    PacketStreamReceiver,
    RecoveryReceiver,
    ArchiveStreamReceiver,
    ConcatSevenZReceiver,
    CaptureScanner,
    RecoveryResult,
    PackageDelivery,
    CandidateRejection,
    StreamRecoveryError,
    ReceiverClosedError,
    RejectReason,
    recover_capture,
    recover_batches,
    recover_stream,
    recover_capture_file,
    recover_file,
    scan_capture,
    scan_stream,
    extract_packages,
    iter_capture_events,
    MAGIC_7Z as STREAM_MAGIC_7Z,
)

__copyright__ = "Copyright (C) 2019-2021 Hiroshi Miura"


__all__ = [
    "__version__",
    "ArchiveInfo",
    "FileInfo",
    "SevenZipFile",
    "is_7zfile",
    "pack_7zarchive",
    "unpack_7zarchive",
    "PasswordRequired",
    "UnsupportedCompressionMethodError",
    "Bad7zFile",
    "DecompressionError",
    "Py7zIO",
    "WriterFactory",
    "FILTER_LZMA",
    "FILTER_LZMA2",
    "FILTER_DELTA",
    "FILTER_COPY",
    "FILTER_CRYPTO_AES256_SHA256",
    "FILTER_X86",
    "FILTER_ARM",
    "FILTER_SPARC",
    "FILTER_POWERPC",
    "FILTER_IA64",
    "FILTER_ARMTHUMB",
    "FILTER_BZIP2",
    "FILTER_DEFLATE",
    "FILTER_ZSTD",
    "FILTER_PPMD",
    "FILTER_BROTLI",
    "CHECK_SHA256",
    "CHECK_CRC64",
    "CHECK_CRC32",
    "CHECK_NONE",
    "PRESET_DEFAULT",
    "PRESET_EXTREME",
    # Split-volume reception / partial archive download entry point
    "VolumeReceiver",
    "SplitVolumeReceiver",
    "VolumeReception",
    "Partial7zReceiver",
    "Receiver",
    "open_receiver",
    "Status",
    "RequestStatus",
    "VolumeInfo",
    "MemberInfo",
    "RequestResult",
    "VerifiedStream",
    "VolumeReceiverError",
    "ManifestError",
    "VolumeLengthMismatchError",
    "WaitingForVolumes",
    "ArchiveCorruptError",
    "BadMagicError",
    "HeaderCorruptError",
    "GroupCorruptError",
    "UnsupportedMemberError",
    "MemberNotFoundError",
    # Streaming concatenated-capture recovery entry point
    "StreamRecoveryReceiver",
    "StreamReceiver",
    "CaptureReceiver",
    "CaptureStreamReceiver",
    "CaptureRecoveryReceiver",
    "SevenZStreamReceiver",
    "SevenZipStreamScanner",
    "SevenZStreamScanner",
    "StreamScanner",
    "PacketRecoveryReceiver",
    "PacketStreamReceiver",
    "RecoveryReceiver",
    "ArchiveStreamReceiver",
    "ConcatSevenZReceiver",
    "CaptureScanner",
    "RecoveryResult",
    "PackageDelivery",
    "CandidateRejection",
    "StreamRecoveryError",
    "ReceiverClosedError",
    "RejectReason",
    "recover_capture",
    "recover_batches",
    "recover_stream",
    "recover_capture_file",
    "recover_file",
    "scan_capture",
    "scan_stream",
    "extract_packages",
    "iter_capture_events",
    "STREAM_MAGIC_7Z",
]
