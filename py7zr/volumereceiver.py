"""Alias module for :mod:`py7zr.volume_receiver`."""
from py7zr.volume_receiver import *  # noqa: F401,F403
from py7zr.volume_receiver import (  # noqa: F401
    VolumeReceiver,
    SplitVolumeReceiver,
    VolumeReception,
    Partial7zReceiver,
    Receiver,
    RequestResult,
    Status,
    RequestStatus,
    VolumeInfo,
    MemberInfo,
    VerifiedStream,
    VolumeReceiverError,
    VolumeLengthMismatchError,
    WaitingForVolumes,
    ArchiveCorruptError,
    BadMagicError,
    HeaderCorruptError,
    GroupCorruptError,
    UnsupportedMemberError,
    MemberNotFoundError,
    ManifestError,
    open_receiver,
    parse_volume_number,
)

__all__ = [n for n in dir() if not n.startswith("_")]
