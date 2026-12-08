"""Alias module for :mod:`py7zr.volume_receiver` (partial split-volume reception)."""
from py7zr.volume_receiver import *  # noqa: F401,F403
from py7zr.volume_receiver import (  # noqa: F401
    VolumeReceiver,
    SplitVolumeReceiver,
    VolumeReception,
    Partial7zReceiver,
    ArchiveReceiver,
    MultiVolumeReceiver,
    Receiver,
    RequestResult,
    Status,
    WaitingForVolumes,
    ArchiveCorruptError,
    GroupCorruptError,
    VolumeLengthMismatchError,
    UnsupportedMemberError,
    MemberNotFoundError,
    open_receiver,
    open_volume_directory,
    parse_volume_number,
)
