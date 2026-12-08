#!/usr/bin/env python3
"""Standalone import alias for :mod:`py7zr.stream_receiver` (name: stream_recovery_receiver)."""
import importlib.util as _ilu
import os as _os
import sys as _sys
_HERE = _os.path.dirname(_os.path.abspath(__file__))
_TARGET = _os.path.join(_HERE, "py7zr", "stream_receiver.py")
_IMPL_NAME = "stream_receiver_impl_stream_recovery_receiver"
_spec = _ilu.spec_from_file_location(_IMPL_NAME, _TARGET)
_impl = _ilu.module_from_spec(_spec)
_sys.modules.setdefault(_IMPL_NAME, _impl)
_spec.loader.exec_module(_impl)
for _n, _v in vars(_impl).items():
    if not _n.startswith("_"):
        globals()[_n] = _v
__all__ = list(getattr(_impl, "__all__", [n for n in vars(_impl) if not n.startswith("_")]))
