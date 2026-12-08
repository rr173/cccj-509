#!/usr/bin/env python3
"""Standalone alias loader for :mod:`py7zr.volume_receiver`."""
import importlib.util as _ilu
import os as _os

_TARGET = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "py7zr", "volume_receiver.py")
_spec = _ilu.spec_from_file_location("partial_volume_impl", _TARGET)
_impl = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_impl)
for _name, _value in vars(_impl).items():
    if not _name.startswith("_"):
        globals()[_name] = _value
__all__ = list(getattr(_impl, "__all__", [n for n in vars(_impl) if not n.startswith("_")]))
