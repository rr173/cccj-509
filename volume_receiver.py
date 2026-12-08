#!/usr/bin/env python3
"""Standalone import alias for :mod:`py7zr.volume_receiver`.

The implementation lives in ``py7zr/volume_receiver.py`` and uses only the
Python standard library.  This loader lets test harnesses that run with
``/workspace`` on ``sys.path`` do ``import volume_receiver`` even when the
``py7zr`` package's third-party dependencies are not installed.
"""
import importlib.util as _importlib_util
import os as _os

_HERE = _os.path.dirname(_os.path.abspath(__file__))
_TARGET = _os.path.join(_HERE, "py7zr", "volume_receiver.py")

_spec = _importlib_util.spec_from_file_location("volume_receiver_impl", _TARGET)
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError(f"cannot load volume_receiver implementation from {_TARGET}")
_impl = _importlib_util.module_from_spec(_spec)
_spec.loader.exec_module(_impl)

# Mirror every public name so the shim is a drop-in for the package submodule.
for _name, _value in vars(_impl).items():
    if not _name.startswith("_"):
        globals()[_name] = _value

__all__ = list(getattr(_impl, "__all__", [n for n in vars(_impl) if not n.startswith("_")]))
