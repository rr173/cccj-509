#!/usr/bin/env python3
"""Standalone import alias for :mod:`py7zr.stream_receiver`.

The implementation lives in ``py7zr/stream_receiver.py`` and uses only the
Python standard library.  This loader lets test harnesses that run with
``/workspace`` on ``sys.path`` do ``import stream_receiver`` even when the
``py7zr`` package's third-party dependencies are not installed.
"""
import importlib.util as _importlib_util
import os as _os
import sys as _sys

_HERE = _os.path.dirname(_os.path.abspath(__file__))
_TARGET = _os.path.join(_HERE, "py7zr", "stream_receiver.py")
_IMPL_NAME = "stream_receiver_impl"

_spec = _importlib_util.spec_from_file_location(_IMPL_NAME, _TARGET)
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError(f"cannot load stream_receiver implementation from {_TARGET}")
_impl = _importlib_util.module_from_spec(_spec)
_sys.modules.setdefault(_IMPL_NAME, _impl)
_spec.loader.exec_module(_impl)

# Mirror every public name so the shim is a drop-in for the package submodule.
for _name, _value in vars(_impl).items():
    if not _name.startswith("_"):
        globals()[_name] = _value

__all__ = list(getattr(_impl, "__all__", [n for n in vars(_impl) if not n.startswith("_")]))
