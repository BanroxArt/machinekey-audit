"""ASP.NET auto-generated key values from regedit exports (.reg files).

When validationKey or decryptionKey is AutoGenerate, the key is not in any config
file; ASP.NET keeps it in the registry, under ``...\\Microsoft\\ASP.NET\\...`` in
values whose names start with ``AutoGenKey`` (Huntress lists ``AutoGenKeyV4`` and
the ``AutoGenKeys`` subkey among the locations attackers queried in December
2026). Config alone therefore cannot show that an auto-generated key was
rotated. A .reg export taken before and after can, at least in one direction:
identical bytes mean the stored value did not change. Changed bytes are only
consistent with a rotation; this module does not decode the value.

Only values named AutoGenKey or AutoGenKeyV<n> under a key path containing
``\\Microsoft\\ASP.NET`` are read. Everything else in the export is skipped
without being kept.
"""

from __future__ import annotations

import re

from .fingerprint import Fingerprinter
from .model import RegistryValue

MAX_REG_BYTES = 64 * 1024 * 1024
_HEADERS = ("windows registry editor version 5.00", "regedit4")
_KEY = re.compile(r"^\[(-?)(.+)\]\s*$")
_VALUE = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*=\s*(.*)$')
_HEX_DATA = re.compile(r"^hex(?:\(([0-9a-fA-F]+)\))?:(.*)$", re.S)
_NAME = re.compile(r"^AutoGenKey(?:V\d+)?$", re.I)


def decode_reg(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations; keep the starting line number."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip() if buf else raw.rstrip()
        if not buf:
            start = n
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        out.append((start, "".join(buf)))
        buf = []
    if buf:
        out.append((start, "".join(buf)))
    return out


def scan_reg(data: bytes, host: str, rel: str, fp: Fingerprinter) -> tuple[list[RegistryValue], str | None]:
    try:
        text = decode_reg(data)
    except UnicodeDecodeError as exc:
        return [], f"cannot decode .reg file: {exc}"
    lines = _logical_lines(text)
    first = next((ln for _, ln in lines if ln.strip()), "")
    if first.strip().lstrip("\ufeff").lower() not in _HEADERS:
        return [], "not a regedit export (missing 'Windows Registry Editor Version 5.00' header)"
    out: list[RegistryValue] = []
    key: str | None = None
    for n, line in lines:
        m = _KEY.match(line)
        if m:
            key = None if m.group(1) else m.group(2)
            continue
        if key is None or "\\microsoft\\asp.net" not in key.lower():
            continue
        v = _VALUE.match(line)
        if not v or not _NAME.match(v.group(1)):
            continue
        h = _HEX_DATA.match(v.group(2).strip())
        if not h:
            continue
        digits = re.sub(r"[\s,]", "", h.group(2))
        try:
            blob = bytes.fromhex(digits)
        except ValueError:
            return out, f"line {n}: bad hex data for {v.group(1)}"
        out.append(RegistryValue(host, rel, n, key, v.group(1), fp.blob(blob), len(blob)))
    return out, None
