"""Synthetic config trees. Every key here is generated at test time from a label.

``fake_key("app1")`` is the SHA-512 of a fixed prefix and the label, cut to the
requested length. No key value is written into the repository, and none of
these values has ever been used anywhere.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from machinekeyaudit.fingerprint import Fingerprinter


def fake_key(label: str, hex_len: int = 64) -> str:
    out = ""
    n = 0
    while len(out) < hex_len:
        out += hashlib.sha512(f"machinekey-audit synthetic test key {label} {n}".encode()).hexdigest()
        n += 1
    return out[:hex_len].upper()


def machine_key(
    vkey: str | None = None,
    dkey: str | None = None,
    validation: str | None = "HMACSHA256",
    decryption: str | None = "AES",
    extra: str = "",
) -> str:
    attrs = []
    if vkey is not None:
        attrs.append(f'validationKey="{vkey}"')
    if dkey is not None:
        attrs.append(f'decryptionKey="{dkey}"')
    if validation is not None:
        attrs.append(f'validation="{validation}"')
    if decryption is not None:
        attrs.append(f'decryption="{decryption}"')
    if extra:
        attrs.append(extra)
    return f"<machineKey {' '.join(attrs)} />"


def web_config(*system_web: str, location: str | None = None, head: str = "") -> str:
    inner = "\n    ".join(system_web)
    body = f"  <system.web>\n    {inner}\n  </system.web>"
    if location is not None:
        body = f'  <location path="{location}">\n{body}\n  </location>'
    return f'<?xml version="1.0" encoding="utf-8"?>\n{head}<configuration>\n{body}\n</configuration>\n'


def write(root: Path, rel: str, text: str | bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8")
    return p


def reg_export(values: dict[str, bytes], key: str | None = None) -> bytes:
    key = key or r"HKEY_USERS\S-1-5-82-0000\Software\Microsoft\ASP.NET\4.0.30319.0"
    lines = ["Windows Registry Editor Version 5.00", "", f"[{key}]"]
    for name, blob in values.items():
        hexes = ",".join(f"{b:02x}" for b in blob)
        # regedit wraps long hex data with a trailing backslash; do the same.
        chunks = [hexes[i : i + 75] for i in range(0, len(hexes), 75)]
        lines.append(f'"{name}"=hex:' + "\\\n  ".join(chunks))
    lines.append('"Unrelated"=dword:00000001')
    return ("\ufeff" + "\r\n".join(lines) + "\r\n").encode("utf-16-le")


@pytest.fixture
def fp() -> Fingerprinter:
    return Fingerprinter(b"\x01" * 32, "test")
