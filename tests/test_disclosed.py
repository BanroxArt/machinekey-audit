from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from machinekeyaudit.disclosed import DisclosedKeys
from machinekeyaudit.errors import InputError

from .conftest import fake_key


def mstic_digest(value: str) -> str:
    # What MachineKeyScan.ps1 computes: SHA256(UTF8($key.ToUpper())), hex, compared case-insensitively.
    return hashlib.sha256(value.upper().encode("utf-8")).hexdigest()


def test_load_csv_in_mstic_layout(tmp_path: Path) -> None:
    v, d = fake_key("v"), fake_key("d")
    p = tmp_path / "MachineKeys.csv"
    p.write_text(f"validationKey, decryptionKey\n{mstic_digest(v)}, {mstic_digest(d).upper()}\n")
    keys = DisclosedKeys.load(p)
    assert len(keys) == 2 and keys.source == "MachineKeys.csv"
    assert keys.contains(v.lower()) and keys.contains(d)
    assert keys.contains(f" {v[:20]} {v[20:]}")
    assert not keys.contains(fake_key("other"))


def test_empty_or_missing(tmp_path: Path) -> None:
    p = tmp_path / "x.csv"
    p.write_text("validationKey, decryptionKey\n")
    with pytest.raises(InputError, match="no SHA-256"):
        DisclosedKeys.load(p)
    with pytest.raises(InputError, match="cannot read"):
        DisclosedKeys.load(tmp_path / "missing.csv")


def test_too_large(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "x.csv"
    p.write_text("a" * 64)
    monkeypatch.setattr("machinekeyaudit.disclosed.MAX_BYTES", 10)
    with pytest.raises(InputError, match="larger"):
        DisclosedKeys.load(p)
