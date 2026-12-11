from __future__ import annotations

import stat
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from machinekeyaudit.errors import InputError
from machinekeyaudit.fingerprint import Fingerprinter, is_hex, normalise_key, write_salt_file

from .conftest import fake_key


def test_case_and_whitespace_do_not_change_the_fingerprint(fp: Fingerprinter) -> None:
    k = fake_key("a")
    assert fp.key(k) == fp.key(k.lower()) == fp.key(f"  {k[:10]}\n{k[10:]} ")


def test_different_keys_and_salts_differ(fp: Fingerprinter) -> None:
    other = Fingerprinter(b"\x02" * 32, "other")
    assert fp.key(fake_key("a")) != fp.key(fake_key("b"))
    assert fp.key(fake_key("a")) != other.key(fake_key("a"))
    assert fp.salt_id != other.salt_id


def test_key_and_blob_domains_are_separate(fp: Fingerprinter) -> None:
    k = fake_key("a")
    assert fp.key(k)[2:] != fp.blob(k.encode())[2:]
    assert fp.key(k).startswith("k:") and fp.blob(b"x").startswith("b:")


def test_random_salt_differs_per_run() -> None:
    a, b = Fingerprinter.random(), Fingerprinter.random()
    assert a.key(fake_key("a")) != b.key(fake_key("a"))
    assert "random" in a.source


def test_short_salt_rejected() -> None:
    with pytest.raises(InputError):
        Fingerprinter(b"short", "x")


@given(st.text(alphabet="0123456789abcdefABCDEF", min_size=16, max_size=256))
def test_fingerprint_never_contains_the_key(value: str) -> None:
    f = Fingerprinter(b"\x07" * 32, "prop").key(value)
    assert len(f) == 18
    assert normalise_key(value) not in f.upper()


def test_salt_file_roundtrip(tmp_path: Path) -> None:
    p = tmp_path / "salt"
    write_salt_file(p)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    a = Fingerprinter.from_file(p)
    b = Fingerprinter.from_file(p)
    assert a.key(fake_key("x")) == b.key(fake_key("x"))
    assert a.salt_id == b.salt_id
    assert p.read_text().strip() not in a.salt_id
    with pytest.raises(InputError, match="not overwriting"):
        write_salt_file(p)


@pytest.mark.parametrize("content", ["", "xyz", "abc", "00" * 8])
def test_bad_salt_files(tmp_path: Path, content: str) -> None:
    p = tmp_path / "salt"
    p.write_text(content)
    with pytest.raises(InputError):
        Fingerprinter.from_file(p)


def test_missing_salt_file(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read"):
        Fingerprinter.from_file(tmp_path / "nope")


def test_unwritable_salt_path(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot write"):
        write_salt_file(tmp_path / "missing-dir" / "salt")


def test_is_hex() -> None:
    assert is_hex("ab CD\n01")
    assert not is_hex("AutoGenerate")
    assert not is_hex("")
