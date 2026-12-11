"""Keyed fingerprints for key material.

Nothing in this package keeps a key value longer than it takes to compute its
fingerprint. A fingerprint is HMAC-SHA256 over a domain-separated encoding of the
normalised value, keyed with a salt, truncated to 64 bits. With a random per-run
salt, two fingerprints are only comparable inside one report. With a salt file,
reports made with the same file can be compared, which is what a pre-patch and a
post-rotation snapshot taken on different days need.

An unsalted hash would be worse than useless here: anyone holding a candidate
key (for example one from a public list) could confirm it against the report.
With a secret salt they cannot, and 64 bits is enough to make an accidental
collision between two different keys in one estate negligible.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

from .errors import InputError

SALT_BYTES = 32
MIN_SALT_BYTES = 16
FINGERPRINT_HEX = 16
_DOMAIN = b"machinekey-audit/v1\x00"
_HEX = re.compile(r"[0-9A-Fa-f]+")
_SPACE = re.compile(r"\s+")


def normalise_key(value: str) -> str:
    """Whitespace removed, upper case. ``A1b2`` and ``A1B2`` are the same hex key."""
    return _SPACE.sub("", value).upper()


def is_hex(value: str) -> bool:
    return bool(_HEX.fullmatch(_SPACE.sub("", value)))


class Fingerprinter:
    def __init__(self, salt: bytes, source: str) -> None:
        if len(salt) < MIN_SALT_BYTES:
            raise InputError(f"salt must be at least {MIN_SALT_BYTES} bytes, got {len(salt)}")
        self._salt = salt
        self.source = source
        # Identifies which salt made a report without revealing it.
        self.salt_id = hashlib.sha256(_DOMAIN + b"salt-id\x00" + salt).hexdigest()[:12]

    @classmethod
    def random(cls) -> Fingerprinter:
        return cls(secrets.token_bytes(SALT_BYTES), "random, this run only")

    @classmethod
    def from_file(cls, path: Path) -> Fingerprinter:
        try:
            text = path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise InputError(f"cannot read salt file {path}: {exc}") from exc
        if not _HEX.fullmatch(text) or len(text) % 2:
            raise InputError(f"salt file {path} must hold one even-length hex string")
        return cls(bytes.fromhex(text), f"file {path.name}")

    def _mac(self, kind: bytes, data: bytes) -> str:
        mac = hmac.new(self._salt, _DOMAIN + kind + b"\x00" + data, hashlib.sha256)
        return mac.hexdigest()[:FINGERPRINT_HEX]

    def key(self, value: str) -> str:
        """Fingerprint of a validationKey or decryptionKey value as written in config."""
        return "k:" + self._mac(b"key", normalise_key(value).encode("utf-8"))

    def blob(self, data: bytes) -> str:
        """Fingerprint of opaque bytes: protected-section ciphertext or a registry value."""
        return "b:" + self._mac(b"blob", data)


def new_salt_hex() -> str:
    return secrets.token_hex(SALT_BYTES)


def write_salt_file(path: Path) -> None:
    """Create a salt file readable only by its owner. Refuses to overwrite."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(new_salt_hex() + "\n")
    except FileExistsError as exc:
        raise InputError(f"{path} exists; not overwriting a salt file") from exc
    except OSError as exc:
        raise InputError(f"cannot write salt file {path}: {exc}") from exc
