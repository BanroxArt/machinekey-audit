"""Microsoft's list of publicly disclosed machine keys, used offline.

Microsoft Threat Intelligence publishes ``RapidReleaseTI/MachineKeys.csv`` in
github.com/microsoft/mstic: two columns, ``validationKey`` and ``decryptionKey``,
each a lower-case hex SHA-256. Microsoft's own checker, ``MachineKeyScan.ps1`` in
the same folder, hashes ``$key.ToUpper()`` encoded as UTF-8 and looks for the
digest anywhere in the file. We do the same, except that we test set membership
rather than a substring match, and we also try the value with whitespace removed.

The file is not bundled. Download it yourself and pass its path; this module
never touches the network.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .errors import InputError
from .fingerprint import normalise_key

_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
MAX_BYTES = 64 * 1024 * 1024


class DisclosedKeys:
    def __init__(self, digests: frozenset[str], source: str) -> None:
        self.digests = digests
        self.source = source

    def __len__(self) -> int:
        return len(self.digests)

    @classmethod
    def load(cls, path: Path) -> DisclosedKeys:
        try:
            if path.stat().st_size > MAX_BYTES:
                raise InputError(f"{path} is larger than {MAX_BYTES} bytes")
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            raise InputError(f"cannot read disclosed-key list {path}: {exc}") from exc
        digests = frozenset(m.group(0).lower() for m in _SHA256.finditer(text))
        if not digests:
            raise InputError(f"{path} has no SHA-256 hex digests; is it MachineKeys.csv?")
        return cls(digests, path.name)

    def contains(self, value: str) -> bool:
        candidates = {value.upper(), normalise_key(value)}
        return any(hashlib.sha256(c.encode("utf-8")).hexdigest() in self.digests for c in candidates)
