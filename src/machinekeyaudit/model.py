"""Records the scanners produce. None of them can hold key material."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.upper()]
        except KeyError:
            raise ValueError(f"unknown severity {text!r}") from None


class KeyMode(enum.Enum):
    DEFAULT = "default"  # attribute absent: the schema default AutoGenerate,IsolateApps applies
    AUTO = "auto"  # AutoGenerate with or without modifiers
    EXPLICIT = "explicit"  # a hex string in the file
    MALFORMED = "malformed"  # neither AutoGenerate nor hex
    PROTECTED = "protected"  # the section is encrypted; the value is not visible in the file


@dataclass(frozen=True)
class KeyField:
    mode: KeyMode
    modifiers: tuple[str, ...] = ()
    fingerprint: str | None = None
    hex_len: int | None = None
    disclosed: bool = False

    @property
    def isolated(self) -> bool:
        if self.mode in (KeyMode.DEFAULT, KeyMode.PROTECTED):
            return True
        return any(m.lower() in ("isolateapps", "isolatebyappid") for m in self.modifiers)

    def as_json(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "modifiers": list(self.modifiers),
            "fingerprint": self.fingerprint,
            "hex_length": self.hex_len,
            "publicly_disclosed": self.disclosed,
        }


@dataclass(frozen=True)
class MachineKeyRecord:
    """One <machineKey> element, or one key-bearing <machineKey> tag inside an XML comment."""

    host: str
    file: str  # path inside the host directory, forward slashes
    line: int
    ordinal: int  # n-th machineKey in this file, from 0, counting comments separately
    location: str | None  # path attribute of the enclosing <location>, if any
    element_path: str  # e.g. configuration/system.web/machineKey
    validation: str
    validation_explicit: bool
    decryption: str
    decryption_explicit: bool
    compatibility_mode: str | None
    validation_key: KeyField
    decryption_key: KeyField
    protection_provider: str | None = None
    cipher_fingerprint: str | None = None
    config_source: str | None = None
    in_comment: bool = False
    backup_file: bool = False

    @property
    def protected(self) -> bool:
        return self.protection_provider is not None

    @property
    def app(self) -> tuple[str, str]:
        """Which application this element configures, independent of the host."""
        return (self.file.lower(), (self.location or "").lower())

    @property
    def scope(self) -> tuple[str, str, str, int, bool]:
        """Stable identity across snapshots: host, file, location, ordinal, comment or not."""
        return (self.host, self.file.lower(), (self.location or "").lower(), self.ordinal, self.in_comment)

    @property
    def where(self) -> str:
        loc = f' location="{self.location}"' if self.location is not None else ""
        tag = " (in a comment)" if self.in_comment else ""
        return f"{self.host}:{self.file}:{self.line}{loc}{tag}"

    def explicit_fingerprints(self) -> list[str]:
        return [k.fingerprint for k in (self.validation_key, self.decryption_key) if k.fingerprint]

    def uses_auto(self) -> bool:
        if self.protected or self.in_comment:
            return False
        keys = (self.validation_key, self.decryption_key)
        return any(k.mode in (KeyMode.AUTO, KeyMode.DEFAULT) for k in keys)

    def as_json(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "file": self.file,
            "line": self.line,
            "ordinal": self.ordinal,
            "location": self.location,
            "element_path": self.element_path,
            "validation": self.validation,
            "validation_explicit": self.validation_explicit,
            "decryption": self.decryption,
            "decryption_explicit": self.decryption_explicit,
            "compatibility_mode": self.compatibility_mode,
            "validation_key": self.validation_key.as_json(),
            "decryption_key": self.decryption_key.as_json(),
            "protected": self.protected,
            "protection_provider": self.protection_provider,
            "ciphertext_fingerprint": self.cipher_fingerprint,
            "config_source": self.config_source,
            "in_comment": self.in_comment,
            "backup_file": self.backup_file,
        }


@dataclass(frozen=True)
class RegistryValue:
    """An ASP.NET AutoGenKey value from a .reg export, as a fingerprint of its bytes."""

    host: str
    file: str
    line: int
    key_path: str
    name: str
    fingerprint: str
    length: int

    @property
    def scope(self) -> tuple[str, str, str]:
        return (self.host, self.key_path.lower(), self.name.lower())

    def as_json(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "file": self.file,
            "line": self.line,
            "key_path": self.key_path,
            "name": self.name,
            "fingerprint": self.fingerprint,
            "length": self.length,
        }


@dataclass(frozen=True)
class GitSighting:
    """A validationKey or decryptionKey value seen in a diff line of a git repository."""

    repo: str
    commit: str
    date: str
    path: str
    attribute: str
    fingerprint: str
    added: bool
    disclosed: bool

    def as_json(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "commit": self.commit,
            "date": self.date,
            "path": self.path,
            "attribute": self.attribute,
            "fingerprint": self.fingerprint,
            "added": self.added,
            "publicly_disclosed": self.disclosed,
        }


@dataclass(frozen=True)
class ScanProblem:
    host: str
    file: str
    message: str

    def as_json(self) -> dict[str, str]:
        return {"host": self.host, "file": self.file, "message": self.message}


@dataclass
class Snapshot:
    """Everything read from one tree."""

    root: str
    records: list[MachineKeyRecord] = field(default_factory=list)
    registry: list[RegistryValue] = field(default_factory=list)
    problems: list[ScanProblem] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    config_files: int = 0
    reg_files: int = 0
    skipped_links: int = 0

    def hosts_with_registry(self) -> set[str]:
        return {v.host for v in self.registry}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    detail: str
    where: tuple[str, ...] = ()
    source: str | None = None  # key into sources.SOURCES

    def as_json(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "title": self.title,
            "detail": self.detail,
            "where": list(self.where),
            "source": self.source,
        }
