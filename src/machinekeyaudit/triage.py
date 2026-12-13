"""Webshell triage over copied web roots and Temporary ASP.NET Files. Triage only, not proof.

Lists files with the extensions an IIS/ASP.NET implant usually has (.aspx, .ashx,
.asmx, .dll, .compiled), and .config files and their backup copies, whose
modification time is on or after a cutoff, plus any file whose name matches the
keyed webshell pattern Huntress reported, whatever its mtime. Neither is evidence of compromise on its own:

- ASP.NET compiles pages on first request, so new App_Web_*.dll and .compiled
  files appear in Temporary ASP.NET Files on any busy server (Huntress says the
  same of App_Web_*.dll writes);
- a deployment after the cutoff makes every page "new";
- mtime is set by whoever writes the file, and Huntress saw a webshell whose
  modified date made it look 18 years old. An empty list does not clear a host.

The copy has to keep modification times, or every file looks new.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import InputError
from .snapshot import is_config_name

EXTENSIONS = (".aspx", ".ashx", ".asmx", ".dll", ".compiled")
DEFAULT_SINCE = dt.datetime(2026, 12, 8, tzinfo=dt.UTC)
VTI_NAME = re.compile(r"^_vti_[0-9a-f]{6}\.aspx$", re.I)
APP_WEB = re.compile(r"^App_Web_.*\.dll$", re.I)
MAX_HASH_BYTES = 512 * 1024 * 1024
_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def parse_since(text: str) -> dt.datetime:
    """A date (midnight UTC) or an ISO 8601 timestamp; a timestamp without an offset is UTC."""
    try:
        if len(text) == 10:
            d = dt.date.fromisoformat(text)
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.UTC)
        t = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise InputError(f"bad --since {text!r}: {exc}") from exc
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def load_iocs(path: Path) -> frozenset[str]:
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read IOC file {path}: {exc}") from exc
    hashes = frozenset(m.group(0).lower() for m in _SHA256.finditer(text))
    if not hashes:
        raise InputError(f"{path} has no SHA-256 hex digests")
    return hashes


@dataclass(frozen=True)
class TriageHit:
    root: str
    path: str
    size: int
    mtime: str
    reasons: tuple[str, ...]
    sha256: str | None
    ioc_match: bool

    def as_json(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "path": self.path,
            "size": self.size,
            "mtime_utc": self.mtime,
            "reasons": list(self.reasons),
            "sha256": self.sha256,
            "ioc_match": self.ioc_match,
        }


@dataclass
class TriageResult:
    since: dt.datetime
    hits: list[TriageHit] = field(default_factory=list)
    files_seen: int = 0
    skipped_links: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ioc_matches(self) -> int:
        return sum(h.ioc_match for h in self.hits)

    def as_json(self) -> dict[str, Any]:
        return {
            "label": "triage only, not proof of compromise",
            "since_utc": self.since.isoformat(),
            "files_seen": self.files_seen,
            "skipped_links": self.skipped_links,
            "hits": [h.as_json() for h in self.hits],
            "ioc_matches": self.ioc_matches,
            "errors": list(self.errors),
        }


def _sha256(path: Path) -> str | None:
    h = hashlib.sha256()
    read = 0
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            read += len(chunk)
            if read > MAX_HASH_BYTES:
                return None
            h.update(chunk)
    return h.hexdigest()


def triage(
    roots: list[Path],
    since: dt.datetime = DEFAULT_SINCE,
    iocs: frozenset[str] = frozenset(),
    hash_all: bool = False,
) -> TriageResult:
    res = TriageResult(since=since)
    cutoff = since.timestamp()
    for root in roots:
        if not root.is_dir():
            raise InputError(f"{root} is not a directory")
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            here = Path(dirpath)
            kept = []
            for d in sorted(dirnames):
                if (here / d).is_symlink():
                    res.skipped_links += 1
                else:
                    kept.append(d)
            dirnames[:] = kept
            for name in sorted(filenames):
                config = is_config_name(name)
                if not (config or name.lower().endswith(EXTENSIONS)):
                    continue
                path = here / name
                if path.is_symlink():
                    res.skipped_links += 1
                    continue
                res.files_seen += 1
                try:
                    st = path.stat()
                except OSError as exc:
                    res.errors.append(f"{path.relative_to(root).as_posix()}: {exc.strerror or exc}")
                    continue
                reasons = []
                if st.st_mtime >= cutoff:
                    reasons.append("modified on or after cutoff")
                    if config:
                        reasons.append(
                            "config file or backup copy; check what changed, compare with the snapshot diff"
                        )
                    if APP_WEB.match(name):
                        reasons.append("App_Web_*.dll: ordinary dynamic compilation output too")
                if VTI_NAME.match(name):
                    reasons.append("name matches _vti_<6hex>.aspx (Huntress)")
                if not reasons and not (hash_all and iocs):
                    continue
                digest = None
                if iocs or hash_all:
                    try:
                        digest = _sha256(path)
                    except OSError as exc:
                        res.errors.append(f"{path.relative_to(root).as_posix()}: {exc.strerror or exc}")
                match = digest is not None and digest in iocs
                if match:
                    reasons.append("SHA-256 in IOC list")
                if not reasons:
                    continue
                res.hits.append(
                    TriageHit(
                        root=root.name,
                        path=path.relative_to(root).as_posix(),
                        size=st.st_size,
                        mtime=dt.datetime.fromtimestamp(st.st_mtime, dt.UTC).isoformat(timespec="seconds"),
                        reasons=tuple(reasons),
                        sha256=digest,
                        ioc_match=match,
                    )
                )
    res.hits.sort(key=lambda h: (h.root, h.path))
    return res
