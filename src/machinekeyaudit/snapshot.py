"""Walk a copied config tree and read every config file and .reg export in it.

Layout: by default each top-level directory under the root is one host, so a
tree made by copying ``C:\\inetpub``, ``C:\\Windows\\Microsoft.NET\\Framework64\\
v4.0.30319\\Config`` and a few .reg exports from each server into
``<root>/<hostname>/`` reads as one host per directory. Files directly under the
root belong to host ``.``. With ``host=NAME`` the whole tree is one host.

Read-only: files are opened for reading only, symbolic links are not followed
(they are counted and skipped), and ``.git`` directories are skipped (use
``--git`` for history).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .configscan import MAX_CONFIG_BYTES, scan_config
from .disclosed import DisclosedKeys
from .errors import InputError
from .fingerprint import Fingerprinter
from .model import ScanProblem, Snapshot
from .regscan import MAX_REG_BYTES, scan_reg

# web.config, machine.config, applicationHost.config, app.exe.config, and the
# copies people leave next to them: web.config.bak, web.config~, web.config_old.
CONFIG_NAME = re.compile(r"\.config(?:$|[.~_-])", re.I)
LIVE_CONFIG = re.compile(r"\.config$", re.I)


def is_config_name(name: str) -> bool:
    return bool(CONFIG_NAME.search(name))


def _read(path: Path, limit: int) -> bytes | str:
    try:
        size = path.stat(follow_symlinks=False).st_size
        if size > limit:
            return f"larger than {limit} bytes; not read"
        with path.open("rb") as fh:
            return fh.read(limit + 1)
    except OSError as exc:
        return f"cannot read: {exc.strerror or exc}"


def _host_dirs(root: Path, host: str | None) -> list[tuple[str, Path, bool]]:
    """(host label, directory, recurse) triples."""
    if host is not None:
        return [(host, root, True)]
    out: list[tuple[str, Path, bool]] = []
    loose = False
    for entry in sorted(os.scandir(root), key=lambda e: e.name):
        if entry.is_symlink():
            continue
        if entry.is_dir() and entry.name != ".git":
            out.append((entry.name, Path(entry.path), True))
        elif entry.is_file():
            loose = True
    if loose:
        out.insert(0, (".", root, False))
    return out


def scan_tree(
    root: Path,
    fp: Fingerprinter,
    disclosed: DisclosedKeys | None = None,
    host: str | None = None,
) -> Snapshot:
    if not root.is_dir():
        raise InputError(f"{root} is not a directory")
    snap = Snapshot(root=str(root))
    for label, base, recurse in _host_dirs(root, host):
        snap.hosts.append(label)
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            here = Path(dirpath)
            kept = []
            for d in sorted(dirnames):
                if (here / d).is_symlink():
                    snap.skipped_links += 1
                elif d != ".git":
                    kept.append(d)
            dirnames[:] = kept if recurse else []
            for name in sorted(filenames):
                path = here / name
                lower = name.lower()
                is_cfg = is_config_name(name)
                is_reg = lower.endswith(".reg")
                if not (is_cfg or is_reg):
                    continue
                if path.is_symlink():
                    snap.skipped_links += 1
                    continue
                rel = path.relative_to(base).as_posix()
                data = _read(path, MAX_CONFIG_BYTES if is_cfg else MAX_REG_BYTES)
                if isinstance(data, str):
                    snap.problems.append(ScanProblem(label, rel, data))
                    continue
                if is_cfg:
                    snap.config_files += 1
                    backup = not LIVE_CONFIG.search(name)
                    records, err = scan_config(data, label, rel, fp, disclosed, backup)
                    snap.records.extend(records)
                else:
                    snap.reg_files += 1
                    values, err = scan_reg(data, label, rel, fp)
                    snap.registry.extend(values)
                if err:
                    snap.problems.append(ScanProblem(label, rel, err))
            if not recurse:
                break
    return snap
