"""validationKey and decryptionKey values that were ever committed to a git repository.

A key that reached a commit is exposed for as long as the history exists, even if
a later commit removed it. This module runs ``git log --all -p`` restricted with
``-G`` to diffs that touch those attribute names, and fingerprints each hex value
on an added or removed line. It reads only; it never checks out, fetches or
writes. Unreachable objects (for example from a rewritten branch that was never
garbage-collected) are not covered.

The repository may have come off a compromised host, so git is run with external
diff drivers and textconv off, the system and global config ignored, and
``safe.directory`` set for this one path only.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

from .disclosed import DisclosedKeys
from .fingerprint import Fingerprinter, is_hex
from .model import GitSighting, ScanProblem

_ATTR = re.compile(r"""\b(validationKey|decryptionKey)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def git_command(repo: Path) -> list[str]:
    return [
        "git",
        "-c",
        f"safe.directory={repo}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotePath=false",
        "-C",
        str(repo),
        "log",
        "--all",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "-E",
        "-G",
        "validationKey|decryptionKey",
        "--format=%x00%H %cI",
    ]


def parse_log(
    lines: Iterable[str],
    label: str,
    fp: Fingerprinter,
    disclosed: DisclosedKeys | None,
) -> list[GitSighting]:
    out: list[GitSighting] = []
    commit = date = path = ""
    in_header = False
    seen: set[tuple[str, str, str, str, bool]] = set()
    for raw in lines:
        line = raw.rstrip("\n")
        if line.startswith("\x00"):
            commit, _, date = line[1:].partition(" ")
            continue
        if line.startswith("diff --git "):
            in_header = True
            path = ""
            continue
        if in_header:
            if line.startswith("+++ "):
                target = line[4:]
                if target != "/dev/null":
                    path = target[2:] if target.startswith("b/") else target
            elif line.startswith("--- ") and not path:
                source = line[4:]
                if source != "/dev/null":
                    path = source[2:] if source.startswith("a/") else source
            elif line.startswith("@@"):
                in_header = False
            continue
        if not line or line[0] not in "+-":
            continue
        added = line[0] == "+"
        for m in _ATTR.finditer(line):
            value = m.group(2) if m.group(2) is not None else m.group(3)
            if not value.strip() or not is_hex(value):
                continue
            k = fp.key(value)
            ident = (commit, path, m.group(1), k, added)
            if ident in seen:
                continue
            seen.add(ident)
            out.append(
                GitSighting(
                    repo=label,
                    commit=commit[:12],
                    date=date,
                    path=path,
                    attribute=m.group(1),
                    fingerprint=k,
                    added=added,
                    disclosed=disclosed.contains(value) if disclosed else False,
                )
            )
    return out


def scan_repo(
    repo: Path, fp: Fingerprinter, disclosed: DisclosedKeys | None = None
) -> tuple[list[GitSighting], list[ScanProblem]]:
    repo = repo.resolve()
    label = repo.name
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    # stderr goes to a file so a chatty git cannot block on a full pipe while we read stdout.
    with tempfile.TemporaryFile() as errfile:
        try:
            proc = subprocess.Popen(
                git_command(repo),
                stdout=subprocess.PIPE,
                stderr=errfile,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
        except OSError as exc:
            return [], [ScanProblem("(git)", label, f"cannot run git: {exc}")]
        assert proc.stdout is not None
        with proc.stdout:
            sightings = parse_log(proc.stdout, label, fp, disclosed)
        status = proc.wait()
        errfile.seek(0)
        err = errfile.read().decode("utf-8", errors="replace")
    if status != 0:
        first = err.strip().splitlines()[0] if err.strip() else f"exit status {proc.returncode}"
        return sightings, [ScanProblem("(git)", label, f"git log failed: {first}")]
    return sightings, []
