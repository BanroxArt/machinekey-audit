from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from machinekeyaudit.disclosed import DisclosedKeys
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.githistory import git_command, parse_log, scan_repo

from .conftest import fake_key, machine_key, web_config, write


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "site"
    r.mkdir()
    git(r, "init", "-q")
    write(r, "Web.config", web_config(machine_key(fake_key("committed"), fake_key("committed-d"))))
    write(r, "README.txt", "hello\n")
    git(r, "add", ".")
    git(r, "commit", "-qm", "add site")
    write(r, "Web.config", web_config(machine_key()))
    git(r, "commit", "-qam", "drop keys from config")
    write(r, "notes.txt", "unrelated\n")
    git(r, "add", ".")
    git(r, "commit", "-qm", "notes")
    return r


def test_finds_added_and_removed_values(repo: Path, fp: Fingerprinter) -> None:
    s, problems = scan_repo(repo, fp)
    assert problems == []
    got = sorted((x.attribute, x.added, x.fingerprint) for x in s)
    want = sorted(
        [
            ("validationKey", True, fp.key(fake_key("committed"))),
            ("decryptionKey", True, fp.key(fake_key("committed-d"))),
            ("validationKey", False, fp.key(fake_key("committed"))),
            ("decryptionKey", False, fp.key(fake_key("committed-d"))),
        ]
    )
    assert got == want
    assert {x.path for x in s} == {"Web.config"}
    assert all(len(x.commit) == 12 and x.date for x in s)
    assert all(x.repo == "site" for x in s)


def test_disclosed_in_history(repo: Path, fp: Fingerprinter) -> None:
    lst = DisclosedKeys(frozenset({hashlib.sha256(fake_key("committed").encode()).hexdigest()}), "l")
    s, _ = scan_repo(repo, fp, lst)
    assert {x.disclosed for x in s if x.attribute == "validationKey"} == {True}


def test_not_a_repo(tmp_path: Path, fp: Fingerprinter) -> None:
    s, problems = scan_repo(tmp_path, fp)
    assert s == [] and len(problems) == 1 and "git log failed" in problems[0].message


def test_git_missing(tmp_path: Path, fp: Fingerprinter, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    s, problems = scan_repo(tmp_path, fp)
    assert s == [] and "cannot run git" in problems[0].message


def test_command_is_read_only_and_hardened(tmp_path: Path) -> None:
    cmd = git_command(tmp_path)
    assert cmd[0] == "git" and "log" in cmd
    for flag in ("--no-ext-diff", "--no-textconv", "--all", "-p"):
        assert flag in cmd
    assert f"safe.directory={tmp_path}" in cmd
    assert not {"checkout", "fetch", "pull", "reset", "gc"} & set(cmd)


def test_parse_log_headers_and_dedupe(fp: Fingerprinter) -> None:
    k = fake_key("p")
    lines = [
        "\x00" + "a" * 40 + " 2026-12-01T10:00:00+00:00",
        "diff --git a/old.config b/old.config",
        "deleted file mode 100644",
        "--- a/old.config",
        "+++ /dev/null",
        "@@ -1 +0,0 @@",
        f'-<machineKey validationKey="{k}" validationKey="{k}" />',
        "--- this is a removed content line, not a header",
        "diff --git a/new.config b/new.config",
        "--- /dev/null",
        "+++ b/new.config",
        "@@ -0,0 +1 @@",
        f"+<machineKey decryptionKey='{k[:48]}' validationKey=\"AutoGenerate\" />",
        " context line",
        "",
    ]
    s = parse_log(lines, "r", fp, None)
    assert [(x.path, x.attribute, x.added) for x in s] == [
        ("old.config", "validationKey", False),
        ("new.config", "decryptionKey", True),
    ]
