from __future__ import annotations

import datetime as dt
import hashlib
import os
from pathlib import Path

import pytest

from machinekeyaudit.errors import InputError
from machinekeyaudit.triage import DEFAULT_SINCE, load_iocs, parse_since, triage

from .conftest import write

OLD = dt.datetime(2026, 11, 1, tzinfo=dt.UTC).timestamp()
NEW = dt.datetime(2026, 12, 9, 15, tzinfo=dt.UTC).timestamp()


def touch(root: Path, rel: str, when: float, body: str = "x") -> Path:
    p = write(root, rel, body)
    os.utime(p, (when, when))
    return p


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "web01"
    touch(root, "wwwroot/default.aspx", OLD)
    touch(root, "wwwroot/upload.ashx", NEW, "<%@ WebHandler %>")
    touch(root, "wwwroot/aspnet_client/_vti_a1b2c3.aspx", OLD, "shell")
    touch(root, "wwwroot/bin/App.dll", OLD)
    touch(root, "wwwroot/notes.txt", NEW)
    touch(root, "Temporary ASP.NET Files/root/1/2/App_Web_abcd.dll", NEW)
    touch(root, "Temporary ASP.NET Files/root/1/2/page.aspx.cdcab7d2.compiled", NEW)
    touch(root, "Temporary ASP.NET Files/root/1/2/Svc.ASMX", NEW)
    return root


def test_lists_recent_and_named(tree: Path) -> None:
    res = triage([tree])
    paths = [h.path for h in res.hits]
    assert paths == [
        "Temporary ASP.NET Files/root/1/2/App_Web_abcd.dll",
        "Temporary ASP.NET Files/root/1/2/Svc.ASMX",
        "Temporary ASP.NET Files/root/1/2/page.aspx.cdcab7d2.compiled",
        "wwwroot/aspnet_client/_vti_a1b2c3.aspx",
        "wwwroot/upload.ashx",
    ]
    assert res.files_seen == 7
    app_web = res.hits[0]
    assert any("ordinary dynamic compilation" in r for r in app_web.reasons)
    vti = res.hits[3]
    assert vti.reasons == ("name matches _vti_<6hex>.aspx (Huntress)",)
    assert all(h.sha256 is None for h in res.hits)
    assert res.hits[4].mtime == "2026-12-09T15:00:00+00:00"
    assert res.as_json()["label"].startswith("triage only")


def test_since_and_iocs(tree: Path, tmp_path: Path) -> None:
    ioc = tmp_path / "iocs.txt"
    ioc.write_text(hashlib.sha256(b"shell").hexdigest() + "\n" + hashlib.sha256(b"x").hexdigest().upper())
    res = triage([tree], parse_since("2026-12-10"), load_iocs(ioc))
    assert [h.path for h in res.hits] == ["wwwroot/aspnet_client/_vti_a1b2c3.aspx"]
    assert res.hits[0].ioc_match and res.ioc_matches == 1


def test_hash_all_finds_old_ioc(tree: Path, tmp_path: Path) -> None:
    ioc = tmp_path / "iocs.txt"
    ioc.write_text(hashlib.sha256(b"x").hexdigest())
    res = triage([tree], parse_since("2026-12-31"), load_iocs(ioc), hash_all=True)
    assert {h.path for h in res.hits} >= {"wwwroot/default.aspx", "wwwroot/bin/App.dll"}
    assert all(h.ioc_match for h in res.hits if h.path != "wwwroot/aspnet_client/_vti_a1b2c3.aspx")


def test_hash_all_without_iocs_hashes_listed_files(tree: Path) -> None:
    res = triage([tree], hash_all=True)
    assert all(h.sha256 for h in res.hits)


def test_hash_size_limit(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("machinekeyaudit.triage.MAX_HASH_BYTES", 0)
    res = triage([tree], hash_all=True)
    assert all(h.sha256 is None for h in res.hits)


def test_symlinks_skipped(tmp_path: Path) -> None:
    root = tmp_path / "r"
    touch(root, "a/x.aspx", NEW)
    os.symlink(root / "a", root / "linkdir")
    os.symlink(root / "a" / "x.aspx", root / "link.aspx")
    res = triage([root])
    assert [h.path for h in res.hits] == ["a/x.aspx"] and res.skipped_links == 2


def test_parse_since() -> None:
    assert dt.datetime(2026, 12, 8, tzinfo=dt.UTC) == DEFAULT_SINCE
    assert parse_since("2026-12-08") == DEFAULT_SINCE
    assert parse_since("2026-12-09T08:00:00-08:00").utcoffset() == dt.timedelta(hours=-8)
    assert parse_since("2026-12-09T16:00:00").tzinfo == dt.UTC
    with pytest.raises(InputError):
        parse_since("yesterday")


def test_bad_inputs(tmp_path: Path) -> None:
    with pytest.raises(InputError):
        triage([tmp_path / "missing"])
    empty = tmp_path / "empty.txt"
    empty.write_text("nothing")
    with pytest.raises(InputError, match="no SHA-256"):
        load_iocs(empty)
    with pytest.raises(InputError, match="cannot read"):
        load_iocs(tmp_path / "missing.txt")


def test_stat_and_read_errors(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_stat = Path.stat

    def flaky(self: Path, *a: object, **kw: object) -> os.stat_result:
        if self.name == "upload.ashx" and kw.get("follow_symlinks", True):
            raise PermissionError(13, "Permission denied")
        return real_stat(self, *a, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "stat", flaky)
    res = triage([tree])
    assert any("upload.ashx" in e for e in res.errors)


def test_hash_read_error(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_p: Path) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("machinekeyaudit.triage._sha256", boom)
    res = triage([tree], hash_all=True)
    assert res.errors and all(h.sha256 is None for h in res.hits)


DEC8 = dt.datetime(2026, 12, 8, 3, tzinfo=dt.UTC).timestamp()


def test_config_files_modified_after_cutoff_are_listed(tmp_path: Path) -> None:
    root = tmp_path / "inetpub"
    touch(root, "wwwroot/web.config", NEW, "<configuration />")
    touch(root, "wwwroot/web.config.bak", DEC8, "<configuration />")
    touch(root, "wwwroot/old/web.config", OLD, "<configuration />")
    touch(root, "wwwroot/notes.txt", NEW)
    res = triage([root])
    assert [h.path for h in res.hits] == ["wwwroot/web.config", "wwwroot/web.config.bak"]
    assert res.files_seen == 3
    for h in res.hits:
        assert h.reasons[0] == "modified on or after cutoff"
        assert any(r.startswith("config file or backup copy") for r in h.reasons)
    # An explicit later cutoff still applies to config files.
    assert [h.path for h in triage([root], parse_since("2026-12-09")).hits] == ["wwwroot/web.config"]


def test_dec8_file_listed_by_default_cutoff(tmp_path: Path) -> None:
    root = tmp_path / "r"
    touch(root, "a/upload.ashx", DEC8)
    touch(root, "a/before.ashx", dt.datetime(2026, 12, 7, 23, tzinfo=dt.UTC).timestamp())
    assert [h.path for h in triage([root]).hits] == ["a/upload.ashx"]


def test_cli_help_shows_default_since(capsys: pytest.CaptureFixture[str]) -> None:
    from machinekeyaudit.cli import main

    for argv in (["-h"], ["triage", "--help"]):
        with pytest.raises(SystemExit) as e:
            main(argv)
        assert e.value.code == 0
    top, sub = (" ".join(s.split()) for s in capsys.readouterr().out.split("usage: machinekey-audit triage"))
    assert ".config" in top
    assert "default: 2026-12-08" in sub
