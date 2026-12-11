from __future__ import annotations

import os
from pathlib import Path

import pytest

from machinekeyaudit.errors import InputError
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.snapshot import is_config_name, scan_tree

from .conftest import fake_key, machine_key, reg_export, web_config, write


@pytest.mark.parametrize(
    ("name", "ok"),
    [
        ("web.config", True),
        ("Web.Config", True),
        ("machine.config", True),
        ("applicationHost.config", True),
        ("app.exe.config", True),
        ("web.config.bak", True),
        ("web.config~", True),
        ("web.config_old", True),
        ("web.config-2026-12-01", True),
        ("site.configuration", False),
        ("config", False),
        ("web.xml", False),
    ],
)
def test_config_names(name: str, ok: bool) -> None:
    assert is_config_name(name) is ok


def test_hosts_from_top_level_dirs(tmp_path: Path, fp: Fingerprinter) -> None:
    write(tmp_path, "web01/inetpub/wwwroot/web.config", web_config(machine_key(fake_key("a"))))
    write(tmp_path, "web01/inetpub/wwwroot/web.config.bak", web_config(machine_key(fake_key("a"))))
    write(tmp_path, "web02/Config/machine.config", web_config(machine_key()))
    write(tmp_path, "web02/reg/asp.reg", reg_export({"AutoGenKeyV4": b"\x01\x02"}))
    write(tmp_path, "web02/.git/x.config", web_config(machine_key(fake_key("git"))))
    write(tmp_path, "web02/page.aspx", "<%@ Page %>")
    write(tmp_path, "loose.config", web_config(machine_key(fake_key("loose"))))
    snap = scan_tree(tmp_path, fp)
    assert snap.hosts == [".", "web01", "web02"]
    assert snap.config_files == 4 and snap.reg_files == 1
    assert [(r.host, r.file, r.backup_file) for r in snap.records] == [
        (".", "loose.config", False),
        ("web01", "inetpub/wwwroot/web.config", False),
        ("web01", "inetpub/wwwroot/web.config.bak", True),
        ("web02", "Config/machine.config", False),
    ]
    assert len(snap.registry) == 1 and snap.hosts_with_registry() == {"web02"}


def test_single_host(tmp_path: Path, fp: Fingerprinter) -> None:
    write(tmp_path, "a/web.config", web_config(machine_key()))
    write(tmp_path, "b/web.config", web_config(machine_key()))
    snap = scan_tree(tmp_path, fp, host="iis01")
    assert snap.hosts == ["iis01"] and {r.file for r in snap.records} == {"a/web.config", "b/web.config"}


def test_symlinks_not_followed(tmp_path: Path, fp: Fingerprinter) -> None:
    outside = tmp_path / "outside"
    write(outside, "web.config", web_config(machine_key(fake_key("outside"))))
    root = tmp_path / "root"
    write(root, "h/real/web.config", web_config(machine_key()))
    os.symlink(outside, root / "h" / "linkdir")
    os.symlink(outside / "web.config", root / "h" / "link.config")
    os.symlink(outside, root / "linkhost")
    snap = scan_tree(root, fp)
    assert snap.hosts == ["h"]
    assert [r.file for r in snap.records] == ["real/web.config"]
    assert snap.skipped_links == 2


def test_problems_recorded(tmp_path: Path, fp: Fingerprinter, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "h/bad.config", "<configuration>")
    write(tmp_path, "h/bad.reg", "nope")
    big = write(tmp_path, "h/big.config", "x")
    monkeypatch.setattr("machinekeyaudit.snapshot.MAX_CONFIG_BYTES", 0)
    snap = scan_tree(tmp_path, fp)
    msgs = {p.file: p.message for p in snap.problems}
    assert "larger than" in msgs["big.config"] and "larger than" in msgs["bad.config"]
    assert "header" in msgs["bad.reg"]
    assert big.exists()


def test_unreadable_file(tmp_path: Path, fp: Fingerprinter) -> None:
    p = write(tmp_path, "h/web.config", web_config(machine_key()))
    p.chmod(0)
    try:
        if os.access(p, os.R_OK):
            pytest.skip("running as a user that ignores file modes")
        snap = scan_tree(tmp_path, fp)
        assert snap.problems and "cannot read" in snap.problems[0].message
    finally:
        p.chmod(0o644)


def test_not_a_directory(tmp_path: Path, fp: Fingerprinter) -> None:
    with pytest.raises(InputError):
        scan_tree(tmp_path / "nope", fp)


def test_inputs_untouched(tmp_path: Path, fp: Fingerprinter) -> None:
    p = write(tmp_path, "h/web.config", web_config(machine_key(fake_key("a"))))
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    scan_tree(tmp_path, fp)
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before
    assert sorted(x.name for x in tmp_path.rglob("*")) == ["h", "web.config"]
