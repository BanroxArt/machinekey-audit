from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from machinekeyaudit.cli import EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE, main

from .conftest import fake_key, machine_key, reg_export, web_config, write

KEYS = [fake_key(t, n) for t, n in (("v1", 64), ("d1", 64), ("v2", 128), ("d2", 48), ("c", 64), ("g", 64))]


def build(root: Path, rotated: bool) -> None:
    v1, d1, v2, d2, c, _ = KEYS
    if rotated:
        v1, d1 = fake_key("v1-new"), fake_key("d1-new")
    shop = web_config(machine_key(v1, d1))
    write(root, "web01/inetpub/wwwroot/shop/web.config", shop)
    write(root, "web02/inetpub/wwwroot/shop/web.config", shop)
    write(
        root, "web01/inetpub/wwwroot/admin/web.config", web_config(machine_key(v2, d2, "HMACSHA512", "AES"))
    )
    write(root, "web02/Config/web.config", web_config("<!-- " + machine_key(c) + " -->", machine_key()))
    write(root, "web02/reg/aspnet.reg", reg_export({"AutoGenKeyV4": b"\x05" * 40}))


def assert_no_key_material(text: str) -> None:
    low = text.lower()
    for k in [*KEYS, fake_key("v1-new"), fake_key("d1-new")]:
        for i in range(0, len(k) - 16, 8):
            assert k[i : i + 16].lower() not in low


@pytest.fixture
def trees(tmp_path: Path) -> tuple[Path, Path]:
    pre, post = tmp_path / "pre", tmp_path / "post"
    build(pre, rotated=False)
    build(post, rotated=True)
    return pre, post


def test_inventory_writes_both_reports(trees: tuple[Path, Path], tmp_path: Path) -> None:
    pre, _ = trees
    j, m = tmp_path / "r.json", tmp_path / "r.md"
    code = main(["inventory", str(pre), "--json", str(j), "--md", str(m), "--fail-on", "critical"])
    assert code == EXIT_OK
    doc = json.loads(j.read_text())
    assert doc["mode"] == "inventory" and doc["summary"]["incomplete"] is False
    assert doc["fingerprints"]["salt_source"].startswith("random")
    assert {f["rule"] for f in doc["findings"]} >= {"MKA104", "MKA105", "MKA107"}
    keys = doc["snapshots"]["tree"]["machine_keys"]
    assert len(keys) == 5 and all("validation_key" in k for k in keys)
    md = m.read_text()
    assert "# machinekey-audit inventory report" in md and "Engineering checklist, not legal advice." in md
    assert_no_key_material(j.read_text() + md)


def test_inventory_default_fail_on_high(trees: tuple[Path, Path], tmp_path: Path) -> None:
    pre, _ = trees
    write(pre, "web01/inetpub/wwwroot/blog/web.config", web_config(machine_key(KEYS[0], fake_key("x"))))
    assert main(["inventory", str(pre), "--json", str(tmp_path / "r.json")]) == EXIT_FINDINGS


def test_diff_with_salt_file_and_stdout(
    trees: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pre, post = trees
    salt = tmp_path / "salt"
    assert main(["salt", str(salt)]) == EXIT_OK
    capsys.readouterr()
    code = main(["diff", str(pre), str(post), "--salt-file", str(salt)])
    out = capsys.readouterr().out
    assert code == EXIT_FINDINGS  # admin keys unchanged, registry unchanged
    assert (
        "## Key changes: some keys unchanged or not comparable" in out and "MKA201" in out and "MKA203" in out
    )
    assert "file salt" in out
    assert_no_key_material(out)
    assert salt.read_text().strip()[:16] not in out


def test_diff_fully_rotated(tmp_path: Path) -> None:
    pre, post = tmp_path / "pre", tmp_path / "post"
    write(pre, "h/web.config", web_config(machine_key(fake_key("a"), fake_key("b"))))
    write(post, "h/web.config", web_config(machine_key(fake_key("c"), fake_key("d"))))
    j = tmp_path / "d.json"
    assert main(["diff", str(pre), str(post), "--json", str(j)]) == EXIT_OK
    doc = json.loads(j.read_text())
    assert doc["summary"]["diff"]["rotation_shown"] is True and doc["summary"]["diff"]["rotated"] == 2


def test_disclosed_and_git(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    write(root, "h/web.config", web_config(machine_key(fake_key("pub"), fake_key("d"))))
    csv = tmp_path / "MachineKeys.csv"
    csv.write_text(
        "validationKey, decryptionKey\n" + hashlib.sha256(fake_key("pub").encode()).hexdigest() + ", x\n"
    )
    repo = tmp_path / "repo"
    write(repo, "Web.config", web_config(machine_key(fake_key("d"))))
    env = ["-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), *env, "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), *env, "commit", "-qm", "x"], check=True)
    j, m = tmp_path / "r.json", tmp_path / "r.md"
    code = main(
        [
            "inventory",
            str(root),
            "--disclosed",
            str(csv),
            "--git",
            str(repo),
            "--json",
            str(j),
            "--md",
            str(m),
        ]
    )
    assert code == EXIT_FINDINGS
    doc = json.loads(j.read_text())
    rules = [f["rule"] for f in doc["findings"]]
    assert rules[0] == "MKA101" and "MKA102" in rules
    assert doc["disclosed_key_list"] == "MachineKeys.csv"
    assert len(doc["git_sightings"]) == 1
    md = m.read_text()
    assert "## Keys seen in git history" in md and "DISCLOSED" in md
    # diff mode carries the git cross-reference too
    code = main(["diff", str(root), str(root), "--git", str(repo), "--json", str(j)])
    assert "MKA102" in [f["rule"] for f in json.loads(j.read_text())["findings"]]


def test_git_problem_is_reported(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    write(root, "h/web.config", web_config(machine_key()))
    notrepo = tmp_path / "notrepo"
    notrepo.mkdir()
    j = tmp_path / "r.json"
    assert main(["inventory", str(root), "--git", str(notrepo), "--json", str(j)]) == EXIT_INCOMPLETE
    assert main(["diff", str(root), str(root), "--git", str(notrepo), "--json", str(j)]) == EXIT_INCOMPLETE


def test_incomplete_exit(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    write(root, "h/web.config", "<configuration>")
    assert main(["inventory", str(root), "--md", str(tmp_path / "r.md")]) == EXIT_INCOMPLETE
    assert "**Incomplete:**" in (tmp_path / "r.md").read_text()


def test_refuses_output_inside_input(trees: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    pre, post = trees
    assert main(["inventory", str(pre), "--json", str(pre / "out.json")]) == EXIT_USAGE
    assert main(["diff", str(pre), str(post), "--md", str(post / "web01" / "x.md")]) == EXIT_USAGE
    assert main(["triage", str(pre), "--md", str(pre)]) == EXIT_USAGE
    assert "read-only" in capsys.readouterr().err
    assert not (pre / "out.json").exists()


def test_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["inventory", str(tmp_path / "missing")]) == EXIT_USAGE
    assert main(["inventory", str(tmp_path), "--git", str(tmp_path / "nope")]) == EXIT_USAGE
    bad = tmp_path / "salt"
    bad.write_text("zz")
    assert main(["inventory", str(tmp_path), "--salt-file", str(bad)]) == EXIT_USAGE
    with pytest.raises(SystemExit) as e:
        main(["inventory", str(tmp_path), "--fail-on", "severe"])
    assert e.value.code == 2
    out_dir = tmp_path / "nodir" / "r.json"
    (tmp_path / "t").mkdir()
    assert main(["inventory", str(tmp_path / "t"), "--json", str(out_dir)]) == EXIT_USAGE
    capsys.readouterr()


def test_triage_command(tmp_path: Path) -> None:
    root = tmp_path / "web01"
    p = write(root, "wwwroot/x.aspx", "shell")
    os.utime(p, (1_765_400_000, 1_765_400_000))  # 2025-12-10, before the default cutoff
    w = write(root, "wwwroot/_vti_00ff00.aspx", "y")
    os.utime(w, (1_765_400_000, 1_765_400_000))
    md, j = tmp_path / "t.md", tmp_path / "t.json"
    assert main(["triage", str(root), "--md", str(md), "--json", str(j)]) == EXIT_OK
    text = md.read_text()
    assert "## Webshell triage (triage only, not proof)" in text and "_vti_00ff00.aspx" in text
    assert "x.aspx |" not in text
    assert main(["triage", str(root), "--strict", "--json", str(j)]) == EXIT_FINDINGS
    ioc = tmp_path / "ioc.txt"
    ioc.write_text(hashlib.sha256(b"shell").hexdigest())
    assert (
        main(["triage", str(root), "--ioc-sha256", str(ioc), "--hash-all", "--json", str(j)]) == EXIT_FINDINGS
    )
    assert json.loads(j.read_text())["triage"]["ioc_matches"] == 1


def test_triage_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "r"
    write(root, "a.aspx", "x")

    def boom(_p: Path) -> str:
        raise PermissionError(13, "denied")

    monkeypatch.setattr("machinekeyaudit.triage._sha256", boom)
    assert main(["triage", str(root), "--hash-all", "--md", str(tmp_path / "t.md")]) == EXIT_INCOMPLETE
    assert "Not read:" in (tmp_path / "t.md").read_text()


def test_salt_refuses_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "salt"
    assert main(["salt", str(p)]) == EXIT_OK
    assert main(["salt", str(p)]) == EXIT_USAGE
    capsys.readouterr()


def test_module_entry_point(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
    out = subprocess.run(
        [sys.executable, "-m", "machinekeyaudit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert out.stdout.strip() == "machinekey-audit 0.1.0"
