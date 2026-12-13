from __future__ import annotations

from pathlib import Path

from machinekeyaudit.diff import DiffSummary, diff_findings
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.model import Finding, Snapshot
from machinekeyaudit.snapshot import scan_tree

from .conftest import fake_key, machine_key, reg_export, web_config, write


def protected(cipher: str) -> str:
    return (
        "<configuration><system.web>"
        '<machineKey configProtectionProvider="RsaProtectedConfigurationProvider">'
        f"<EncryptedData><CipherData><CipherValue>{cipher}</CipherValue></CipherData></EncryptedData>"
        "</machineKey></system.web></configuration>"
    )


def run(
    tmp_path: Path, fp: Fingerprinter, pre: dict[str, str | bytes], post: dict[str, str | bytes]
) -> tuple[list[Finding], DiffSummary, Snapshot, Snapshot]:
    for rel, text in pre.items():
        write(tmp_path / "pre", rel, text)
    for rel, text in post.items():
        write(tmp_path / "post", rel, text)
    (tmp_path / "pre").mkdir(exist_ok=True)
    (tmp_path / "post").mkdir(exist_ok=True)
    a, b = scan_tree(tmp_path / "pre", fp), scan_tree(tmp_path / "post", fp)
    found, s = diff_findings(a, b)
    return found, s, a, b


def rules(found: list[Finding]) -> list[str]:
    return [f.rule for f in found]


def explicit(tag: str) -> str:
    return web_config(machine_key(fake_key(tag), fake_key(tag + "-d")))


def test_rotated_in_place(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(tmp_path, fp, {"h/web.config": explicit("old")}, {"h/web.config": explicit("new")})
    assert s.rotated == 2 and s.unchanged == 0 and s.rotation_shown
    assert [r for r in rules(found) if r.startswith("MKA2")] == []


def test_unchanged_key(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(tmp_path, fp, {"h/web.config": explicit("same")}, {"h/web.config": explicit("same")})
    assert rules(found).count("MKA201") == 2 and s.unchanged == 2 and not s.rotation_shown


def test_old_key_moved_to_another_app(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"h/shop/web.config": explicit("shop")},
        {"h/shop/web.config": explicit("shop2"), "h/admin/web.config": explicit("shop")},
    )
    assert rules(found).count("MKA201") == 2 and s.new == 0 and s.rotated == 2
    assert any("pre: h:shop/web.config" in w for f in found for w in f.where)


def test_old_key_from_backup_counts(tmp_path: Path, fp: Fingerprinter) -> None:
    found, _, _, _ = run(
        tmp_path,
        fp,
        {"h/web.config": explicit("new"), "h/web.config.bak": explicit("old")},
        {"h/web.config": explicit("old")},
    )
    assert "MKA201" in rules(found)


def test_new_scope_is_new(tmp_path: Path, fp: Fingerprinter) -> None:
    _, s, _, _ = run(
        tmp_path,
        fp,
        {"h/web.config": explicit("a")},
        {"h/web.config": explicit("b"), "h/x/web.config": explicit("c")},
    )
    assert s.new == 2 and s.rotated == 2


def test_protected_unchanged_and_changed(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"h/a/web.config": protected("QUJD"), "h/b/web.config": protected("REVG")},
        {"h/a/web.config": protected("QUJD"), "h/b/web.config": protected("R0hJ")},
    )
    assert rules(found).count("MKA202") == 1 and s.protected_unchanged == 1 and s.protected_changed == 1


def test_encrypted_after_pre_is_not_provable(tmp_path: Path, fp: Fingerprinter) -> None:
    found, _, _, _ = run(tmp_path, fp, {"h/web.config": explicit("a")}, {"h/web.config": protected("QUJD")})
    assert "MKA206" in rules(found)


def test_removed_element_falls_back_to_auto(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(
        tmp_path, fp, {"h/web.config": explicit("a")}, {"h/web.config": web_config("<compilation />")}
    )
    assert "MKA205" in rules(found) and "MKA204" in rules(found)
    assert s.removed_elements == 1 and s.auto_hosts_no_registry_evidence == ["h"]


def test_auto_host_with_changed_registry(tmp_path: Path, fp: Fingerprinter) -> None:
    cfg = web_config(machine_key())
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"h/web.config": cfg, "h/aspnet.reg": reg_export({"AutoGenKeyV4": b"\x01" * 40})},
        {"h/web.config": cfg, "h/aspnet.reg": reg_export({"AutoGenKeyV4": b"\x02" * 40})},
    )
    assert s.registry_changed == 1 and s.auto_hosts_no_registry_evidence == [] and s.rotation_shown
    assert rules(found) == []


def test_auto_host_with_unchanged_registry(tmp_path: Path, fp: Fingerprinter) -> None:
    reg = reg_export({"AutoGenKeyV4": b"\x01" * 40})
    found, s, _, _ = run(tmp_path, fp, {"h/aspnet.reg": reg}, {"h/aspnet.reg": reg})
    assert rules(found) == ["MKA203"] and s.registry_unchanged == 1 and not s.rotation_shown


def test_auto_host_with_partial_registry_evidence(tmp_path: Path, fp: Fingerprinter) -> None:
    other = r"HKEY_USERS\S-1-5-82-1111\Software\Microsoft\ASP.NET\4.0.30319.0"
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"h/a.reg": reg_export({"AutoGenKeyV4": b"\x01" * 40})},
        {
            "h/a.reg": reg_export({"AutoGenKeyV4": b"\x02" * 40}),
            "h/b.reg": reg_export({"AutoGenKeyV4": b"\x03"}, other),
        },
    )
    assert "MKA204" in rules(found) and s.auto_hosts_no_registry_evidence == ["h"]


def test_auto_host_without_registry(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"h/web.config": web_config(machine_key("AutoGenerate,IsolateApps"))},
        {"h/web.config": web_config(machine_key("AutoGenerate,IsolateApps"))},
    )
    assert rules(found) == ["MKA204"] and not s.rotation_shown


def test_missing_host(tmp_path: Path, fp: Fingerprinter) -> None:
    found, s, _, _ = run(
        tmp_path,
        fp,
        {"a/web.config": explicit("a"), "b/web.config": explicit("b")},
        {"a/web.config": explicit("c")},
    )
    assert "MKA208" in rules(found) and s.hosts_missing == ["b"]
    assert "MKA205" not in rules(found)


def test_post_inventory_findings_included(tmp_path: Path, fp: Fingerprinter) -> None:
    found, _, _, _ = run(
        tmp_path,
        fp,
        {"h/web.config": explicit("a")},
        {"h/web.config": web_config(machine_key(fake_key("n"), fake_key("m"), "MD5"))},
    )
    assert "MKA110" in rules(found) and "MKA105" in rules(found)


def test_summary_json() -> None:
    d = DiffSummary(unchanged=1).as_json()
    assert d["unchanged"] == 1 and d["rotation_shown"] is False
