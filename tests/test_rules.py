from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from machinekeyaudit.disclosed import DisclosedKeys
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.model import Finding, GitSighting, Severity
from machinekeyaudit.rules import inventory_findings
from machinekeyaudit.snapshot import scan_tree

from .conftest import fake_key, machine_key, web_config, write


def rules_for(tmp_path: Path, fp: Fingerprinter, files: dict[str, str], **kw: object) -> list[Finding]:
    for rel, text in files.items():
        write(tmp_path, rel, text)
    disclosed = kw.pop("disclosed", None)
    snap = scan_tree(tmp_path, fp, disclosed)  # type: ignore[arg-type]
    return inventory_findings(snap, kw.get("git"))  # type: ignore[arg-type]


def ids(found: list[Finding]) -> list[str]:
    return [f.rule for f in found]


def test_clean_tree_has_no_findings(tmp_path: Path, fp: Fingerprinter) -> None:
    found = rules_for(tmp_path, fp, {"h/web.config": web_config(machine_key())})
    assert found == []


def test_shared_across_apps_is_high(tmp_path: Path, fp: Fingerprinter) -> None:
    k = fake_key("shared")
    found = rules_for(
        tmp_path,
        fp,
        {
            "h/shop/web.config": web_config(machine_key(k, fake_key("d1"))),
            "h/admin/web.config": web_config(machine_key(k, fake_key("d2"))),
        },
    )
    shared = [f for f in found if f.rule == "MKA103"]
    assert len(shared) == 1 and shared[0].severity is Severity.HIGH
    assert len(shared[0].where) == 2 and fp.key(k) in shared[0].detail


def test_shared_across_locations_in_one_file(tmp_path: Path, fp: Fingerprinter) -> None:
    k = fake_key("shared")
    text = (
        "<configuration>"
        f'<location path="Site/a"><system.web>{machine_key(k, fake_key("x"))}</system.web></location>'
        f'<location path="Site/b"><system.web>{machine_key(k, fake_key("y"))}</system.web></location>'
        "</configuration>"
    )
    assert "MKA103" in ids(rules_for(tmp_path, fp, {"h/applicationHost.config": text}))


def test_farm_shaped_is_medium(tmp_path: Path, fp: Fingerprinter) -> None:
    cfg = web_config(machine_key(fake_key("farm"), fake_key("farm-d")))
    found = rules_for(tmp_path, fp, {"web01/site/web.config": cfg, "web02/site/web.config": cfg})
    farm = [f for f in found if f.rule == "MKA104"]
    assert len(farm) == 2 and all(f.severity is Severity.MEDIUM for f in farm)
    assert "web01, web02" in farm[0].detail
    assert "MKA103" not in ids(found)


def test_backup_and_comment_copies_are_not_shared_findings(tmp_path: Path, fp: Fingerprinter) -> None:
    cfg = web_config(machine_key(fake_key("a"), fake_key("b")))
    found = rules_for(
        tmp_path,
        fp,
        {
            "h/web.config": cfg,
            "h/web.config.bak": cfg,
            "h/other/web.config": web_config("<!-- " + machine_key(fake_key("a")) + " -->", machine_key()),
        },
    )
    assert "MKA103" not in ids(found)
    assert ids(found).count("MKA108") == 1 and ids(found).count("MKA107") == 1
    assert ids(found).count("MKA105") == 1


def test_plaintext_explicit_and_malformed(tmp_path: Path, fp: Fingerprinter) -> None:
    found = rules_for(
        tmp_path,
        fp,
        {"h/web.config": web_config(machine_key("AutoGenerate,IsolateApps", "not hex at all!"))},
    )
    assert "MKA105" in ids(found) and "MKA114" in ids(found)
    assert "decryptionKey" in next(f for f in found if f.rule == "MKA105").detail


@pytest.mark.parametrize(
    ("validation", "decryption", "expected"),
    [
        ("MD5", "AES", {"MKA110"}),
        ("3DES", "AES", {"MKA110"}),
        ("SHA1", "AES", {"MKA111"}),
        ("AES", "AES", {"MKA111"}),
        ("hmacsha256", "DES", {"MKA112"}),
        ("HMACSHA256", "3DES", {"MKA112"}),
        ("alg:MyHash", "alg:MyCipher", {"MKA113"}),
        ("HMACSHA512", "Auto", set()),
    ],
)
def test_algorithms(
    tmp_path: Path, fp: Fingerprinter, validation: str, decryption: str, expected: set[str]
) -> None:
    found = rules_for(
        tmp_path, fp, {"h/web.config": web_config(machine_key(validation=validation, decryption=decryption))}
    )
    assert {f.rule for f in found} == expected


def test_protected_sections_skip_algorithm_checks(tmp_path: Path, fp: Fingerprinter) -> None:
    text = (
        "<configuration><system.web>"
        '<machineKey configProtectionProvider="DataProtectionConfigurationProvider" validation="MD5">'
        "<EncryptedData><CipherData><CipherValue>QUJD</CipherValue></CipherData></EncryptedData>"
        "</machineKey></system.web></configuration>"
    )
    assert rules_for(tmp_path, fp, {"h/web.config": text}) == []


@pytest.mark.parametrize(
    ("validation", "vlen", "decryption", "dlen", "expected"),
    [
        ("HMACSHA256", 64, "AES", 64, set()),
        ("HMACSHA256", 40, "AES", 64, {"MKA115"}),
        ("HMACSHA512", 64, "AES", 64, {"MKA115"}),
        ("HMACSHA512", 128, "Auto", 48, set()),
        ("HMACSHA256", 64, "AES", 40, {"MKA116"}),
        ("HMACSHA256", 64, "DES", 16, {"MKA112"}),
        ("HMACSHA256", 64, "3DES", 32, {"MKA112", "MKA116"}),
        ("SHA1", 40, "AES", 32, {"MKA111"}),
        ("alg:X", 8, "alg:Y", 8, {"MKA113"}),
    ],
)
def test_key_lengths(
    tmp_path: Path,
    fp: Fingerprinter,
    validation: str,
    vlen: int,
    decryption: str,
    dlen: int,
    expected: set[str],
) -> None:
    cfg = web_config(machine_key(fake_key("v", vlen), fake_key("d", dlen), validation, decryption))
    found = {f.rule for f in rules_for(tmp_path, fp, {"h/web.config": cfg})} - {"MKA105"}
    assert found == expected


def test_isolation(tmp_path: Path, fp: Fingerprinter) -> None:
    found = rules_for(
        tmp_path,
        fp,
        {
            "h/a/web.config": web_config(machine_key("AutoGenerate", "AutoGenerate")),
            "h/b/web.config": web_config(
                machine_key("AutoGenerate,IsolateByAppId", "AutoGenerate,IsolateApps")
            ),
            "h/c/web.config": web_config(machine_key("AutoGenerate", "AutoGenerate,IsolateApps")),
        },
    )
    iso = [f for f in found if f.rule == "MKA117"]
    assert [f.where[0].split(":")[1] for f in iso] == ["a/web.config", "c/web.config"]
    assert "validationKey and decryptionKey use" in iso[0].detail
    assert "validationKey uses" in iso[1].detail


def test_disclosed_key_is_critical(tmp_path: Path, fp: Fingerprinter) -> None:
    v = fake_key("pub")
    lst = DisclosedKeys(frozenset({hashlib.sha256(v.encode()).hexdigest()}), "MachineKeys.csv")
    found = rules_for(
        tmp_path, fp, {"h/web.config": web_config(machine_key(v, fake_key("d")))}, disclosed=lst
    )
    assert found[0].rule == "MKA101" and found[0].severity is Severity.CRITICAL
    assert found[0].detail.startswith("validationKey hash")


def test_git_history_cross_reference(tmp_path: Path, fp: Fingerprinter) -> None:
    v = fake_key("committed")
    git = [
        GitSighting("site", "abc123", "2026-11-01", "Web.config", "validationKey", fp.key(v), True, False),
        GitSighting(
            "site", "abc124", "2026-11-02", "Web.config", "validationKey", fp.key("00" * 32), True, True
        ),
    ]
    found = rules_for(tmp_path, fp, {"h/web.config": web_config(machine_key(v, fake_key("d")))}, git=git)
    hist = [f for f in found if f.rule == "MKA102"]
    assert len(hist) == 1 and "site@abc123:Web.config" in hist[0].where
    crit = [f for f in found if f.rule == "MKA101"]
    assert len(crit) == 1 and "git history" in crit[0].title


def test_parse_problem_is_info(tmp_path: Path, fp: Fingerprinter) -> None:
    found = rules_for(tmp_path, fp, {"h/web.config": "<configuration>"})
    assert ids(found) == ["MKA190"] and found[0].severity is Severity.INFO


def test_sorted_by_severity(tmp_path: Path, fp: Fingerprinter) -> None:
    k = fake_key("s")
    found = rules_for(
        tmp_path,
        fp,
        {
            "h/a/web.config": web_config(machine_key(k, fake_key("1"), "MD5")),
            "h/b/web.config": web_config(machine_key(k, fake_key("2"), "SHA1")),
        },
    )
    sev = [f.severity for f in found]
    assert sev == sorted(sev, reverse=True)
