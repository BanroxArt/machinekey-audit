from __future__ import annotations

import ast
import datetime as dt
import json
from pathlib import Path

from machinekeyaudit import rules
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.model import (
    Finding,
    KeyField,
    KeyMode,
    MachineKeyRecord,
    RegistryValue,
    Severity,
    Snapshot,
)
from machinekeyaudit.report import Report, to_json, to_markdown
from machinekeyaudit.sources import SOURCES, Q, cite

SRC = Path(__file__).parents[1] / "src" / "machinekeyaudit"


def test_every_quote_has_a_source() -> None:
    for key, q in Q.items():
        assert q.source in SOURCES, key
        assert len(q.text) > 20 and q.text == q.text.strip()
    assert cite("cisa_rotate").startswith("\u201cAfter applying patches")
    assert SOURCES["cisa"].url.startswith("https://www.cisa.gov/")


def test_every_finding_source_key_exists() -> None:
    used: set[str] = set()
    for path in SRC.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", None) == "Finding"
                and len(node.args) >= 6
            ):
                arg = node.args[5]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    used.add(arg.value)
    assert used and used <= set(SOURCES)
    assert set(rules.LEGACY_VALIDATION.values()) | set(rules.SHA1_VALIDATION.values()) <= set(Q)


def test_rule_ids_are_documented() -> None:
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    ids: set[str] = set()
    for path in SRC.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.startswith("MKA")
            ) and len(node.value) == 6:
                ids.add(node.value)
    assert ids
    missing = sorted(i for i in ids if f"`{i}`" not in readme)
    assert missing == []


def test_markdown_escapes_and_empty_states() -> None:
    fp = Fingerprinter(b"\x03" * 32, "t")
    rec = MachineKeyRecord(
        host="h|x",
        file="a|b.config",
        line=1,
        ordinal=0,
        location="",
        element_path="configuration/location/system.web/machineKey",
        validation="HMACSHA256",
        validation_explicit=False,
        decryption="Auto",
        decryption_explicit=False,
        compatibility_mode=None,
        validation_key=KeyField(KeyMode.PROTECTED),
        decryption_key=KeyField(KeyMode.PROTECTED),
        protection_provider="P",
        cipher_fingerprint="b:00",
    )
    snap = Snapshot(root="r", records=[rec], hosts=["h|x"])
    snap.registry.append(
        RegistryValue("h|x", "a.reg", 3, "HKU\\x\\Microsoft\\ASP.NET\\4", "AutoGenKeyV4", "b:11", 40)
    )
    empty = Snapshot(root="e", hosts=["e"])
    rep = Report(
        "inventory",
        fp,
        [Finding("MKA190", Severity.INFO, "t", "d")],
        snapshots={"tree": snap, "empty": empty},
        generated=dt.datetime(2026, 12, 11, tzinfo=dt.UTC),
    )
    md = to_markdown(rep)
    assert "h\\|x" in md and "Location" in md and '| "" |' in md
    assert "No `<machineKey>` elements found." in md
    assert "AutoGenKeyV4" in md and "protected" in md
    doc = json.loads(to_json(rep))
    assert doc["generated_utc"] == "2026-12-11T00:00:00+00:00"
    assert doc["snapshots"]["tree"]["machine_keys"][0]["protected"] is True
    none = to_markdown(Report("inventory", fp, []))
    assert "## Findings\n\nNone." in none
