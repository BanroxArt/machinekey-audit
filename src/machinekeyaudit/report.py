"""JSON and Markdown reports. Both carry fingerprints only, never key values."""

from __future__ import annotations

import datetime as dt
import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .diff import DiffSummary
from .fingerprint import FINGERPRINT_HEX, Fingerprinter
from .model import Finding, GitSighting, MachineKeyRecord, Severity, Snapshot
from .sources import SOURCES
from .triage import TriageResult

DISCLAIMER = "Engineering checklist, not legal advice. Triage output is not proof of compromise."


@dataclass
class Report:
    mode: str
    fp: Fingerprinter
    findings: list[Finding]
    snapshots: dict[str, Snapshot] = field(default_factory=dict)
    git: list[GitSighting] = field(default_factory=list)
    diff: DiffSummary | None = None
    triage: TriageResult | None = None
    disclosed_source: str | None = None
    generated: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity.label for f in self.findings)
        return {s.label: c.get(s.label, 0) for s in sorted(Severity, reverse=True)}

    def incomplete(self) -> bool:
        return any(s.problems for s in self.snapshots.values()) or bool(self.triage and self.triage.errors)


def _snapshot_json(s: Snapshot) -> dict[str, Any]:
    return {
        "hosts": s.hosts,
        "config_files": s.config_files,
        "reg_files": s.reg_files,
        "skipped_links": s.skipped_links,
        "machine_keys": [r.as_json() for r in s.records],
        "registry_values": [v.as_json() for v in s.registry],
        "problems": [p.as_json() for p in s.problems],
    }


def to_json(rep: Report) -> str:
    doc: dict[str, Any] = {
        "tool": "machinekey-audit",
        "version": __version__,
        "generated_utc": rep.generated.isoformat(timespec="seconds"),
        "mode": rep.mode,
        "fingerprints": {
            "algorithm": f"HMAC-SHA256, first {FINGERPRINT_HEX} hex digits",
            "salt_id": rep.fp.salt_id,
            "salt_source": rep.fp.source,
        },
        "disclosed_key_list": rep.disclosed_source,
        "summary": {"findings": rep.counts(), "incomplete": rep.incomplete()},
        "findings": [f.as_json() for f in rep.findings],
        "snapshots": {k: _snapshot_json(v) for k, v in rep.snapshots.items()},
        "git_sightings": [g.as_json() for g in rep.git],
        "sources": {k: s.url for k, s in SOURCES.items()},
        "disclaimer": DISCLAIMER,
    }
    if rep.diff is not None:
        doc["summary"]["diff"] = rep.diff.as_json()
    if rep.triage is not None:
        doc["triage"] = rep.triage.as_json()
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _key_cell(r: MachineKeyRecord, which: str) -> str:
    k = r.validation_key if which == "v" else r.decryption_key
    if k.fingerprint:
        extra = f", {k.hex_len} hex" if k.hex_len is not None else ""
        flag = ", DISCLOSED" if k.disclosed else ""
        return f"{k.mode.value} `{k.fingerprint}`{extra}{flag}"
    mods = f" ({','.join(k.modifiers)})" if k.modifiers else ""
    return f"{k.mode.value}{mods}"


def _inventory_md(name: str, s: Snapshot) -> list[str]:
    out = [
        f"### {name}: {len(s.hosts)} host(s), {s.config_files} config file(s), {s.reg_files} .reg file(s)",
        "",
    ]
    if not s.records:
        out += ["No `<machineKey>` elements found.", ""]
    else:
        out += [
            "| Host | File | Line | Location | validation | decryption "
            "| validationKey | decryptionKey | Protected |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for r in s.records:
            file = r.file + (" (comment)" if r.in_comment else "") + (" (backup)" if r.backup_file else "")
            loc = "" if r.location is None else (r.location or '""')
            prot = r.protection_provider or ""
            if r.cipher_fingerprint:
                prot += f" `{r.cipher_fingerprint}`"
            out.append(
                "| "
                + " | ".join(
                    _cell(c)
                    for c in (
                        r.host,
                        file,
                        r.line,
                        loc,
                        r.validation + ("" if r.validation_explicit else " (default)"),
                        r.decryption + ("" if r.decryption_explicit else " (default)"),
                        _key_cell(r, "v"),
                        _key_cell(r, "d"),
                        prot,
                    )
                )
                + " |"
            )
        out.append("")
    if s.registry:
        out += ["| Host | .reg file | Line | Value | Bytes | Fingerprint |", "|---|---|---|---|---|---|"]
        for v in s.registry:
            out.append(
                f"| {_cell(v.host)} | {_cell(v.file)} | {v.line} | `{_cell(v.key_path)}` {_cell(v.name)} "
                f"| {v.length} | `{v.fingerprint}` |"
            )
        out.append("")
    if s.problems:
        out += ["Files not read:", ""]
        out += [f"- `{_cell(p.host)}:{_cell(p.file)}`: {_cell(p.message)}" for p in s.problems]
        out.append("")
    return out


def _triage_md(t: TriageResult | None) -> list[str]:
    if t is None:
        return []
    out = [
        "## Webshell triage (triage only, not proof)",
        "",
        f"Cutoff {t.since.isoformat()}; {t.files_seen} triage file(s) seen "
        "(page, handler, assembly, compiled and config files), "
        f"{len(t.hits)} listed, {t.ioc_matches} IOC match(es). Normal compilation and deployments "
        "also produce new files, and an attacker can set any mtime, so an empty list does not clear "
        "a host.",
        "",
    ]
    if t.hits:
        out += ["| Root | Path | Size | mtime (UTC) | Why | SHA-256 |", "|---|---|---|---|---|---|"]
        for h in t.hits:
            out.append(
                f"| {_cell(h.root)} | {_cell(h.path)} | {h.size} | {h.mtime} "
                f"| {_cell('; '.join(h.reasons))} "
                f"| {h.sha256 or ''} |"
            )
        out.append("")
    if t.errors:
        out += ["Not read:", ""] + [f"- {_cell(e)}" for e in t.errors] + [""]
    return out


def to_markdown(rep: Report) -> str:
    generated = f"Generated {rep.generated.isoformat(timespec='seconds')} by machinekey-audit {__version__}."
    out = [f"# machinekey-audit {rep.mode} report", ""]
    if rep.mode == "triage":
        out += [generated, ""]
        return "\n".join(out + _triage_md(rep.triage) + [DISCLAIMER, ""])
    out += [
        f"{generated} Fingerprints are HMAC-SHA256 truncated to {FINGERPRINT_HEX} hex digits, salt "
        f"`{rep.fp.salt_id}` ({rep.fp.source}); compare them only with reports that show the same salt id. "
        "No key values are in this report.",
        "",
    ]
    if rep.disclosed_source:
        out += [f"Disclosed-key list: `{rep.disclosed_source}`.", ""]
    counts = rep.counts()
    out += [
        "Findings: " + ", ".join(f"{n} {k}" for k, n in counts.items()) + ".",
        "",
    ]
    if rep.incomplete():
        out += ["**Incomplete:** some files could not be read; see the lists below.", ""]
    if rep.diff is not None:
        d = rep.diff
        verdict = (
            "every key in scope changed" if d.rotation_shown else "some keys unchanged or not comparable"
        )
        out += [
            f"## Key changes: {verdict}",
            "",
            f"- Explicit keys: {d.explicit_pre} before, {d.explicit_post} after; "
            f"{d.unchanged} unchanged, {d.rotated} changed in place, {d.new} new, "
            f"{d.removed_elements} element(s) removed.",
            f"- Encrypted sections: {d.protected_unchanged} unchanged, {d.protected_changed} changed "
            "(changed ciphertext is consistent with a new key; it does not show that the key is new).",
            f"- AutoGenKey registry values: {d.registry_unchanged} unchanged, {d.registry_changed} changed.",
            f"- Hosts relying on auto-generated keys with no before/after registry evidence: "
            f"{', '.join(d.auto_hosts_no_registry_evidence) or 'none'}.",
            f"- Hosts missing from the post snapshot: {', '.join(d.hosts_missing) or 'none'}.",
            "- A config change takes effect after IIS (or the host) restarts; files cannot show that.",
            "",
        ]
    out += ["## Findings", ""]
    if not rep.findings:
        out += ["None.", ""]
    else:
        out += ["| Severity | Rule | Finding | Where |", "|---|---|---|---|"]
        for f in rep.findings:
            where = f.where[0] if f.where else ""
            more = f" (+{len(f.where) - 1} more)" if len(f.where) > 1 else ""
            out.append(f"| {f.severity.label} | {f.rule} | {_cell(f.title)} | `{_cell(where)}`{more} |")
        out += ["", "### Details", ""]
        for f in rep.findings:
            src = f" Source: {SOURCES[f.source].url}" if f.source else ""
            out.append(f"- **{f.rule} {_cell(f.title)}.** {_cell(f.detail)}{src}")
            for w in f.where:
                out.append(f"  - `{_cell(w)}`")
        out.append("")
    if rep.snapshots:
        out += ["## Inventory", ""]
        for name, s in rep.snapshots.items():
            out += _inventory_md(name, s)
    if rep.git:
        out += [
            "## Keys seen in git history",
            "",
            "| Repo | Commit | Date | Path | Attribute | Fingerprint | Change |",
            "|---|---|---|---|---|---|---|",
        ]
        for g in rep.git:
            out.append(
                f"| {_cell(g.repo)} | {g.commit} | {g.date} | {_cell(g.path)} | {g.attribute} "
                f"| `{g.fingerprint}` | {'added' if g.added else 'removed'} |"
            )
        out.append("")
    out += [DISCLAIMER, ""]
    return "\n".join(out)
