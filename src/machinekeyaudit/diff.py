"""Compare a pre-patch snapshot with a post-rotation snapshot.

Both snapshots are fingerprinted with the same salt in the same run (or with
one salt file across runs), so equal fingerprints mean equal key values.

What a diff can show:

- an explicit key in the post snapshot whose value was already present anywhere
  in the pre snapshot was not rotated (MKA201), whatever file it moved to;
- an encrypted machineKey section whose ciphertext is byte-for-byte the same was
  not rewritten, so whatever key it holds is the old one (MKA202);
- an AutoGenKey registry value with the same bytes was not regenerated (MKA203).

What it cannot show: that a changed ciphertext or a changed registry blob holds
a new key (it is only consistent with that), that IIS was restarted afterwards
(CISA's step ends with a restart), or anything about auto-generated keys on a
host with no registry export in both snapshots (MKA204).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .model import Finding, KeyMode, MachineKeyRecord, RegistryValue, Severity, Snapshot
from .rules import inventory_findings, live, sort_findings

UNCHANGED_OR_UNKNOWN = frozenset({"MKA201", "MKA202", "MKA203", "MKA204", "MKA206", "MKA208"})


@dataclass
class DiffSummary:
    explicit_pre: int = 0
    explicit_post: int = 0
    unchanged: int = 0
    rotated: int = 0
    new: int = 0
    removed_elements: int = 0
    protected_unchanged: int = 0
    protected_changed: int = 0
    registry_unchanged: int = 0
    registry_changed: int = 0
    auto_hosts_no_registry_evidence: list[str] = field(default_factory=list)
    hosts_missing: list[str] = field(default_factory=list)
    rotation_shown: bool = False

    def as_json(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _explicit(records: list[MachineKeyRecord]) -> list[tuple[MachineKeyRecord, str, str]]:
    out = []
    for r in records:
        for name, k in (("validationKey", r.validation_key), ("decryptionKey", r.decryption_key)):
            if k.mode is KeyMode.EXPLICIT and k.fingerprint:
                out.append((r, name, k.fingerprint))
    return out


def _host_relies_on_auto(records: list[MachineKeyRecord], host: str) -> bool:
    mine = [r for r in live(records) if r.host == host]
    # No machineKey element at all: the built-in default, AutoGenerate,IsolateApps, applies.
    return not mine or any(r.uses_auto() for r in mine)


def _registry_changes(
    pre: list[RegistryValue], post: list[RegistryValue], s: DiffSummary
) -> tuple[list[Finding], dict[str, str]]:
    """Findings for unchanged values, and per host: "unchanged", "changed" or "unknown".

    A host is "changed" only when it has at least one post value, every post value
    has a counterpart in the pre export, and every one of them differs.
    """
    pre_by_scope = {v.scope: v for v in pre}
    pre_fps = {v.fingerprint for v in pre}
    out: list[Finding] = []
    status: dict[str, str] = {}
    for v in post:
        if v.fingerprint in pre_fps:
            s.registry_unchanged += 1
            status[v.host] = "unchanged"
            out.append(
                Finding(
                    "MKA203",
                    Severity.HIGH,
                    "Auto-generated key value unchanged",
                    f"{v.name} under {v.key_path} has the same bytes ({v.fingerprint}) as in the pre "
                    "snapshot. The auto-generated key was not regenerated, and Huntress reports that "
                    "the stolen keys include auto-generated ones.",
                    (f"{v.host}:{v.file}:{v.line}",),
                    "huntress",
                )
            )
        elif v.scope in pre_by_scope:
            s.registry_changed += 1
            status.setdefault(v.host, "changed")
        elif status.get(v.host) != "unchanged":
            status[v.host] = "unknown"
    return out, status


def diff_findings(pre: Snapshot, post: Snapshot) -> tuple[list[Finding], DiffSummary]:
    s = DiffSummary()
    out: list[Finding] = []

    pre_where: dict[str, list[str]] = defaultdict(list)
    for r, name, fpr in _explicit(pre.records):
        pre_where[fpr].append(f"{r.where} {name}")
    pre_live_explicit = _explicit(live(pre.records))
    s.explicit_pre = len(pre_live_explicit)
    pre_slots = {(r.scope, name) for r, name, _ in pre_live_explicit}

    post_live = live(post.records)
    post_explicit = _explicit(post_live)
    s.explicit_post = len(post_explicit)
    for r, name, fpr in post_explicit:
        if fpr in pre_where:
            s.unchanged += 1
            out.append(
                Finding(
                    "MKA201",
                    Severity.HIGH,
                    "Key unchanged since the pre snapshot",
                    f"{name} {fpr} in the post snapshot already existed in the pre snapshot "
                    f"({len(pre_where[fpr])} place(s)). An attacker who took the old key still has this one.",
                    (f"{r.where} {name}", *(f"pre: {w}" for w in sorted(pre_where[fpr]))),
                    "cisa",
                )
            )
        elif (r.scope, name) in pre_slots:
            s.rotated += 1
        else:
            s.new += 1

    # Encrypted sections: compare ciphertext fingerprints.
    pre_by_scope = {r.scope: r for r in live(pre.records)}
    pre_cipher = {r.cipher_fingerprint for r in pre.records if r.cipher_fingerprint}
    for r in post_live:
        if not r.protected:
            continue
        old = pre_by_scope.get(r.scope)
        if r.cipher_fingerprint and r.cipher_fingerprint in pre_cipher:
            s.protected_unchanged += 1
            out.append(
                Finding(
                    "MKA202",
                    Severity.HIGH,
                    "Encrypted section unchanged since the pre snapshot",
                    f"The protected machineKey section ({r.protection_provider}) has the same ciphertext "
                    f"({r.cipher_fingerprint}) as in the pre snapshot, so it holds the same keys.",
                    (r.where,),
                    "cisa",
                )
            )
        elif old is not None and old.protected:
            s.protected_changed += 1
        elif old is not None and old.explicit_fingerprints():
            out.append(
                Finding(
                    "MKA206",
                    Severity.MEDIUM,
                    "Cannot compare: section encrypted after the pre snapshot",
                    "The pre snapshot had plaintext keys here and the post snapshot has an encrypted "
                    "section. Encrypting does not change the key. Decrypt on the host and compare, or "
                    "regenerate and record the rotation separately.",
                    (r.where,),
                    "ms_ti",
                )
            )

    post_scopes = {r.scope for r in post.records}
    post_hosts = set(post.hosts)
    for r in live(pre.records):
        if r.scope not in post_scopes and r.host in post_hosts and r.explicit_fingerprints():
            s.removed_elements += 1
            out.append(
                Finding(
                    "MKA205",
                    Severity.INFO,
                    "Explicit machineKey removed",
                    "Microsoft: removing the element reverts the application to the auto-generated keys "
                    "stored in the registry. Whether those were regenerated is a separate question (MKA204).",
                    (f"pre: {r.where}",),
                    "ms_ti",
                )
            )

    reg_findings, reg_status = _registry_changes(pre.registry, post.registry, s)
    out.extend(reg_findings)
    for host in sorted(post_hosts):
        if not _host_relies_on_auto(post.records, host):
            continue
        if reg_status.get(host) in ("changed", "unchanged"):
            continue  # shown, or already reported as MKA203
        s.auto_hosts_no_registry_evidence.append(host)
        out.append(
            Finding(
                "MKA204",
                Severity.MEDIUM,
                "No before/after registry evidence for auto-generated keys",
                "This host relies on AutoGenerate keys (explicitly or by default). They live in the "
                "registry, not in config, so the config diff cannot show whether they changed. Export the "
                "ASP.NET "
                "AutoGenKey values before and after and include the .reg files in both snapshots.",
                (host,),
                "huntress",
            )
        )

    for host in sorted(set(pre.hosts) - post_hosts):
        s.hosts_missing.append(host)
        out.append(
            Finding(
                "MKA208",
                Severity.MEDIUM,
                "Host missing from the post snapshot",
                "Present before, absent after: nothing about its rotation can be shown.",
                (host,),
            )
        )

    out.extend(inventory_findings(post))
    found = sort_findings(out)
    s.rotation_shown = not any(f.rule in UNCHANGED_OR_UNKNOWN for f in found)
    return found, s
