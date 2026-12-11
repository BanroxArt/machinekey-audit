"""Findings over one snapshot (and optionally git history).

Rule IDs are stable; severities are this project's judgement, not a vendor's.
Every rule that rests on a statement by Microsoft, CISA or Huntress names the
source key, and the exact sentence is in ``sources.py``.
"""

from __future__ import annotations

from collections import defaultdict

from .model import Finding, GitSighting, KeyField, KeyMode, MachineKeyRecord, Severity, Snapshot

# Required validationKey length in hex characters, by validation algorithm, from
# the machineKey schema page. AES and 3DES as a validation value mean HMACSHA1 is
# used for validation, but the page still lists their own key lengths.
VALIDATION_KEY_HEX = {
    "AES": 64,
    "MD5": 32,
    "SHA1": 40,
    "3DES": 48,
    "HMACSHA256": 64,
    "HMACSHA384": 96,
    "HMACSHA512": 128,
}
# Allowed decryptionKey lengths in hex characters, by decryption algorithm.
DECRYPTION_KEY_HEX = {
    "AUTO": (32, 48, 64),  # Auto means AES on the schema page
    "AES": (32, 48, 64),
    "DES": (16,),
    "3DES": (48,),
}
LEGACY_VALIDATION = {"MD5": "schema_legacy", "3DES": "schema_legacy"}
SHA1_VALIDATION = {"SHA1": "schema_sha1", "AES": "schema_aes_validation"}
LEGACY_DECRYPTION = {"DES": "schema_legacy", "3DES": "schema_legacy"}


def _upper(alg: str) -> str:
    return alg.strip().upper()


def _key_fields(r: MachineKeyRecord) -> list[tuple[str, KeyField]]:
    return [("validationKey", r.validation_key), ("decryptionKey", r.decryption_key)]


def live(records: list[MachineKeyRecord]) -> list[MachineKeyRecord]:
    """Elements in files named *.config, outside comments: what ASP.NET could actually read."""
    return [r for r in records if not r.in_comment and not r.backup_file]


def disclosed_keys(snap: Snapshot, git: list[GitSighting]) -> list[Finding]:
    out: list[Finding] = []
    for r in snap.records:
        hits = [name for name, k in _key_fields(r) if k.disclosed]
        if hits:
            out.append(
                Finding(
                    "MKA101",
                    Severity.CRITICAL,
                    "Publicly disclosed machine key",
                    f"{' and '.join(hits)} hash to an entry in Microsoft's list of publicly disclosed keys. "
                    "Anyone can forge ViewState for this application. Generate new keys; Microsoft also "
                    "advises investigating the server, since rotation does not remove persistence.",
                    (r.where,),
                    "ms_ti",
                )
            )
    for s in git:
        if s.disclosed:
            out.append(
                Finding(
                    "MKA101",
                    Severity.CRITICAL,
                    "Publicly disclosed machine key in git history",
                    f"{s.attribute} {s.fingerprint} in commit {s.commit} matches Microsoft's list.",
                    (f"{s.repo}@{s.commit}:{s.path}",),
                    "ms_ti",
                )
            )
    return out


def git_history(snap: Snapshot, git: list[GitSighting]) -> list[Finding]:
    by_fp: dict[str, list[GitSighting]] = defaultdict(list)
    for s in git:
        by_fp[s.fingerprint].append(s)
    out: list[Finding] = []
    for r in live(snap.records):
        for name, k in _key_fields(r):
            if k.fingerprint and k.fingerprint in by_fp:
                seen = by_fp[k.fingerprint]
                out.append(
                    Finding(
                        "MKA102",
                        Severity.HIGH,
                        "Live key was committed to git",
                        f"{name} {k.fingerprint} is in use and appears in {len(seen)} diff line(s) of "
                        f"git history. Treat it as disclosed to everyone who can read the repository.",
                        (r.where, *sorted({f"{s.repo}@{s.commit}:{s.path}" for s in seen})),
                    )
                )
    return out


def shared_keys(snap: Snapshot) -> list[Finding]:
    """One explicit key in more than one place.

    A web farm has to share keys across its nodes (Microsoft: use the same new
    values on all servers in the farm), so the same key on the same app path on
    several hosts is reported at medium as farm-shaped. The same key on two
    different applications is reported at high: nothing requires that, and one
    stolen key then opens both.
    """
    places: dict[str, list[tuple[MachineKeyRecord, str]]] = defaultdict(list)
    for r in live(snap.records):
        for name, k in _key_fields(r):
            if k.mode is KeyMode.EXPLICIT and k.fingerprint:
                places[k.fingerprint].append((r, name))
    out: list[Finding] = []
    for fpr, uses in sorted(places.items()):
        scopes = {(r.host, r.app) for r, _ in uses}
        if len(scopes) < 2:
            continue
        apps = {r.app for r, _ in uses}
        hosts = sorted({r.host for r, _ in uses})
        where = tuple(sorted(f"{r.where} {name}" for r, name in uses))
        if len(apps) > 1:
            out.append(
                Finding(
                    "MKA103",
                    Severity.HIGH,
                    "Same key on different applications",
                    f"Key {fpr} is configured for {len(apps)} different application paths on "
                    f"{len(hosts)} host(s). Stealing it from any one of them gives ViewState forgery on all.",
                    where,
                    "huntress",
                )
            )
        else:
            out.append(
                Finding(
                    "MKA104",
                    Severity.MEDIUM,
                    "Same key on several hosts (farm-shaped)",
                    f"Key {fpr} is used for the same application path on {len(hosts)} hosts: "
                    f"{', '.join(hosts)}. That is how a web farm is meant to work, but rotation has to "
                    "reach every node with the same new value, and one exposed node exposes the farm.",
                    where,
                    "ms_ti",
                )
            )
    return out


def plaintext(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for r in snap.records:
        explicit = [n for n, k in _key_fields(r) if k.mode in (KeyMode.EXPLICIT, KeyMode.MALFORMED)]
        if not explicit:
            continue
        if r.in_comment:
            out.append(
                Finding(
                    "MKA107",
                    Severity.MEDIUM,
                    "Key material in an XML comment",
                    f"A commented-out <machineKey> still carries {' and '.join(explicit)}. "
                    "ASP.NET ignores it; an attacker searching config files for machineKey does not.",
                    (r.where,),
                    "huntress",
                )
            )
        elif r.backup_file:
            out.append(
                Finding(
                    "MKA108",
                    Severity.MEDIUM,
                    "Key material in a backup copy of a config file",
                    f"{r.file} is not a live config name but holds {' and '.join(explicit)} in plaintext.",
                    (r.where,),
                    "huntress",
                )
            )
        else:
            out.append(
                Finding(
                    "MKA105",
                    Severity.MEDIUM,
                    "Explicit key stored in plaintext",
                    f"{' and '.join(explicit)} sit unencrypted in the file. Microsoft recommends encrypting "
                    "the machineKey section at deployment so the values never exist in plaintext on disk.",
                    (r.where,),
                    "ms_ti",
                )
            )
    return out


def algorithms(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for r in live(snap.records):
        if r.protected:
            continue
        v, d = _upper(r.validation), _upper(r.decryption)
        if v in LEGACY_VALIDATION:
            out.append(
                Finding(
                    "MKA110",
                    Severity.MEDIUM,
                    f"Legacy validation algorithm {r.validation}",
                    "The schema page says this algorithm is included only for legacy purposes.",
                    (r.where,),
                    "ms_schema",
                )
            )
        elif v in SHA1_VALIDATION:
            out.append(
                Finding(
                    "MKA111",
                    Severity.LOW,
                    f"validation={r.validation} means HMACSHA1",
                    "The schema page reserves HMACSHA1 for the case where validation is set to AES for "
                    "view-state encryption, and otherwise points to HMACSHA256, HMACSHA384 or HMACSHA512.",
                    (r.where,),
                    "ms_schema",
                )
            )
        elif v.startswith("ALG:"):
            out.append(
                Finding(
                    "MKA113",
                    Severity.INFO,
                    "Custom validation algorithm",
                    f"{r.validation} is a custom KeyedHashAlgorithm; not assessed.",
                    (r.where,),
                )
            )
        if d in LEGACY_DECRYPTION:
            out.append(
                Finding(
                    "MKA112",
                    Severity.MEDIUM,
                    f"Legacy decryption algorithm {r.decryption}",
                    "The schema page says this algorithm is included only for legacy purposes.",
                    (r.where,),
                    "ms_schema",
                )
            )
        elif d.startswith("ALG:"):
            out.append(
                Finding(
                    "MKA113",
                    Severity.INFO,
                    "Custom decryption algorithm",
                    f"{r.decryption} is a custom SymmetricAlgorithm; not assessed.",
                    (r.where,),
                )
            )
    return out


def key_shape(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for r in live(snap.records):
        for name, k in _key_fields(r):
            if k.mode is KeyMode.MALFORMED:
                out.append(
                    Finding(
                        "MKA114",
                        Severity.MEDIUM,
                        f"{name} is neither AutoGenerate nor hex",
                        "The schema page accepts AutoGenerate (with modifiers) or a hex string. "
                        "Check what ASP.NET actually does with this value before relying on it.",
                        (r.where,),
                        "ms_schema",
                    )
                )
        vk, dk = r.validation_key, r.decryption_key
        need = VALIDATION_KEY_HEX.get(_upper(r.validation))
        if vk.mode is KeyMode.EXPLICIT and need and vk.hex_len is not None and vk.hex_len < need:
            out.append(
                Finding(
                    "MKA115",
                    Severity.MEDIUM,
                    "validationKey shorter than the schema requires",
                    f"{vk.hex_len} hex characters; the schema page gives {need} for {r.validation}.",
                    (r.where,),
                    "ms_schema",
                )
            )
        allowed = DECRYPTION_KEY_HEX.get(_upper(r.decryption))
        if dk.mode is KeyMode.EXPLICIT and allowed and dk.hex_len not in allowed:
            out.append(
                Finding(
                    "MKA116",
                    Severity.MEDIUM,
                    "decryptionKey length does not match the algorithm",
                    f"{dk.hex_len} hex characters; the schema page gives "
                    f"{' or '.join(str(a) for a in allowed)} for {r.decryption}.",
                    (r.where,),
                    "ms_schema",
                )
            )
    return out


def isolation(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for r in live(snap.records):
        weak = [n for n, k in _key_fields(r) if k.mode is KeyMode.AUTO and not k.isolated]
        if weak:
            out.append(
                Finding(
                    "MKA117",
                    Severity.LOW,
                    "AutoGenerate without IsolateApps",
                    f"{' and '.join(weak)} {'use' if len(weak) > 1 else 'uses'} AutoGenerate with no "
                    "IsolateApps or IsolateByAppId modifier, "
                    "so applications that read the same auto-generated key share it instead of each "
                    "deriving its own.",
                    (r.where,),
                    "ms_schema",
                )
            )
    return out


def problems(snap: Snapshot) -> list[Finding]:
    return [
        Finding(
            "MKA190",
            Severity.INFO,
            "File not read",
            p.message,
            (f"{p.host}:{p.file}",),
        )
        for p in snap.problems
    ]


def inventory_findings(snap: Snapshot, git: list[GitSighting] | None = None) -> list[Finding]:
    git = git or []
    found = [
        *disclosed_keys(snap, git),
        *git_history(snap, git),
        *shared_keys(snap),
        *plaintext(snap),
        *algorithms(snap),
        *key_shape(snap),
        *isolation(snap),
        *problems(snap),
    ]
    return sort_findings(found)


def sort_findings(found: list[Finding]) -> list[Finding]:
    return sorted(found, key=lambda f: (-f.severity, f.rule, f.where))
