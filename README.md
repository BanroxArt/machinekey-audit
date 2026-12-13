# machinekey-audit

Offline audit of ASP.NET `<machineKey>` settings across a copied IIS config tree, and a before/after diff that shows whether each configured machineKey value, and each auto-generated key value in the copied registry exports, changed between two snapshots. It reads web.config, machine.config, root web.config and applicationHost.config files plus regedit exports, and reports keyed fingerprints of the keys, never the keys.

Built and maintained by Art Akopian, CEO of Banrox.

Engineering checklist, not legal advice. Tested on synthetic data only.

## Why

CVE-2026-142748 ("NemesIIS") is an unauthenticated code-injection bug in the ASP.NET dynamic compilation pipeline on .NET Framework under IIS. CISA added it to the KEV catalog on December 9, 2026 and published an alert on December 10. One of CISA's actions is about keys, not patches:

> "After applying patches on internet-facing or potentially exposed IIS servers, rotate ASP.NET machine keys and then restart IIS (or the host) to apply the change."

Huntress has the reason. The summary of its post says "The exploitation activity started on December 9.", but its later updates (December 11 and 12) count servers "impacted since the first exploitation we observed on December 8". On December 10 at 21:16 UTC it had seen 3,247 servers in its partner environments impacted; by December 12 at 13:33 UTC that was "at least 3,395 servers in about 3,066 organizations under 1,584 partners". In Update #3 (December 9, 11 PM ET) Huntress described one wave that hit 29 Remote Desktop gateway and RD Web Access hosts, carrying an in-memory DLL that "steals the ASP.NET machineKey. That includes the keys that IIS automatically generates, which are often forgotten." That payload is documented for that wave, not for every NemesIIS intrusion. Huntress also reports that attackers searched configuration files and the registry for machine keys more widely, and that "the theft of machineKey tokens also may provide long-term capability for threat actors to return to machines". Huntress then says "with machineKey access, threat actors can forge ViewState, as machineKey is the cryptographic engine that protects ViewState from being read or tampered with" and "With this access, a threat actor could potentially get back into environments, even after a patch has been applied." Its detection notes add: "If key exposure cannot be ruled out, patching NemesIIS must be accompanied by machine-key rotation and invalidation of existing sessions."

After the patch, three questions remain for each server:

1. Where are the machine keys, and which ones are explicit, auto-generated, encrypted, shared or sitting in a backup file?
2. Did every one of them change between the snapshot taken before the patch window and the one taken after rotation?
3. Did anything get dropped on disk while the server was exposed?

Patch status, external scanning, IIS/HTTPERR log hunting and SIEM queries are already covered by [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check). This tool does not repeat any of that. It covers the key inventory, a before/after check of whether each key changed, and a short file-timestamp triage list.

## Install and run

```sh
pip install .            # Python 3.11+, standard library only at runtime
machinekey-audit salt run.salt                          # once per engagement, mode 600
machinekey-audit inventory snapshots/2026-12-09 --salt-file run.salt \
    --disclosed MachineKeys.csv --json inv.json --md inv.md
machinekey-audit diff snapshots/2026-12-09 snapshots/2026-12-12 --salt-file run.salt \
    --json diff.json --md diff.md
machinekey-audit triage snapshots/2026-12-12/web01/inetpub \
    "snapshots/2026-12-12/web01/Temporary ASP.NET Files" --since 2026-12-08 --md triage.md
```

Nothing in the package opens a network connection. `--disclosed` takes Microsoft's `MachineKeys.csv` from [microsoft/mstic, RapidReleaseTI](https://github.com/microsoft/mstic/tree/master/RapidReleaseTI), which you download yourself. `--git REPO` (repeatable) also scans a repository's history for committed keys; it runs `git log` read-only.

Reports never go inside an input tree: the tool refuses with exit 2 if `--json` or `--md` points there.

## Making a snapshot

One directory per host under the snapshot root; the host name is the directory name. Files directly under the root belong to host `.`; `--host NAME` treats the whole tree as one host.

```
snapshots/2026-12-09/
  web01/
    inetpub/...                                 # site and app web.config files, with their .bak copies
    Framework64/v4.0.30319/Config/machine.config
    Framework64/v4.0.30319/Config/web.config    # the root web.config
    inetsrv/config/applicationHost.config
    aspnet-hklm.reg                             # regedit export of ...\Microsoft\ASP.NET
    aspnet-apppool-<name>.reg                   # the same key from each app pool identity's hive
  web02/
    ...
```

Take the second snapshot the same way, with the same directory names, after the rotation and restart.

Config file names that are read: anything ending in `.config`, plus copies people leave beside them (`web.config.bak`, `web.config~`, `web.config_old`, `web.config-2026-12-01`). Copies are inventoried and flagged but never treated as live config. Symbolic links are not followed. `.git` directories are skipped; use `--git` instead.

Registry exports: only values named `AutoGenKey` or `AutoGenKeyV<n>` under a key path containing `\Microsoft\ASP.NET` are read, from UTF-16 (regedit's default) or 8-bit exports. Huntress lists `AutoGenKeyV4` and the `AutoGenKeys` subkey among what attackers queried; where the values sit on a given server depends on the app pool identity and its profile settings, so export the whole ASP.NET key from each place it exists.

**The snapshot itself is sensitive.** It holds plaintext keys from config and the registry blobs. Keep it on an encrypted volume and delete it when the work is done. Only the reports are safe to pass around.

## Fingerprints

Each key value is normalised (whitespace removed, upper case), then fingerprinted as HMAC-SHA256 under a salt with a domain-separation prefix, truncated to 64 bits: `k:` for config keys, `b:` for opaque bytes (encrypted-section ciphertext, registry values). The raw value goes out of scope as soon as the fingerprint exists. No record type in the package has a field that can hold one.

- Without `--salt-file`, the salt is 32 random bytes for that run only. Fingerprints compare across hosts and across the two trees of a `diff`, and against nothing else.
- With `--salt-file`, reports made with the same file compare with each other. Reports show a `salt_id` (a hash of the salt) so you can tell which reports belong together.
- An unsalted hash would let anyone with a candidate key (from a public list, say) confirm it against your report. The salt stops that, so treat the salt file like the snapshot: anyone with both it and a candidate key can test the key.

The disclosed-key check is different on purpose. Microsoft's list is SHA-256 of the upper-cased key, and its own checker, `MachineKeyScan.ps1`, computes `[System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($validationKey.ToUpper()))`. We compute the same digest in memory, test membership, and keep only the yes/no.

## What `inventory` reports

For every `<machineKey>` element: host, file, line, the enclosing `<location path>`, element path, `validation` and `decryption` (with the schema defaults when absent: HMACSHA256 and Auto), `compatibilityMode`, `configSource`, and for each of `validationKey` and `decryptionKey` one of:

| Mode | Meaning |
|---|---|
| `default` | attribute absent; the documented default `AutoGenerate,IsolateApps` applies |
| `auto` | `AutoGenerate` with whatever modifiers are written |
| `explicit` | a hex value in the file: fingerprint and hex length |
| `malformed` | neither AutoGenerate nor hex: fingerprint only |
| `protected` | the section is encrypted (`configProtectionProvider`); a fingerprint of the ciphertext is kept instead |

`<machineKey>` tags inside XML comments are inventoried too, when they carry key values.

### Rules

| ID | Severity | Fires when | Basis |
|---|---|---|---|
| `MKA101` | critical | a key, live or in git history, is in Microsoft's publicly disclosed list | Microsoft Threat Intelligence, Feb 2025 |
| `MKA102` | high | a live key also appears in a diff line of a `--git` repository | committed means disclosed to every reader of the repo |
| `MKA103` | high | one explicit key configures two or more different application paths | Huntress on stolen keys and ViewState forgery |
| `MKA104` | medium | one explicit key on the same application path on several hosts (farm-shaped) | Microsoft: a farm uses the same new values on every server |
| `MKA105` | medium | explicit key in an unencrypted live config file | Microsoft: encrypt machineKey at deployment |
| `MKA107` | medium | key values inside an XML comment | Huntress: attackers search config files for machineKey |
| `MKA108` | medium | key values in a backup copy (`web.config.bak` and similar) | same |
| `MKA110` | medium | `validation` is MD5 or 3DES | schema page: "included only for legacy purposes" |
| `MKA111` | low | `validation` is SHA1, or AES (which the schema page says means HMACSHA1 for validation) | schema page |
| `MKA112` | medium | `decryption` is DES or 3DES | schema page: legacy |
| `MKA113` | info | a custom `alg:` algorithm; not assessed | |
| `MKA114` | medium | a key value that is neither AutoGenerate nor hex | schema page |
| `MKA115` | medium | explicit `validationKey` shorter than the schema page's length for the algorithm | schema page |
| `MKA116` | medium | explicit `decryptionKey` length not one the schema page gives for the algorithm | schema page |
| `MKA117` | low | `AutoGenerate` with neither `IsolateApps` nor `IsolateByAppId` | schema page on IsolateApps |
| `MKA190` | info | a file or repository could not be read; the run is marked incomplete | |

The algorithm and length rules cite only the [machineKey element schema page](https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)). For MD5, DES and 3DES it says "This algorithm is included only for legacy purposes and should only be used if compatibility with earlier versions of ASP.NET is required." For SHA1 it says "This algorithm should only be used if you need to set this attribute to AES to support view-state encryption. Otherwise, use HMACSHA256, HMACSHA384, or HMACSHA512." Validation key lengths follow its table (for example "HMACSHA256 requires a 256-bit key (64 hexadecimal characters)."); longer keys are not flagged. Decryption key lengths follow "The key should be 64 bits (16 hexadecimal characters) long for DES encryption, or 192 bits (48 hexadecimal characters) long for 3DES. For AES, the key can be 128 bits (32 characters), 192 bits (48 characters), or 256 bits (64 characters) long." `Auto` is treated as AES, as the page says.

Severities are this project's call. Shared keys across *different* applications are high because nothing requires them. Shared keys across the nodes of one application are medium because a web farm needs them, but they still mean one exposed node exposes the farm and rotation has to land everywhere at once.

## What `diff` shows

Both trees are fingerprinted with the same salt in the same run, so equal fingerprints mean equal values.

| ID | Severity | Fires when |
|---|---|---|
| `MKA201` | high | an explicit key in the post tree existed anywhere in the pre tree (same scope, moved to another app, or copied from a backup) |
| `MKA202` | high | an encrypted machineKey section has byte-identical ciphertext before and after, so it holds the same keys |
| `MKA203` | high | an AutoGenKey registry value has identical bytes before and after |
| `MKA204` | medium | a host relies on auto-generated keys (written or by default, including hosts with no machineKey element at all) and there is no before/after registry evidence that every value changed |
| `MKA205` | info | an explicit element was removed; Microsoft says that reverts the app to the auto-generated keys in the registry, so MKA204 applies |
| `MKA206` | medium | plaintext keys before, an encrypted section after: encrypting does not change a key, and the two cannot be compared |
| `MKA208` | medium | a host in the pre tree is missing from the post tree |

The post tree also gets every inventory rule. The summary line reads `Key changes: every key in scope changed` only when none of MKA201 to MKA208 fired, and `Key changes: some keys unchanged or not comparable` otherwise.

What a diff cannot show: that a changed ciphertext or changed registry blob holds a *new* key (it is consistent with one, nothing more), that IIS was restarted after the change (the last step of CISA's action), or that sessions and forms-authentication tickets issued under the old key were invalidated. Huntress's guidance includes "invalidation of existing sessions", and that is an application-level step this tool cannot see.

Microsoft's February 2025 post on publicly disclosed keys is blunt about the limit of rotation: "rotating machine keys will not sufficiently address possible backdoors or persistence methods established by a threat actor or other post-exploitation activity, and additional investigation may be warranted." Hence `triage`.

## `triage` (triage only, not proof)

Lists files ending `.aspx`, `.ashx`, `.asmx`, `.dll` or `.compiled`, and `.config` files and their backup copies (`web.config.bak`, `web.config~`, `web.config_old`), whose mtime is on or after `--since` (default 2026-12-08, midnight UTC; a bare date is UTC, a timestamp keeps its offset), and any file named like the keyed webshells Huntress reported, whatever its mtime. The default is the earlier date because Huntress's later updates put its first observed exploitation on December 8, not December 9. If a host may have been exposed earlier, or you are looking at CVE-2026-105519 as well, set `--since` further back. Huntress saw attackers "drop small keyed webshells (_vti_<6hex>.aspx) in subfolders (aspnet_client, system_web, Config, App_Start)", and notes that "restarting IIS would recycle its worker process, but the webshell is a file on disk, so it remains and can run again when IIS processes a request for it."

`--ioc-sha256 FILE` hashes the listed files and marks matches against any SHA-256 digests in FILE (for example the hashes in the Huntress post). `--hash-all` hashes every triage file, config files included, so an IOC with an old mtime is still caught.

Read the list as a starting point:

- ASP.NET compiles pages on first request, so `App_Web_*.dll` and `.compiled` files appear in `Temporary ASP.NET Files` on any busy server. Huntress: "A vbc.exe launch or App_Web_*.dll write by itself is not proof of exploitation."
- Any deployment after the cutoff makes its pages look new, and a routine config edit makes a `web.config` look new. Triage lists only that a config file changed after the cutoff, not what changed in it; the snapshot `diff` compares the key values inside configs.
- mtime is whatever the writer set. Huntress: "An .ASPX webshell delivered to some machines has a modified date that seems to indicate it is 18 years old." An empty list does not clear a host.
- The copy has to preserve modification times. Check one file you know before trusting the output.
- Huntress also says to "Monitor the default Temporary ASP.NET Files directories and any custom ASP.NET tempDirectory." If `<compilation tempDirectory>` is set, copy that directory too.

Exit status for `triage` is 1 on an IOC match, or on any listed file with `--strict`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` (default `high`) |
| 1 | at least one finding at or above `--fail-on`; for `triage`, an IOC match (or any hit with `--strict`) |
| 2 | bad arguments or unusable input: missing directory, bad salt file, output path inside an input tree |
| 3 | nothing at or above `--fail-on`, but some file or repository could not be read |

`--fail-on` takes `info`, `low`, `medium`, `high` or `critical`.

## What it does not do

- It does not resolve the effective configuration. ASP.NET merges machine.config, the root web.config, `<location>` blocks and each directory's web.config; this tool lists what each file says. An app with no element of its own inherits from above, and on a host with no explicit element at all the default `AutoGenerate,IsolateApps` applies.
- It does not decrypt protected sections or registry blobs, and does not need to.
- For SharePoint or Exchange web applications, Microsoft's post says "SharePoint uses its own key management system" and links that product's rotation procedure. This tool will list the web.config elements it finds there but cannot tell you whether that procedure ran.
- ASP.NET Core Data Protection key rings are a different system and out of scope.
- `--git` reads commits reachable from refs (`git log --all`). Objects only in reflogs, stashes that were dropped, or unpacked garbage are not covered.
- It does not patch, scan the network, read IIS logs or contact anything. See offseq/nemesiis-check for those.
- Huntress also tells servers that missed the separate `iis2bleed` patch (CVE-2026-145705), which it says "can leak the ASP.NET machine key and is fixed in Microsoft's December cumulative update", to regenerate keys; and for CVE-2026-105519, a separate path-equivalence flaw in IIS itself that CISA added to KEV on December 10, it says impacted organizations "should install the Windows out-of-band update for CVE-2026-105519, reboot, and rotate machine keys." The diff works the same for those rotations.

## Layout

| Module | What it does |
|---|---|
| `snapshot.py` | walks a tree, assigns hosts, reads config and .reg files without following links |
| `configscan.py` | expat-driven parse of one config file; refuses DOCTYPE and entity declarations |
| `regscan.py` | AutoGenKey values from regedit exports |
| `githistory.py` | committed key values from `git log --all -p -G` |
| `fingerprint.py` | salts and keyed fingerprints |
| `disclosed.py` | Microsoft's disclosed-key list, offline |
| `rules.py` | inventory rules |
| `diff.py` | rotation rules |
| `triage.py` | file timestamp and name triage |
| `report.py` | JSON and Markdown |
| `sources.py` | sources and the exact quotes |

Sources and how they were read are in `docs/sources.md`. Example reports made from a synthetic tree are in `examples/`.

## Licence

MIT. Copyright (c) 2026 Banrox Inc.
