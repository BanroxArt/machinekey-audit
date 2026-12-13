# Changelog

## 0.1.0 (2026-12-13)

First release.

- `inventory`: every `<machineKey>` in a copied tree of .NET config files, per host, with location path, algorithms, key mode (default, AutoGenerate, explicit, malformed, protected) and HMAC-SHA256 fingerprints of key values under a per-run or file salt. Keys in XML comments and in backup copies are found too. Rules MKA101 to MKA117: publicly disclosed keys (against Microsoft's MachineKeys.csv, offline), keys committed to git, one key on several applications or hosts, plaintext keys, legacy algorithms and key lengths per the machineKey schema page, AutoGenerate without IsolateApps.
- `diff`: pre-patch against post-rotation. Unchanged explicit keys wherever they moved (MKA201), unchanged encrypted sections (MKA202), unchanged AutoGenKey registry values from .reg exports (MKA203), hosts on auto-generated keys with no registry evidence (MKA204), removed elements, sections encrypted between snapshots, missing hosts.
- `triage`: .aspx, .ashx, .asmx, .dll and .compiled files, plus .config files and their backup copies, modified on or after a cutoff (default 2026-12-08 UTC, the first exploitation Huntress later reported), `_vti_<6hex>.aspx` names regardless of mtime, optional SHA-256 IOC matching. Triage only.
- `salt`: creates a mode-600 salt file so fingerprints compare across runs.
- JSON and Markdown reports; exit codes 0, 1, 2, 3.
- Config parsing refuses DOCTYPE and entity declarations; symbolic links are never followed; git is run read-only with external diff and textconv disabled.
