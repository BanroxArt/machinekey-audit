---
name: machinekey-audit
description: Inventory ASP.NET machineKey settings in a copied IIS config tree and show whether each configured key, or each auto-generated key value in copied registry exports, changed between a pre-patch and a post-rotation snapshot after CVE-2026-142748 (NemesIIS), without ever printing key material.
---

# machinekey-audit

Use this when someone has patched IIS/ASP.NET servers for CVE-2026-142748 and needs to know whether the machine keys changed after the patch, which is the rotation CISA asks for on internet-facing or potentially exposed IIS servers, or wants a list of where machine keys live across a set of servers.

Do not use it for patch status, network scanning or log hunting; offseq/nemesiis-check does those.

## Steps

1. Ask for two snapshots taken the same way, one before the patch window and one after rotation and restart: `<root>/<hostname>/...` with every .config file (site, app, machine.config, root web.config, applicationHost.config, backups) and regedit exports of each `...\Microsoft\ASP.NET` key. Treat the snapshots as secret.
2. `machinekey-audit salt run.salt` once, then pass `--salt-file run.salt` to every run so reports compare.
3. If the user has Microsoft's `MachineKeys.csv` (github.com/microsoft/mstic, RapidReleaseTI), pass it with `--disclosed`. Do not download it yourself unless asked.
4. `machinekey-audit diff PRE POST --salt-file run.salt --json diff.json --md diff.md`. Never write reports inside PRE or POST.
5. Read `summary.diff.rotation_shown` in the JSON. True means no unchanged or uncomparable key was found in scope. It does not show that IIS was restarted, that old sessions were invalidated, or that a changed value is a fresh random key. If false, list the MKA201-MKA208 findings with their `where` entries. MKA204 means the host uses auto-generated keys and needs registry exports before anything can be shown.
6. Optionally `machinekey-audit triage <webroot> <Temporary ASP.NET Files>`. The default cutoff is 2026-12-08 UTC, the first exploitation Huntress later reported; pass an earlier `--since` if the host may have been exposed before that. The list includes .config files modified after the cutoff. Call the output triage. Never say a host is clean because the list is empty.

## Rules for the agent

- Never open, cat or quote config files or .reg files from the snapshot in your answer; they contain key material. Work only from the reports.
- Fingerprints are comparable only between reports with the same `salt_id`.
- Exit 1 means findings at or above `--fail-on`; exit 3 means some input could not be read; exit 2 is a usage error.
- A diff in which every key changed says nothing about persistence. Microsoft says rotation alone does not remove backdoors.
