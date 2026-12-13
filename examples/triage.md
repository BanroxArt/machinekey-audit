# machinekey-audit triage report

Generated 2026-12-13T23:53:44+00:00 by machinekey-audit 0.1.0.

## Webshell triage (triage only, not proof)

Cutoff 2026-12-08T00:00:00+00:00; 6 triage file(s) seen (page, handler, assembly, compiled and config files), 3 listed, 0 IOC match(es). Normal compilation and deployments also produce new files, and an attacker can set any mtime, so an empty list does not clear a host.

| Root | Path | Size | mtime (UTC) | Why | SHA-256 |
|---|---|---|---|---|---|
| inetpub | wwwroot/admin/web.config | 304 | 2026-12-09T20:00:00+00:00 | modified on or after cutoff; config file or backup copy; check what changed, compare with the snapshot diff |  |
| inetpub | wwwroot/aspnet_client/_vti_1a2b3c.aspx | 25 | 2023-11-14T22:13:20+00:00 | name matches _vti_<6hex>.aspx (Huntress) |  |
| inetpub | wwwroot/shop/upload.ashx | 17 | 2026-12-09T20:00:00+00:00 | modified on or after cutoff |  |

Engineering checklist, not legal advice. Triage output is not proof of compromise.
