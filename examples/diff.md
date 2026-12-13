# machinekey-audit diff report

Generated 2026-12-13T23:53:44+00:00 by machinekey-audit 0.1.0. Fingerprints are HMAC-SHA256 truncated to 16 hex digits, salt `4fa46b0110ae` (random, this run only); compare them only with reports that show the same salt id. No key values are in this report.

Findings: 0 critical, 2 high, 8 medium, 2 low, 0 info.

## Key changes: some keys unchanged or not comparable

- Explicit keys: 6 before, 6 after; 2 unchanged, 4 changed in place, 0 new, 0 element(s) removed.
- Encrypted sections: 0 unchanged, 0 changed (changed ciphertext is consistent with a new key; it does not show that the key is new).
- AutoGenKey registry values: 0 unchanged, 1 changed.
- Hosts relying on auto-generated keys with no before/after registry evidence: none.
- Hosts missing from the post snapshot: none.
- A config change takes effect after IIS (or the host) restarts; files cannot show that.

## Findings

| Severity | Rule | Finding | Where |
|---|---|---|---|
| high | MKA201 | Key unchanged since the pre snapshot | `web01:inetpub/wwwroot/admin/web.config:4 decryptionKey` (+2 more) |
| high | MKA201 | Key unchanged since the pre snapshot | `web01:inetpub/wwwroot/admin/web.config:4 validationKey` (+4 more) |
| medium | MKA104 | Same key on several hosts (farm-shaped) | `web01:inetpub/wwwroot/shop/web.config:4 decryptionKey` (+1 more) |
| medium | MKA104 | Same key on several hosts (farm-shaped) | `web01:inetpub/wwwroot/shop/web.config:4 validationKey` (+1 more) |
| medium | MKA105 | Explicit key stored in plaintext | `web01:inetpub/wwwroot/admin/web.config:4` |
| medium | MKA105 | Explicit key stored in plaintext | `web01:inetpub/wwwroot/shop/web.config:4` |
| medium | MKA105 | Explicit key stored in plaintext | `web02:inetpub/wwwroot/shop/web.config:4` |
| medium | MKA107 | Key material in an XML comment | `web02:Framework64/v4.0.30319/Config/web.config:4 (in a comment)` |
| medium | MKA108 | Key material in a backup copy of a config file | `web01:inetpub/wwwroot/admin/web.config.bak:4` |
| medium | MKA112 | Legacy decryption algorithm 3DES | `web01:inetpub/wwwroot/admin/web.config:4` |
| low | MKA111 | validation=SHA1 means HMACSHA1 | `web01:inetpub/wwwroot/admin/web.config:4` |
| low | MKA117 | AutoGenerate without IsolateApps | `web02:Framework64/v4.0.30319/Config/web.config:5` |

### Details

- **MKA201 Key unchanged since the pre snapshot.** decryptionKey k:ff1d97a6c7963c3d in the post snapshot already existed in the pre snapshot (2 place(s)). An attacker who took the old key still has this one. Source: https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching
  - `web01:inetpub/wwwroot/admin/web.config:4 decryptionKey`
  - `pre: web01:inetpub/wwwroot/admin/web.config.bak:4 decryptionKey`
  - `pre: web01:inetpub/wwwroot/admin/web.config:4 decryptionKey`
- **MKA201 Key unchanged since the pre snapshot.** validationKey k:dfeba24418be9469 in the post snapshot already existed in the pre snapshot (4 place(s)). An attacker who took the old key still has this one. Source: https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching
  - `web01:inetpub/wwwroot/admin/web.config:4 validationKey`
  - `pre: web01:inetpub/wwwroot/admin/web.config.bak:4 validationKey`
  - `pre: web01:inetpub/wwwroot/admin/web.config:4 validationKey`
  - `pre: web01:inetpub/wwwroot/shop/web.config:4 validationKey`
  - `pre: web02:inetpub/wwwroot/shop/web.config:4 validationKey`
- **MKA104 Same key on several hosts (farm-shaped).** Key k:de7993fc0e69502e is used for the same application path on 2 hosts: web01, web02. That is how a web farm is meant to work, but rotation has to reach every node with the same new value, and one exposed node exposes the farm. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web01:inetpub/wwwroot/shop/web.config:4 decryptionKey`
  - `web02:inetpub/wwwroot/shop/web.config:4 decryptionKey`
- **MKA104 Same key on several hosts (farm-shaped).** Key k:97a172cd8e45a097 is used for the same application path on 2 hosts: web01, web02. That is how a web farm is meant to work, but rotation has to reach every node with the same new value, and one exposed node exposes the farm. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web01:inetpub/wwwroot/shop/web.config:4 validationKey`
  - `web02:inetpub/wwwroot/shop/web.config:4 validationKey`
- **MKA105 Explicit key stored in plaintext.** validationKey and decryptionKey sit unencrypted in the file. Microsoft recommends encrypting the machineKey section at deployment so the values never exist in plaintext on disk. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web01:inetpub/wwwroot/admin/web.config:4`
- **MKA105 Explicit key stored in plaintext.** validationKey and decryptionKey sit unencrypted in the file. Microsoft recommends encrypting the machineKey section at deployment so the values never exist in plaintext on disk. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web01:inetpub/wwwroot/shop/web.config:4`
- **MKA105 Explicit key stored in plaintext.** validationKey and decryptionKey sit unencrypted in the file. Microsoft recommends encrypting the machineKey section at deployment so the values never exist in plaintext on disk. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web02:inetpub/wwwroot/shop/web.config:4`
- **MKA107 Key material in an XML comment.** A commented-out <machineKey> still carries validationKey and decryptionKey. ASP.NET ignores it; an attacker searching config files for machineKey does not. Source: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
  - `web02:Framework64/v4.0.30319/Config/web.config:4 (in a comment)`
- **MKA108 Key material in a backup copy of a config file.** inetpub/wwwroot/admin/web.config.bak is not a live config name but holds validationKey and decryptionKey in plaintext. Source: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
  - `web01:inetpub/wwwroot/admin/web.config.bak:4`
- **MKA112 Legacy decryption algorithm 3DES.** The schema page says this algorithm is included only for legacy purposes. Source: https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)
  - `web01:inetpub/wwwroot/admin/web.config:4`
- **MKA111 validation=SHA1 means HMACSHA1.** The schema page reserves HMACSHA1 for the case where validation is set to AES for view-state encryption, and otherwise points to HMACSHA256, HMACSHA384 or HMACSHA512. Source: https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)
  - `web01:inetpub/wwwroot/admin/web.config:4`
- **MKA117 AutoGenerate without IsolateApps.** validationKey uses AutoGenerate with no IsolateApps or IsolateByAppId modifier, so applications that read the same auto-generated key share it instead of each deriving its own. Source: https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)
  - `web02:Framework64/v4.0.30319/Config/web.config:5`

## Inventory

### pre: 2 host(s), 5 config file(s), 1 .reg file(s)

| Host | File | Line | Location | validation | decryption | validationKey | decryptionKey | Protected |
|---|---|---|---|---|---|---|---|---|
| web01 | inetpub/wwwroot/admin/web.config | 4 |  | SHA1 | 3DES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:ff1d97a6c7963c3d`, 48 hex |  |
| web01 | inetpub/wwwroot/admin/web.config.bak (backup) | 4 |  | HMACSHA256 | AES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:ff1d97a6c7963c3d`, 48 hex |  |
| web01 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:99cd5be9012a727d`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config (comment) | 4 |  | HMACSHA256 | AES | explicit `k:b12034a63a0c2d7a`, 64 hex | explicit `k:bfcb11ab25084432`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config | 5 |  | HMACSHA256 (default) | Auto (default) | auto | default (IsolateApps) |  |
| web02 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:99cd5be9012a727d`, 64 hex |  |

| Host | .reg file | Line | Value | Bytes | Fingerprint |
|---|---|---|---|---|---|
| web02 | aspnet-hklm.reg | 4 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-0000` AutoGenKeyV4 | 40 | `b:80ce79efc55d5d62` |

### post: 2 host(s), 5 config file(s), 1 .reg file(s)

| Host | File | Line | Location | validation | decryption | validationKey | decryptionKey | Protected |
|---|---|---|---|---|---|---|---|---|
| web01 | inetpub/wwwroot/admin/web.config | 4 |  | SHA1 | 3DES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:ff1d97a6c7963c3d`, 48 hex |  |
| web01 | inetpub/wwwroot/admin/web.config.bak (backup) | 4 |  | HMACSHA256 | AES | explicit `k:dfeba24418be9469`, 64 hex | explicit `k:ff1d97a6c7963c3d`, 48 hex |  |
| web01 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:97a172cd8e45a097`, 64 hex | explicit `k:de7993fc0e69502e`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config (comment) | 4 |  | HMACSHA256 | AES | explicit `k:b12034a63a0c2d7a`, 64 hex | explicit `k:bfcb11ab25084432`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config | 5 |  | HMACSHA256 (default) | Auto (default) | auto | default (IsolateApps) |  |
| web02 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:97a172cd8e45a097`, 64 hex | explicit `k:de7993fc0e69502e`, 64 hex |  |

| Host | .reg file | Line | Value | Bytes | Fingerprint |
|---|---|---|---|---|---|
| web02 | aspnet-hklm.reg | 4 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-0000` AutoGenKeyV4 | 40 | `b:c299f5bffbc07f99` |

Engineering checklist, not legal advice. Triage output is not proof of compromise.
