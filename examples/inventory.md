# machinekey-audit inventory report

Generated 2026-12-13T23:53:44+00:00 by machinekey-audit 0.1.0. Fingerprints are HMAC-SHA256 truncated to 16 hex digits, salt `cd33c7e89b15` (random, this run only); compare them only with reports that show the same salt id. No key values are in this report.

Findings: 0 critical, 1 high, 7 medium, 2 low, 0 info.

## Findings

| Severity | Rule | Finding | Where |
|---|---|---|---|
| high | MKA103 | Same key on different applications | `web01:inetpub/wwwroot/admin/web.config:4 validationKey` (+2 more) |
| medium | MKA104 | Same key on several hosts (farm-shaped) | `web01:inetpub/wwwroot/shop/web.config:4 decryptionKey` (+1 more) |
| medium | MKA105 | Explicit key stored in plaintext | `web01:inetpub/wwwroot/admin/web.config:4` |
| medium | MKA105 | Explicit key stored in plaintext | `web01:inetpub/wwwroot/shop/web.config:4` |
| medium | MKA105 | Explicit key stored in plaintext | `web02:inetpub/wwwroot/shop/web.config:4` |
| medium | MKA107 | Key material in an XML comment | `web02:Framework64/v4.0.30319/Config/web.config:4 (in a comment)` |
| medium | MKA108 | Key material in a backup copy of a config file | `web01:inetpub/wwwroot/admin/web.config.bak:4` |
| medium | MKA112 | Legacy decryption algorithm 3DES | `web01:inetpub/wwwroot/admin/web.config:4` |
| low | MKA111 | validation=SHA1 means HMACSHA1 | `web01:inetpub/wwwroot/admin/web.config:4` |
| low | MKA117 | AutoGenerate without IsolateApps | `web02:Framework64/v4.0.30319/Config/web.config:5` |

### Details

- **MKA103 Same key on different applications.** Key k:c535fe60b262e81a is configured for 2 different application paths on 2 host(s). Stealing it from any one of them gives ViewState forgery on all. Source: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
  - `web01:inetpub/wwwroot/admin/web.config:4 validationKey`
  - `web01:inetpub/wwwroot/shop/web.config:4 validationKey`
  - `web02:inetpub/wwwroot/shop/web.config:4 validationKey`
- **MKA104 Same key on several hosts (farm-shaped).** Key k:ad3128bb36ae8ed7 is used for the same application path on 2 hosts: web01, web02. That is how a web farm is meant to work, but rotation has to reach every node with the same new value, and one exposed node exposes the farm. Source: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  - `web01:inetpub/wwwroot/shop/web.config:4 decryptionKey`
  - `web02:inetpub/wwwroot/shop/web.config:4 decryptionKey`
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

### tree: 2 host(s), 5 config file(s), 1 .reg file(s)

| Host | File | Line | Location | validation | decryption | validationKey | decryptionKey | Protected |
|---|---|---|---|---|---|---|---|---|
| web01 | inetpub/wwwroot/admin/web.config | 4 |  | SHA1 | 3DES | explicit `k:c535fe60b262e81a`, 64 hex | explicit `k:da688da26c18a7ce`, 48 hex |  |
| web01 | inetpub/wwwroot/admin/web.config.bak (backup) | 4 |  | HMACSHA256 | AES | explicit `k:c535fe60b262e81a`, 64 hex | explicit `k:da688da26c18a7ce`, 48 hex |  |
| web01 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:c535fe60b262e81a`, 64 hex | explicit `k:ad3128bb36ae8ed7`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config (comment) | 4 |  | HMACSHA256 | AES | explicit `k:61978445d081fcc2`, 64 hex | explicit `k:2e50524f7a0661ab`, 64 hex |  |
| web02 | Framework64/v4.0.30319/Config/web.config | 5 |  | HMACSHA256 (default) | Auto (default) | auto | default (IsolateApps) |  |
| web02 | inetpub/wwwroot/shop/web.config | 4 |  | HMACSHA256 | AES | explicit `k:c535fe60b262e81a`, 64 hex | explicit `k:ad3128bb36ae8ed7`, 64 hex |  |

| Host | .reg file | Line | Value | Bytes | Fingerprint |
|---|---|---|---|---|---|
| web02 | aspnet-hklm.reg | 4 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-0000` AutoGenKeyV4 | 40 | `b:430eea00a8331300` |

Engineering checklist, not legal advice. Triage output is not proof of compromise.
