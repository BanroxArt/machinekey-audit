# Sources

Read on Friday, December 11, 2026, between about 9:15 and 9:45 AM PT. The CISA and Huntress pages were read again on Sunday, December 13, 2026, at about 3:50 PM PT. The exact sentences the code and README rely on are in `src/machinekeyaudit/sources.py` and were checked word for word against saved copies of each page. Inline code formatting on the Huntress page is dropped in quotes.

How each page was read:

- CISA, Microsoft Tech Community, Microsoft Learn, the Microsoft Security Blog and the .NET Blog: plain HTTPS GET from our build machine, HTTP 200, HTML saved and stripped to text.
- Huntress: on December 11 a plain GET returned HTTP 403. The page was read through a web-fetch service that renders it to Markdown, and that copy was saved and used for every Huntress quote. The post is live-updated; that copy has updates through "Update #6: 12/10 @ 4:27pm ET". On December 13 a plain HTTPS GET returned HTTP 200; the page then had updates through "Update #8: 12/12 @ 11:40AM ET", and the later server count and start date below come from that copy.
- github.com/microsoft/mstic: raw file downloads, HTTP 200.

## The incident

- **Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching.** CISA alert, December 10, 2026, last revised December 11, 2026, when CISA added CVE-2026-105519. The earlier singular slug, `.../critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching`, redirects to this URL.
  https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching
  CVE-2026-142748 ("NemesIIS"), a code-injection vulnerability allowing unauthenticated remote code execution in ASP.NET on .NET Framework under IIS; KEV addition on December 9, 2026; the actions: apply the December 8 updates, restart and verify the version; WAF rules as a temporary control; check third-party applications; rotate machine keys after patching on internet-facing or potentially exposed IIS servers and restart IIS; review WAF, reverse-proxy and IIS logs including HTTPERR.

- **Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET.** Huntress blog, first published December 9, 2026, updated through December 12.
  https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
  The summary says exploitation "started on December 9", while Updates #7 and #8 refer to "the first exploitation we observed on December 8"; 3,247 servers in Huntress partner environments as of December 10 at 21:16 UTC, and at least 3,395 servers in about 3,066 organizations under 1,584 partners as of December 12 at 13:33 UTC; webshells, cryptominers and credential theft; the in-memory DLL that steals machine keys including auto-generated ones, described in Update #3 for one wave that "impacted 29 hosts" running Remote Desktop gateways and RD Web Access; ViewState forgery with a stolen key and re-entry after patching; machineKey regeneration as the remediation; the `findstr` and `reg query` commands attackers used to find keys (including `AutoGenKeyV4` and `AutoGenKeys`); `_vti_<6hex>.aspx` webshells in writable subfolders; `App_Web_*.dll` writes not being proof on their own; a webshell with an 18-year-old modified date; monitoring Temporary ASP.NET Files and any custom `tempDirectory`; the separate iis2bleed (CVE-2026-145705) note and the note on CVE-2026-105519, which Huntress calls "a separate, native IIS flaw", both ending in key rotation.
  The TechTarget write-up's claim that stolen keys allow ViewState forgery after patching was checked against this primary source (the "forge ViewState" and "even after a patch has been applied" sentences) and is quoted from Huntress, not from TechTarget.

- **Addressing NemesIIS (CVE-2026-142748): upgrade guidance and Azure WAF mitigations.** Microsoft Tech Community, Azure Network Security Blog, December 8, 2026, updated December 10.
  https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359
  The vulnerability mechanism (crafted characters in the request path breaking out of compiler directives in generated source) and that the .NET Framework security update is the primary remediation, WAF rules a supplement. This page says nothing about machine keys; the rotation step comes from CISA and Huntress.

## Machine keys

- **machineKey Element (ASP.NET Settings Schema).** Microsoft Learn, .NET Framework 4 documentation (previous-versions archive, undated).
  https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)
  Attribute values and defaults (`validation` HMACSHA256, `decryption` Auto meaning AES, keys `AutoGenerate,IsolateApps`); what AutoGenerate and IsolateApps mean; the legacy notes on MD5, DES and 3DES; the SHA1 note; that AES or 3DES as a validation value means HMACSHA1 is used for validation; the key length table. These are the only basis for MKA110 to MKA117.

- **Code injection attacks using publicly disclosed ASP.NET machine keys.** Microsoft Threat Intelligence, Microsoft Security Blog, February 6, 2025.
  https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
  Over 3,000 publicly disclosed keys usable for ViewState code injection; do not copy keys from public sources and rotate regularly; farms need the same new values on every server; removing `<machineKey>` reverts to the auto-generated keys in the registry; encrypt machineKey and connectionStrings at deployment; rotation alone does not remove persistence; SharePoint's own key management.

- **Cryptographic Improvements in ASP.NET 4.5, pt. 1.** Microsoft .NET Blog (Levi Broderick), October 22, 2012.
  https://devblogs.microsoft.com/dotnet/cryptographic-improvements-in-asp-net-4-5-pt-1/
  The `IsolateByAppId` modifier, and that an application with no explicit key gets `AutoGenerate,IsolateApps`.

- **RapidReleaseTI: MachineKeyScan.ps1 and MachineKeys.csv.** Microsoft Threat Intelligence Center, github.com/microsoft/mstic, licence CC BY 4.0 (the repository's LICENSE file). `MachineKeyScan.ps1` is version 1.2; `MachineKeys.csv` had 3,713 rows after its header when read.
  https://github.com/microsoft/mstic/tree/master/RapidReleaseTI
  The hash format: SHA-256 over UTF-8 of the upper-cased key, as lower-case hex, in two columns. The list is not bundled; `--disclosed` reads a copy you download.

## Existing tooling

- **offseq/nemesiis-check.** GitHub, MIT licence. Its description, read through the GitHub API: "NemesIIS (CVE-2026-142748) exposure and detection toolkit: host patch check, external ASP.NET Framework scanner, IIS/HTTPERR log hunter, Sentinel and Splunk queries." machinekey-audit does none of those things.
  https://github.com/offseq/nemesiis-check
