"""Primary sources and the exact sentences the code and docs rely on.

Quotes are copied as published (curly apostrophes written as escapes). Inline
code formatting on the Huntress page is not part of the quoted text.
``docs/sources.md`` says when and how each page was read.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    publisher: str
    date: str
    url: str


@dataclass(frozen=True)
class Quote:
    source: str
    text: str


SOURCES: dict[str, Source] = {
    "cisa": Source(
        "cisa",
        "Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-12-10",
        "https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching",
    ),
    "huntress": Source(
        "huntress",
        "Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET",
        "Huntress",
        "2026-12-09 (updated through 2026-12-12)",
        "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet",
    ),
    "ms_waf": Source(
        "ms_waf",
        "Addressing NemesIIS (CVE-2026-142748): upgrade guidance and Azure WAF mitigations",
        "Microsoft Tech Community, Azure Network Security Blog",
        "2026-12-08 (updated 2026-12-10)",
        "https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359",
    ),
    "ms_schema": Source(
        "ms_schema",
        "machineKey Element (ASP.NET Settings Schema)",
        "Microsoft Learn (.NET Framework 4 documentation)",
        "undated archive page",
        "https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)",
    ),
    "ms_ti": Source(
        "ms_ti",
        "Code injection attacks using publicly disclosed ASP.NET machine keys",
        "Microsoft Threat Intelligence, Microsoft Security Blog",
        "2025-02-06",
        "https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/",
    ),
    "ms_crypto45": Source(
        "ms_crypto45",
        "Cryptographic Improvements in ASP.NET 4.5, pt. 1",
        "Microsoft .NET Blog",
        "2012-10-22",
        "https://devblogs.microsoft.com/dotnet/cryptographic-improvements-in-asp-net-4-5-pt-1/",
    ),
    "mstic": Source(
        "mstic",
        "RapidReleaseTI/MachineKeyScan.ps1 and MachineKeys.csv",
        "Microsoft Threat Intelligence Center, github.com/microsoft/mstic (CC BY 4.0)",
        "read 2026-12-11",
        "https://github.com/microsoft/mstic/tree/master/RapidReleaseTI",
    ),
}

Q: dict[str, Quote] = {
    # CISA, December 10, 2026
    "cisa_rotate": Quote(
        "cisa",
        "After applying patches on internet-facing or potentially exposed IIS servers, rotate ASP.NET machine keys and then restart IIS (or the host) to apply the change.",
    ),
    "cisa_kev": Quote(
        "cisa",
        "CISA added CVE-2026-142748 to its Known Exploited Vulnerabilities (KEV) Catalog on Dec. 9, 2026.",
    ),
    "cisa_patch": Quote(
        "cisa",
        "Apply Dec. 8, 2026 .NET Framework security updates and restart affected systems, prioritizing internet-facing IIS servers (including hosts with default IIS/ASP.NET configurations).",
    ),
    # Huntress
    "hu_start": Quote("huntress", "The exploitation activity started on December 9."),
    "hu_count": Quote(
        "huntress",
        "As of December 10 at 21:16 UTC, we have seen 3,247 servers (in about 2,945 organizations under 1,656 partners) impacted by NemesIIS exploitation.",
    ),
    "hu_count_latest": Quote(
        "huntress",
        "As of December 12 at 13:33 UTC, we have seen at least 3,395 servers in about 3,066 organizations under 1,584 partners impacted since the first exploitation we observed on December 8.",
    ),
    "hu_wave29": Quote("huntress", "This wave of attacks impacted 29 hosts (between 17:16 and 19:15 UTC)."),
    "hu_key_tokens": Quote(
        "huntress",
        "the theft of machineKey tokens also may provide long-term capability for threat actors to return to machines",
    ),
    "hu_autogen": Quote(
        "huntress",
        "steals the ASP.NET machineKey. That includes the keys that IIS automatically generates, which are often forgotten.",
    ),
    "hu_forge": Quote(
        "huntress",
        "with machineKey access, threat actors can forge ViewState, as machineKey is the cryptographic engine that protects ViewState from being read or tampered with.",
    ),
    "hu_after_patch": Quote(
        "huntress",
        "With this access, a threat actor could potentially get back into environments, even after a patch has been applied.",
    ),
    "hu_regen": Quote(
        "huntress",
        "For organizations impacted by this threat, machineKey regeneration is the best remediation measure here (even if patches have already been applied).",
    ),
    "hu_sessions": Quote(
        "huntress",
        "If key exposure cannot be ruled out, patching NemesIIS must be accompanied by machine-key rotation and invalidation of existing sessions.",
    ),
    "hu_registry": Quote("huntress", "Attackers also query the ASP.NET AutoGenKeys registry store."),
    "hu_vti": Quote(
        "huntress",
        "drop small keyed webshells (_vti_<6hex>.aspx) in subfolders (aspnet_client, system_web, Config, App_Start).",
    ),
    "hu_on_disk": Quote(
        "huntress",
        "restarting IIS would recycle its worker process, but the webshell is a file on disk, so it remains and can run again when IIS processes a request for it.",
    ),
    "hu_app_web": Quote(
        "huntress", "A vbc.exe launch or App_Web_*.dll write by itself is not proof of exploitation."
    ),
    "hu_old_mtime": Quote(
        "huntress",
        "An .ASPX webshell delivered to some machines has a modified date that seems to indicate it is 18 years old.",
    ),
    "hu_tempdir": Quote(
        "huntress",
        "Monitor the default Temporary ASP.NET Files directories and any custom ASP.NET tempDirectory.",
    ),
    "hu_iis2bleed": Quote(
        "huntress",
        "can leak the ASP.NET machine key and is fixed in Microsoft's December cumulative update.",
    ),
    "hu_105519": Quote(
        "huntress",
        "should install the Windows out-of-band update for CVE-2026-105519, reboot, and rotate machine keys.",
    ),
    # Microsoft Tech Community
    "waf_primary": Quote(
        "ms_waf",
        "Applying the .NET Framework security update is the primary way to fully remediate this vulnerability.",
    ),
    # machineKey element schema
    "schema_legacy": Quote(
        "ms_schema",
        "This algorithm is included only for legacy purposes and should only be used if compatibility with earlier versions of ASP.NET is required.",
    ),
    "schema_sha1": Quote(
        "ms_schema",
        "This algorithm should only be used if you need to set this attribute to AES to support view-state encryption. Otherwise, use HMACSHA256, HMACSHA384, or HMACSHA512.",
    ),
    "schema_aes_validation": Quote(
        "ms_schema",
        "If this option is specified for the validation attribute, the HMACSHA1 algorithm is used for validation.",
    ),
    "schema_isolate": Quote(
        "ms_schema",
        "The IsolateApps modifier specifies that ASP.NET generates a unique encrypted key for each application using the application ID of each application.",
    ),
    "schema_vkey_len": Quote(
        "ms_schema",
        "HMACSHA256 requires a 256-bit key (64 hexadecimal characters).",
    ),
    "schema_dkey_len": Quote(
        "ms_schema",
        "The key should be 64 bits (16 hexadecimal characters) long for DES encryption, or 192 bits (48 hexadecimal characters) long for 3DES. For AES, the key can be 128 bits (32 characters), 192 bits (48 characters), or 256 bits (64 characters) long.",
    ),
    "schema_default_validation": Quote(
        "ms_schema",
        "HMACSHA256 Specifies that ASP.NET uses the HMACSHA256 hash algorithm to validate data. This is the default value.",
    ),
    "schema_default_decryption": Quote(
        "ms_schema",
        "Auto Specifies that ASP.NET automatically determines which decryption algorithm to use. This is the default value of this attribute.",
    ),
    # Microsoft Threat Intelligence, February 2025
    "ti_3000": Quote(
        "ms_ti",
        "Microsoft has since identified over 3,000 publicly disclosed keys that could be used for these types of attacks, which are called ViewState code injection attacks.",
    ),
    "ti_rotate": Quote(
        "ms_ti",
        "Microsoft recommends that organizations do not copy keys from publicly available sources and to regularly rotate keys.",
    ),
    "ti_encrypt": Quote(
        "ms_ti",
        "At deployment, encrypt sensitive information like the machineKey and connectionStrings elements in web.config",
    ),
    "ti_farm": Quote(
        "ms_ti", "Ensure that you use the same newly generated values on all servers in the farm."
    ),
    "ti_remove": Quote(
        "ms_ti",
        "In this scenario, removing the <machineKey> element from the configuration will revert the application to the auto-generated values for the ASP.NET machine keys that are stored inside your computer\u2019s registry.",
    ),
    "ti_not_enough": Quote(
        "ms_ti",
        "rotating machine keys will not sufficiently address possible backdoors or persistence methods established by a threat actor or other post-exploitation activity, and additional investigation may be warranted.",
    ),
    # .NET Blog, ASP.NET 4.5 cryptography
    "crypto45_default": Quote(
        "ms_crypto45",
        "If no explicit hex key is specified in an application\u2019s configuration file, then the runtime assumes a default value of AutoGenerate,IsolateApps",
    ),
    "crypto45_appid": Quote(
        "ms_crypto45",
        "The IsolateByAppId flag is understood only by the ASP.NET 4.5, but it can be used regardless of the compatibilityMode setting",
    ),
    # MSTIC checker
    "mstic_hash": Quote(
        "mstic",
        "[System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($validationKey.ToUpper()))",
    ),
}


def cite(key: str) -> str:
    q = Q[key]
    s = SOURCES[q.source]
    return f"\u201c{q.text}\u201d ({s.publisher}, {s.url})"
