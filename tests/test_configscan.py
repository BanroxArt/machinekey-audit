from __future__ import annotations

from machinekeyaudit.configscan import key_field, scan_config
from machinekeyaudit.disclosed import DisclosedKeys
from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.model import KeyMode, MachineKeyRecord

from .conftest import fake_key, machine_key, web_config


def scan(
    text: str | bytes, fp: Fingerprinter, disclosed: DisclosedKeys | None = None
) -> tuple[list[MachineKeyRecord], str | None]:
    data = text.encode() if isinstance(text, str) else text
    return scan_config(data, "h", "web.config", fp, disclosed)


def test_explicit_keys(fp: Fingerprinter) -> None:
    v, d = fake_key("v"), fake_key("d", 48)
    recs, err = scan(web_config(machine_key(v, d, "HMACSHA512", "AES")), fp)
    assert err is None and len(recs) == 1
    r = recs[0]
    assert r.validation_key.mode is KeyMode.EXPLICIT and r.validation_key.hex_len == 64
    assert r.decryption_key.hex_len == 48
    assert r.validation_key.fingerprint == fp.key(v)
    assert (r.validation, r.decryption) == ("HMACSHA512", "AES")
    assert r.validation_explicit and r.decryption_explicit
    assert r.element_path == "configuration/system.web/machineKey"
    assert r.line == 4 and r.location is None and not r.protected


def test_defaults_when_attributes_absent(fp: Fingerprinter) -> None:
    recs, _ = scan(web_config(machine_key(validation=None, decryption=None)), fp)
    r = recs[0]
    assert r.validation_key.mode is KeyMode.DEFAULT and r.validation_key.isolated
    assert (r.validation, r.decryption) == ("HMACSHA256", "Auto")
    assert not r.validation_explicit and not r.decryption_explicit
    assert r.uses_auto()


def test_autogenerate_modifiers(fp: Fingerprinter) -> None:
    assert key_field("AutoGenerate", fp, None).modifiers == ()
    assert not key_field("AutoGenerate", fp, None).isolated
    k = key_field("AutoGenerate, IsolateApps,IsolateByAppId", fp, None)
    assert k.mode is KeyMode.AUTO and k.modifiers == ("IsolateApps", "IsolateByAppId") and k.isolated
    assert key_field("autogenerate,isolatebyappid", fp, None).isolated


def test_malformed_and_empty(fp: Fingerprinter) -> None:
    m = key_field("not-a-key!", fp, None)
    assert m.mode is KeyMode.MALFORMED and m.fingerprint
    e = key_field("   ", fp, None)
    assert e.mode is KeyMode.MALFORMED and e.fingerprint is None


def test_location_path(fp: Fingerprinter) -> None:
    text = web_config(machine_key(fake_key("x"), fake_key("y")), location="Default Web Site/shop")
    r = scan(text, fp)[0][0]
    assert r.location == "Default Web Site/shop"
    assert r.element_path == "configuration/location/system.web/machineKey"
    assert 'location="Default Web Site/shop"' in r.where


def test_empty_location_path_is_not_none(fp: Fingerprinter) -> None:
    text = web_config(machine_key(), location="")
    assert scan(text, fp)[0][0].location == ""


def test_protected_section(fp: Fingerprinter) -> None:
    def cfg(cipher: str) -> str:
        return (
            "<configuration><system.web>"
            '<machineKey configProtectionProvider="RsaProtectedConfigurationProvider">'
            '<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#"><CipherData>'
            f"<CipherValue>{cipher}</CipherValue></CipherData></EncryptedData>"
            "</machineKey></system.web></configuration>"
        )

    a = scan(cfg("QUJD\n  REVG"), fp)[0][0]
    b = scan(cfg("QUJDREVG"), fp)[0][0]
    c = scan(cfg("WFla"), fp)[0][0]
    assert a.protected and a.protection_provider == "RsaProtectedConfigurationProvider"
    assert a.validation_key.mode is KeyMode.PROTECTED and not a.uses_auto()
    assert a.cipher_fingerprint == b.cipher_fingerprint != c.cipher_fingerprint
    assert a.explicit_fingerprints() == []


def test_protected_without_cipher_value(fp: Fingerprinter) -> None:
    text = (
        '<configuration><system.web><machineKey configProtectionProvider="P" /></system.web></configuration>'
    )
    r = scan(text, fp)[0][0]
    assert r.protected and r.cipher_fingerprint is None


def test_doctype_and_entities_refused(fp: Fingerprinter) -> None:
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        "<configuration>&lol2;</configuration>"
    )
    recs, err = scan(bomb, fp)
    assert recs == [] and err and "DOCTYPE" in err
    ext = '<?xml version="1.0"?><!DOCTYPE c SYSTEM "file:///etc/passwd"><configuration/>'
    assert "DOCTYPE" in (scan(ext, fp)[1] or "")


def test_broken_xml_drops_partial_records(fp: Fingerprinter) -> None:
    text = web_config(machine_key(fake_key("x"))).replace("</configuration>", "")
    recs, err = scan(text, fp)
    assert recs == [] and err and err.startswith("XML error")


def test_windows_1252_declared(fp: Fingerprinter) -> None:
    text = web_config("<!-- caf\u00e9 -->", machine_key(fake_key("x"))).replace("utf-8", "windows-1252")
    recs, err = scan(text.encode("cp1252"), fp)
    assert err is None and recs[0].validation_key.fingerprint == fp.key(fake_key("x"))


def test_unknown_codec(fp: Fingerprinter) -> None:
    text = web_config(machine_key()).replace("utf-8", "x-no-such-codec")
    recs, err = scan(text, fp)
    assert recs == [] and err and "cannot decode" in err


def test_multibyte_encoding_falls_back_to_python_codec(fp: Fingerprinter) -> None:
    text = web_config("<!-- \u8a2d\u5b9a -->", machine_key(fake_key("x"))).replace("utf-8", "shift_jis")
    recs, err = scan(text.encode("shift_jis"), fp)
    assert err is None and recs[0].validation_key.fingerprint == fp.key(fake_key("x"))
    broken = text.replace("</configuration>", "")
    assert (scan(broken.encode("shift_jis"), fp)[1] or "").startswith("XML error")
    undecodable = text.encode("shift_jis") + b"\x81"
    assert "cannot decode" in (scan(undecodable, fp)[1] or "")


def test_utf16_with_bom(fp: Fingerprinter) -> None:
    text = web_config(machine_key(fake_key("x"))).replace("utf-8", "utf-16")
    recs, err = scan(b"\xff\xfe" + text.encode("utf-16-le"), fp)
    assert err is None and len(recs) == 1


def test_commented_keys(fp: Fingerprinter) -> None:
    text = web_config(
        "<!-- old farm key, do not use\n"
        + machine_key(fake_key("old1"))
        + "\n"
        + machine_key(fake_key("old2"))
        + " -->",
        "<!-- validationKey='AutoGenerate' -->",
        "<!-- nothing here -->",
        machine_key(),
    )
    recs, err = scan(text, fp)
    assert err is None
    comments = [r for r in recs if r.in_comment]
    assert [r.validation_key.fingerprint for r in comments] == [
        fp.key(fake_key("old1")),
        fp.key(fake_key("old2")),
    ]
    assert [r.line for r in comments] == [5, 6]
    assert [r.ordinal for r in comments] == [0, 1]
    live = [r for r in recs if not r.in_comment]
    assert len(live) == 1 and live[0].ordinal == 0
    assert not comments[0].uses_auto()


def test_config_source_and_prefixed_names(fp: Fingerprinter) -> None:
    text = (
        '<configuration xmlns:x="urn:x"><system.web>'
        '<machineKey configSource="mk.config" /><x:machineKey validationKey="AutoGenerate" />'
        "</system.web></configuration>"
    )
    recs, _ = scan(text, fp)
    assert recs[0].config_source == "mk.config"
    assert recs[1].validation_key.mode is KeyMode.AUTO


def test_config_source_target_file(fp: Fingerprinter) -> None:
    recs, _ = scan(machine_key(fake_key("x")), fp)
    assert recs[0].element_path == "machineKey"


def test_disclosed_flag(fp: Fingerprinter) -> None:
    import hashlib

    v = fake_key("public")
    lst = DisclosedKeys(frozenset({hashlib.sha256(v.upper().encode()).hexdigest()}), "list")
    r = scan(web_config(machine_key(v.lower(), fake_key("d"))), fp, disclosed=lst)[0][0]
    assert r.validation_key.disclosed and not r.decryption_key.disclosed
    m = key_field("zz" + v, fp, lst)
    assert m.mode is KeyMode.MALFORMED and not m.disclosed
