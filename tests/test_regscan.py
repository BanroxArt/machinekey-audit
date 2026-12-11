from __future__ import annotations

from machinekeyaudit.fingerprint import Fingerprinter
from machinekeyaudit.regscan import decode_reg, scan_reg

from .conftest import reg_export


def test_utf16_export_with_continuations(fp: Fingerprinter) -> None:
    blob = bytes(range(200))
    vals, err = scan_reg(reg_export({"AutoGenKeyV4": blob, "AutoGenKey": b"\x01\x02"}), "h", "a.reg", fp)
    assert err is None
    assert [(v.name, v.length) for v in vals] == [("AutoGenKeyV4", 200), ("AutoGenKey", 2)]
    assert vals[0].fingerprint == fp.blob(blob)
    assert vals[0].line == 4 and vals[1].line > vals[0].line


def test_other_keys_and_values_ignored(fp: Fingerprinter) -> None:
    text = (
        b"Windows Registry Editor Version 5.00\r\n\r\n"
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Other]\r\n"
        b'"AutoGenKeyV4"=hex:01,02\r\n'
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\ASP.NET\\4.0.30319.0\\AutoGenKeys\\S-1-5-82-1]\r\n"
        b'"AutoGenKeyV4"=hex:0a,0b\r\n'
        b'"AutoGenKeyCreationTime"=hex(b):00,00\r\n'
        b'"AutoGenKeyFormat"=dword:00000001\r\n'
        b'"AutoGenKeyV9"="text"\r\n'
        b"[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\ASP.NET\\Gone]\r\n"
        b'"AutoGenKeyV4"=hex:ff\r\n'
    )
    vals, err = scan_reg(text, "h", "a.reg", fp)
    assert err is None
    assert len(vals) == 1 and vals[0].key_path.endswith("S-1-5-82-1") and vals[0].length == 2


def test_regedit4_cp1252(fp: Fingerprinter) -> None:
    text = 'REGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\Microsoft\\ASP.NET\\2.0.50727.0]\n"AutoGenKey"=hex:01\n'
    vals, err = scan_reg(text.encode() + b"; caf\xe9\n", "h", "a.reg", fp)
    assert err is None and len(vals) == 1


def test_utf8_bom(fp: Fingerprinter) -> None:
    data = b"\xef\xbb\xbf" + reg_export({"AutoGenKeyV4": b"\x01"}).decode("utf-16").lstrip("\ufeff").encode()
    vals, err = scan_reg(data, "h", "a.reg", fp)
    assert err is None and len(vals) == 1


def test_not_a_reg_file(fp: Fingerprinter) -> None:
    vals, err = scan_reg(b"hello", "h", "a.reg", fp)
    assert vals == [] and err and "header" in err


def test_bad_hex(fp: Fingerprinter) -> None:
    text = (
        "Windows Registry Editor Version 5.00\n[HKEY_USERS\\x\\Software\\Microsoft\\ASP.NET\\4]\n"
        '"AutoGenKeyV4"=hex:0g\n'
    )
    vals, err = scan_reg(text.encode(), "h", "a.reg", fp)
    assert vals == [] and err and "bad hex" in err


def test_trailing_continuation_at_eof(fp: Fingerprinter) -> None:
    text = (
        'Windows Registry Editor Version 5.00\n[HKEY_USERS\\Microsoft\\ASP.NET\\4]\n"AutoGenKeyV4"=hex:01,\\'
    )
    vals, err = scan_reg(text.encode(), "h", "a.reg", fp)
    assert err is None and vals[0].length == 1


def test_decode_utf16_be() -> None:
    assert decode_reg("\ufeffREGEDIT4".encode("utf-16-be")).lstrip("\ufeff") == "REGEDIT4"
