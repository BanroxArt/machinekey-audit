"""Find <machineKey> elements in one .NET configuration file.

The parser is expat, driven directly so that every element gets a line number and
so that DOCTYPE and entity declarations can be refused outright: a config file
copied off a compromised server is attacker-controlled input. Real web.config,
machine.config and applicationHost.config files have no DTD.

Attribute names are matched exactly, as System.Configuration does. Key values
go straight into the fingerprinter and are dropped; the records keep only the
mode (default, AutoGenerate, explicit, malformed, protected), the modifiers, the
hex length and the fingerprint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat

from .disclosed import DisclosedKeys
from .fingerprint import Fingerprinter, is_hex, normalise_key
from .model import KeyField, KeyMode, MachineKeyRecord

MAX_CONFIG_BYTES = 32 * 1024 * 1024
DEFAULT_VALIDATION = "HMACSHA256"
DEFAULT_DECRYPTION = "Auto"
DEFAULT_KEY_MODIFIERS = ("IsolateApps",)

_ATTR = re.compile(r"""\b([A-Za-z][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_DECL_ENCODING = re.compile(rb"""^\s*<\?xml[^>]*\bencoding\s*=\s*["']([A-Za-z0-9._-]+)["']""")
_COMMENT_SPLIT = re.compile(r"(?=<\s*machineKey\b)")
_KEY_ATTRS = ("validationKey", "decryptionKey")


class ConfigRejected(Exception):
    pass


def key_field(value: str | None, fp: Fingerprinter, disclosed: DisclosedKeys | None) -> KeyField:
    if value is None:
        return KeyField(KeyMode.DEFAULT, DEFAULT_KEY_MODIFIERS)
    parts = [p.strip() for p in value.split(",")]
    if parts[0].lower() == "autogenerate":
        return KeyField(KeyMode.AUTO, tuple(p for p in parts[1:] if p))
    if value.strip() and is_hex(value):
        return KeyField(
            KeyMode.EXPLICIT,
            fingerprint=fp.key(value),
            hex_len=len(normalise_key(value)),
            disclosed=disclosed.contains(value) if disclosed else False,
        )
    return KeyField(
        KeyMode.MALFORMED,
        fingerprint=fp.key(value) if value.strip() else None,
        disclosed=disclosed.contains(value) if disclosed and value.strip() else False,
    )


@dataclass
class _Open:
    attrs: dict[str, str]
    line: int
    location: str | None
    element_path: str
    depth: int
    cipher: list[str] = field(default_factory=list)


class _Collector:
    def __init__(
        self,
        parser: expat.XMLParserType,
        host: str,
        rel: str,
        backup: bool,
        fp: Fingerprinter,
        disclosed: DisclosedKeys | None,
    ) -> None:
        self.p = parser
        self.host = host
        self.rel = rel
        self.backup = backup
        self.fp = fp
        self.disclosed = disclosed
        self.stack: list[str] = []
        self.locations: list[str | None] = []
        self.open: _Open | None = None
        self.in_cipher_value = False
        self.records: list[MachineKeyRecord] = []
        self.ordinal = 0
        self.comment_ordinal = 0

    def start(self, name: str, attrs: dict[str, str]) -> None:
        local = name.rsplit(":", 1)[-1]
        if local == "location":
            self.locations.append(attrs.get("path", ""))
        else:
            self.locations.append(self.locations[-1] if self.locations else None)
        self.stack.append(local)
        if self.open is None and local == "machineKey":
            path = "/".join(self.stack)
            self.open = _Open(
                dict(attrs), self.p.CurrentLineNumber, self.locations[-1], path, len(self.stack)
            )
        elif self.open is not None and local == "CipherValue":
            self.in_cipher_value = True

    def end(self, name: str) -> None:
        local = name.rsplit(":", 1)[-1]
        if self.open is not None:
            if local == "CipherValue":
                self.in_cipher_value = False
            if local == "machineKey" and len(self.stack) == self.open.depth:
                self.records.append(self._record(self.open))
                self.open = None
        self.stack.pop()
        self.locations.pop()

    def chars(self, data: str) -> None:
        if self.open is not None and self.in_cipher_value:
            self.open.cipher.append(data)

    def comment(self, data: str) -> None:
        if "validationKey" not in data and "decryptionKey" not in data:
            return
        base_line = self.p.CurrentLineNumber
        offset = 0
        for segment in _COMMENT_SPLIT.split(data):
            attrs: dict[str, str] = {}
            for m in _ATTR.finditer(segment):
                attrs.setdefault(m.group(1), m.group(2) if m.group(2) is not None else m.group(3))
            keys = [key_field(attrs.get(a), self.fp, self.disclosed) for a in _KEY_ATTRS]
            if any(k.mode in (KeyMode.EXPLICIT, KeyMode.MALFORMED) and k.fingerprint for k in keys):
                line = base_line + data.count("\n", 0, offset)
                self.records.append(self._from_attrs(attrs, line, None, "(comment)", True))
            offset += len(segment)

    def _record(self, o: _Open) -> MachineKeyRecord:
        return self._from_attrs(o.attrs, o.line, o.location, o.element_path, False, o.cipher)

    def _from_attrs(
        self,
        attrs: dict[str, str],
        line: int,
        location: str | None,
        element_path: str,
        in_comment: bool,
        cipher: list[str] | None = None,
    ) -> MachineKeyRecord:
        provider = attrs.get("configProtectionProvider")
        if provider is not None and not in_comment:
            vkey = dkey = KeyField(KeyMode.PROTECTED)
            blob = "".join("".join(cipher or []).split())
            cipher_fp = self.fp.blob(blob.encode("ascii", "replace")) if blob else None
        else:
            provider = None
            vkey = key_field(attrs.get("validationKey"), self.fp, self.disclosed)
            dkey = key_field(attrs.get("decryptionKey"), self.fp, self.disclosed)
            cipher_fp = None
        if in_comment:
            ordinal = self.comment_ordinal
            self.comment_ordinal += 1
        else:
            ordinal = self.ordinal
            self.ordinal += 1
        return MachineKeyRecord(
            host=self.host,
            file=self.rel,
            line=line,
            ordinal=ordinal,
            location=location,
            element_path=element_path,
            validation=attrs.get("validation", DEFAULT_VALIDATION),
            validation_explicit="validation" in attrs,
            decryption=attrs.get("decryption", DEFAULT_DECRYPTION),
            decryption_explicit="decryption" in attrs,
            compatibility_mode=attrs.get("compatibilityMode"),
            validation_key=vkey,
            decryption_key=dkey,
            protection_provider=provider,
            cipher_fingerprint=cipher_fp,
            config_source=attrs.get("configSource"),
            in_comment=in_comment,
            backup_file=self.backup,
        )


def _refuse(*_args: object) -> None:
    raise ConfigRejected("DOCTYPE or entity declarations are not accepted in config files")


def _parse(
    data: bytes,
    encoding: str | None,
    host: str,
    rel: str,
    backup: bool,
    fp: Fingerprinter,
    disclosed: DisclosedKeys | None,
) -> list[MachineKeyRecord]:
    parser = expat.ParserCreate(encoding)
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    c = _Collector(parser, host, rel, backup, fp, disclosed)
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.StartElementHandler = c.start
    parser.EndElementHandler = c.end
    parser.CharacterDataHandler = c.chars
    parser.CommentHandler = c.comment
    parser.Parse(data, True)
    return c.records


def scan_config(
    data: bytes,
    host: str,
    rel: str,
    fp: Fingerprinter,
    disclosed: DisclosedKeys | None = None,
    backup: bool = False,
) -> tuple[list[MachineKeyRecord], str | None]:
    """Records found in one file, and an error message if the file could not be read in full.

    Records found before a parse error are discarded: a half-read file is reported as
    unreadable rather than as a partial inventory.
    """
    try:
        return _parse(data, None, host, rel, backup, fp, disclosed), None
    except ConfigRejected as exc:
        return [], str(exc)
    except LookupError as exc:
        # pyexpat maps single-byte encodings through Python codecs and raises this for unknown names.
        return [], f"cannot decode: {exc}"
    except expat.ExpatError as exc:
        if exc.code != expat.errors.codes[expat.errors.XML_ERROR_UNKNOWN_ENCODING]:
            return [], f"XML error: {expat.errors.messages[exc.code]} at line {exc.lineno}"
    except ValueError:
        pass  # "multi-byte encodings are not supported", e.g. shift_jis
    m = _DECL_ENCODING.match(data)
    if not m:
        return [], "XML error: unknown encoding"
    name = m.group(1).decode("ascii")
    try:
        text = data.decode(name)
    except (LookupError, UnicodeDecodeError) as exc:
        return [], f"cannot decode as {name}: {exc}"
    try:
        return _parse(text.encode("utf-8"), "UTF-8", host, rel, backup, fp, disclosed), None
    except ConfigRejected as exc:
        return [], str(exc)
    except expat.ExpatError as exc:
        return [], f"XML error: {expat.errors.messages[exc.code]} at line {exc.lineno}"
