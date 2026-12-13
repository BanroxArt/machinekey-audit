"""Build a synthetic two-host snapshot pair and write the example reports.

Usage: python examples/demo.py [OUTDIR]

Keys are derived at run time from labels (the same scheme as tests/conftest.py)
and exist only in a temporary directory that is deleted afterwards. The reports
in this folder were made with it; they hold fingerprints under a random salt.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from machinekeyaudit.cli import main  # noqa: E402


def key(label: str, n: int = 64) -> str:
    out = ""
    i = 0
    while len(out) < n:
        out += hashlib.sha512(f"machinekey-audit demo {label} {i}".encode()).hexdigest()
        i += 1
    return out[:n].upper()


def mk(v: str, d: str, validation: str = "HMACSHA256", decryption: str = "AES") -> str:
    attrs = f'validationKey="{v}" decryptionKey="{d}" validation="{validation}" decryption="{decryption}"'
    return f"<machineKey {attrs} />"


def cfg(*inner: str) -> str:
    body = "\n    ".join(inner)
    head = '<?xml version="1.0" encoding="utf-8"?>\n'
    return f"{head}<configuration>\n  <system.web>\n    {body}\n  </system.web>\n</configuration>\n"


def reg(blob: bytes) -> bytes:
    hexes = ",".join(f"{b:02x}" for b in blob)
    text = (
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\ASP.NET\\4.0.30319.0\\AutoGenKeys\\S-1-5-82-0000]\r\n"
        f'"AutoGenKeyV4"=hex:{hexes}\r\n'
    )
    return ("\ufeff" + text).encode("utf-16-le")


def put(root: Path, rel: str, data: str | bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        p.write_bytes(data)
    else:
        p.write_text(data, encoding="utf-8")


def build(root: Path, after: bool) -> None:
    shop_v, shop_d = (key("shop-v2"), key("shop-d2")) if after else (key("shop-v1"), key("shop-d1"))
    for host in ("web01", "web02"):
        put(root, f"{host}/inetpub/wwwroot/shop/web.config", cfg(mk(shop_v, shop_d)))
    # The admin app was missed by the rotation and reuses the old shop key for validation.
    put(
        root,
        "web01/inetpub/wwwroot/admin/web.config",
        cfg(mk(key("shop-v1"), key("admin-d", 48), "SHA1", "3DES")),
    )
    put(root, "web01/inetpub/wwwroot/admin/web.config.bak", cfg(mk(key("shop-v1"), key("admin-d", 48))))
    put(
        root,
        "web02/Framework64/v4.0.30319/Config/web.config",
        cfg(
            "<!-- " + mk(key("old-farm-v"), key("old-farm-d")) + " -->",
            '<machineKey validationKey="AutoGenerate" />',
        ),
    )
    put(root, "web02/aspnet-hklm.reg", reg(bytes(40) if not after else bytes(range(40))))


def main_demo(out: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pre, post = Path(tmp) / "pre", Path(tmp) / "post"
        build(pre, after=False)
        build(post, after=True)
        page = post / "web01" / "inetpub" / "wwwroot" / "aspnet_client" / "_vti_1a2b3c.aspx"
        put(post, "web01/inetpub/wwwroot/aspnet_client/_vti_1a2b3c.aspx", '<%@ Page Language="C#" %>')
        put(post, "web01/inetpub/wwwroot/shop/Default.aspx", "<%@ Page %>")
        old = 1_700_000_000  # 2023-11-14, the kind of mtime Huntress warns about
        os.utime(page, (old, old))
        os.utime(post / "web01/inetpub/wwwroot/shop/Default.aspx", (old, old))
        put(post, "web01/inetpub/wwwroot/shop/upload.ashx", "<%@ WebHandler %>")
        recent = 1_796_846_400  # 2026-12-09 20:00 UTC, after the default cutoff
        os.utime(post / "web01/inetpub/wwwroot/shop/upload.ashx", (recent, recent))
        # Config files as a copy taken on 2026-12-06 would have them: before the cutoff, so not listed.
        copied = 1_796_515_200  # 2026-12-06 00:00 UTC
        for cfg_path in (post / "web01" / "inetpub").rglob("web.config*"):
            os.utime(cfg_path, (copied, copied))
        edited = post / "web01/inetpub/wwwroot/admin/web.config"
        os.utime(edited, (recent, recent))  # admin web.config edited after the cutoff
        main(
            ["inventory", str(pre), "--md", str(out / "inventory.md"), "--json", str(out / "inventory.json")]
        )
        main(["diff", str(pre), str(post), "--md", str(out / "diff.md"), "--json", str(out / "diff.json")])
        main(["triage", str(post / "web01" / "inetpub"), "--md", str(out / "triage.md")])


if __name__ == "__main__":
    main_demo(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
