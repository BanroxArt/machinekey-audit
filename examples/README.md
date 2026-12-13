# Examples

Reports made by `python examples/demo.py` from a synthetic two-host snapshot pair. The script derives every key from a label at run time, writes the trees to a temporary directory, runs the CLI and deletes the trees. Fingerprints use a random salt, so they change on every run and match nothing outside these files.

The story in the data:

- `web01` and `web02` run the same `shop` app with shared keys (a farm). Both nodes got new keys.
- `web01` also runs `admin`, whose validationKey was the old `shop` key, with SHA1 validation and 3DES decryption, and a `web.config.bak` beside it. Nobody rotated `admin`.
- `web02`'s root web.config has an old farm key commented out and `AutoGenerate` without IsolateApps. Its AutoGenKeyV4 registry value changed between the two exports.

Files:

- `inventory.md`, `inventory.json`: the pre-patch tree. MKA103 because one key configures both `shop` and `admin`; MKA104 for the farm; plaintext, comment, backup, algorithm and isolation findings.
- `diff.md`, `diff.json`: `Key changes: some keys unchanged or not comparable`. MKA201 for the `admin` keys (one of them is the old `shop` key, found in three places in the pre tree). The registry value changed, so `web02` gets no MKA204.
- `triage.md`: the post tree's `web01/inetpub` with the default cutoff. `upload.ashx` and `admin/web.config` were modified on 2026-12-09, after the default cutoff of 2026-12-08; the other `web.config` files carry the copy date of 2026-12-06 and are not listed; `_vti_1a2b3c.aspx` is listed by name even though its mtime says 2023. `Default.aspx`, untouched since 2023, is not listed.
