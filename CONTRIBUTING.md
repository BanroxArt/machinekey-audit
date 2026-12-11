# Contributing

Useful contributions:

- A real-world config layout the walker misreads (a file name pattern, an encoding, a `<location>` arrangement), described with a synthetic file that reproduces it.
- Registry export variants for AutoGenKey values that `regscan.py` skips, with the exact value name and type as regedit writes them.
- A rule change backed by a Microsoft, CISA or vendor sentence you can link. Severity changes need a reason.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- No network access anywhere in the package or the tests.
- Synthetic data only. Tests generate keys at run time with `fake_key()` in `tests/conftest.py`; never commit a key value, real or made up, and never commit a config file or registry export from a real server.
- Nothing may print, log or write a key value. If you add a field to a record, it holds a fingerprint or a length, not the value.
