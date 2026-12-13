"""Command line: machinekey-audit inventory | diff | triage | salt."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .diff import diff_findings
from .disclosed import DisclosedKeys
from .errors import InputError
from .fingerprint import Fingerprinter, write_salt_file
from .githistory import scan_repo
from .model import Finding, GitSighting, ScanProblem, Severity
from .report import Report, to_json, to_markdown
from .rules import inventory_findings, sort_findings
from .snapshot import scan_tree
from .triage import DEFAULT_SINCE, load_iocs, parse_since, triage

EXIT_OK = 0
EXIT_FINDINGS = 1  # a finding at or above --fail-on, or an IOC match in triage
EXIT_USAGE = 2  # bad arguments or unusable input
EXIT_INCOMPLETE = 3  # nothing blocking, but some files could not be read


def _severity(text: str) -> Severity:
    try:
        return Severity.parse(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _outputs(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", type=Path, metavar="PATH", help="write the JSON report here")
    p.add_argument("--md", type=Path, metavar="PATH", help="write the Markdown report here")


def _keys(p: argparse.ArgumentParser) -> None:
    p.add_argument("--salt-file", type=Path, help="hex salt for fingerprints (default: random for this run)")
    p.add_argument(
        "--disclosed",
        type=Path,
        metavar="CSV",
        help="Microsoft's MachineKeys.csv (github.com/microsoft/mstic, RapidReleaseTI), read offline",
    )
    p.add_argument("--host", help="treat the whole tree as one host with this name")
    p.add_argument(
        "--git", type=Path, action="append", default=[], metavar="REPO", help="also scan this repo's history"
    )
    p.add_argument(
        "--fail-on",
        type=_severity,
        default=Severity.HIGH,
        help="exit 1 if any finding is at or above this severity (default: high)",
    )


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="machinekey-audit",
        description="Offline audit of ASP.NET <machineKey> configuration and key rotation. "
        "Prints and writes fingerprints only, never key values.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("inventory", help="inventory and flag machineKey settings in one tree")
    inv.add_argument("root", type=Path)
    _keys(inv)
    _outputs(inv)

    df = sub.add_parser("diff", help="compare a pre-patch tree with a post-rotation tree")
    df.add_argument("pre", type=Path)
    df.add_argument("post", type=Path)
    _keys(df)
    _outputs(df)

    tr = sub.add_parser(
        "triage", help="list recent .aspx/.ashx/.asmx/.dll/.compiled/.config files (triage only)"
    )
    tr.add_argument("roots", type=Path, nargs="+")
    tr.add_argument(
        "--since",
        default=DEFAULT_SINCE.date().isoformat(),
        help="date or ISO timestamp; dates are midnight UTC (default: 2026-12-08)",
    )
    tr.add_argument("--ioc-sha256", type=Path, metavar="FILE", help="file of SHA-256 digests to match")
    tr.add_argument("--hash-all", action="store_true", help="hash every triage file, config files included")
    tr.add_argument("--strict", action="store_true", help="exit 1 on any listed file, not only IOC matches")
    _outputs(tr)

    salt = sub.add_parser("salt", help="create a salt file to compare fingerprints across runs")
    salt.add_argument("path", type=Path)
    return ap


def _inside(path: Path, roots: list[Path]) -> bool:
    p = path.resolve()
    return any(p == r.resolve() or r.resolve() in p.parents for r in roots)


def _check_outputs(args: argparse.Namespace, inputs: list[Path]) -> None:
    for out in (args.json, args.md):
        if out is not None and _inside(out, inputs):
            raise InputError(f"refusing to write {out} inside an input tree; inputs are read-only")


def _emit(rep: Report, args: argparse.Namespace) -> None:
    if args.json is None and args.md is None:
        sys.stdout.write(to_markdown(rep))
        return
    try:
        if args.json is not None:
            args.json.write_text(to_json(rep), encoding="utf-8")
        if args.md is not None:
            args.md.write_text(to_markdown(rep), encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write report: {exc}") from exc


def _fingerprinter(args: argparse.Namespace) -> Fingerprinter:
    return Fingerprinter.from_file(args.salt_file) if args.salt_file else Fingerprinter.random()


def _git(
    args: argparse.Namespace, fp: Fingerprinter, disclosed: DisclosedKeys | None
) -> tuple[list[GitSighting], list[ScanProblem]]:
    sightings: list[GitSighting] = []
    problems: list[ScanProblem] = []
    for repo in args.git:
        if not repo.is_dir():
            raise InputError(f"--git {repo} is not a directory")
        s, p = scan_repo(repo, fp, disclosed)
        sightings += s
        problems += p
    return sightings, problems


def _exit(rep: Report, fail_on: Severity) -> int:
    if any(f.severity >= fail_on for f in rep.findings):
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if rep.incomplete() else EXIT_OK


def _problem_findings(problems: list[ScanProblem]) -> list[Finding]:
    return [Finding("MKA190", Severity.INFO, "Repository not read", p.message, (p.file,)) for p in problems]


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "salt":
        write_salt_file(args.path)
        print(f"wrote {args.path} (mode 600). Keep it private: anyone holding it and a candidate")
        print("key can check that key against the fingerprints.")
        return EXIT_OK

    if args.command == "triage":
        _check_outputs(args, args.roots)
        iocs = load_iocs(args.ioc_sha256) if args.ioc_sha256 else frozenset()
        res = triage(args.roots, parse_since(args.since), iocs, args.hash_all)
        rep = Report("triage", Fingerprinter.random(), [], triage=res)
        _emit(rep, args)
        if res.ioc_matches or (args.strict and res.hits):
            return EXIT_FINDINGS
        return EXIT_INCOMPLETE if res.errors else EXIT_OK

    fp = _fingerprinter(args)
    disclosed = DisclosedKeys.load(args.disclosed) if args.disclosed else None
    roots = [args.root] if args.command == "inventory" else [args.pre, args.post]
    _check_outputs(args, roots + list(args.git))
    git, git_problems = _git(args, fp, disclosed)

    if args.command == "inventory":
        snap = scan_tree(args.root, fp, disclosed, args.host)
        snap.problems += git_problems
        rep = Report(
            "inventory",
            fp,
            inventory_findings(snap, git),
            snapshots={"tree": snap},
            git=git,
            disclosed_source=disclosed.source if disclosed else None,
        )
    else:
        pre = scan_tree(args.pre, fp, disclosed, args.host)
        post = scan_tree(args.post, fp, disclosed, args.host)
        post.problems += git_problems
        found, summary = diff_findings(pre, post)
        if git:
            extra = [f for f in inventory_findings(post, git) if f.rule in ("MKA101", "MKA102")]
            found = sort_findings(found + [f for f in extra if f not in found])
        rep = Report(
            "diff",
            fp,
            found,
            snapshots={"pre": pre, "post": post},
            git=git,
            diff=summary,
            disclosed_source=disclosed.source if disclosed else None,
        )
    _emit(rep, args)
    return _exit(rep, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except InputError as exc:
        print(f"machinekey-audit: {exc}", file=sys.stderr)
        return EXIT_USAGE
