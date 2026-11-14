#!/usr/bin/env python3
"""Assert the built distributions ship what the documentation promises.

    python tools/check_dist.py [DIR] [--wheel-only]

DIR holds the artifacts of one build (default: ``dist/`` of this repository), for example
``python -m build --outdir DIR``. The check fails, and says why, when:

* DIR has no wheel, no sdist, or more than one of either (a stale build beside a fresh one would let
  the old file be the one checked), or an artifact's version is not ``ctspy.__version__``;
* the wheel's ``ctspy/`` files are not the repository's, name for name and byte for byte (an old wheel
  of this version passes no check here), or it ships ``py.typed`` wrongly, or anything outside
  ``ctspy/`` and its own ``.dist-info``;
* the wheel's metadata does not declare ``sigwire[verify]``, or lists ``asn1core`` (a test-only
  dependency), or the licence files are missing;
* the sdist lacks a file the README links to, a required top-level file, any file under
  ``tests/fixtures/`` (the evidence the README and ``docs/interop.md`` say the suite reads offline), or
  differs from the repository in the size of one;
* either archive carries scratch: ``.deps``, ``__pycache__``, ``*.pyc``, ``*.log``, ``*.out``,
  ``probe_*`` files, caches, or a ``dist``/``build`` directory.

The README promises no fixture inside the wheel; what it promises are the files it links to and the
offline test suite, and those are the sdist's. ``--wheel-only`` skips the sdist for a wheel-only build.
Exit status is 0 only when every check passed.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import sys
import tarfile
import zipfile
from email.parser import Parser

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG = "ctspy"
REQUIRED_SDIST = ("README.md", "ROADMAP.md", "CHANGELOG.md", "LICENSE", "NOTICE", "SECURITY.md")
REQUIRED_DEPENDENCY = "sigwire[verify]"
FORBIDDEN_DEPENDENCY = "asn1core"
SCRATCH_PARTS = (".deps", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git/")
SCRATCH_SUFFIXES = (".pyc", ".log", ".out", ".coverage")


def _version() -> str:
    text = (ROOT / PKG / "__init__.py").read_text(encoding="utf-8")
    found = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if found is None:
        raise SystemExit("cannot read __version__ from ctspy/__init__.py")
    return found.group(1)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_scratch(name: str) -> bool:
    base = name.rsplit("/", 1)[-1]
    if any(part in name for part in SCRATCH_PARTS):
        return True
    if base.startswith("probe_") or base.endswith(SCRATCH_SUFFIXES):
        return True
    top = name.split("/")
    return any(part in ("dist", "build") for part in top[:-1])


def _only(
    directory: pathlib.Path, pattern: str, what: str, problems: list[str]
) -> pathlib.Path | None:
    found = sorted(directory.glob(pattern))
    if not found:
        problems.append(f"no {what} in {directory}: run python -m build first")
        return None
    if len(found) > 1:
        names = ", ".join(path.name for path in found)
        problems.append(
            f"more than one {what} in {directory} ({names}): refusing to guess which is current"
        )
        return None
    return found[0]


def _repo_package_files() -> dict[str, bytes]:
    files = {}
    for path in sorted((ROOT / PKG).rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def check_wheel(path: pathlib.Path, version: str) -> tuple[list[str], int]:
    problems: list[str] = []
    with zipfile.ZipFile(path) as wheel:
        bad = wheel.testzip()
        if bad is not None:
            problems.append(f"{path.name}: corrupt member {bad}")
        names = wheel.namelist()
        contents = {name: wheel.read(name) for name in names if not name.endswith("/")}
    dist_info = f"{PKG}-{version}.dist-info/"
    if not path.name.startswith(f"{PKG}-{version}-"):
        problems.append(f"{path.name}: version is not {version}, the repository's __version__")
    for name in names:
        if _is_scratch(name):
            problems.append(f"{name}: scratch in the wheel")
        if not (name.startswith(PKG + "/") or name.startswith(dist_info)):
            problems.append(f"{name}: outside {PKG}/ and {dist_info}")
    if PKG + "/py.typed" not in contents:
        problems.append(PKG + "/py.typed missing from the wheel")
    repo = _repo_package_files()
    shipped = {n: b for n, b in contents.items() if n.startswith(PKG + "/")}
    for name in sorted(set(repo) - set(shipped)):
        problems.append(f"{name} is in the repository but not in the wheel")
    for name in sorted(set(shipped) - set(repo)):
        problems.append(f"{name} is in the wheel but not in the repository (a stale build?)")
    for name in sorted(set(repo) & set(shipped)):
        if _sha(repo[name]) != _sha(shipped[name]):
            problems.append(f"{name} differs from the repository (a stale build?)")
    metadata = contents.get(dist_info + "METADATA")
    if metadata is None:
        problems.append(dist_info + "METADATA missing")
    else:
        message = Parser().parsestr(metadata.decode("utf-8"))
        if message["Name"] != PKG or message["Version"] != version:
            problems.append(
                f"METADATA names {message['Name']} {message['Version']}, not {PKG} {version}"
            )
        requires = message.get_all("Requires-Dist") or []
        runtime = [r.replace(" ", "") for r in requires if "extra ==" not in r]
        if REQUIRED_DEPENDENCY not in runtime:
            problems.append(f"METADATA does not require {REQUIRED_DEPENDENCY} (has {runtime})")
        if any(FORBIDDEN_DEPENDENCY in r.lower() for r in requires):
            problems.append(f"METADATA lists {FORBIDDEN_DEPENDENCY}, a test-only dependency")
    for licence in ("LICENSE", "NOTICE"):
        if dist_info + "licenses/" + licence not in contents:
            problems.append(f"{licence} missing from {dist_info}licenses/")
    return problems, len(names)


def _readme_links() -> list[str]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    targets = re.findall(r"\]\(([^)\s]+)\)", text)
    return sorted({t.split("#")[0] for t in targets if not re.match(r"[a-z]+:|#", t) and t})


def check_sdist(path: pathlib.Path, version: str) -> tuple[list[str], int]:
    problems: list[str] = []
    top = f"{PKG}-{version}/"
    if not path.name.startswith(f"{PKG}-{version}"):
        problems.append(f"{path.name}: version is not {version}, the repository's __version__")
    with tarfile.open(path) as archive:
        members = {m.name: m for m in archive.getmembers() if m.isfile()}
    for name in members:
        if not name.startswith(top):
            problems.append(f"{name}: outside {top}")
    rel = {name[len(top) :]: m.size for name, m in members.items() if name.startswith(top)}
    for name in rel:
        if _is_scratch(name):
            problems.append(f"{name}: scratch in the sdist")
    for required in REQUIRED_SDIST:
        if required not in rel:
            problems.append(f"{required} missing from the sdist")
    for target in _readme_links():
        if not (ROOT / target).exists():
            problems.append(f"README links to {target}, which is not in the repository")
        elif target not in rel:
            problems.append(f"README links to {target}, which the sdist does not ship")
    fixtures = ROOT / "tests" / "fixtures"
    wanted = [
        p for p in sorted(fixtures.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
    ]
    if not wanted:
        problems.append("tests/fixtures/ is empty in the repository: nothing to compare")
    for fixture in wanted:
        name = fixture.relative_to(ROOT).as_posix()
        if name not in rel:
            problems.append(f"{name} missing from the sdist")
        elif rel[name] != fixture.stat().st_size:
            problems.append(f"{name} has a different size in the sdist")
    return problems, len(members)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a built ctspy wheel and sdist.")
    parser.add_argument("directory", nargs="?", type=pathlib.Path, default=ROOT / "dist")
    parser.add_argument(
        "--wheel-only", action="store_true", help="do not require or check an sdist"
    )
    args = parser.parse_args(argv)
    directory = args.directory.resolve()
    version = _version()
    problems: list[str] = []
    if not directory.is_dir():
        print(
            f"problem: {directory} is not a directory: run python -m build --outdir {directory} first"
        )
        return 1
    summary = []
    wheel = _only(directory, "*.whl", "wheel", problems)
    if wheel is not None:
        found, count = check_wheel(wheel, version)
        problems += found
        summary.append(f"{wheel.name}: {count} entries")
    if not args.wheel_only:
        sdist = _only(directory, "*.tar.gz", "sdist", problems)
        if sdist is not None:
            found, count = check_sdist(sdist, version)
            problems += found
            summary.append(f"{sdist.name}: {count} files")
    for item in problems:
        print("problem:", item)
    print("; ".join(summary) or "nothing checked", f"-- {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
