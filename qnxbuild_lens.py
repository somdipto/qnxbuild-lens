"""qnxbuild-lens: static analysis for QNX Neutrino 8.0 .build (mkifs) scripts.

Single-module build of the tool, so the whole thing is one file to read.
Run `python3 qnxbuild_lens.py check image.build`, or install it with
`pip install .` using the packaging metadata in pyproject.toml.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "0.1.0"

class ParseError(Exception):
    """Raised when a .build file cannot be tokenised."""


@dataclass
class Entry:
    """A single line inside a block, or the right hand side of a statement."""

    text: str
    line: int


@dataclass
class Statement:
    """One statement in a .build file."""

    name: str
    attributes: Dict[str, str]
    declared_attributes: Dict[str, str]
    entries: List[Entry] = field(default_factory=list)
    line: int = 0
    is_block: bool = False

    def attr(self, key: str) -> Optional[str]:
        return self.attributes.get(key)

    def has_flag(self, flag: str) -> bool:
        """True when an attribute is present as a bare flag, e.g. +script.

        QNX spells these with a leading '+', so both spellings are accepted.
        """
        bare = flag.lstrip("+")
        return bare in self.attributes or f"+{bare}" in self.attributes


def _split_attributes(raw: str) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    depth = 0
    current = ""
    parts: List[str] = []
    for ch in raw:
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
    parts.append(current)
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip()] = value.strip()
        else:
            attrs[part] = ""
    return attrs


def parse(text: str) -> List[Statement]:
    """Parse a .build file into statements, preserving line numbers."""

    statements: List[Statement] = []
    sticky: Dict[str, str] = {}
    pending_attrs: Optional[Tuple[Dict[str, str], int]] = None
    index = 0
    lines = text.splitlines()

    while index < len(lines):
        raw_line = lines[index]
        line_no = index + 1
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("#"):
            index += 1
            continue

        if stripped.startswith("["):
            end = _find_closing_bracket(stripped, line_no)
            attrs = _split_attributes(stripped[1:end])
            pending_attrs = (attrs, line_no)
            rest = stripped[end + 1 :].strip()
            if not rest:
                sticky.update(attrs)
                index += 1
                continue
            stripped = rest
            raw_line = rest

        declared = pending_attrs[0] if pending_attrs else {}
        start_line = pending_attrs[1] if pending_attrs else line_no
        pending_attrs = None

        if "=" not in stripped:
            raise ParseError(f"line {line_no}: expected 'name = value' or an attribute block")

        effective_attrs = dict(sticky)
        effective_attrs.update(declared)
        if effective_attrs.get("type") == "link":
            # [type=link] /usr/lib/ldqnx.so.2=/proc/boot/libc.so is a single
            # entry whose text is the whole remainder, not name = value.
            statements.append(
                Statement(
                    name=stripped.split("=", 1)[0].strip(),
                    attributes=effective_attrs,
                    declared_attributes=dict(declared),
                    entries=[Entry(text=stripped, line=line_no)],
                    line=start_line,
                )
            )
            index += 1
            continue

        name, rhs = stripped.split("=", 1)
        name = name.strip()
        rhs = rhs.strip()

        effective = dict(sticky)
        effective.update(declared)
        statement = Statement(
            name=name,
            attributes=effective,
            declared_attributes=dict(declared),
            line=start_line,
        )

        if rhs.startswith("{"):
            statement.is_block = True
            index, entries = _consume_block(lines, index, rhs)
            statement.entries = entries
        else:
            statement.entries = [Entry(text=rhs, line=line_no)]

        statements.append(statement)
        index += 1

    return statements


def _find_closing_bracket(text: str, line_no: int) -> int:
    depth = 0
    for pos, ch in enumerate(text):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return pos
    raise ParseError(f"line {line_no}: unterminated attribute block")


def _consume_block(lines: List[str], index: int, rhs: str) -> Tuple[int, List[Entry]]:
    entries: List[Entry] = []
    remainder = rhs[1:]
    if "}" in remainder:
        head, _, _tail = remainder.partition("}")
        if head.strip():
            entries.append(Entry(text=head.strip(), line=index + 1))
        return index, entries

    if remainder.strip():
        entries.append(Entry(text=remainder.strip(), line=index + 1))

    index += 1
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if stripped.startswith("}"):
            return index, entries
        if "}" in stripped:
            head = stripped.split("}", 1)[0].strip()
            if head:
                entries.append(Entry(text=head, line=index + 1))
            return index, entries
        if stripped.startswith("#!") or (stripped and not stripped.startswith("#")):
            # A '#!' line inside a block is the script interpreter, not a comment.
            entries.append(Entry(text=stripped, line=index + 1))
        index += 1

    raise ParseError("unterminated block: missing '}'")

SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}

PROCNTO_RE = re.compile(r"\bprocnto[-\w]*\b")
LINK_RE = re.compile(r"^(?P<left>\S+)\s*=\s*(?P<right>\S+)$")


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    line: int
    message: str

    def as_dict(self) -> Dict[str, object]:
        return {
            "check": self.check,
            "severity": self.severity,
            "line": self.line,
            "message": self.message,
        }


def run_checks(
    statements: Sequence[Statement],
    host_root: Optional[str] = None,
    required_attrs: Iterable[str] = (),
) -> List[Finding]:
    findings: List[Finding] = []
    findings += _check_bootstrap(statements)
    findings += _check_boot_script(statements)
    findings += _check_image_attributes(statements)
    findings += _check_scripts(statements)
    findings += _check_duplicate_destinations(statements)
    findings += _check_links(statements)
    findings += _check_raw(statements)
    findings += _check_attr_conflicts(statements)
    findings += _check_perms(statements)
    findings += _check_empty_blocks(statements)
    if host_root:
        findings += _check_search_paths(statements, host_root)
        findings += _check_module_files(statements, host_root)
    for attr in required_attrs:
        findings += _check_required_attribute(statements, attr)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line, f.check))
    return findings


def _check_bootstrap(statements: Sequence[Statement]) -> List[Finding]:
    boot = [s for s in statements if s.name == ".bootstrap"]
    if not boot:
        return [
            Finding(
                "bootstrap-missing",
                "error",
                0,
                "no .bootstrap block: mkifs needs one to start the system",
            )
        ]
    findings: List[Finding] = []
    for block in boot:
        text = "\n".join(entry.text for entry in block.entries)
        if not PROCNTO_RE.search(text):
            findings.append(
                Finding(
                    "bootstrap-no-procnto",
                    "error",
                    block.line,
                    "bootstrap does not load a procnto* microkernel; the image will not boot",
                )
            )
    return findings


KNOWN_ATTRIBUTES = {
    "virtual", "image", "module", "search", "perms", "uid", "gid", "type",
    "data", "offset", "align", "attr", "raw", "script", "s", "compress",
    "nophys", "noexist", "recursive", "link", "after", "before", "boot",
    # flags that follow a target in [virtual=x86_64,elf] style headers
    "elf", "binary", "no_shared", "shared", "phys", "fill", "verbose",
}

VAR_RE = re.compile(r"\{(?P<brace>[A-Za-z_][A-Za-z0-9_]*)\}|\$\{(?P<dollar>[A-Za-z_][A-Za-z0-9_]*)\}")


def _check_boot_script(statements: Sequence[Statement]) -> List[Finding]:
    for statement in statements:
        if statement.name == ".script" or statement.has_flag("script"):
            return []
    return [
        Finding(
            "boot-script-missing",
            "warning",
            0,
            "no .script block: the image will boot with an empty startup script",
        )
    ]


def _check_image_attributes(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        for key in statement.declared_attributes:
            if key.lstrip("+") not in KNOWN_ATTRIBUTES:
                findings.append(
                    Finding(
                        "unknown-attribute",
                        "note",
                        statement.line,
                        f"{statement.name}: attribute {key!r} is not a known mkifs attribute",
                    )
                )
        value = statement.attr("image")
        if value is None:
            continue
        try:
            int(value, 0)
        except ValueError:
            findings.append(
                Finding(
                    "image-attr-invalid",
                    "error",
                    statement.line,
                    f"{statement.name}: image={value!r} is not a number",
                )
            )
    return findings


def _check_scripts(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        if not statement.has_flag("script") or not statement.entries:
            continue
        first = statement.entries[0].text
        if not first.startswith("#!"):
            findings.append(
                Finding(
                    "script-no-shebang",
                    "warning",
                    statement.entries[0].line,
                    f"{statement.name}: +script block starts with {first!r}, not a #! line",
                )
            )
    return findings


def _check_duplicate_destinations(statements: Sequence[Statement]) -> List[Finding]:
    seen: Dict[str, int] = {}
    findings: List[Finding] = []
    for statement in statements:
        if statement.is_block:
            continue
        destination = statement.name
        if destination in seen:
            findings.append(
                Finding(
                    "duplicate-destination",
                    "error",
                    statement.line,
                    f"{destination} is defined twice (first at line {seen[destination]})",
                )
            )
        else:
            seen[destination] = statement.line
    return findings


def _check_links(statements: Sequence[Statement]) -> List[Finding]:
    defined = {s.name for s in statements}
    search_dirs = {directory.rstrip("/") for directory in _search_dirs(statements)}
    findings: List[Finding] = []
    for statement in statements:
        if statement.attr("type") != "link":
            continue
        for entry in statement.entries:
            match = LINK_RE.match(entry.text)
            if not match:
                findings.append(
                    Finding(
                        "link-malformed",
                        "warning",
                        entry.line,
                        f"[type=link] entry {entry.text!r} is not of the form target=source",
                    )
                )
                continue
            source = match.group("right")
            if source not in defined:
                severity = "note" if _parent_dir(source) in search_dirs else "warning"
                findings.append(
                    Finding(
                        "link-target-undefined",
                        severity,
                        entry.line,
                        f"link target {source} is not produced by any module or link in this script",
                    )
                )
    return findings


def _parent_dir(path: str) -> str:
    head, _, _tail = path.rpartition("/")
    return head or "/"


def _check_raw(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        if statement.has_flag("raw") and "offset" not in statement.attributes:
            findings.append(
                Finding(
                    "raw-without-offset",
                    "warning",
                    statement.line,
                    f"{statement.name}: +raw without an offset attribute; mkifs will place it at 0",
                )
            )
    return findings


def _check_attr_conflicts(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        if statement.has_flag("script") and statement.has_flag("raw"):
            findings.append(
                Finding(
                    "attr-conflict",
                    "error",
                    statement.line,
                    f"{statement.name}: +script and +raw are mutually exclusive",
                )
            )
    return findings


def _check_perms(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        perms = statement.attr("perms")
        if perms is None:
            continue
        try:
            value = int(perms, 8)
        except ValueError:
            findings.append(
                Finding(
                    "perms-not-octal",
                    "error",
                    statement.line,
                    f"{statement.name}: perms={perms!r} is not an octal mode",
                )
            )
            continue
        if value > 0o7777:
            findings.append(
                Finding(
                    "perms-out-of-range",
                    "error",
                    statement.line,
                    f"{statement.name}: perms={perms} exceeds 07777",
                )
            )
    return findings


def _check_empty_blocks(statements: Sequence[Statement]) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        if statement.is_block and not statement.entries:
            findings.append(
                Finding(
                    "empty-block",
                    "warning",
                    statement.line,
                    f"{statement.name}: block has no entries",
                )
            )
    return findings


def _search_dirs(statements: Sequence[Statement]) -> List[str]:
    dirs: List[str] = []
    for statement in statements:
        value = statement.attr("search")
        if value:
            dirs.extend(part.strip() for part in value.split(":") if part.strip())
    return dirs


def expand_vars(path: str, environ: Optional[Dict[str, str]] = None) -> str:
    """Expand {VAR} and ${VAR} the way mkifs does, leaving unknown ones alone."""
    environ = os.environ if environ is None else environ

    def replace(match: "re.Match[str]") -> str:
        name = match.group("brace") or match.group("dollar")
        return environ.get(name, match.group(0))

    return VAR_RE.sub(replace, path)


def _unexpanded(path: str) -> bool:
    return bool(VAR_RE.search(path))


def _check_search_paths(statements: Sequence[Statement], host_root: str) -> List[Finding]:
    findings: List[Finding] = []
    for directory in dict.fromkeys(_search_dirs(statements)):
        if _unexpanded(directory):
            findings.append(
                Finding(
                    "search-path-unexpanded",
                    "note",
                    0,
                    f"search path {directory} contains a variable that is not set here",
                )
            )
            continue
        directory = expand_vars(directory)
        host_path = directory.lstrip("/")
        if not os.path.isdir(os.path.join(host_root, host_path)):
            findings.append(
                Finding(
                    "search-path-missing",
                    "warning",
                    0,
                    f"search path {directory} does not exist under {host_root}",
                )
            )
    return findings


def _check_module_files(statements: Sequence[Statement], host_root: str) -> List[Finding]:
    findings: List[Finding] = []
    search_dirs = [expand_vars(d) for d in _search_dirs(statements) if not _unexpanded(d)] or ["/"]
    for statement in statements:
        if statement.is_block:
            # Blocks are command lists for the boot script, not file copies.
            continue
        if statement.attr("type") in {"link", "data"}:
            continue
        for entry in statement.entries:
            for token in entry.text.split():
                if not _host_has_file(host_root, search_dirs, token):
                    findings.append(
                        Finding(
                            "module-file-missing",
                            "warning",
                            entry.line,
                            f"{token} is referenced but not found under the search path",
                        )
                    )
    return findings


def _host_has_file(host_root: str, search_dirs: Sequence[str], target: str) -> bool:
    relative = target.lstrip("/")
    for directory in search_dirs:
        candidate = os.path.join(host_root, directory.lstrip("/"), os.path.basename(relative))
        if os.path.exists(candidate):
            return True
    return False


def _check_required_attribute(statements: Sequence[Statement], attr: str) -> List[Finding]:
    findings: List[Finding] = []
    for statement in statements:
        if statement.is_block and attr not in statement.attributes:
            findings.append(
                Finding(
                    "required-attribute-missing",
                    "error",
                    statement.line,
                    f"{statement.name}: required attribute {attr!r} is not set",
                )
            )
    return findings

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnxbuild-lens",
        description="Static analysis for QNX Neutrino 8.0 .build (mkifs) scripts.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="analyse one or more .build files")
    check.add_argument("files", nargs="+", help="paths to .build files")
    check.add_argument(
        "--host-root",
        default=None,
        help="root of the host build tree used to resolve search paths and module files",
    )
    check.add_argument(
        "--min-severity",
        choices=["note", "warning", "error"],
        default="warning",
        help="lowest severity that makes the command exit non-zero (default: warning)",
    )
    check.add_argument(
        "--require",
        action="append",
        default=[],
        metavar="ATTR",
        help="attribute every block must declare, e.g. --require image",
    )
    check.add_argument("--json", action="store_true", help="emit findings as JSON")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "check":  # pragma: no cover - argparse enforces this
        parser.error("unknown command")

    exit_code = 0
    report = []
    for path in args.files:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                statements = parse(handle.read())
        except OSError as error:
            print(f"{path}: cannot read file: {error}", file=sys.stderr)
            exit_code = 2
            continue
        except ParseError as error:
            print(f"{path}: {error}", file=sys.stderr)
            exit_code = 2
            continue

        findings = run_checks(statements, host_root=args.host_root, required_attrs=args.require)
        report.append({"file": path, "findings": [f.as_dict() for f in findings]})

        threshold = SEVERITY_ORDER[args.min_severity]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= threshold for f in findings):
            exit_code = max(exit_code, 1)

    if args.json:
        print(json.dumps({"version": __version__, "results": report}, indent=2))
    else:
        _print_human(report)
    return exit_code


def _print_human(report: Sequence[dict]) -> None:
    total = 0
    for result in report:
        print(f"{result['file']}")
        if not result["findings"]:
            print("  no findings")
            continue
        for finding in result["findings"]:
            total += 1
            location = f"line {finding['line']}" if finding["line"] else "file"
            print(f"  {location}: {finding['severity']}: {finding['check']}: {finding['message']}")
    print(f"\n{total} finding(s) across {len(report)} file(s)")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

if __name__ == "__main__":
    raise SystemExit(main())
