"""Scanning helpers shared by the rule families.

Rules are pure functions of a ``DiffContext`` (SPEC §4.1): no I/O, no clock, no package
paths beyond what the sandbox already validated. Everything that could be a source of
crashes lives here so the family modules stay pattern tables plus documentation.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from pkgwatch.diff.files import split_lines
from pkgwatch.models import (
    DIFF_LINE_MAX_CHARS,
    DiffContext,
    DiffLineOp,
    FileView,
    Finding,
    Severity,
)

JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs")
PYPI_SUFFIXES = (".py",)
ROOT_MANIFEST = "package/package.json"

# PyPI build manifests: an install hook is declared here, not in a module. Depth is
# measured in directories under the extraction root, so a build file two directories
# down is still the package's own, not a vendored copy's.
PYPI_BUILD_FILES = ("setup.py", "pyproject.toml", "setup.cfg")

FULL_SCAN = "full"
PARTIAL_SCAN = "partial"

# Capability patterns are line regexes over added source. A comment can name a capability
# without the package gaining it (a note such as "// see require(child_process)", a
# commented-out call, a docstring), so only the code part of a line is scanned. A line that
# continues a block comment ("* text") counts as a comment for the same reason.
_JS_COMMENT_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
# Build manifests are not Python modules, but their comment marker is the same.
_HASH_COMMENT_SUFFIXES = frozenset({".py", ".toml", ".cfg", ".ini"})


@dataclass(frozen=True)
class Pattern:
    """A named regular expression. The name is what lands in ``details["pattern"]``.

    ``capability`` groups patterns that detect the same power in different syntaxes (a
    ``require`` and an ESM ``import`` of one module). Old-tree presence is decided per
    group, so switching syntax does not read as a newly gained capability (SPEC §4.5).
    """

    name: str
    regex: re.Pattern[str]
    capability: str | None = None


def pattern(name: str, expression: str, *, capability: str | None = None) -> Pattern:
    return Pattern(name=name, regex=re.compile(expression), capability=capability)


@dataclass
class _JSScanState:
    """Cross-line lexical state for JavaScript-family source."""

    in_block_comment: bool = False
    mode_stack: list[str] | None = None
    quote: str | None = None
    escaped: bool = False
    template_expr_braces: list[int] | None = None

    def __post_init__(self) -> None:
        if self.mode_stack is None:
            self.mode_stack = ["code"]
        if self.template_expr_braces is None:
            self.template_expr_braces = []

    @property
    def mode(self) -> str:
        assert self.mode_stack is not None
        return self.mode_stack[-1]


def finding(
    ctx: DiffContext,
    *,
    rule_id: str,
    rule_version: int,
    severity: Severity,
    evidence: str,
    path: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    details: dict[str, str | int | float | bool] | None = None,
) -> Finding:
    """One hit, with the release identity denormalised onto it (SPEC §4.3)."""
    return Finding(
        rule_id=rule_id,
        rule_version=rule_version,
        severity=severity,
        path=path,
        evidence=evidence,
        line_start=line_start,
        line_end=line_end,
        ecosystem=ctx.ecosystem,
        package_name=ctx.package_name,
        old_version=ctx.old_version,
        new_version=ctx.new_version,
        details=details or {},
    )


def added_lines(view: FileView) -> list[tuple[int, str]]:
    """``(1-based line in the new file, full text)`` for every added line of a view.

    ``DiffLine.text`` is deliberately clipped for report size. Rules need the whole
    added line, or a capability after ``DIFF_LINE_MAX_CHARS`` silently disappears.
    ``FileView.content`` is already bounded by ``text_scan_bytes``.
    """
    content_lines = split_lines(view.content)
    out: list[tuple[int, str]] = []
    for line in view.diff_lines:
        if line.op is not DiffLineOp.ADD or line.line_new is None:
            continue
        index = line.line_new - 1
        text = content_lines[index] if 0 <= index < len(content_lines) else line.text
        out.append((line.line_new, text))
    return out


def text_views(views: Iterable[FileView], suffixes: Sequence[str] = JS_SUFFIXES) -> list[FileView]:
    """Text views whose path looks like source we can pattern-match."""
    return [
        view
        for view in sorted(views, key=lambda item: item.path)
        if view.is_text and view.path.lower().endswith(tuple(suffixes))
    ]


def old_tree_state(ctx: DiffContext) -> str:
    """Whether the old tree was scanned whole — family 2 must not claim more."""
    if ctx.views_incomplete:
        return PARTIAL_SCAN
    if any(view.truncated for view in ctx.files_old.values()):
        return PARTIAL_SCAN
    if any(
        len(line) > DIFF_LINE_MAX_CHARS
        for view in ctx.files_old.values()
        if view.is_text
        for line in split_lines(view.content)
    ):
        return PARTIAL_SCAN
    return FULL_SCAN


def code_part(text: str, path: str) -> str:
    """One line of code with its comment removed, assuming no open block comment.

    Kept for callers that only have one line. Files must use :func:`code_line` so an
    open ``/*`` from an earlier line is carried into the next one.
    """
    return code_line(text, path, False)[0]


def _strip_hash_comment(text: str) -> str:
    """Quote-aware ``#`` comment removal for Python, TOML and cfg files."""
    kept: list[str] = []
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            kept.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            kept.append(char)
            index += 1
            continue
        if char == "#":
            break
        kept.append(char)
        index += 1
    return "".join(kept).rstrip()


def code_line(text: str, path: str, in_block_comment: bool = False) -> tuple[str, bool]:
    """Strip comments from one line, carrying JavaScript block-comment state.

    Quote-aware: a ``//`` or ``#`` inside a string literal does not cut the line. A
    ``/*`` opened earlier is skipped until its ``*/``; code after a same-line close is
    still scanned. Text inside string literals is deliberately still scanned: a
    capability hidden in a string is a documented blind spot of a line regex.

    Returns ``(code, in_block_comment_at_end)``. The second value is only meaningful
    for JavaScript-family files.
    """
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in _HASH_COMMENT_SUFFIXES:
        return _strip_hash_comment(text), False
    if suffix not in _JS_COMMENT_SUFFIXES:
        return text, False

    state = _JSScanState(in_block_comment=in_block_comment)
    return _code_line_state(text, suffix, state)


def _code_line_state(
    text: str,
    suffix: str,
    state: _JSScanState,
) -> tuple[str, bool]:
    """Strip JavaScript comments and template text while preserving cross-line state."""
    if suffix in _HASH_COMMENT_SUFFIXES:
        return _strip_hash_comment(text), state.in_block_comment
    if suffix not in _JS_COMMENT_SUFFIXES:
        return text, state.in_block_comment

    kept: list[str] = []
    index = 0
    while index < len(text):
        if state.in_block_comment:
            end = text.find("*/", index)
            if end == -1:
                return "".join(kept).rstrip(), True
            index = end + 2
            state.in_block_comment = False
            continue

        if state.mode == "template":
            char = text[index]
            if state.escaped:
                state.escaped = False
            elif char == "\\":
                state.escaped = True
            elif text.startswith("${", index):
                assert state.mode_stack is not None
                assert state.template_expr_braces is not None
                state.mode_stack.append("template_expr")
                state.template_expr_braces.append(1)
                index += 2
                continue
            elif char == "`":
                assert state.mode_stack is not None
                state.mode_stack.pop()
            index += 1
            continue

        if state.quote is not None:
            char = text[index]
            kept.append(char)
            if state.escaped:
                state.escaped = False
            elif char == "\\":
                state.escaped = True
            elif char == state.quote:
                state.quote = None
            index += 1
            continue

        char = text[index]
        if char in ("'", '"', "`"):
            if char == "`":
                assert state.mode_stack is not None
                state.mode_stack.append("template")
            else:
                state.quote = char
                kept.append(char)
            index += 1
            continue
        if text.startswith("//", index):
            break
        if text.startswith("/*", index):
            state.in_block_comment = True
            index += 2
            continue
        if state.mode == "template_expr":
            assert state.template_expr_braces is not None
            if char == "{":
                state.template_expr_braces[-1] += 1
            elif char == "}":
                state.template_expr_braces[-1] -= 1
                if state.template_expr_braces[-1] == 0:
                    state.template_expr_braces.pop()
                    assert state.mode_stack is not None
                    state.mode_stack.pop()
        kept.append(char)
        index += 1
    return "".join(kept).rstrip(), state.in_block_comment


def _clipped_lines(view: FileView) -> Iterator[str]:
    """Old-tree lines bounded to the per-line cap, so one huge line cannot hang a regex."""
    for line in split_lines(view.content):
        yield line[:DIFF_LINE_MAX_CHARS]


def _view_has_capability(view: FileView, item: Pattern) -> bool:
    """Scan one view's clipped lines, carrying block-comment state across lines."""
    state = _JSScanState()
    suffix = PurePosixPath(view.path).suffix.lower()
    for line in _clipped_lines(view):
        code, _ = _code_line_state(line, suffix, state)
        if item.regex.search(code):
            return True
    return False


def old_tree_has_capability(
    ctx: DiffContext, item: Pattern, suffixes: Sequence[str] = JS_SUFFIXES
) -> bool:
    """SPEC §4.5: "absent before" is decided against the whole old tree, not one file.

    Lines longer than the per-line cap are clipped before matching; ``old_tree_state``
    reports that as a partial scan so a clipped miss is never claimed as a full proof.
    """
    return any(
        _view_has_capability(view, item)
        for view in text_views(ctx.files_old.values(), suffixes=suffixes)
    )


def capability_findings(
    ctx: DiffContext,
    *,
    rule_id: str,
    rule_version: int,
    severity: Severity,
    patterns: Sequence[Pattern],
    suffixes: Sequence[str] = JS_SUFFIXES,
) -> list[Finding]:
    """Findings for added lines that introduce a capability the old tree lacked.

    One finding per matching line; the first pattern that matches a line wins, so a line
    that reads as two capabilities is reported once.
    """
    hits: list[tuple[int, str, str, Pattern]] = []
    for view in text_views(ctx.files_new.values(), suffixes=suffixes):
        added_numbers = {
            line.line_new
            for line in view.diff_lines
            if line.op is DiffLineOp.ADD and line.line_new is not None
        }
        if not added_numbers:
            continue
        state = _JSScanState()
        suffix = PurePosixPath(view.path).suffix.lower()
        for number, text in enumerate(split_lines(view.content), start=1):
            code, _ = _code_line_state(text, suffix, state)
            if number not in added_numbers:
                continue
            for item in patterns:
                if item.regex.search(code):
                    hits.append((number, text, view.path, item))
                    break

    if not hits:
        return []
    scan_state = old_tree_state(ctx)
    groups: dict[str, list[Pattern]] = {}
    for item in patterns:
        groups.setdefault(item.capability or item.name, []).append(item)
    matched = {item.capability or item.name for _, _, _, item in hits}
    present = {
        key: any(old_tree_has_capability(ctx, member, suffixes) for member in groups[key])
        for key in matched
    }
    findings: list[Finding] = []
    for number, text, path, item in sorted(hits, key=lambda hit: (hit[2], hit[0])):
        if present[item.capability or item.name]:
            continue
        findings.append(
            finding(
                ctx,
                rule_id=rule_id,
                rule_version=rule_version,
                severity=severity,
                path=path,
                evidence=text.strip(),
                line_start=number,
                line_end=number,
                details={"pattern": item.name, "old_tree_scan": scan_state},
            )
        )
    return findings


def is_build_file(path: str) -> bool:
    """A PyPI build manifest of this package: a known name at depth <= 2."""
    if path.count("/") > 2:
        return False
    return path.rpartition("/")[2].lower() in PYPI_BUILD_FILES


def build_file_views(views: Iterable[FileView]) -> list[FileView]:
    """Text views of the package's own build manifests, in path order."""
    return [
        view
        for view in sorted(views, key=lambda item: item.path)
        if view.is_text and is_build_file(view.path)
    ]


def build_file_additions(ctx: DiffContext) -> list[tuple[str, int, str]]:
    """``(path, 1-based new line, text)`` for added lines of the new tree's build files."""
    return [
        (view.path, number, text)
        for view in build_file_views(ctx.files_new.values())
        for number, text in added_lines(view)
    ]


def build_file_code_additions(ctx: DiffContext) -> list[tuple[str, int, str, str]]:
    """Like :func:`build_file_additions`, plus the comment-stripped code."""
    out: list[tuple[str, int, str, str]] = []
    for view in build_file_views(ctx.files_new.values()):
        added_numbers = {
            line.line_new
            for line in view.diff_lines
            if line.op is DiffLineOp.ADD and line.line_new is not None
        }
        if not added_numbers:
            continue
        state = _JSScanState()
        suffix = PurePosixPath(view.path).suffix.lower()
        for number, text in enumerate(split_lines(view.content), start=1):
            code, _ = _code_line_state(text, suffix, state)
            if number in added_numbers:
                out.append((view.path, number, text, code))
    return out


def old_build_files_have(ctx: DiffContext, item: Pattern) -> bool:
    """Whether an install-hook pattern already appeared in the old tree's build files."""
    return any(
        _view_has_capability(view, item) for view in build_file_views(ctx.files_old.values())
    )


def root_manifest_additions(ctx: DiffContext) -> list[tuple[int, str]]:
    """Added lines of the package manifest at the tarball root; empty if it has no view."""
    view = ctx.files_new.get(ROOT_MANIFEST)
    if view is None or not view.is_text:
        return []
    return added_lines(view)


def declared_scripts(metadata: dict[str, Any]) -> dict[str, str]:
    """Install-visible ``scripts`` from registry metadata, skipping anything non-conforming.

    Registry JSON is hostile input: a list, number or null where a command string should be
    is ignored rather than raised on, because a weird manifest is not evidence of malice.
    """
    scripts = metadata.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {
        name: command
        for name, command in scripts.items()
        if isinstance(name, str) and isinstance(command, str)
    }
