"""Manifest section parsing: hostile keys never reach an output as raw text."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from pkgwatch import cli
from pkgwatch.diff.manifest import VALUE_MAX_CHARS, diff_root_manifests
from tests.support.context import ctx_from_files


def test_section_keys_are_single_bounded_printable_lines(tmp_path: Path) -> None:
    # A JSON key may decode to a newline or a control character. The manifest snapshot
    # is what the text report joins into one line, so every key is sanitized and capped
    # before it can forge a line or grow the output without bound.
    added_key = "add\nkey" + "a" * (VALUE_MAX_CHARS + 10)
    removed_key = "rem\x1foved"
    changed_key = "chg\nkey"
    old = json.dumps({"scripts": {removed_key: "old-removed", changed_key: "old-value"}}).encode()
    new = json.dumps({"scripts": {added_key: "new-added", changed_key: "new-value"}}).encode()
    ctx = ctx_from_files(
        tmp_path,
        {"package/package.json": old},
        {"package/package.json": new},
    )

    changes = diff_root_manifests(ctx)
    section = changes.sections["scripts"]

    assert section.added == (("add key" + "a" * (VALUE_MAX_CHARS + 10))[:VALUE_MAX_CHARS],)
    assert section.removed == ("rem oved",)
    assert section.changed == ("chg key",)
    for key in (*section.added, *section.removed, *section.changed):
        assert "\n" not in key
        assert key.isprintable()
        assert len(key) <= VALUE_MAX_CHARS


def test_text_report_keeps_a_manifest_key_on_one_line() -> None:
    report = cast(
        cli.CompareReport,
        {
            "schema_version": 1,
            "ecosystem": "npm",
            "package": "demo-pkg",
            "old_version": "1.0.0",
            "new_version": "1.1.0",
            "files": {"added": 0, "removed": 0, "modified": 0},
            "findings": [],
            "score": 0,
            "boosts": [],
            "digests": {"old": "a", "new": "b"},
            "changed_files": [],
            "changed_files_omitted": 0,
            "ast_changes": [],
            "ast_changes_omitted": 0,
            "package_json_changes": {
                "sections": {"scripts": {"added": ["a\nb"], "removed": [], "changed": []}},
                "repository": {"old": None, "new": None},
                "parse_problems": [],
            },
            "registry_metadata_changes": {"fields": {}},
            "explanations": {},
            "ignored_rules": [],
            "rule_set_version": "0123456789ab",
            "measured": False,
            "warnings": [],
            "disclaimer": "",
        },
    )

    lines = cli._format_text(report).splitlines()
    assert "  scripts: added=a b removed=- changed=-" in lines
