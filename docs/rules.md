# Rule catalog

[← Documentation index](README.md)

`pkgwatch rules [--json | --markdown] [--family FAMILY] [--rule RULE_ID] [--ecosystem npm|pypi]`
prints this catalog from the live registry; every entry lists its families and ecosystems.

Every rule is a pure `DiffContext -> list[Finding]` function; the full contract is in
[SPEC.md](../SPEC.md) §4. Findings are produced for **added lines only** (family 2) or
family 4's declared sources (npm registry `versions[v].dependencies` or the root
`package.json`; PyPI shipped `PKG-INFO`/`METADATA`), and a capability already present
anywhere in the old tree is never reported as new. Families 3 (obfuscation) and 4
(metadata) are **experimental**: disabled by default, enabled with `--experimental`.
Gating is all-families: a rule is skipped by default only when **every** family it
declares is experimental. A rule mixing an experimental family with a stable one runs
by default and is not marked `(experimental)` in `--explain`. Severities are operator
decisions, initial untuned values, not measured.

Capability rules match added source lines, never comment text: a line that is only a
comment, the part of a line after an unquoted `#` (Python) or `//` / `/*` (JavaScript), and
a line continuing a block comment (`* …`) are skipped. Text inside a string literal is
still matched — a line regex cannot tell a string from code — so a quoted example in a note
can be reported; read the evidence before believing a finding. A dotted prefix names a
different object, so `mock_os.system(` or `mock_subprocess.run(` is not the capability
`os.system(` / `subprocess.`.

`Version` is the rule's `rule_version` (SPEC §4.1): it is bumped whenever detection
semantics change, so a recorded finding can be tied to the rule that produced it. A test
checks every row below against the registry, so this table cannot drift from the code. The
current `rule_set_version()` is `ca4f11b65010`; it changes whenever a rule's detection
semantics or version change.

## npm

| Rule ID | Family | Severity | Version | Detects |
|---|---|---|---|---|
| `NPM_INSTALL_SCRIPT_ADDED` | lifecycle | high | 2 | an added `preinstall`/`install`/`postinstall` key in the root `package.json` top-level `scripts` object |
| `NPM_SCRIPT_INJECTION_FROM_METADATA` | lifecycle | high | 1 | an install script the registry `scripts` copy gained or changed |
| `JS_CHILD_PROCESS_ADDED` | capability | high | 3 | an added `require("child_process")` or ESM `import`/`export`/dynamic `import()` of it (with or without `node:`) |
| `DYNAMIC_EVAL_ADDED` | capability | high | 3 | an added `eval(` call or `new Function(` constructor |
| `NET_ACCESS_ADDED` | capability | medium | 3 | an added `require` or ESM `import`/`export`/dynamic `import()` of `https`, `http`, `net`, `tls`, `dgram` or `dns` |
| `FS_WRITE_OUTSIDE_PACKAGE_ADDED` | capability | medium | 2 | an added write call whose path escapes the package via a `..` segment |
| `ENV_ENUMERATION_ADDED` | capability | low | 3 | an added `Object.keys(process.env)` or `JSON.stringify(process.env)` |
| `BASE64_BLOB_PRESENT` | obfuscation | low | 1 | a long base64-like run on an added line |
| `HIGH_ENTROPY_STRINGS` | obfuscation | low | 1 | a high-entropy string literal on an added line |
| `HEX_ESCAPE_DENSITY` | obfuscation | low | 1 | many `\xHH` / `\uHHHH` / `\u{...}` escapes on one added line |
| `DEPENDENCY_ADDED` | metadata | low | 2 | a dependency name added in `versions[v].dependencies` |
| `REPOSITORY_URL_CHANGED` | metadata | medium | 1 | a changed `repository` field in the root `package.json` (normalized) |

## PyPI

| Rule ID | Family | Severity | Version | Detects |
|---|---|---|---|---|
| `PYPI_INSTALL_HOOK_ADDED` | lifecycle | high | 2 | an added `setup(`, `setuptools.setup(`, `distutils.core.setup(`, `[project.scripts]` or `[project.entry-points` line in a build manifest (`setup.py`, `pyproject.toml`, `setup.cfg`, depth ≤ 2), including `cmdclass` install hooks, unless the old tree already declared it |
| `PYPI_SHELL_EXEC_ADDED` | capability | high | 4 | an added `os.system(`, `os.popen(`, `subprocess.` use, `from subprocess import …`, `from os import system` or `from os import popen` in a `.py` file |
| `PYPI_EVAL_EXEC_ADDED` | capability | high | 3 | an added `eval(`, `exec(` or `__import__(` call in a `.py` file |
| `PYPI_NET_ACCESS_ADDED` | capability | medium | 3 | an added `import`/`from` of `socket`, `urllib`, `requests` or `http.client`, `from http import …` (not `import http`), or a `urllib.request` call |
| `PYPI_ENV_ENUM_ADDED` | capability | low | 3 | an added whole-mapping `os.environ` read (iteration, `keys()`, `dict()`, etc.); single-key `getenv(` reads are ignored (operator decision 2026-11-16) |
| `PYPI_DEPENDENCY_ADDED` | metadata | low | 1 | a `Requires-Dist` name added in the shipped `PKG-INFO`/`METADATA` (never registry data) |

All six PyPI rules are disjoint from the npm rules by ecosystem: a rule only runs for
its own ecosystem. `PYPI_DEPENDENCY_ADDED` is experimental-gated, exactly like npm's
`DEPENDENCY_ADDED`.