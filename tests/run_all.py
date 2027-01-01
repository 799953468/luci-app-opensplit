#!/usr/bin/env python3
"""Static checks, portability checks, and unified test runner for OpenSplit."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import List, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_helpers import BASH_EXE, REPO_ROOT, to_posix_path

# Files that MUST have LF (\n) line endings (no CRLF)
SHELL_SCRIPT_PATTERNS = [
    "opensplit/files/usr/bin/*",
    "opensplit/files/usr/lib/opensplit/*.sh",
    "opensplit/files/usr/libexec/rpcd/*",
    "opensplit/files/etc/init.d/*",
    "opensplit/files/etc/hotplug.d/iface/*",
    "opensplit/files/etc/hotplug.d/firewall/*",
    "scripts/*.sh",
]

LF_REQUIRED_PATTERNS = SHELL_SCRIPT_PATTERNS + [
    "opensplit/files/etc/config/*",
    "opensplit/Makefile",
    "luci-app-opensplit/Makefile",
    "luci-app-opensplit/root/usr/share/luci/menu.d/*.json",
    "luci-app-opensplit/root/usr/share/rpcd/acl.d/*.json",
    "luci-app-opensplit/htdocs/luci-static/resources/view/opensplit/*.js",
]

# POSIX ash bashism rules split into:
# 1) Structural/command patterns (checked only outside single AND double quotes)
CMD_BASHISM_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|[;&|\s])\[\[\s"), "[[ ... ]] bash conditional"),
    (re.compile(r"(^|[;&|\s])local\s+-[a-zA-Z]"), "local with flags (e.g. local -a / local -i)"),
    (re.compile(r"(^|[;&|\s])(declare|typeset)\b"), "declare/typeset builtin"),
    (re.compile(r"(^|[;&|\s])source\s+"), "'source' builtin (use '.' instead)"),
    (re.compile(r"^\s*function\s+[A-Za-z_][A-Za-z0-9_]*"), "'function name' syntax (use 'name()')"),
    (re.compile(r"<<<"), "here-string <<<"),
    (re.compile(r"&>"), "&> redirection (use >/dev/null 2>&1)"),
    (re.compile(r"\|&"), "|& pipe redirection"),
    (re.compile(r"^[ \t]*[A-Za-z_][A-Za-z0-9_]*=\("), "bash array assignment arr=(...)"),
    (re.compile(r"^[ \t]*[A-Za-z_][A-Za-z0-9_]*\+="), "bash += append operator"),
]

# 2) Expansion patterns (checked outside single quotes, including inside double quotes)
EXP_BASHISM_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"\$\{![A-Za-z_][A-Za-z0-9_]*\}"), "indirect expansion ${!var}"),
    (re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\["), "bash array expansion ${arr[...]}"),
]


def collect_matching_files(patterns: List[str]) -> List[Path]:
    seen: Set[Path] = set()
    result: List[Path] = []
    for pat in patterns:
        for p in sorted(REPO_ROOT.glob(pat)):
            if p.is_file() and p not in seen:
                seen.add(p)
                result.append(p)
    return result


def scan_shell_line(line: str, in_sq: bool, in_dq: bool) -> Tuple[str, str, bool, bool]:
    """Return (unquoted_code, outside_sq_code, new_in_sq, new_in_dq)."""
    unquoted: List[str] = []
    outside_sq: List[str] = []
    escaped = False
    i = 0
    while i < len(line):
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            unquoted.append(" ")
            outside_sq.append(" ")
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            unquoted.append(" ")
            outside_sq.append('"')
            i += 1
            continue
        if ch == "#" and not in_sq and not in_dq:
            break
        if in_sq:
            unquoted.append(" ")
            outside_sq.append(" ")
        elif in_dq:
            unquoted.append(" ")
            outside_sq.append(ch)
        else:
            unquoted.append(ch)
            outside_sq.append(ch)
        i += 1
    return "".join(unquoted), "".join(outside_sq), in_sq, in_dq


class TestStaticAndPortability(unittest.TestCase):
    """Static checks: LF line endings, bash -n syntax, POSIX ash bashisms, JSON/JS/PO."""

    def test_lf_line_endings(self) -> None:
        files = collect_matching_files(LF_REQUIRED_PATTERNS)
        self.assertGreater(len(files), 0, "Expected production files to check for LF endings")
        crlf_files: List[str] = []
        for f in files:
            data = f.read_bytes()
            if b"\r\n" in data:
                crlf_files.append(str(f.relative_to(REPO_ROOT)))
        self.assertEqual(
            crlf_files,
            [],
            f"CRLF line endings found in files that require LF: {crlf_files}",
        )

    def test_shell_syntax_bash_n(self) -> None:
        scripts = collect_matching_files(SHELL_SCRIPT_PATTERNS)
        self.assertGreater(len(scripts), 0, "Expected shell scripts to check with bash -n")
        failures: List[str] = []
        for script in scripts:
            posix_path = to_posix_path(script)
            proc = subprocess.run(
                [BASH_EXE, "-n", posix_path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0:
                failures.append(f"{script.relative_to(REPO_ROOT)}: {proc.stderr.strip()}")
        self.assertEqual(failures, [], "bash -n syntax errors:\n" + "\n".join(failures))

    def test_posix_ash_no_bashisms(self) -> None:
        scripts = collect_matching_files(SHELL_SCRIPT_PATTERNS)
        self.assertGreater(len(scripts), 0)
        findings: List[str] = []
        for script in scripts:
            lines = script.read_text(encoding="utf-8", errors="replace").splitlines()
            in_heredoc_delim: str | None = None
            in_sq = False
            in_dq = False
            for idx, raw_line in enumerate(lines, start=1):
                if in_heredoc_delim is not None:
                    if raw_line.strip() == in_heredoc_delim:
                        in_heredoc_delim = None
                    continue
                unquoted, outside_sq, in_sq, in_dq = scan_shell_line(raw_line, in_sq, in_dq)
                # Detect heredoc start on unquoted code
                hd = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", raw_line)
                if hd and not raw_line.lstrip().startswith("#") and not in_sq and not in_dq:
                    in_heredoc_delim = hd.group(1)

                if unquoted.strip():
                    for pat, desc in CMD_BASHISM_PATTERNS:
                        if pat.search(unquoted):
                            findings.append(
                                f"{script.relative_to(REPO_ROOT)}:{idx}: {desc} -> {raw_line.strip()}"
                            )
                if outside_sq.strip():
                    for pat, desc in EXP_BASHISM_PATTERNS:
                        if pat.search(outside_sq):
                            findings.append(
                                f"{script.relative_to(REPO_ROOT)}:{idx}: {desc} -> {raw_line.strip()}"
                            )
        self.assertEqual(findings, [], "POSIX ash bashisms detected:\n" + "\n".join(findings))

    def test_json_manifests_valid(self) -> None:
        json_files = collect_matching_files(
            [
                "luci-app-opensplit/root/usr/share/luci/menu.d/*.json",
                "luci-app-opensplit/root/usr/share/rpcd/acl.d/*.json",
            ]
        )
        self.assertGreaterEqual(len(json_files), 2, "Expected menu.d and acl.d JSON files")
        for jf in json_files:
            with self.subTest(file=str(jf.relative_to(REPO_ROOT))):
                data = json.loads(jf.read_text(encoding="utf-8"))
                self.assertIsInstance(data, dict)

    def test_luci_js_syntax_and_i18n(self) -> None:
        js_dir = REPO_ROOT / "luci-app-opensplit" / "htdocs" / "luci-static" / "resources" / "view" / "opensplit"
        js_files = sorted(js_dir.glob("*.js")) if js_dir.is_dir() else []
        self.assertGreaterEqual(len(js_files), 1, "Expected LuCI JS view entry under view/opensplit/")
        self.assertTrue((js_dir / "overview.js").is_file(), "Missing LuCI view entry overview.js")
        bridge_js = REPO_ROOT / "luci-app-opensplit" / "htdocs" / "luci-static" / "resources" / "opensplit" / "bridge.js"
        self.assertTrue(bridge_js.is_file(), "Missing LuCI bridge.js")
        js_files = js_files + [bridge_js]

        # 1. Node syntax check on every JS view
        for jf in js_files:
            with self.subTest(js_syntax=jf.name):
                proc = subprocess.run(
                    ["node", "--check", str(jf)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(proc.returncode, 0, f"JS syntax error in {jf.name}: {proc.stderr}")

        # 2. Extract _('...') and _("...") keys and verify all exist in zh_Hans/opensplit.po
        po_path = REPO_ROOT / "luci-app-opensplit" / "po" / "zh_Hans" / "opensplit.po"
        self.assertTrue(po_path.is_file(), f"Missing Chinese PO translation file: {po_path}")
        po_entries = parse_po_file(po_path)

        # Match _('...') or _("...") carefully handling escaped quotes
        key_re = re.compile(r"""(?<![A-Za-z0-9_$])_\(\s*(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")""")
        missing_keys: List[str] = []
        empty_translations: List[str] = []
        for jf in js_files:
            src = jf.read_text(encoding="utf-8")
            for m in key_re.finditer(src):
                raw_key = m.group(1) if m.group(1) is not None else m.group(2)
                key = raw_key.replace("\\'", "'").replace('\\"', '"').replace("\\n", "\n")
                if key not in po_entries:
                    missing_keys.append(f"{jf.name}: {key!r}")
                elif not po_entries[key].strip():
                    empty_translations.append(f"{jf.name}: {key!r}")

        self.assertEqual(missing_keys, [], "Missing keys in zh_Hans/opensplit.po:\n" + "\n".join(missing_keys))
        self.assertEqual(
            empty_translations,
            [],
            "Empty msgstr in zh_Hans/opensplit.po:\n" + "\n".join(empty_translations),
        )


def parse_po_file(po_path: Path) -> dict[str, str]:
    """Parse gettext .po file into {msgid: msgstr}."""
    entries: dict[str, str] = {}
    cur_msgid: List[str] = []
    cur_msgstr: List[str] = []
    mode: str | None = None

    def flush() -> None:
        if cur_msgid:
            k = "".join(cur_msgid)
            v = "".join(cur_msgstr)
            if k:
                entries[k] = v
        cur_msgid.clear()
        cur_msgstr.clear()

    def unescape_po(s: str) -> str:
        return s.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")

    for line in po_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("msgid "):
            if mode == "msgstr":
                flush()
            mode = "msgid"
            m = re.match(r'^msgid\s+"(.*)"$', s)
            if m:
                cur_msgid.append(unescape_po(m.group(1)))
        elif s.startswith("msgstr "):
            mode = "msgstr"
            m = re.match(r'^msgstr\s+"(.*)"$', s)
            if m:
                cur_msgstr.append(unescape_po(m.group(1)))
        elif s.startswith('"') and s.endswith('"'):
            val = unescape_po(s[1:-1])
            if mode == "msgid":
                cur_msgid.append(val)
            elif mode == "msgstr":
                cur_msgstr.append(val)
    flush()
    return entries


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(TestStaticAndPortability))

    test_modules = [
        "test_core_nft_route",
        "test_geo_watchdog",
        "test_rpcd_luci",
    ]
    for mod_name in test_modules:
        mod_file = Path(__file__).resolve().parent / f"{mod_name}.py"
        if mod_file.is_file():
            suite.addTests(loader.loadTestsFromName(mod_name))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
