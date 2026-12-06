"""Repository hygiene tests: zero domain leaks, zero machine paths, zero em-dashes, valid JSON/SVGs."""
from __future__ import annotations

import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks.prereg import load_toml_text, parse_toml_subset  # noqa: E402
from tests.helpers import REPO_ROOT  # noqa: E402

_BANNED_TOKENS_HEX: tuple[str, ...] = (
    "61706578",                          # 1
    "702d61706578",                      # 2
    "705f61706578",                      # 3
    "6d6c62",                            # 4
    "6d696c62",                          # 5
    "7374617463617374",                  # 6
    "70697463686572",                    # 7
    "7069746368696e67",                  # 8
    "686974746572",                      # 9
    "62617474696e67",                    # 10
    "686f6d6572",                        # 11
    "737472696b656f7574",                # 12
    "62756c6c70656e",                    # 13
    "72656c6965766572",                  # 14
    "70726f7370656374",                  # 15
    "736b656e6573",                      # 16
    "736f746f",                          # 17
    "63726f772d61726d7374726f6e67",      # 18
    "6361676c69616e6f6e65",              # 19
    "656c647269646765",                  # 20
    "6d6973696f726f77736b69",            # 21
    "6c6f7476",                          # 22
    "723738",                            # 23
    "73373132",                          # 24
    "73373133",                          # 25
    "727375703130",                      # 26
    "737461725f737572706c7573",          # 27
    "6c616e65735f726567697374726174696f6e",  # 28
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".venv",
        "venv",
        "build",
        "dist",
    }
)


def _iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        files.append(path)
    return files


class TestRepoHygiene(unittest.TestCase):
    def test_zero_banned_domain_tokens_across_all_files(self) -> None:
        banned = [bytes.fromhex(h).decode("utf-8") for h in _BANNED_TOKENS_HEX]
        hits: list[str] = []
        for path in _iter_repo_files():
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            rel = path.relative_to(REPO_ROOT).as_posix()
            for idx, tok in enumerate(banned, start=1):
                if tok in text:
                    hits.append(f"{rel}: matched banned token #{idx}")
        self.assertEqual(hits, [], msg="\n".join(hits))

    def test_zero_machine_paths_across_all_files(self) -> None:
        posix_re = re.compile(r"/(?:Us" + r"ers|ho" + r"me)/")
        win_re = re.compile(r"[A-Za-z]:\\Us" + r"ers\\")
        hits: list[str] = []
        for path in _iter_repo_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            rel = path.relative_to(REPO_ROOT).as_posix()
            if posix_re.search(text) or win_re.search(text):
                hits.append(rel)
        self.assertEqual(hits, [], msg=f"Machine-specific path leaked in: {hits}")

    def test_zero_em_dashes_across_all_files(self) -> None:
        em_dash = chr(0x2014)
        en_dash = chr(0x2013)
        hits: list[str] = []
        for path in _iter_repo_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            if em_dash in text or en_dash in text:
                hits.append(path.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(hits, [], msg=f"Em/en-dash found in: {hits}")

    def test_valid_json_and_toml_manifests(self) -> None:
        json_files = [
            REPO_ROOT / "plugin.json",
            REPO_ROOT / "hooks.json",
            *sorted((REPO_ROOT / "examples").glob("*.json")),
        ]
        self.assertGreaterEqual(len(json_files), 3)
        for jf in json_files:
            data = json.loads(jf.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, msg=str(jf))

        toml_files = sorted((REPO_ROOT / "examples").glob("*.toml"))
        self.assertGreaterEqual(len(toml_files), 1)
        for tf in toml_files:
            raw = tf.read_text(encoding="utf-8")
            self.assertIsInstance(load_toml_text(raw), dict)
            self.assertIsInstance(parse_toml_subset(raw), dict)

    def test_hooks_json_antigravity_wire_schema(self) -> None:
        hooks_data = json.loads((REPO_ROOT / "hooks.json").read_text(encoding="utf-8"))
        spec = hooks_data["epistemic-hooks"]
        self.assertIn("PreToolUse", spec)
        self.assertIn("Stop", spec)
        self.assertNotIn("SubagentStop", spec)

        # PreToolUse is grouped with matcher + hooks and includes read/search tools.
        pre_entries = spec["PreToolUse"]
        self.assertIsInstance(pre_entries, list)
        self.assertGreaterEqual(len(pre_entries), 1)
        self.assertIn("matcher", pre_entries[0])
        self.assertIn("hooks", pre_entries[0])
        for tok in ("Read", "Grep", "Glob", "read_file", "grep_search", "find_by_name", "list_dir"):
            self.assertIn(tok, pre_entries[0]["matcher"])

        # PostToolUse is grouped with shell matcher + hooks.
        self.assertIn("PostToolUse", spec)
        post_entries = spec["PostToolUse"]
        self.assertIsInstance(post_entries, list)
        self.assertGreaterEqual(len(post_entries), 1)
        self.assertEqual(post_entries[0]["matcher"], "Bash|run_command|execute_command")
        self.assertEqual(post_entries[0]["hooks"][0]["command"], "python3 ./hooks/epistemic_guard.py")

        # Stop is a flat handler array without matcher/hooks wrapper.
        stop_entries = spec["Stop"]
        self.assertIsInstance(stop_entries, list)
        self.assertGreaterEqual(len(stop_entries), 1)
        self.assertEqual(stop_entries[0]["type"], "command")
        self.assertEqual(stop_entries[0]["command"], "python3 ./hooks/epistemic_guard.py")
        self.assertNotIn("matcher", stop_entries[0])
        self.assertNotIn("hooks", stop_entries[0])

    def test_svg_assets_pure_geometry_no_text_or_external_refs(self) -> None:
        expected_dims = {
            "favicon.svg": ("0 0 32 32", "32", "32"),
            "logo.svg": ("0 0 512 512", "512", "512"),
            "opengraph.svg": ("0 0 1280 640", "1280", "640"),
        }
        allowed_tags = {"svg", "rect", "path", "circle", "g"}
        assets_dir = REPO_ROOT / "assets"
        for name, (vb, w, h) in expected_dims.items():
            svg_path = assets_dir / name
            self.assertTrue(svg_path.is_file(), msg=f"Missing SVG asset: {name}")
            raw = svg_path.read_text(encoding="utf-8")
            self.assertNotIn("<text", raw.lower())
            self.assertNotIn("<tspan", raw.lower())
            self.assertNotIn("<image", raw.lower())
            self.assertNotIn("href=", raw.lower())
            self.assertNotIn("@import", raw.lower())
            self.assertNotIn("url(", raw.lower())
            stripped_ns = raw.replace("http://www.w3.org/2000/svg", "")
            self.assertNotIn("http://", stripped_ns.lower())
            self.assertNotIn("https://", stripped_ns.lower())

            root = ET.fromstring(raw)
            self.assertEqual(root.attrib.get("viewBox"), vb)
            self.assertEqual(root.attrib.get("width"), w)
            self.assertEqual(root.attrib.get("height"), h)
            for elem in root.iter():
                local_tag = elem.tag.split("}", 1)[-1]
                self.assertIn(local_tag, allowed_tags, msg=f"{name}: disallowed tag <{local_tag}>")

    def test_python39_compatibility_guards_in_src(self) -> None:
        src_dir = REPO_ROOT / "src" / "epistemic_hooks"
        isinstance_union_re = re.compile(r"\bisinstance\s*\([^)]*\|[^)]*\)")
        for pyfile in sorted(src_dir.glob("*.py")):
            text = pyfile.read_text(encoding="utf-8")
            self.assertIn("from __future__ import annotations", text, msg=str(pyfile))
            self.assertNotIn("slots=True", text, msg=str(pyfile))
            self.assertNotIn("datetime.UTC", text, msg=str(pyfile))
            self.assertNotIn("dt.UTC", text, msg=str(pyfile))
            self.assertIsNone(isinstance_union_re.search(text), msg=str(pyfile))

    def test_version_consistency_across_manifests(self) -> None:
        from epistemic_hooks import __version__

        pyproject = load_toml_text((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        plugin = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(__version__, "0.2.0")
        self.assertEqual(pyproject["project"]["version"], __version__)
        self.assertEqual(plugin["version"], __version__)


if __name__ == "__main__":
    unittest.main()
