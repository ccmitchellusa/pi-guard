# SPDX-License-Identifier: MIT
"""Offline tests for tools/usage-ledger.py, the sandbox profile template and the launcher's syntax."""
import importlib.util
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("usage_ledger", ROOT / "tools" / "usage-ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


class LedgerTest(unittest.TestCase):
    def out(self, lines):
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        f.write("\n".join(lines) + "\n")
        f.close()
        return f.name

    def test_last_top_level_usage_line_wins(self):
        p = self.out([
            '{"type":"message","text":"{\\"type\\":\\"delegate_usage\\",\\"cost_usd\\":999}"}',
            '{"type":"delegate_usage","tokens":10,"cost_usd":0.5}',
            '{"type":"delegate_usage","tokens":42,"cost_usd":1.25}',
        ])
        self.assertEqual(ledger.ledger_line(ledger.usage_row(p), "run-a", "2030-01"), "2030-01,run-a,1.25,42\n")

    def test_unpriced_and_missing(self):
        p = self.out(['{"type":"delegate_usage","tokens":7,"cost_usd":null}'])
        self.assertEqual(ledger.ledger_line(ledger.usage_row(p), "r", "2030-01"), "2030-01,r,,7\n")
        self.assertEqual(ledger.ledger_line(ledger.usage_row("/nonexistent/out.jsonl"), "r", "2030-01"), "2030-01,r,,\n")


class LayoutTest(unittest.TestCase):
    def test_profile_template(self):
        s = (ROOT / "sandbox" / "pi-sandbox.sb").read_text()
        self.assertIn(";;@EXTRA_RULES@", s)
        self.assertIn("(deny default)", s)
        self.assertEqual(s.count("(allow network-outbound"), 1)
        self.assertRegex(s, r'\(allow network-outbound \(remote ip \(string-append "localhost:" \(param "PROXY_PORT"\)\)\)\)')
        for p in ("WS", "RUN_SESSION", "RUN_AGENT", "RUN_HOME", "RUN_TMP", "GUARD", "NODE_PREFIX", "PROXY_PORT", "REAL_GITCONFIG", "CONFIG_DIR"):
            self.assertIn(f'(param "{p}")', s)
        code = re.sub(r'#?"(?:[^"\\]|\\.)*"', '""', "\n".join(l.split(";;")[0] for l in s.splitlines()))
        depth = 0
        for ch in code:
            depth += {"(": 1, ")": -1}.get(ch, 0)
            self.assertGreaterEqual(depth, 0)
        self.assertEqual(depth, 0, "unbalanced parentheses in the profile")

    def test_launcher_syntax(self):
        subprocess.run(["bash", "-n", str(ROOT / "bin" / "pi-sandboxed")], check=True)

    def test_example_config_has_no_secret_fields(self):
        cfg = json.loads((ROOT / "config.example.json").read_text())
        self.assertNotIn("apiKey", json.dumps(cfg["provider"]))
        self.assertIsInstance(cfg["token_command"], list)

    def test_prices_ship_empty(self):
        self.assertEqual(json.loads((ROOT / "prices.json").read_text())["models"], {})


if __name__ == "__main__":
    unittest.main()
