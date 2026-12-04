import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import agentlint  # noqa: E402


def rules(path):
    files = agentlint.discover([str(path)], include_home=False)
    return [f for p in files for f in agentlint.lint_file(p)]


class Risky(unittest.TestCase):
    def setUp(self):
        self.f = rules(ROOT / "examples/risky")
        self.ids = {f.rule for f in self.f}

    def test_all_rule_families_fire(self):
        for r in ["CC001", "CC003", "CC004", "CC005", "CC006", "CC007", "CC008",
                  "MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006"]:
            self.assertIn(r, self.ids, r)

    def test_secret_is_masked(self):
        text = json.dumps([f.message for f in self.f])
        self.assertNotIn("EXAMPLEexampleEXAMPLE", text)
        self.assertNotIn("abcdefghijklmnop1234", text)

    def test_exit_code(self):
        self.assertEqual(agentlint.main(["--json", str(ROOT / "examples/risky")]), 1)


class Tight(unittest.TestCase):
    def test_clean(self):
        f = rules(ROOT / "examples/tight")
        self.assertEqual([(x.rule, x.where) for x in f], [])
        self.assertEqual(agentlint.main(["--json", str(ROOT / "examples/tight")]), 0)


class Units(unittest.TestCase):
    def test_bash_prefix(self):
        self.assertEqual(agentlint.bash_prefix("Bash"), "*")
        self.assertEqual(agentlint.bash_prefix("Bash(*)"), "*")
        self.assertEqual(agentlint.bash_prefix("Bash(git push:*)"), "git push")
        self.assertEqual(agentlint.bash_prefix("Bash(npm run test)"), "npm run test")
        self.assertIsNone(agentlint.bash_prefix("WebFetch"))

    def test_placeholders_are_not_secrets(self):
        for v in ["${GITHUB_TOKEN}", "$TOKEN", "${input:token}", "${env:API_TOKEN}", "${env:GITHUB_TOKEN}",
                  "<your token>", "changeme", ""]:
            self.assertIsNone(agentlint.looks_secret("GITHUB_TOKEN", v), v)

    def test_vscode_env_placeholder_in_header(self):
        out = []
        agentlint.check_mcp("x", {"servers": {"s": {"url": "https://api.example.com/mcp",
                                                    "headers": {"Authorization": "Bearer ${env:API_TOKEN}"},
                                                    "env": {"API_TOKEN": "${env:API_TOKEN}"}}}}, "", out)
        self.assertEqual([f.rule for f in out if f.rule == "MCP001"], [])

    def test_pro_line_only_with_findings(self):
        if not agentlint.GUIDE_URL:
            self.skipTest("guide URL disabled")
        self.assertNotIn("ref=cli-pro", agentlint.render([], []))
        f = agentlint.Finding("X", "high", "p", "w", "m", "f")
        self.assertIn("pro/?ref=cli-pro", agentlint.render([f], []))

    def test_bypass_star(self):
        out = []
        agentlint.check_settings("s", {"permissions": {"allow": ["Bash(*)"]}}, "", out)
        self.assertIn("CC002", {f.rule for f in out})


class Wildcards(unittest.TestCase):
    def check(self, rule):
        out = []
        agentlint.check_settings("s", {"permissions": {"allow": [rule], "deny": ["Read(.env)"]}}, "", out)
        return {f.rule for f in out}

    def test_exact_commands_pass(self):
        for r in ["Bash(bash scripts/restart.sh)", "Bash(python3 tools/check.py)", "Bash(git push)",
                  "Bash(sudo which:*)", "Bash(npm test)"]:
            self.assertEqual(self.check(r), set(), r)

    def test_open_runners_flagged(self):
        for r in ["Bash(python3:*)", "Bash(sudo:*)", "Bash(sudo bash:*)", "Bash(ssh host:*)", "Bash(rm:*)",
                  "Bash(git push:*)"]:
            self.assertIn("CC003", self.check(r), r)


if __name__ == "__main__":
    unittest.main()
