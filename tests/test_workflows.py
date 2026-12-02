#!/usr/bin/env python3
"""Lint the free sample workflow and run its Code-node logic in Node."""
import json, os, subprocess, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WF = os.path.join(ROOT, "workflows")
LINT = os.path.join(ROOT, "tools", "n8n_harden_lint.py")


class FreeTests(unittest.TestCase):
    def test_one_workflow(self):
        self.assertEqual(os.listdir(WF), ["01-webhook-header-auth.json"])

    def test_lite_lint_has_no_errors(self):
        proc = subprocess.run(
            [sys.executable, LINT, "--json", WF],
            capture_output=True, text=True,
        )
        report = json.loads(proc.stdout)
        for path, findings in report.items():
            errors = [f for f in findings if f["level"] == "error"]
            self.assertEqual(errors, [], path)
        self.assertEqual(proc.returncode, 0)

    def test_paid_workflows_are_absent(self):
        names = set(os.listdir(WF))
        for n in ("02-hmac-signed-webhook.json", "03-dead-letter-retry.json",
                  "04-http-timeout-retry-fallback.json", "05-redact-secrets-before-alert.json"):
            self.assertNotIn(n, names)

    def test_lite_only_flag_is_on(self):
        with open(LINT, encoding="utf-8") as f:
            src = f.read()
        self.assertIn("LITE_ONLY = True", src)

    def test_code_logic_in_node(self):
        test = os.path.join(HERE, "test_snippets.mjs")
        proc = subprocess.run(["node", test], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("all js tests passed", proc.stdout)


if __name__ == "__main__":
    unittest.main()
