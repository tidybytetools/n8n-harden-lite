#!/usr/bin/env python3
"""Harden rules for n8n workflow JSON, on top of the 27-rule linter.

The base linter (n8n_lint.py) checks shape, types, secrets and a few safety warnings.
This script adds checks for webhook auth, HTTP timeouts, retries, secret leakage in
Code nodes, and eval-like expressions.

Free sample: 4 harden rules plus a short base-lint subset. The paid pack adds more rules and 4 more workflows.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LITE_ONLY = True
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import n8n_lint

# H rules
H_RULES = {
    "H101": "POST webhook has no n8n authentication and no later node that checks a header, token or signature",
    "H102": "HTTP Request uses http:// to a host that is not localhost",
    "H103": "HTTP Request does not set retryOnFail (warning)",
    "H104": "HTTP Request has no timeout (should already be W027) or no onError/continueOnFail (warning)",
    "H105": "Code node writes process.env or $env into its returned JSON",
    "H106": "POST webhook does not use responseMode=responseNode and has no Respond to Webhook node (warning)",
    "H109": "Expression or Code node uses eval, new Function, or child_process",
    "H110": "A Set or Code node looks like it writes a real API key (not a placeholder)",
}

LITE_H = {"H101", "H102", "H105", "H109"}

AUTH_HINT = re.compile(
    r"(?i)(x-webhook-token|x-api-key|authorization|hmac|x-signature|x-hub-signature|"
    r"expectedToken|hmacSecret|bad_token|missing_token|authorized|signature)"
)
REQUIRE_CRYPTO = re.compile(r"""\brequire\s*\(\s*['"]crypto['"]\s*\)""")
EVALISH = re.compile(r"\beval\s*\(|\bnew\s+Function\b|\bchild_process\b|\bFunction\s*\(")
ENV_LEAK = re.compile(
    r"""((process\.env|\$env)\s*[;\],}]|process\.env\s*,|\$env\s*,|"""
    r"""env:\s*(process\.env|\$env)|"""
    r"""(return|json:).*?(process\.env|\$env))""",
    re.I | re.S,
)
# simpler leak: the code contains process.env or $env AND a return that might include it
ENV_USE = re.compile(r"process\.env|\$env")
ENV_RETURN = re.compile(r"\breturn\b")
PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|your-|your_|xxx|placeholder|dummy|sample|redacted|"
    r"demo-token|demo-hmac|demo_secret|insert-|replace-me|not-a-real|<\w+>)"
)
ASSIGN_KEY = re.compile(
    r"""(?i)\b(api[_-]?key|access[_-]?token|secret|password)\b["']?\s*[:=]\s*["']([^"']{12,})["']"""
)


def nodes_by_type(data, typ):
    return [n for n in (data.get("nodes") or []) if isinstance(n, dict) and n.get("type") == typ]


def downstream_names(data, start):
    conns = data.get("connections") or {}
    seen, stack = set(), [start]
    while stack:
        cur = stack.pop()
        for groups in (conns.get(cur) or {}).values():
            if not isinstance(groups, list):
                continue
            for g in groups:
                for c in (g if isinstance(g, list) else []):
                    nm = c.get("node") if isinstance(c, dict) else None
                    if nm and nm not in seen:
                        seen.add(nm)
                        stack.append(nm)
    return seen


def text_of(node):
    params = node.get("parameters") or {}
    return json.dumps(params)


def harden(data, lite=False):
    """Return findings in the same shape as n8n_lint.lint()."""
    out = []

    def add(code, node, msg, level=None):
        if lite and code not in LITE_H:
            return
        if level is None:
            level = "error" if code in {"H101", "H102", "H105", "H109", "H110"} else "warn"
        out.append({"code": code, "level": level, "node": node, "message": msg})

    if not isinstance(data, dict):
        return out
    nodes = [n for n in (data.get("nodes") or []) if isinstance(n, dict)]
    names = {n.get("name"): n for n in nodes if n.get("name")}

    webhooks = [n for n in nodes if n.get("type") == "n8n-nodes-base.webhook"]
    responds = [n for n in nodes if n.get("type") == "n8n-nodes-base.respondToWebhook"]
    for n in webhooks:
        nm = n.get("name")
        params = n.get("parameters") or {}
        method = params.get("httpMethod", "GET")
        auth = params.get("authentication", "none")
        if method == "POST" and auth in (None, "", "none"):
            down = downstream_names(data, nm)
            texts = []
            for dnm in down:
                texts.append(text_of(names.get(dnm) or {}))
            blob = "\n".join(texts)
            if not AUTH_HINT.search(blob):
                add("H101", nm, H_RULES["H101"])
        if method == "POST":
            if params.get("responseMode") != "responseNode" and not responds:
                add("H106", nm, H_RULES["H106"])

    for n in nodes:
        nm, t = n.get("name"), n.get("type")
        params = n.get("parameters") or {}
        if t == "n8n-nodes-base.httpRequest":
            url = str(params.get("url") or "")
            # url may be an expression; only flag literal http://
            m = re.search(r"https?://([^/\"'\s]+)", url)
            if url.startswith("http://") or (not url.startswith("=") and m and url.startswith("http://")):
                host = ""
                if m:
                    host = m.group(1).split(":")[0].lower()
                if host and host not in {"localhost", "127.0.0.1", "0.0.0.0", "[::1]"}:
                    add("H102", nm, "HTTP Request uses http:// to %s" % host)
            if not n.get("retryOnFail"):
                add("H103", nm, "HTTP Request does not set retryOnFail")
            opts = params.get("options") or {}
            if "timeout" not in opts:
                add("H104", nm, "HTTP Request has no timeout")
            if not n.get("continueOnFail") and n.get("onError") not in {"continueRegularOutput", "continueErrorOutput"}:
                add("H104", nm, "HTTP Request has no onError/continueOnFail")

        if t == "n8n-nodes-base.code":
            js = params.get("jsCode") or params.get("pythonCode") or ""
            if ENV_USE.search(js) and ENV_RETURN.search(js):
                # allow reading a named key into a local and not returning it: still warn if process.env appears after return? conservative: flag if the return blob mentions env
                if re.search(r"return[\s\S]{0,400}(process\.env|\$env)", js):
                    add("H105", nm, "Code node may return process.env or $env")
            if EVALISH.search(js):
                add("H109", nm, "Code node uses eval, new Function, or child_process")
            for m in ASSIGN_KEY.finditer(js):
                if not PLACEHOLDER.search(m.group(2)):
                    add("H110", nm, "Code node looks like it writes a real %s" % m.group(1))

        # expressions on any node
        for s in _strings(params):
            if EVALISH.search(s):
                add("H109", nm, "expression uses eval, new Function, or child_process")
            for m in ASSIGN_KEY.finditer(s):
                if not PLACEHOLDER.search(m.group(2)) and t == "n8n-nodes-base.set":
                    add("H110", nm, "Set node looks like it writes a real %s" % m.group(1))

    return out


def _strings(obj, out=None):
    if out is None:
        out = []
    if isinstance(obj, dict):
        for v in obj.values():
            _strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _strings(v, out)
    elif isinstance(obj, str):
        out.append(obj)
    return out


def filter_base(findings, data):
    """Drop W024 when the only require() is crypto. Keep other require() warnings."""
    kept = []
    names = {n.get("name"): n for n in (data.get("nodes") or []) if isinstance(n, dict)}
    for f in findings:
        if f.get("code") == "W024":
            node = names.get(f.get("node")) or {}
            js = (node.get("parameters") or {}).get("jsCode") or ""
            requires = re.findall(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""", js)
            if requires and all(r == "crypto" for r in requires):
                continue
        kept.append(f)
    return kept


def lint_workflow(data, lite=False, with_base=True):
    findings = []
    if with_base and not lite:
        findings.extend(filter_base(n8n_lint.lint(data), data))
    elif with_base and lite:
        # lite still runs a useful subset of the base linter
        base = n8n_lint.lint(data)
        allow = {"E001", "E002", "E003", "E013", "W026", "W027"}
        findings.extend([f for f in base if f["code"] in allow])
    findings.extend(harden(data, lite=lite))
    return findings


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--list-rules" in argv:
        for k, v in n8n_lint.RULES.items():
            print(k, v)
        for k, v in H_RULES.items():
            print(k, v)
        return 0
    lite = True if globals().get('LITE_ONLY') else ("--lite" in argv)
    as_json = "--json" in argv
    strict = "--strict" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        print(__doc__)
        return 2
    files = n8n_lint.collect(paths)
    report, bad = {}, False
    for fp in files:
        data, err = n8n_lint.read(fp)
        if err:
            report[fp] = [{"code": "E001", "level": "error", "node": None, "message": err}]
        else:
            report[fp] = lint_workflow(data, lite=lite)
        if any(f["level"] == "error" or (strict and f["level"] == "warn") for f in report[fp]):
            bad = True
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        mode = "lite" if lite else "full"
        print("n8n harden lint (%s)" % mode)
        for fp, fs in report.items():
            errs = sum(f["level"] == "error" for f in fs)
            warns = len(fs) - errs
            print("%s: %d error(s), %d warning(s)" % (fp, errs, warns))
            for f in fs:
                where = " [%s]" % f["node"] if f["node"] else ""
                print("  %s %s%s: %s" % (f["code"], f["level"], where, f["message"]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
