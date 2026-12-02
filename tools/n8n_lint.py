#!/usr/bin/env python3
"""n8n_lint: check an n8n workflow JSON file before you import it.  Standard library only.

Usage:
  python3 n8n_lint.py workflow.json [more.json or a folder]   # text report
  python3 n8n_lint.py --json workflow.json                    # machine readable
  python3 n8n_lint.py --strict workflow.json                  # warnings fail too
  python3 n8n_lint.py --list-rules

Exit code 0 = no errors, 1 = errors (or warnings with --strict), 2 = could not read input.
The node list (node_catalog.json, next to this file) was read from n8n 2.49.6.
"""
import difflib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = {
    "E001": "File is not valid JSON, or the top level is not an object",
    "E002": "Missing or wrong 'nodes' list or 'connections' object",
    "E003": "A node is missing name, type, typeVersion, position or parameters",
    "E004": "Two nodes share a name",
    "E005": "Two nodes share an id",
    "E006": "Node type is not a built-in n8n node (typo or invented)",
    "E007": "typeVersion is not one n8n knows for that node",
    "E008": "A connection points to a node name that does not exist",
    "E009": "Connections are not in the form {name: {main: [[{node, type, index}]]}}",
    "E010": "An expression has unbalanced braces",
    "E011": "An expression uses $('Name') or $node['Name'] with a name that does not exist",
    "E012": "Code node has empty code",
    "E013": "Looks like a real secret (API key, token) inside the workflow",
    "W020": "No trigger node, so the workflow can only run by hand",
    "W021": "Node cannot be reached from any trigger",
    "W022": "Node has no connections at all",
    "W023": "Text with {{ }} but no leading '=': n8n will treat it as plain text",
    "W024": "Code node uses require(), which n8n blocks by default",
    "W025": "Code node has no return statement",
    "W026": "Webhook node has no authentication and accepts POST",
    "W027": "HTTP Request node has no timeout set",
    "W028": "Webhook node has no webhookId",
    "W029": "Node has credentials with a real-looking id (share-safe files should not carry them)",
    "W030": "Two nodes sit at exactly the same position",
    "W031": "Workflow has no sticky note explaining setup",
    "W032": "pinData is not empty (old test data travels with the file)",
    "W033": "Disabled node is still connected",
}
SECRET_RX = [
    (r"sk-[A-Za-z0-9_\-]{20,}", "OpenAI style key"), (r"sk-ant-[A-Za-z0-9_\-]{20,}", "Anthropic style key"),
    (r"xox[abprs]-[A-Za-z0-9\-]{10,}", "Slack token"), (r"gh[pousr]_[A-Za-z0-9]{30,}", "GitHub token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key id"), (r"AIza[0-9A-Za-z_\-]{30,}", "Google API key"),
    (r"(?i)bearer\s+[A-Za-z0-9_\-\.]{25,}", "Bearer token"),
    (r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}", "Slack webhook URL"),
]
TRIGGER_HINT = ("Trigger", "webhook", "formTrigger", "chatTrigger", "mcpTrigger")

def load_catalog():
    p = os.path.join(HERE, "node_catalog.json")
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except OSError:
        return None

def walk_strings(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from walk_strings(v, path + "." + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk_strings(v, path + "[" + str(i) + "]")
    elif isinstance(o, str):
        yield path, o

def is_trigger(node, cat):
    t = node.get("type", "")
    if cat and t in cat and cat[t].get("t"):
        return True
    return any(h in t.split(".")[-1] for h in TRIGGER_HINT)

def lint(data, catalog=None):
    """Return a list of findings: dicts with code, level, node, message."""
    out = []
    def add(code, node, msg):
        out.append({"code": code, "level": "error" if code.startswith("E") else "warn", "node": node, "message": msg})
    if not isinstance(data, dict):
        add("E001", None, "top level is not a JSON object"); return out
    nodes, conns = data.get("nodes"), data.get("connections")
    if not isinstance(nodes, list) or not nodes:
        add("E002", None, "'nodes' must be a non-empty list"); return out
    if not isinstance(conns, dict):
        add("E002", None, "'connections' must be an object"); return out
    names, ids, pos = {}, {}, {}
    for i, n in enumerate(nodes):
        label = n.get("name") if isinstance(n, dict) else None
        if not isinstance(n, dict):
            add("E003", None, f"node #{i} is not an object"); continue
        for k in ("name", "type", "typeVersion", "position", "parameters"):
            if k not in n:
                add("E003", label or f"#{i}", f"missing '{k}'")
        nm = n.get("name")
        if nm in names: add("E004", nm, f"duplicate node name '{nm}'")
        names[nm] = n
        nid = n.get("id")
        if nid is not None:
            if nid in ids: add("E005", nm, f"duplicate id {nid}")
            ids[nid] = nm
        p = n.get("position")
        if isinstance(p, list) and len(p) == 2:
            key = (p[0], p[1])
            if key in pos and n.get("type") != "n8n-nodes-base.stickyNote":
                add("W030", nm, f"same position as '{pos[key]}'")
            pos[key] = nm
    cat = catalog if catalog is not None else load_catalog()
    for nm, n in names.items():
        if not isinstance(n, dict): continue
        t, v = n.get("type"), n.get("typeVersion")
        if cat is not None and isinstance(t, str):
            if t not in cat:
                sug = difflib.get_close_matches(t, list(cat), n=3, cutoff=0.6)
                add("E006", nm, f"unknown node type '{t}'" + (f". Did you mean: {', '.join(sug)}?" if sug else ""))
            elif v is not None and v not in cat[t]["v"]:
                add("E007", nm, f"typeVersion {v} is not known for {t}. Known: {cat[t]['v']}")
    # connections
    targets, has_out = set(), set()
    for src, val in conns.items():
        if src not in names:
            add("E008", src, f"connection source '{src}' is not a node name"); continue
        if not isinstance(val, dict) or not all(isinstance(m, list) and all(isinstance(g, list) for g in m) for m in val.values()):
            add("E009", src, "connections must look like {\"main\": [[{\"node\": ..., \"type\": \"main\", \"index\": 0}]]}"); continue
        for kind, groups in val.items():
            for g in groups:
                for c in g:
                    if not isinstance(c, dict) or not {"node", "type", "index"} <= set(c):
                        add("E009", src, "each connection needs node, type and index"); continue
                    if c["node"] not in names:
                        add("E008", src, f"'{src}' connects to missing node '{c['node']}'")
                    else:
                        targets.add(c["node"]); has_out.add(src)
    # reachability
    trig = [nm for nm, n in names.items() if isinstance(n, dict) and is_trigger(n, cat)]
    if not trig:
        add("W020", None, "no trigger node found")
    seen, stack = set(trig), list(trig)
    while stack:
        cur = stack.pop()
        for groups in (conns.get(cur) or {}).values():
            if isinstance(groups, list):
                for g in groups:
                    for c in (g if isinstance(g, list) else []):
                        if isinstance(c, dict) and c.get("node") in names and c["node"] not in seen:
                            seen.add(c["node"]); stack.append(c["node"])
    for nm, n in names.items():
        if not isinstance(n, dict) or n.get("type") == "n8n-nodes-base.stickyNote": continue
        if nm not in targets and nm not in has_out and nm not in trig:
            add("W022", nm, "node has no connections")
        elif trig and nm not in seen:
            add("W021", nm, "cannot be reached from any trigger")
        if n.get("disabled") and (nm in targets or nm in has_out):
            add("W033", nm, "disabled but still wired in")
    # per node content checks
    for nm, n in names.items():
        if not isinstance(n, dict): continue
        t, params = n.get("type", ""), n.get("parameters") or {}
        for path, s in walk_strings(params):
            if path not in (".jsCode", ".pythonCode", ".content") and (s.startswith("=") or "{{" in s) and s.count("{{") != s.count("}}"):
                add("E010", nm, f"unbalanced {{{{ }}}} in {path.lstrip('.')}")
            if "{{" in s and not s.startswith("=") and path not in (".jsCode", ".pythonCode", ".content"):
                add("W023", nm, f"{path.lstrip('.')} has {{{{ }}}} but does not start with '='")
            for m in re.finditer(r"\$\(\s*['\"]([^'\"]+)['\"]\s*\)|\$node\[\s*['\"]([^'\"]+)['\"]\s*\]", s):
                ref = m.group(1) or m.group(2)
                if ref not in names:
                    add("E011", nm, f"refers to node '{ref}' which does not exist")
        blob = json.dumps(params) + json.dumps(n.get("credentials", {}))
        for rx, label in SECRET_RX:
            if re.search(rx, blob):
                add("E013", nm, f"looks like a real secret: {label}"); break
        if t == "n8n-nodes-base.code":
            js = params.get("jsCode") if "jsCode" in params else params.get("pythonCode")
            if not (js or "").strip(): add("E012", nm, "code is empty")
            else:
                if "jsCode" in params and re.search(r"\brequire\s*\(", js): add("W024", nm, "uses require()")
                if not re.search(r"\breturn\b", js): add("W025", nm, "no return statement")
        if t == "n8n-nodes-base.webhook":
            if not n.get("webhookId"): add("W028", nm, "no webhookId")
            if params.get("httpMethod", "GET") == "POST" and params.get("authentication", "none") == "none":
                add("W026", nm, "POST webhook with authentication 'none'")
        if t == "n8n-nodes-base.httpRequest":
            if "timeout" not in (params.get("options") or {}): add("W027", nm, "no timeout in options")
        for cname, c in (n.get("credentials") or {}).items():
            if isinstance(c, dict) and c.get("id") and not re.fullmatch(r"(?i)(replace.*|todo.*|<.*>|your.*|)", str(c["id"])):
                add("W029", nm, f"credential '{cname}' carries id {c['id']}")
    if not any(isinstance(n, dict) and n.get("type") == "n8n-nodes-base.stickyNote" for n in names.values()):
        add("W031", None, "no sticky note")
    if data.get("pinData"): add("W032", None, "pinData is not empty")
    return out

def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except (OSError, ValueError) as e:
        return None, str(e)

def collect(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for r, _, fs in os.walk(p):
                files += [os.path.join(r, f) for f in sorted(fs) if f.endswith(".json") and f != "node_catalog.json"]
        else:
            files.append(p)
    return files

def main(argv):
    if "--list-rules" in argv:
        for k, v in RULES.items(): print(k, v)
        return 0
    as_json, strict = "--json" in argv, "--strict" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        print(__doc__); return 2
    files = collect(paths)
    report, bad = {}, False
    for fp in files:
        data, err = read(fp)
        if err:
            report[fp] = [{"code": "E001", "level": "error", "node": None, "message": err}]
        else:
            report[fp] = lint(data)
        if any(f["level"] == "error" or (strict and f["level"] == "warn") for f in report[fp]): bad = True
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        for fp, fs in report.items():
            errs = sum(f["level"] == "error" for f in fs); warns = len(fs) - errs
            print(f"{fp}: {errs} error(s), {warns} warning(s)")
            for f in fs:
                where = f" [{f['node']}]" if f["node"] else ""
                print(f"  {f['code']} {f['level']}{where}: {f['message']}")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
