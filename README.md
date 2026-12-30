> **Consolidated:** This repository has been consolidated into [**tidybytetools/agent-skills**](https://github.com/tidybytetools/agent-skills) (see [`extras/n8n-harden-lite/`](https://github.com/tidybytetools/agent-skills/tree/main/extras/n8n-harden-lite)) and archived so existing links and installs keep working.

# n8n Harden (free)

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/tidybytetools/n8n-harden-lite/blob/main/LICENSE)
[![Tests](https://github.com/tidybytetools/n8n-harden-lite/actions/workflows/test.yml/badge.svg)](https://github.com/tidybytetools/n8n-harden-lite/actions/workflows/test.yml)

One n8n workflow and a small linter so you can import a header-auth webhook gateway and check other workflows for missing auth, `http://` URLs, and Code nodes that leak `process.env`.

This is the free sample. The paid pack adds four more workflows (HMAC, dead-letter retries, HTTP timeout plus fallback, and secret redaction) and the full linter: https://tidybyte.gumroad.com/l/n8n-harden-pack

## Import

In n8n: Menu, Import from file, pick `workflows/01-webhook-header-auth.json`. Click **Test workflow**. The Result node should show `http_code` 200 with the demo token. Leave the workflow off until that looks right.

The demo token is `demo-token`. It is a placeholder. Before you activate the workflow, move the token into an n8n credential (or n8n Header Auth) and change the path.

On a Manual Trigger run, the "Reply" nodes may error because no webhook call is open. Read the Result node instead.

## Lint

```
python3 tools/n8n_harden_lint.py workflows
```

The free linter always runs the lite rule set.

## Tests

```
python3 tests/test_workflows.py
```

Needs Python 3.9+ and Node.

Honest limits: the Code-node logic was run in Node and the JSON was linted. The file was not imported into a live n8n in this pass. Header auth in a Config field is weaker than n8n Header Auth.

Made by Tidy Byte Tools. https://tidybytetools.com
