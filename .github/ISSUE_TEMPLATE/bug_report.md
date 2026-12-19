---
name: Bug report
about: Something in the hub does not work as documented
title: ''
labels: ['bug']
assignees: ''
---

**What happened**

A clear description of the wrong behavior. State what you expected to happen
instead.

**Where it happened**

- Surface: MCP tool call / owner website page / owner API endpoint / fetch
  link / deposit / container startup / other
- Hub version (from `pyproject.toml` or the image tag):
- Station OS and Docker version (`docker --version`):
- Harness and version, if the problem involves an agent client:

**Steps to reproduce**

Minimal steps starting from a known state, for example:

1. Start the isolated test install (`docker compose -f compose.test.yml up -d`)
2. ...
3. ...

**Observed output**

Status codes, tool errors, log lines or screenshots. **Sanitize everything
first**: no entry values, tokens, passwords, recovery keys, real hostnames or
session cookies. Replace secrets with obvious placeholders like
`SYNTHETIC-VALUE`. A report containing a real secret will be deleted unread.

**Anything else**

What you already ruled out (wrong token scope, locked vault, untrusted CA,
stale revision), and whether the problem reproduces on the isolated test
install.
