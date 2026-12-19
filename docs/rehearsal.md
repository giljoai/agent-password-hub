# Isolated installation rehearsal for developers

Use this procedure only when explicitly testing a disposable installation.
Use synthetic data, a clean workspace and a disposable client profile with no
inherited servers. Never contact, restart or modify an existing hub. Keep TLS
verification enabled and trust scoped to this client. Do not change system trust.

## Prepare a fresh project

Use Bash, Python 3 and Compose 2.24.4+ on Linux or WSL. Confirm the local
Docker context with the owner. For offline tests, first verify both archives
against trusted checksums (`sha256sum -c candidate-SHA256SUMS`) before
extracting the [source archive](quickstart.md#11-licence-notices-and-artifact-checksums).
From the verified source root, keep this shell throughout:

```bash
ctx=$(docker context show) || exit 1
project="gph-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')" || exit 1
scratch=$(mktemp -d) || exit 1
dc=(docker --context "$ctx" compose --env-file /dev/null -p "$project" -f "$PWD/compose.test.yml")
```

**Offline image only:** if the exact image is already present, reuse it by
full image ID. If an archive tag points to a different build, stop. Otherwise
load the verified archive with `docker --context "$ctx" load -i "$archive"`
using the approved archive path. Set `GPH_TEST_IMAGE` to the verified local
image's full `sha256:` config digest. Append the override once:

```bash
export GPH_TEST_IMAGE
dc+=(-f "$PWD/compose.offline.yml")
```

Inspect `"${dc[@]}" config` before starting. Require a single loopback binding
with Docker selecting the port, secure MCP, the expected image, and a fresh
project with unique volumes and network. Stop if anything overlaps. For a
source build only, after approval for dependency downloads, run
`"${dc[@]}" build hub`. For either route:

```bash
"${dc[@]}" up -d --no-build --pull never || exit 1
ca_file="$scratch/ca.crt"
[ ! -e "$ca_file" ] || { echo "Refusing to overwrite existing CA file: $ca_file" >&2; exit 1; }
for attempt in $(seq 1 30); do
  "${dc[@]}" cp hub:/data/tls/ca.crt "$ca_file" 2>/dev/null && break
  sleep 1
done
[ -s "$ca_file" ] || { echo "CA was not generated; stop" >&2; exit 1; }
```

## Verify on startup and after every restart

Docker can assign a different port each time. Run this block now and repeat
it immediately after each restart before opening a page or using MCP:

```bash
binding=$("${dc[@]}" port hub 8443) || exit 1
[[ $binding =~ ^127\.0\.0\.1:[1-9][0-9]*$ ]] || exit 1
origin="https://$binding"
curl --noproxy '*' --fail --retry 10 --retry-all-errors --retry-delay 1 --cacert "$ca_file" "$origin/healthz" || exit 1
```

Expect `{"status":"ok","locked":true}`. Confirm the current origin with the
owner and use only that address for `/help`, `/tokens` and `/mcp`.

## Optional owner-only first run

If testing first run, **print** the command for the owner. The agent must
never execute the printed command, watch the terminal or capture secrets.

```bash
printf '%q ' env "GPH_TEST_IMAGE=${GPH_TEST_IMAGE:-}" "${dc[@]}" exec hub /opt/venv/bin/python -m password_hub.bootstrap
```

The owner runs it privately, enters the test password twice, confirms `YES`,
saves the recovery key offline and types `STORED`. After confirmation, restart
only this project with `"${dc[@]}" restart hub` and repeat the verification
block above. For client tests follow [the client and report steps](../INSTALL_WITH_AI.md#5-client-automatic-install-report-and-cleanup)
with the disposable profile, current origin and scratch CA. Report any skips.

## Cleanup

Only after the owner explicitly approves discarding this test, recheck the
context, project, files and volume names, then use `"${dc[@]}" down -v`.
Remove only the disposable client profile and scratch files created for this
test. Never use this cleanup on a persistent installation.
