"""Run explicitly from a candidate root: python scripts/rehearsal_smoke.py IMAGE_ID."""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


def main(image: str) -> None:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Supply a verified local image ID")
    env = dict(os.environ, GPH_TEST_IMAGE=image)

    def run(*args: str) -> str:
        return subprocess.check_output(args, text=True, env=env, timeout=45).strip()

    context = run("docker", "context", "show")
    docker = ["docker", "--context", context]
    run(*docker, "image", "inspect", "--format", "{{.Id}}", image)
    stacks: list[list[str]] = []
    with socket.socket() as guard, tempfile.TemporaryDirectory() as tmp:
        try:
            guard.bind(("127.0.0.1", 9443))
            guard.listen()
        except OSError as exc:
            import errno

            if exc.errno != errno.EADDRINUSE:
                raise

        def start() -> tuple[str, str]:
            name = "gph-" + uuid.uuid4().hex
            dc = [*docker, "compose", "--env-file", "/dev/null", "-p", name,
                  "-f", "compose.test.yml", "-f", "compose.offline.yml"]
            config = json.loads(run(*dc, "config", "--format", "json"))
            hub = config["services"]["hub"]
            assert config["name"] == name and hub["image"] == image
            assert not hub.get("build") and hub["pull_policy"] == "never"
            assert "container_name" not in hub
            assert len(hub["ports"]) == 1 and hub["ports"][0]["host_ip"] == "127.0.0.1"
            assert not hub["ports"][0].get("published")
            for group in ("volumes", "networks"):
                for resource in config[group].values():
                    assert resource["name"].startswith(name + "_") and not resource.get("external")
            stacks.append(dc)
            run(*dc, "up", "-d", "--no-build", "--pull", "never")
            binding = run(*dc, "port", "hub", "8443")
            assert re.fullmatch(r"127\.0\.0\.1:\d+", binding) and not binding.endswith(":9443")
            if os.environ.get("GPH_SMOKE_IN_CONTAINER") == "1":
                # A containerized runner and its Docker daemon have different
                # loopback interfaces. Verify TLS from inside the new hub.
                run(*dc, "exec", "-T", "hub", "/opt/venv/bin/python", "-c", """
import json, ssl, time, urllib.request
for attempt in range(30):
    try:
        context = ssl.create_default_context(cafile="/data/tls/ca.crt")
        with urllib.request.urlopen("https://127.0.0.1:8443/healthz", context=context,
                                    timeout=3) as response:
            assert json.load(response) == {"status": "ok", "locked": True}
        break
    except OSError:
        if attempt == 29:
            raise
        time.sleep(0.5)
with urllib.request.urlopen("https://127.0.0.1:8443/help", context=context, timeout=5) as response:
    assert b"owner-confirmed-host" in response.read()
""")
                return binding, run(*dc, "ps", "-q", "hub")
            ca = str(Path(tmp) / (name + ".crt"))
            for _ in range(40):
                if subprocess.run([*dc, "exec", "-T", "hub", "test", "-f", "/data/tls/ca.crt"],
                                  env=env, timeout=10).returncode == 0:
                    break
                time.sleep(0.25)
            run(*dc, "cp", "hub:/data/tls/ca.crt", ca)
            curl = ["curl", "--noproxy", "*", "-fsS", "--retry", "10", "--retry-all-errors",
                    "--retry-delay", "1", "--cacert", ca]
            health = json.loads(run(*curl, f"https://{binding}/healthz"))
            assert health == {"status": "ok", "locked": True}
            assert "owner-confirmed-host" in run(*curl, f"https://{binding}/help")
            return binding, run(*dc, "ps", "-q", "hub")

        try:
            first, first_id = start()
            second, second_id = start()
            assert first != second and first_id != second_id
            assert run(*stacks[0], "ps", "-q", "hub") == first_id
            assert run(*stacks[0], "port", "hub", "8443") == first
            print("Verified TLS and Help on two isolated stacks:", first, second)
        finally:
            for dc in reversed(stacks):
                run(*dc, "down", "-v")


if __name__ == "__main__":
    main(sys.argv[1])
