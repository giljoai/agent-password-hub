"""Local loopback SSH test fixture (synthetic data only).

Usage:
    .venv/bin/python scripts/local_test_ssh_fixture.py --port 2222 \
        --authorized-public-key /path/to/public.pub

Binds 127.0.0.1 only, uses an ephemeral synthetic host key (recorded by Test
connection), accepts key auth only for the given public key, and echoes output
containing a synthetic canary. Without --authorized-public-key it generates a
synthetic key pair and prints the private key for a local entry (never a real key).
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import asyncssh

SYNTHETIC_CANARY = "SYNTH_LOCAL_SSH_CANARY_001122334455"


class FixtureServer(asyncssh.SSHServer):
    def __init__(self, authorized: asyncssh.SSHKey | None):
        self.authorized = authorized

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        return self.authorized is None or key == self.authorized


async def run(port: int, authorized_key: asyncssh.SSHKey | None) -> None:
    host_key = asyncssh.generate_private_key("ssh-ed25519")

    def process_factory(process: asyncssh.SSHServerProcess) -> asyncssh.SSHServerProcess:
        async def handle() -> None:
            cmd = process.command
            command = cmd.decode() if isinstance(cmd, bytes) else str(cmd)
            data = ""
            if process.stdin is not None and command.startswith("sudo -S"):
                raw = await process.stdin.read()
                data = raw.decode() if isinstance(raw, bytes) else str(raw)
            process.stdout.write(
                f"{SYNTHETIC_CANARY}|cmd={command}|stdin={data.strip()}\n"
            )
            process.stderr.write("")
            process.exit(0)

        asyncio.ensure_future(handle())
        return process

    server = await asyncssh.create_server(
        lambda: FixtureServer(authorized_key),
        "127.0.0.1",
        port,
        server_host_keys=[host_key],
        process_factory=process_factory,
    )
    print(f"ssh://127.0.0.1:{server.sockets[0].getsockname()[1]}")
    print(f"host_key_fingerprint={host_key.get_fingerprint()}")
    try:
        await server.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--authorized-public-key", type=Path, default=None)
    args = parser.parse_args()
    if args.authorized_public_key is not None:
        authorized = asyncssh.import_public_key(args.authorized_public_key.read_text())
        private_text = None
    else:
        key = asyncssh.generate_private_key("ssh-ed25519")
        authorized = key.convert_to_public()
        private_text = key.export_private_key().decode("ascii")
    print("SYNTHETIC FIXTURE KEY MATERIAL ONLY - never use for a real system")
    print(f"authorized_public_key={authorized.export_public_key().decode().strip()}")
    if private_text is not None:
        print(private_text)
    asyncio.run(run(args.port, authorized))


if __name__ == "__main__":
    main()
