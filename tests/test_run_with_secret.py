"""run_with_secret: the returned line is RUN in a real shell against a link server.

The link server is a small local HTTP server. For the hub tests it redeems each link
through the hub's own fetch-link service, so a used link really answers 410.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_mcp_fetch import (
    AUTH_IP,
    CANARY,
    make_entry,
    make_full_app,
    mcp_session,
    running,
    tool_text,
)

from password_hub.errors import LinkGoneError, ValidationError
from password_hub.run_line import (
    FETCH_FAILED_EXIT_CODE,
    MAX_COMMAND_LENGTH,
    MAX_ENV_NAMES,
    build_line,
    check_command,
    check_env_names,
    env_name_from_label,
)
from password_hub.settings import SettingsService

SECOND_CANARY = "SYNTH_SECOND_CANARY_VALUE_a1b2c3d4e5f6"
HARD_VALUE = "SYNTH hard 'value' \"with\" $dollar \\back `tick` ;|&<> end"

Respond = Callable[[str], tuple[int, bytes]]


class LinkServer:
    """A real HTTP server on the loopback address. ``respond`` decides each answer."""

    def __init__(self, respond: Respond):
        self.paths: list[tuple[str, int]] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                status, body = respond(self.path)
                owner.paths.append((self.path, status))
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> LinkServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def shell_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env["NO_PROXY"] = "*"
    env.update(extra)
    return env


def run_shell(
    line: str, *, shell: str = "bash", env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shell, "-c", line], capture_output=True, text=True, timeout=60, env=env or shell_env()
    )


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ---- the text builder, run against a plain stub server ----


@contextmanager
def stub(answers: dict[str, tuple[int, bytes]]) -> Iterator[LinkServer]:
    with LinkServer(lambda path: answers.get(path, (404, b""))) as server:
        yield server


@pytest.mark.parametrize("shell", ["bash", "sh"])
def test_bash_line_gives_the_value_only_to_the_program(shell: str) -> None:
    with stub({"/t/one": (200, HARD_VALUE.encode()), "/t/two": (200, b"second\n")}) as server:
        line = build_line(
            "bash",
            'printf "%s" "$FIRST" | sha256sum; printf "[%s]" "$SECOND_ONE"',
            [("FIRST", f"{server.base}/t/one"), ("SECOND_ONE", f"{server.base}/t/two")],
        )
        assert HARD_VALUE not in line
        after = '; echo " after=[${FIRST-unset}][${SECOND_ONE-unset}][${_aph_1-unset}]"'
        done = run_shell(line + after, shell=shell)
    assert done.returncode == 0, done.stderr
    assert sha(HARD_VALUE) in done.stdout
    assert "[second]" in done.stdout
    # Nothing is left in the shell that ran the line.
    assert "after=[unset][unset][unset]" in done.stdout
    assert HARD_VALUE not in done.stdout + done.stderr


def test_bash_line_runs_a_hard_command_unchanged_and_passes_the_exit_code(
    tmp_path: Path,
) -> None:
    command = (
        "printf '%s|%s|%s\\n' \"it's \\\"quoted\\\"\" 'back\\slash $HOME `x`' "
        '"$(printf %s "$TOKEN" | sha256sum)" | tr a-f A-F\n'
        "echo \"second line $((1 + 2)) ${TOKEN:+set}\" 'single '\\''quote'\n"
        "exit 7"
    )
    with stub({"/t/one": (200, CANARY.encode())}) as server:
        line = build_line("bash", command, [("TOKEN", f"{server.base}/t/one")])
        got = run_shell(line)
    # The same text, run directly by bash with the variable set by the test.
    wanted = run_shell(command, env=shell_env(TOKEN=CANARY))
    assert wanted.returncode == 7
    assert sha(CANARY).translate(str.maketrans("abcdef", "ABCDEF")) in wanted.stdout
    assert "second line 3 set" in wanted.stdout
    assert (got.returncode, got.stdout) == (wanted.returncode, wanted.stdout)
    assert CANARY not in line + got.stdout + got.stderr


@pytest.mark.parametrize(
    "answers",
    [
        {"/t/one": (410, b"")},
        {"/t/one": (200, b"")},  # an empty value is not a value
        {"/t/one": (200, b"fine"), "/t/two": (410, b"")},
        {"/t/one": (500, b"SYNTH_ERROR_BODY")},
    ],
)
def test_bash_line_does_not_run_the_command_when_a_fetch_fails(
    tmp_path: Path, answers: dict[str, tuple[int, bytes]]
) -> None:
    marker = tmp_path / "ran"
    with stub(answers) as server:
        line = build_line(
            "bash",
            f"touch {marker}; echo RAN",
            [("ONE", f"{server.base}/t/one"), ("TWO", f"{server.base}/t/two")],
        )
        done = run_shell(line + '; echo " code=$? after=[${ONE-unset}]"')
    assert not marker.exists()
    assert "RAN" not in done.stdout
    assert f"code={FETCH_FAILED_EXIT_CODE} after=[unset]" in done.stdout
    assert "did not run" in done.stderr
    assert "SYNTH_ERROR_BODY" not in done.stdout + done.stderr


def test_bash_line_quoting_cannot_be_broken_by_the_command_or_the_link(tmp_path: Path) -> None:
    marker = tmp_path / "broke-out"
    hostile = f"'; touch {marker}; echo '$(touch {marker})`touch {marker}`"
    with stub({}) as server:
        # A hostile link text: the fetch fails, and nothing in it is run.
        line = build_line("bash", "true", [("ONE", f"{server.base}/t/{hostile}")])
        run_shell(line)
        assert not marker.exists()
    with stub({"/t/one": (200, b"v")}) as server:
        # A hostile text inside the agent's command stays one argument of that command.
        line = build_line(
            "bash", f"printf %s {shlex.quote(hostile)}", [("ONE", f"{server.base}/t/one")]
        )
        done = run_shell(line)
    assert (done.returncode, done.stdout) == (0, hostile), done.stderr
    assert not marker.exists()


def test_line_never_uses_an_insecure_flag_or_a_file() -> None:
    for shell, program in (("bash", "curl"), ("powershell", "curl.exe")):
        line = build_line(shell, "true", [("ONE", "https://hub.example.test/t/abc")])
        assert f"{program} -fsS 'https://hub.example.test/t/abc'" in line
        words = set(re.split(r"\s+", line))
        assert not words & {"-k", "--insecure", "-o", "--output", ">", ">>", "tee", "Out-File"}
        assert "-SkipCertificateCheck" not in line


def test_names_and_command_are_checked() -> None:
    for bad in ("", "1X", "A-B", "A=B", "X;true", "A\n", "A B", "é", "_aph_1", "_APH_x", "x" * 65):
        with pytest.raises(ValidationError):
            check_env_names([bad], "bash")
    for readonly in ("UID", "EUID", "PPID", "BASHOPTS", "SHELLOPTS", "BASH_VERSINFO"):
        with pytest.raises(ValidationError):
            check_env_names([readonly], "bash")
    with pytest.raises(ValidationError):
        check_env_names(["A", "A"], "bash")
    with pytest.raises(ValidationError):
        check_env_names([], "bash")
    with pytest.raises(ValidationError):
        check_env_names([f"N{i}" for i in range(MAX_ENV_NAMES + 1)], "bash")
    check_env_names([f"N{i}" for i in range(MAX_ENV_NAMES)], "bash")
    # Windows has one variable for both spellings.
    check_env_names(["Token", "TOKEN"], "bash")
    with pytest.raises(ValidationError):
        check_env_names(["Token", "TOKEN"], "powershell")
    for bad_command in ("", "  \n ", "echo \x00 hi", "x" * (MAX_COMMAND_LENGTH + 1), "echo \ud800"):
        with pytest.raises(ValidationError):
            check_command(bad_command)
    check_command("x" * MAX_COMMAND_LENGTH)
    # A refusal never repeats what was sent: it may be a secret by mistake.
    with pytest.raises(ValidationError) as refused:
        check_env_names(["SYNTH-SECRET-IN-NAME"], "bash")
    assert "SYNTH" not in refused.value.message
    with pytest.raises(ValidationError):
        build_line("cmd", "true", [("ONE", "https://hub.example.test/t/abc")])


def test_name_from_label() -> None:
    assert env_name_from_label("password") == "PASSWORD"
    assert env_name_from_label("api key-2") == "API_KEY_2"
    assert env_name_from_label("clé") == "CL_"


# ---- PowerShell ----


def test_powershell_line_text() -> None:
    line = build_line(
        "powershell",
        "& psql.exe -c 'select 1' \u2019x",
        [("PGPASSWORD", "https://hub.example.test/t/abc"), ("OTHER", "https://hub.example.test/t/d'ef")],
    )
    assert "\n" not in line
    assert line.count("curl.exe -fsS ") == 2
    assert "'https://hub.example.test/t/d''ef'" in line
    # Every kind of single quote is doubled inside the quoted command.
    assert "[scriptblock]::Create('& psql.exe -c ''select 1'' \u2019\u2019x')" in line
    assert "finally" in line
    assert "$env:PGPASSWORD = $aphOld['PGPASSWORD']" in line


@pytest.fixture
def pwsh(tmp_path: Path) -> dict[str, str]:
    """PowerShell 7 with a ``curl.exe`` on its path. This is not Windows PowerShell 5.1."""
    found, curl = shutil.which("pwsh"), shutil.which("curl")
    if not found or not curl:
        pytest.skip("pwsh or curl is not installed")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl.exe").symlink_to(curl)
    return shell_env(PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", OLD_ONE="old value")


def run_pwsh(line: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", line],
        capture_output=True, text=True, timeout=120, env=env,
    )


PS_HASH = (
    "[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash("
    "[Text.Encoding]::UTF8.GetBytes($env:{name}))).Replace('-', '').ToLower()"
)


def test_powershell_line_runs_restores_and_passes_the_exit_code(pwsh: dict[str, str]) -> None:
    command = (
        "\"hash=$(" + PS_HASH.replace("{name}", "OLD_ONE") + ")\"; "
        "'it''s \"quoted\" $notexpanded \u2019\u2019curly'; "
        "\"two=$env:TWO\" | ForEach-Object { $_.ToUpper() }\n"
        "& sh -c 'exit 7'"
    )
    with stub({"/t/one": (200, HARD_VALUE.encode()), "/t/two": (200, b"second")}) as server:
        line = build_line(
            "powershell", command,
            [("OLD_ONE", f"{server.base}/t/one"), ("TWO", f"{server.base}/t/two")],
        )
        after = '; "code=$LASTEXITCODE after=[$env:OLD_ONE][$env:TWO][$aph1]"'
        done = run_pwsh(line + after, pwsh)
    assert f"hash={sha(HARD_VALUE)}" in done.stdout, done.stdout + done.stderr
    assert "it's \"quoted\" $notexpanded \u2019curly" in done.stdout
    assert "TWO=SECOND" in done.stdout
    # The old value is back, the new variable is gone, the program's code is kept.
    assert "code=7 after=[old value][][]" in done.stdout
    assert HARD_VALUE not in line + done.stdout + done.stderr


@pytest.mark.parametrize(
    "answers", [{"/t/one": (410, b"")}, {"/t/one": (200, b"")}, {"/t/one": (200, b"v")}]
)
def test_powershell_line_does_not_run_the_command_when_a_fetch_fails(
    tmp_path: Path, pwsh: dict[str, str], answers: dict[str, tuple[int, bytes]]
) -> None:
    marker = tmp_path / "ran"
    with stub(answers) as server:
        line = build_line(
            "powershell", f"New-Item -ItemType File '{marker}' | Out-Null; 'RAN'",
            [("OLD_ONE", f"{server.base}/t/one"), ("TWO", f"{server.base}/t/two")],
        )
        done = run_pwsh(line, pwsh)
        again = run_pwsh(f"try {{ {line} }} catch {{ }}; \"after=[$env:OLD_ONE][$env:TWO]\"", pwsh)
    assert not marker.exists()
    assert "RAN" not in done.stdout
    assert done.returncode != 0
    assert "did not run" in done.stderr
    assert "after=[old value][]" in again.stdout


# ---- the MCP tool, with the hub's own links ----


class Hub:
    def __init__(self, tmp_path: Path):
        self.app, self.vault = make_full_app(tmp_path)
        self.token, self.raw = self.vault.create_token("station", entry_scope="all_active")
        self.server = LinkServer(self._redeem)
        self.app.state.hub.config.extra["public_base_url"] = self.server.base
        # The app starts once. One thread keeps it and one MCP session open, and the
        # test asks it for tool calls between its runs of the shell.
        self._asked: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()
        self._answers: queue.Queue[Any] = queue.Queue()
        self._thread = threading.Thread(target=lambda: asyncio.run(self._serve()), daemon=True)

    async def _serve(self) -> None:
        try:
            async with running(self.app), mcp_session(self.app, self.raw) as client:
                self._answers.put("ready")
                while (ask := await asyncio.to_thread(self._asked.get)) is not None:
                    try:
                        self._answers.put(await client.call_tool(*ask))
                    except BaseException as exc:  # noqa: BLE001 - handed to the test
                        self._answers.put(exc)
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            self._answers.put(exc)

    def __enter__(self) -> Hub:
        self.server.__enter__()
        self._thread.start()
        assert self._answers.get(timeout=60) == "ready"
        return self

    def __exit__(self, *exc: Any) -> None:
        self._asked.put(None)
        self._thread.join(timeout=30)
        self.server.__exit__(*exc)

    def _redeem(self, path: str) -> tuple[int, bytes]:
        try:
            got = self.app.state.hub.fetch_links.redeem(path.removeprefix("/t/"), source_ip=AUTH_IP)
        except LinkGoneError:
            return 410, b""
        value = got.value
        return 200, value if isinstance(value, bytes) else value.encode()

    def two_secrets(self, name: str = "Two secrets") -> Any:
        return self.vault.create_entry(
            name=name,
            entry_type="other",
            fields=[
                {"label": "note", "kind": "plain", "value": "not a secret"},
                {"label": "password", "kind": "secret", "value": CANARY},
                {"label": "api key", "kind": "secret", "value": SECOND_CANARY},
            ],
            allowed_modes={"fetch"},
        )

    def calls(self, *calls: tuple[str, dict[str, Any]]) -> list[Any]:
        answers = []
        for call in calls:
            self._asked.put(call)
            answer = self._answers.get(timeout=60)
            if isinstance(answer, BaseException):
                raise answer
            answers.append(answer)
        return answers

    def run(self, **arguments: Any) -> Any:
        return self.calls(("run_with_secret", arguments))[0]

    def actions(self) -> list[str]:
        return [event.action for event in self.vault.list_activity()]

    def canary_free(self) -> bool:
        return all(
            CANARY not in text and SECOND_CANARY not in text
            for text in (json.dumps(e.__dict__, default=str) for e in self.vault.list_activity())
        )


@pytest.fixture
def hub(tmp_path: Path) -> Iterator[Hub]:
    with Hub(tmp_path) as made:
        yield made


def test_tool_runs_a_program_with_the_secret_and_a_used_link_stops_the_next_run(
    hub: Hub, tmp_path: Path
) -> None:
    entry = make_entry(hub.vault)
    marker = tmp_path / "ran"
    command = f'echo run >> {marker}; printf %s "$EXAMPLE_TOKEN" | sha256sum; exit 3'
    result = hub.run(
        entry=entry.name, command=command, shell="bash", env={"EXAMPLE_TOKEN": "token"}
    )
    assert not result.is_error, tool_text(result)
    text = tool_text(result)
    payload = json.loads(text)
    assert payload.keys() == {
        "entry", "shell", "command", "env_names",
        "expires_at", "lifetime_seconds", "handling_rules",
    }
    assert (payload["entry"], payload["shell"]) == (entry.name, "bash")
    assert payload["env_names"] == ["EXAMPLE_TOKEN"]
    assert payload["lifetime_seconds"] == 60 and payload["expires_at"]
    assert "Never print" in payload["handling_rules"]
    assert CANARY not in text
    line = payload["command"]
    assert f"{hub.server.base}/t/" in line

    first = run_shell(line + '; echo " code=$? after=[${EXAMPLE_TOKEN-unset}]"')
    assert sha(CANARY) in first.stdout, first.stderr
    assert "code=3 after=[unset]" in first.stdout
    assert CANARY not in first.stdout + first.stderr
    assert marker.read_text() == "run\n"

    # The link is used now: the hub answers 410 and the program must not run again.
    second = run_shell(line + '; echo " code=$?"')
    assert [status for _path, status in hub.server.paths] == [200, 410]
    assert marker.read_text() == "run\n"
    assert f"code={FETCH_FAILED_EXIT_CODE}" in second.stdout
    assert sha(CANARY) not in second.stdout

    actions = hub.actions()
    assert actions.count("link_issued") == 1
    assert actions.count("link_redeemed") == 1
    assert actions.count("link_refused") == 1
    issued = next(e for e in hub.vault.list_activity() if e.action == "link_issued")
    assert (issued.entry_name, issued.field, issued.token_id) == (entry.name, "token", hub.token.id)
    assert hub.canary_free()


def test_tool_gives_every_secret_field_when_env_is_left_out(hub: Hub, tmp_path: Path) -> None:
    entry = hub.two_secrets()
    marker = tmp_path / "ran"
    command = (
        f'touch {marker}; printf %s "$PASSWORD" | sha256sum; printf %s "$API_KEY" | sha256sum; '
        'echo "note=[${NOTE-unset}]"'
    )
    result = hub.run(entry=entry.id, command=command, shell="bash")
    assert not result.is_error, tool_text(result)
    payload = json.loads(tool_text(result))
    assert payload["env_names"] == ["PASSWORD", "API_KEY"]
    assert CANARY not in tool_text(result) and SECOND_CANARY not in tool_text(result)
    links = re.findall(r"/t/[A-Za-z0-9_\-]+", payload["command"])
    assert len(links) == 2 and len(set(links)) == 2

    done = run_shell(payload["command"])
    assert done.returncode == 0, done.stderr
    assert sha(CANARY) in done.stdout and sha(SECOND_CANARY) in done.stdout
    assert "note=[unset]" in done.stdout
    assert hub.actions().count("link_issued") == 2
    assert hub.actions().count("link_redeemed") == 2
    assert hub.canary_free()

    # One dead link of two: the program does not run, also not with half of its values.
    marker.unlink()
    again = json.loads(tool_text(hub.run(entry=entry.id, command=command, shell="bash")))
    dead = re.findall(r"/t/([A-Za-z0-9_\-]+)", again["command"])[1]
    hub.app.state.hub.fetch_links.redeem(dead, source_ip=AUTH_IP)
    stopped = run_shell(again["command"])
    assert stopped.returncode == FETCH_FAILED_EXIT_CODE
    assert not marker.exists()
    assert sha(CANARY) not in stopped.stdout
    assert hub.canary_free()


def test_tool_follows_the_same_access_rules_as_use_secret(hub: Hub) -> None:
    open_entry = make_entry(hub.vault)
    hub_only = make_entry(hub.vault, "HubOnly", allowed_modes={"hub"})
    owner_only = make_entry(hub.vault, "OwnerOnly", allowed_modes={"owner_only"})
    retired = make_entry(hub.vault, "Retired")
    hub.vault.retire_entry(retired.id, expected_revision=retired.revision)
    other, _other_raw = hub.vault.create_token("other station", entry_scope="all_active")
    not_mine = make_entry(hub.vault, "NotMine", allowed_token_ids=[other.id])

    def both(entry: str, field: str = "token", shell: str = "bash") -> tuple[Any, Any]:
        use, run = hub.calls(
            ("use_secret", {"entry": entry, "field": field, "shell": shell}),
            ("run_with_secret",
             {"entry": entry, "command": "true", "shell": shell, "env": {"X": field}}),
        )
        return use, run

    cases = {
        "fetch off": (both(hub_only.name), "VALIDATION_ERROR"),
        "owner only, hidden": (both(owner_only.name), "NOT_FOUND"),
        "retired": (both(retired.name), "NOT_FOUND"),
        "wrong token": (both(not_mine.name), "NOT_FOUND"),
        "unknown entry": (both("No such entry"), "NOT_FOUND"),
        "unknown field": (both(open_entry.name, field="nope"), "NOT_FOUND"),
        "bad shell": (both(open_entry.name, shell="cmd"), "VALIDATION_ERROR"),
    }
    SettingsService(hub.vault).update(show_owner_only_metadata=True)
    cases["owner only, shown"] = (both(owner_only.name), "VALIDATION_ERROR")
    for name, ((use, run), code) in cases.items():
        assert use.is_error and run.is_error, name
        assert code in tool_text(run), name
        # The very same refusal, word for word.
        assert tool_text(run) == tool_text(use).replace("use_secret", "run_with_secret"), name
        assert CANARY not in tool_text(run)
    assert "link_issued" not in hub.actions()

    # Without env, an owner-only or fetch-off entry is refused in the same way.
    for entry in (hub_only, owner_only):
        refused = hub.run(entry=entry.name, command="true", shell="bash")
        assert refused.is_error and "VALIDATION_ERROR" in tool_text(refused)
    # A revoked token gets nothing.
    hub.vault.revoke_token(hub.token.id)
    try:
        revoked = hub.run(entry=open_entry.name, command="true", shell="bash")
    except Exception:  # noqa: BLE001 - the hub refuses the whole request (401)
        pass
    else:
        assert revoked.is_error
    assert "link_issued" not in hub.actions()
    assert hub.canary_free()


def test_tool_refuses_bad_input_before_it_makes_a_link(hub: Hub) -> None:
    entry = make_entry(hub.vault)
    two = hub.two_secrets()
    clash = hub.vault.create_entry(
        name="Clash", entry_type="other", allowed_modes={"fetch"},
        fields=[
            {"label": "api key", "kind": "secret", "value": CANARY},
            {"label": "api-key", "kind": "secret", "value": SECOND_CANARY},
        ],
    )
    digit = hub.vault.create_entry(
        name="Digit", entry_type="other", allowed_modes={"fetch"},
        fields=[{"label": "2fa seed", "kind": "secret", "value": CANARY}],
    )
    no_secret = hub.vault.create_entry(
        name="Plain only", entry_type="other", allowed_modes={"fetch"},
        fields=[{"label": "note", "kind": "plain", "value": "nothing here"}],
    )
    bad: list[dict[str, Any]] = [
        {"entry": entry.name, "command": "", "shell": "bash"},
        {"entry": entry.name, "command": "echo \x00", "shell": "bash"},
        {"entry": entry.name, "command": "x" * (MAX_COMMAND_LENGTH + 1), "shell": "bash"},
        {"entry": entry.name, "command": "true", "shell": "bash", "env": {}},
        {"entry": entry.name, "command": "true", "shell": "bash", "env": {"1BAD": "token"}},
        {"entry": entry.name, "command": "true", "shell": "bash", "env": {"A;B": "token"}},
        {"entry": entry.name, "command": "true", "shell": "bash", "env": {"UID": "token"}},
        {"entry": entry.name, "command": "true", "shell": "bash", "env": {"A": ""}},
        {"entry": entry.name, "command": "true", "shell": "bash",
         "env": {f"N{i}": "token" for i in range(MAX_ENV_NAMES + 1)}},
        # One good field and one unknown: no link for the good one either.
        {"entry": two.name, "command": "true", "shell": "bash",
         "env": {"A": "password", "B": "nope"}},
        {"entry": two.name, "command": "true", "shell": "powershell",
         "env": {"Key": "password", "KEY": "api key"}},
        {"entry": clash.name, "command": "true", "shell": "bash"},
        {"entry": digit.name, "command": "true", "shell": "bash"},
        {"entry": no_secret.name, "command": "true", "shell": "bash"},
    ]
    results = hub.calls(*[("run_with_secret", arguments) for arguments in bad])
    for arguments, result in zip(bad, results, strict=True):
        assert result.is_error, arguments
        text = tool_text(result)
        assert "VALIDATION_ERROR" in text or "NOT_FOUND" in text, text
        assert CANARY not in text and SECOND_CANARY not in text
    assert "link_issued" not in hub.actions()
    # The same entries work when the names are given.
    fine = hub.run(
        entry=clash.name, command="true", shell="bash", env={"A": "api key", "B": "api-key"}
    )
    assert not fine.is_error, tool_text(fine)
    assert hub.actions().count("link_issued") == 2


def test_tool_schema_and_powershell_result(hub: Hub) -> None:
    entry = make_entry(hub.vault)
    made = hub.run(entry=entry.name, command="& tool.exe 'a b'", shell="powershell")
    payload = json.loads(tool_text(made))
    assert payload["env_names"] == ["TOKEN"]
    assert "curl.exe -fsS" in payload["command"]
    assert "[scriptblock]::Create('& tool.exe ''a b''')" in payload["command"]
    assert CANARY not in tool_text(made)


def test_tool_line_from_the_hub_runs_in_powershell(hub: Hub, pwsh: dict[str, str]) -> None:
    entry = make_entry(hub.vault)
    command = '"hash=$(' + PS_HASH.replace("{name}", "TOKEN") + ')"'
    payload = json.loads(
        tool_text(hub.run(entry=entry.name, command=command, shell="powershell"))
    )
    done = run_pwsh(payload["command"] + '; "after=[$env:TOKEN]"', pwsh)
    assert f"hash={sha(CANARY)}" in done.stdout, done.stdout + done.stderr
    assert "after=[]" in done.stdout
    assert CANARY not in done.stdout + done.stderr
    again = run_pwsh(payload["command"], pwsh)
    assert "hash=" not in again.stdout
    assert [status for _path, status in hub.server.paths] == [200, 410]
