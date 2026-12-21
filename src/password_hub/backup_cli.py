"""Private interactive TTY CLI for backup verification and offline restore.

Run as ``python -m password_hub.backup_cli verify BACKUP`` or
``python -m password_hub.backup_cli restore BACKUP TARGET [--replace]``.
Secrets are read only through hidden getpass input on an interactive TTY and are
never accepted as arguments or environment options, never printed and never
placed in error messages. Verify uses a system temporary directory only and
never touches target files or a live vault.
"""

from __future__ import annotations

import getpass as _getpass
import sys
import warnings
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TextIO

from .backup import (
    commit_restore,
    discard_restore,
    prepare_restore,
    recover_interrupted_restore,
    verify_backup,
)
from .errors import BackupError
from .keyring import keyring_path

GetpassFn = Callable[[str], str]


class BackupCliError(Exception):
    """Safe error whose message never contains secrets."""


def prompt_secret(prompt: str, *, getpass_fn: GetpassFn | None = None) -> str:
    """Read a secret from the TTY without echo, converting interruption safely."""
    if getpass_fn is None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", _getpass.GetPassWarning)
                return _getpass.getpass(prompt)
        except _getpass.GetPassWarning:
            raise BackupCliError("Hidden terminal input is unavailable.") from None
        except (EOFError, KeyboardInterrupt):
            raise BackupCliError("Input cancelled.") from None
    try:
        return getpass_fn(prompt)
    except (EOFError, KeyboardInterrupt):
        raise BackupCliError("Input cancelled.") from None


def _is_tty(stream: TextIO) -> bool:
    checker = getattr(stream, "isatty", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except Exception:
        return False


def _write(stream: TextIO, text: str) -> None:
    stream.write(text)
    stream.flush()


def _read_confirmation(stdin: TextIO, stdout: TextIO, prompt: str) -> str:
    _write(stdout, prompt)
    line = stdin.readline()
    if line == "":
        raise BackupCliError("Input ended before confirmation.")
    return line.strip()


def _read_backup(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        raise BackupCliError("Backup file could not be read.") from None


def _parse_arguments(argv: Sequence[str]) -> tuple[str, Path, Path | None, bool]:
    tokens = list(argv)
    usage = (
        "Usage: python -m password_hub.backup_cli verify BACKUP | "
        "restore BACKUP TARGET [--replace]"
    )
    if not tokens or tokens[0] not in {"verify", "restore"}:
        raise BackupCliError(usage)
    command = tokens[0]
    replace = False
    positionals: list[str] = []
    for token in tokens[1:]:
        if token == "--replace":
            if replace:
                raise BackupCliError("Unexpected arguments.")
            replace = True
        elif token.startswith("--"):
            raise BackupCliError(
                "Unsupported option; secrets are read hidden from this TTY and are never "
                "accepted as arguments."
            )
        else:
            positionals.append(token)
    if command == "verify":
        if replace or len(positionals) != 1:
            raise BackupCliError("Usage: python -m password_hub.backup_cli verify BACKUP")
        return "verify", Path(positionals[0]), None, False
    if len(positionals) != 2:
        raise BackupCliError(
            "Usage: python -m password_hub.backup_cli restore BACKUP TARGET [--replace]"
        )
    return "restore", Path(positionals[0]), Path(positionals[1]), replace


def _prompt_credentials(getpass_fn: GetpassFn | None) -> tuple[str | None, str | None]:
    password = prompt_secret(
        "Backup password (leave blank to use recovery key): ", getpass_fn=getpass_fn
    )
    if password == "":
        recovery_key = prompt_secret("Backup recovery key: ", getpass_fn=getpass_fn)
        if not recovery_key.strip():
            raise BackupCliError("A backup password or recovery key is required.")
        return None, recovery_key
    return password, None


def _verify_with_credential(
    data: bytes,
    *,
    password: str | None,
    recovery_key: str | None,
) -> dict[str, Any]:
    if recovery_key is not None:
        return verify_backup(data, recovery_key=recovery_key)
    assert password is not None
    try:
        return verify_backup(data, password=password)
    except BackupError as exc:
        # Tolerate a recovery key entered at the first prompt by retrying it as
        # the recovery credential; a wrong password still fails with its error.
        if exc.code != "BACKUP_WRONG_KEY":
            raise
        try:
            return verify_backup(data, recovery_key=password)
        except BackupError:
            raise exc from None


def _verify(backup_path: Path, *, getpass_fn: GetpassFn | None) -> str:
    data = _read_backup(backup_path)
    password, recovery_key = _prompt_credentials(getpass_fn)
    try:
        summary = _verify_with_credential(
            data, password=password, recovery_key=recovery_key
        )
    except BackupError as exc:
        raise BackupCliError(exc.message) from None
    lines = [
        f"Backup verified: schema version {summary['schema_version']}, "
        f"{len(summary['tables'])} tables, integrity ok."
    ]
    if not summary["outer_metadata_authenticated"]:
        lines.append(
            "Note: legacy backup format; only the selected credential's key envelope is "
            "cryptographically proven, not the unused envelope."
        )
    return "\n".join(lines) + "\n"


def _restore(
    backup_path: Path,
    target: Path,
    *,
    replace: bool,
    stdin: TextIO,
    stdout: TextIO,
    getpass_fn: GetpassFn | None,
) -> str:
    kr_path = keyring_path(target)
    try:
        recover_interrupted_restore(target)
    except BackupError as exc:
        raise BackupCliError(exc.message) from None
    allow_replace = False
    if target.exists() or kr_path.exists():
        if not replace:
            raise BackupCliError(
                "Refusing to replace existing vault files; stop the hub service and re-run "
                "with --replace to confirm."
            )
        answer = _read_confirmation(
            stdin,
            stdout,
            "Stop the hub service before replacing this vault. "
            "Type REPLACE to confirm: ",
        )
        if answer != "REPLACE":
            raise BackupCliError("Replacement was not confirmed; no files were changed.")
        allow_replace = True
    data = _read_backup(backup_path)
    password, recovery_key = _prompt_credentials(getpass_fn)
    try:
        if recovery_key is not None:
            prepared = prepare_restore(data, target, recovery_key=recovery_key)
        else:
            assert password is not None
            try:
                prepared = prepare_restore(data, target, password=password)
            except BackupError as exc:
                if exc.code != "BACKUP_WRONG_KEY":
                    raise
                try:
                    prepared = prepare_restore(data, target, recovery_key=password)
                except BackupError:
                    raise exc from None
        try:
            commit_restore(prepared, allow_replace=allow_replace)
        finally:
            discard_restore(prepared)
    except BackupError as exc:
        raise BackupCliError(exc.message) from None
    return (
        f"Restore complete. The vault at {target} is locked; start the hub and sign in "
        "with the backup password or recovery key.\n"
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    getpass_fn: GetpassFn | None = None,
) -> int:
    """CLI entry point returning 0 only on verified success, 1 otherwise."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    try:
        if not (_is_tty(in_stream) and _is_tty(out_stream)):
            raise BackupCliError("An interactive TTY is required.")
        args = list(sys.argv[1:] if argv is None else argv)
        command, backup_path, target, replace = _parse_arguments(args)
        if command == "verify":
            output = _verify(backup_path, getpass_fn=getpass_fn)
        else:
            assert target is not None
            output = _restore(
                backup_path,
                target,
                replace=replace,
                stdin=in_stream,
                stdout=out_stream,
                getpass_fn=getpass_fn,
            )
        _write(out_stream, output)
        return 0
    except BackupCliError as exc:
        _write(err_stream, f"backup_cli: {exc}\n")
        return 1
    except KeyboardInterrupt:
        _write(err_stream, "backup_cli: cancelled.\n")
        return 1
    except Exception:
        _write(err_stream, "backup_cli: unexpected failure; no sensitive detail is shown.\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
