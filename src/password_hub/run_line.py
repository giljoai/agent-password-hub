"""Build the one line that ``run_with_secret`` returns.

The line fetches each value from its one-time link and runs the agent's command with the
values in that command's environment only. The text here never holds a value: it holds
the links, the names of the variables and the agent's own command.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from .errors import ValidationError

VALID_SHELLS = ("bash", "powershell")
MAX_ENV_NAMES = 16
MAX_ENV_NAME_LENGTH = 64
MAX_COMMAND_LENGTH = 8000
# The line ends with this code when a value could not be fetched and nothing ran.
FETCH_FAILED_EXIT_CODE = 97

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The line keeps each fetched value in a variable with this prefix until the run.
_OWN_PREFIX = "_aph_"
# Bash refuses to set these, and would then run the command without the value.
_BASH_READONLY = frozenset({"BASHOPTS", "BASH_VERSINFO", "EUID", "PPID", "SHELLOPTS", "UID"})
# PowerShell reads each of these as a single quote.
_POWERSHELL_QUOTES = "'\u2018\u2019\u201a\u201b"

_NAME_RULE = (
    "Each env name must start with a letter or an underscore, use only letters, digits "
    f"and underscores, and have at most {MAX_ENV_NAME_LENGTH} characters"
)


def env_name_from_label(label: str) -> str:
    """The variable name for a field label: upper case, every other character an underscore."""
    return re.sub(r"[^A-Za-z0-9]", "_", label).upper()


def check_env_names(names: Sequence[str], shell: str) -> None:
    """Refuse names that could break the line or that the shell cannot set.

    A refusal never repeats a name: a caller may have put a secret there by mistake.
    """
    if not names:
        raise ValidationError("env needs at least one name")
    if len(names) > MAX_ENV_NAMES:
        raise ValidationError(f"env can have at most {MAX_ENV_NAMES} names")
    seen: set[str] = set()
    for name in names:
        if (
            not isinstance(name, str)
            or len(name) > MAX_ENV_NAME_LENGTH
            or _ENV_NAME.fullmatch(name) is None
        ):
            raise ValidationError(_NAME_RULE)
        if name.lower().startswith(_OWN_PREFIX):
            raise ValidationError(f"An env name must not start with {_OWN_PREFIX}")
        if shell == "bash" and name in _BASH_READONLY:
            raise ValidationError("An env name is a read-only variable of the shell")
        # Windows has one variable for both spellings.
        key = name.upper() if shell == "powershell" else name
        if key in seen:
            raise ValidationError("Two env names are the same")
        seen.add(key)


def check_command(command: str) -> None:
    if not isinstance(command, str) or not command.strip():
        raise ValidationError("command must not be empty")
    if len(command) > MAX_COMMAND_LENGTH:
        raise ValidationError(f"command can have at most {MAX_COMMAND_LENGTH} characters")
    if "\x00" in command:
        raise ValidationError("command must not contain a NUL character")
    try:
        command.encode("utf-8")
    except UnicodeEncodeError:
        raise ValidationError("command must be valid text") from None


def _failed(name: str) -> str:
    # ``name`` passed check_env_names, so it has no quote of any shell.
    return (
        f"Giljo APH: could not get {name}. Your command did not run. "
        "Call run_with_secret again."
    )


def _sh_quote(text: str) -> str:
    """Single quotes, always: the shell reads nothing inside them."""
    return "'" + text.replace("'", "'\\''") + "'"


def _bash_line(command: str, fetches: Sequence[tuple[str, str]]) -> str:
    # A subshell: nothing that is set here stays in the shell that runs the line.
    # ``set +a`` keeps the helper variables out of the environment.
    parts = ["set +a"]
    exports: list[str] = []
    helpers: list[str] = []
    for number, (name, link) in enumerate(fetches, start=1):
        helper = f"{_OWN_PREFIX}{number}"
        helpers.append(helper)
        stop = f"{{ echo {_sh_quote(_failed(name))} >&2; exit {FETCH_FAILED_EXIT_CODE}; }}"
        parts.append(
            f'{helper}="$(curl -fsS {_sh_quote(link)})" && [ -n "${helper}" ] || {stop}'
        )
        exports.append(f'{name}="${helper}"')
    cannot_set = (
        "Giljo APH: the shell could not set a variable. Your command did not run."
    )
    parts.append(
        f"export {' '.join(exports)} || "
        f"{{ echo {_sh_quote(cannot_set)} >&2; exit {FETCH_FAILED_EXIT_CODE}; }}"
    )
    parts.append(f"unset {' '.join(helpers)}")
    parts.append(f"bash -c {_sh_quote(command)}")
    return f"( {'; '.join(parts)} )"


def _powershell_quote(text: str) -> str:
    doubled = "".join(char * 2 if char in _POWERSHELL_QUOTES else char for char in text)
    return f"'{doubled}'"


def _powershell_line(command: str, fetches: Sequence[tuple[str, str]]) -> str:
    # PowerShell has no subshell. The old value of each variable is kept first and put
    # back in ``finally``, also after an error, so no value stays in the session.
    names = [name for name, _link in fetches]
    kept = "; ".join(f"'{name}' = $env:{name}" for name in names)
    steps: list[str] = []
    helpers: list[str] = []
    for number, (name, link) in enumerate(fetches, start=1):
        helper = f"aph{number}"
        helpers.append(helper)
        steps.append(
            f"${helper} = (& curl.exe -fsS {_powershell_quote(link)}) -join \"`n\"; "
            f"if ($LASTEXITCODE -ne 0 -or -not ${helper}) "
            f"{{ throw {_powershell_quote(_failed(name))} }}"
        )
    steps.extend(f"$env:{name} = ${helper}" for name, helper in zip(names, helpers, strict=True))
    steps.append(f"Remove-Variable {', '.join(helpers)}")
    steps.append(f"& ([scriptblock]::Create({_powershell_quote(command)}))")
    restore = "; ".join(f"$env:{name} = $aphOld['{name}']" for name in names)
    return (
        f"& {{ $aphOld = @{{ {kept} }}; try {{ {'; '.join(steps)} }} "
        f"finally {{ {restore} }} }}"
    )


def build_line(shell: str, command: str, fetches: Sequence[tuple[str, str]]) -> str:
    """One ready-to-run line. ``fetches`` pairs each variable name with its one-time link."""
    if shell not in VALID_SHELLS:
        raise ValidationError("shell must be 'bash' or 'powershell'")
    check_command(command)
    check_env_names([name for name, _link in fetches], shell)
    if shell == "bash":
        return _bash_line(command, fetches)
    return _powershell_line(command, fetches)
