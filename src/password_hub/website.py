"""Server-rendered owner website for the Giljo Agent Password HUB.

The website renders Jinja2 pages from the same Vault and service objects as the
owner API. Interactive operations (reveal, versions, SSH/API actions, reauth,
backup download/restore) call the existing /api/v1 endpoints from the small
bundled JavaScript. No secret value is placed in list pages, URLs or attributes.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import itertools
import json
import os
import re
import tempfile
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from jinja2 import Environment, FileSystemLoader, select_autoescape
from jinja2.runtime import Macro
from markupsafe import Markup
from starlette.datastructures import UploadFile as StarletteUploadFile

from .api_deps import (
    FormDep,
    OwnerJsonDep,
    SmallFormDep,
    client_ip,
    is_loopback,
    signed_in,
)
from .approvals import ASK_FIRST_FIELD, needs_approval
from .backup_job import OPEN_MODE_NOTE
from .db import now as hub_now
from .discovery import entry_ip_address
from .entries import (
    OWNER_ONLY_TYPES,
    default_modes_for_type,
    is_owner_only_entry,
    revision_conflict,
    validate_modes,
)
from .errors import (
    UNAVAILABLE_STATUS,
    AuthError,
    ConflictError,
    HubError,
    HubLockedError,
    NotFoundError,
    ValidationError,
)
from .grants import SCOPES
from .help_render import render_help
from .hub_state import HubState
from .maintenance_prompts import (
    DEFAULT_MAINTENANCE,
    MAINTENANCE_PROMPTS,
    get_maintenance,
    maintenance_names,
)
from .models import AgentToken, Entry, Field, ImportProposal
from .owner_api import (
    KEY_FILE_EXPLANATION,
    KEY_FILE_LOCK_NOTE,
    UNATTENDED_START_EXPLANATION,
    key_file_info,
    save_key_file_setting,
)
from .search import normalize
from .sessions import SessionCredentials
from .setup_prompts import (
    DEFAULT_HARNESS,
    HARNESS_PROMPTS,
    get_harness,
    harness_names,
)
from .ssh_ops import new_private_key
from .tokens import access_preview, ends_soon, entry_access_decision, token_state
from .types import all_types, get_type
from .vault import KEY_FILE_ENABLED
from .workers import ENTRANCE, LOCK

router = APIRouter(tags=["website"])

_PKG_DIR = Path(__file__).parent
_TEMPLATES = _PKG_DIR / "templates"
_STATIC = _PKG_DIR / "static"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _package_version() -> str:
    try:
        return importlib.metadata.version("giljo-agent-password-hub")
    except importlib.metadata.PackageNotFoundError:
        return ""


_env.globals["app_version"] = _package_version()

_SECRET_HINTS = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|bearer\s)",
    re.IGNORECASE,
)
_SECRET_VALUE_HINTS = re.compile(
    r"(BEGIN [A-Z ]{0,40}PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.)"
)
_MODES = ("hub", "fetch", "owner_only")
_ENVIRONMENTS = ["production", "sandbox", "test", "lab"]


def _local_time(value: str | None) -> str:
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone().strftime("%Y-%m-%d %H:%M %Z")


def _friendly_time(value: str | None) -> str:
    """Today 09:14, yesterday 09:14, 12 Dec or 12 Dec 2025, on the server clock."""
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    local, today = parsed.astimezone(), datetime.now().astimezone()
    days = (today.date() - local.date()).days
    if days == 0:
        return f"today {local:%H:%M}"
    if days == 1:
        return f"yesterday {local:%H:%M}"
    if local.year == today.year:
        return f"{local.day} {local:%b}"
    return f"{local.day} {local:%b %Y}"


def _time_tag(value: str | None, fmt: str) -> Markup | str:
    """A <time> tag that app.js rewrites in the browser's own time zone.

    The container usually runs on UTC, so the server text is only the
    fallback for a browser without scripts; it names its zone when it can.
    """
    text = _local_time(value) if fmt == "full" else _friendly_time(value)
    if not value:
        return text
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return text
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return Markup('<time datetime="{}" data-fmt="{}">{}</time>').format(
        parsed.astimezone(UTC).isoformat(), fmt, text)


_env.filters["localtime"] = lambda value: _time_tag(value, "full")
_env.filters["friendly"] = lambda value: _time_tag(value, "friendly")
_env.filters["localtime_text"] = _local_time
_env.tests["bytes"] = lambda value: isinstance(value, bytes)


def _render(template: str, context: dict[str, Any], status_code: int = 200) -> HTMLResponse:
    rendered = _env.get_template(template).render(context)
    return HTMLResponse(rendered, status_code=status_code)


def _decode_value(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _is_secret_looking(label: str, value: str) -> bool:
    if not value.strip():
        return False
    if _SECRET_VALUE_HINTS.search(value):
        return True
    if _SECRET_HINTS.search(label):
        return True
    compact = re.sub(r"\s+", "", value)
    if len(compact) >= 32 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        has_digit = any(ch.isdigit() for ch in compact)
        has_upper = any(ch.isupper() for ch in compact)
        has_lower = any(ch.islower() for ch in compact)
        if has_digit and has_upper and has_lower:
            return True
    return False


def _plain_warnings(entry: Entry) -> list[str]:
    warnings: list[str] = []
    for field in entry.fields:
        if (
            field.kind == "plain"
            and isinstance(field.value, str)
            and _is_secret_looking(field.label, field.value)
        ):
            warnings.append(
                f"Plain field '{field.label}' looks like it may contain a secret. "
                "Plain fields are visible to agents; move it to a secret field instead."
            )
    return warnings


def _state(request: Request) -> HubState:
    state: HubState = request.app.state.hub
    return state


def _csrf_cookie(request: Request, state: HubState) -> str:
    return request.cookies.get(state.config.csrf_cookie_name, "")


def _lock_note(state: HubState) -> str:
    """Note for the Lock button. Only the signed-in navigation asks for it, so a
    public page never shows whether a key file is on."""
    if state.vault.locked or state.vault.key_file_setting().get(KEY_FILE_ENABLED) != "1":
        return ""
    return KEY_FILE_LOCK_NOTE


def _status_line(state: HubState) -> dict[str, Any]:
    """The short truth on every signed-in page: last backup and what waits for the owner."""
    status: dict[str, Any] = {"backup": "", "retirements": 0, "approvals": 0}
    with contextlib.suppress(Exception):
        last_good = state.backups.info().get("last_good_at")
        if last_good:
            status["backup"] = _friendly_time(str(last_good))
    with contextlib.suppress(Exception):
        status["retirements"] = len(
            state.maintenance.list_retirement_requests(status="pending")
        )
    with contextlib.suppress(Exception):
        status["approvals"] = state.approvals.count_waiting()
    return status


def _common_context(
    request: Request,
    *,
    title: str,
    csrf: str = "",
    active: str = "",
) -> dict[str, Any]:
    state = _state(request)
    return {
        "title": title,
        "lock_note": lambda: _lock_note(state),
        "status_line": lambda: _status_line(state),
        "backup_warning": state.backups.warning,
        "disk_warning": lambda: state.vault.disk_warning,
        "product_title": "Giljo Agent Password HUB",
        "csrf_token": csrf,
        "csrf_cookie_name": state.config.csrf_cookie_name,
        "active": active,
        "notice": request.query_params.get("notice", ""),
    }


def _signed_in(request: Request) -> bool:
    return _state(request).vault.db_path.exists() and signed_in(request)


def _session(request: Request, *, touch: bool = True) -> tuple[HubState, str, str] | None:
    state = _state(request)
    token = request.cookies.get(state.config.cookie_name)
    if not token or not state.vault.db_path.exists() or state.vault.locked:
        return None
    sessions = state.sessions
    try:
        sessions.bind(sessions.verify(token, touch=touch))
    except (AuthError, HubLockedError):
        return None
    return state, token, _csrf_cookie(request, state)


def _redirect(url: str, status_code: int = 303) -> RedirectResponse:
    return RedirectResponse(url, status_code=status_code)


def _set_session_cookies(
    response: Response, state: HubState, credentials: SessionCredentials
) -> None:
    secure = state.config.secure_cookies
    max_age = state.config.cookie_max_age_seconds
    response.set_cookie(
        key=state.config.cookie_name,
        value=credentials.session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=state.config.csrf_cookie_name,
        value=credentials.csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _clear_session_cookies(response: Response, state: HubState) -> None:
    secure = state.config.secure_cookies
    response.delete_cookie(
        key=state.config.cookie_name, path="/", secure=secure, httponly=True, samesite="lax"
    )
    response.delete_cookie(
        key=state.config.csrf_cookie_name, path="/", secure=secure, httponly=False, samesite="lax"
    )


def _form_csrf(request: Request, state: HubState, form: Any) -> str:
    value = form.get("csrf_token")
    cookie = request.cookies.get(state.config.csrf_cookie_name, "")
    if not isinstance(value, str) or not value or value != cookie:
        raise HubError("CSRF check failed", code="CSRF_FAILED")
    return value


def _check_form_csrf(request: Request, state: HubState, token: str, form: Any) -> None:
    value = _form_csrf(request, state, form)
    if not state.sessions.verify_csrf(token, value):
        raise HubError("CSRF check failed", code="CSRF_FAILED")


def _check_header_csrf(request: Request, state: HubState, token: str) -> None:
    """Same double-submit check as the forms, for the JSON preview requests the
    bundled script sends with the X-CSRF-Token header."""
    value = request.headers.get("x-csrf-token", "")
    cookie = request.cookies.get(state.config.csrf_cookie_name, "")
    if not value or value != cookie:
        raise HubError("CSRF check failed", code="CSRF_FAILED")
    if not state.sessions.verify_csrf(token, value):
        raise HubError("CSRF check failed", code="CSRF_FAILED")


def unavailable_page(request: Request, message: str, status_code: int) -> HTMLResponse:
    """For a page that met a busy or just locked database. Reads nothing from the vault."""
    ctx = _common_context(request, title="Not available now")
    ctx["message"] = message
    return _render("message.html", ctx, status_code=status_code)


def _status(exc: HubError, otherwise: int = 400) -> int:
    """A busy, locked or full database says nothing about the request itself."""
    return UNAVAILABLE_STATUS.get(exc.code, otherwise)


def _error_page(request: Request, message: str, status_code: int = 400) -> HTMLResponse:
    session = _session(request)
    ctx = _common_context(request, title="Problem")
    ctx["message"] = message
    ctx["signed_in"] = session is not None
    if session is not None:
        ctx["csrf_token"] = session[2]
    return _render("message.html", ctx, status_code=status_code)


def _check_login_rate(state: HubState, request: Request) -> None:
    limit = state.config.login_per_ip_per_minute
    if not state.vault.locked:
        with contextlib.suppress(HubError):
            limit = state.settings.login_limit()
    if limit <= 0:
        return
    key = f"login:{client_ip(request)}"
    if not state.login_limiter.allow(key, max_events=limit, window_seconds=60):
        raise HubError("Too many authentication attempts", code="RATE_LIMITED")


def _login_tries_left(state: HubState, request: Request) -> int | None:
    """Sign-in tries this address has left this minute, or None when there is no limit."""
    limit = state.config.login_per_ip_per_minute
    if not state.vault.locked:
        with contextlib.suppress(HubError):
            limit = state.settings.login_limit()
    if limit <= 0:
        return None
    return state.login_limiter.remaining(
        f"login:{client_ip(request)}", max_events=limit, window_seconds=60
    )


def _form_values(form: Any, name: str) -> list[str]:
    values = form.getlist(name)
    return [str(v) for v in values if isinstance(v, str) and v != ""]


def _form_list(form: Any, name: str) -> list[str]:
    """Return a form field's values preserving positions (empty strings kept)."""
    return [v if isinstance(v, str) else "" for v in form.getlist(name)]


def _form_int(form: Any, name: str, default: int = 0) -> int:
    raw = form.get(name)
    if raw is None:
        return default
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{name} must be a whole number") from exc


def _split_aliases(raw: str) -> list[str]:
    parts: list[str] = []
    for chunk in re.split(r"[\n,]", raw):
        item = chunk.strip()
        if item and item not in parts:
            parts.append(item)
    return parts


def _backup_status(state: HubState) -> dict[str, Any]:
    """Last recorded backup for download from the activity log, or absence.

    The activity row only proves the hub generated a backup. It says nothing
    about whether the browser saved the file, where it is kept or whether it
    was ever verified, so the template states exactly that instead of
    implying a saved copy exists.
    """
    if state.vault.locked:
        return {"known": False, "created_at": None}
    row = state.vault._require_unlocked().query_one(
        "SELECT occurred_at FROM activity WHERE action = 'backup' AND outcome = 'ok' "
        "ORDER BY occurred_at DESC LIMIT 1"
    )
    return {"known": True, "created_at": row["occurred_at"] if row else None}


def _tls_status(request: Request, state: HubState) -> dict[str, Any]:
    """Describe the request transport and available certificate configuration."""
    ca_path = state.vault.db_path.parent / "tls" / "ca.crt"
    cert_configured = bool(os.environ.get("GPH_TLS_CERT_PATH"))
    key_configured = bool(os.environ.get("GPH_TLS_KEY_PATH"))
    if request.url.scheme != "https":
        mode = "http"
    elif cert_configured and key_configured:
        mode = "owner_certificate"
    elif not (cert_configured or key_configured) and ca_path.is_file():
        mode = "local_ca"
    else:
        mode = "unknown"
    return {"mode": mode}


def _settings_context(request: Request, state: HubState) -> dict[str, Any]:
    settings = state.settings.get()
    return {
        "settings": settings,
        "limits": dict(settings.limits),
        "key_file": key_file_info(state),
        "unattended_start_explanation": UNATTENDED_START_EXPLANATION,
        "key_file_explanation": KEY_FILE_EXPLANATION,
        "key_file_lock_note": KEY_FILE_LOCK_NOTE,
        "backup_status": _backup_status(state),
        "automatic_backup": state.backups.info(),
        "open_mode_note": OPEN_MODE_NOTE,
        "tls_status": _tls_status(request, state),
        "maintenance_names": maintenance_names(),
        "default_maintenance": DEFAULT_MAINTENANCE,
        "maintenance_prompt": get_maintenance(DEFAULT_MAINTENANCE).prompt,
        "maintenance_prompts": {
            prompt.name: prompt.prompt for prompt in MAINTENANCE_PROMPTS
        },
    }


# ---- static --------------------------------------------------------------


_STATIC_MEDIA_TYPES = {
    ".css": "text/css",
    ".js": "application/javascript",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/vnd.microsoft.icon",
    ".woff2": "font/woff2",
}


@router.get("/static/{filename:path}", include_in_schema=False)
@ENTRANCE
def static_file(filename: str) -> Response:
    target = (_STATIC / filename).resolve()
    try:
        target.relative_to(_STATIC.resolve())
    except ValueError:
        return HTMLResponse("Not found", status_code=404)
    if not target.is_file():
        return HTMLResponse("Not found", status_code=404)
    media = _STATIC_MEDIA_TYPES.get(target.suffix.lower(), "text/plain")
    # Not a FileResponse: that reads in the shared threads, and the sign-in page needs these.
    return Response(target.read_bytes(), media_type=media)


# ---- offline help ---------------------------------------------------------
# The Help page is public on purpose: it renders only packaged, code-owned
# text (the shared Markdown body plus the fixed prompt catalogs), touches no
# vault state and carries no session or owner data, so it is identical before
# setup, while locked, signed out and signed in. The signed-in navigation
# chrome reads the session; the Help body itself never does.


_HELP_SOURCE_PATH = _PKG_DIR / "data" / "help.md"


# One plain line under each Help topic in the topic list.
_HELP_LINES = {
    "what-the-hub-is": "What it protects, and what it does not",
    "install-and-first-run": "On the hub computer",
    "trust-the-ca-on-workstations": "So your devices show no warning",
    "connect-an-mcp-client": "The five steps",
    "opencode-v2-setup": "Extra steps for OpenCode",
    "import-existing-credentials": "From .env, .json and key files",
    "entries-fields-and-modes": "Secret fields, No tools, retire, delete",
    "instructions-vs-grants": "Advice versus real permissions",
    "ssh-and-api-operations": "The hub uses a secret for a tool",
    "lock-vs-sign-out": "What each one does",
    "backup-and-recovery": "Keep both keys outside the hub",
    "troubleshooting": "Common problems and what to do",
}
_HELP_TOPIC_START = re.compile(r'(?=<h2 id="[^"]+">)')


def _help_page_context() -> dict[str, Any]:
    source = _HELP_SOURCE_PATH.read_text(encoding="utf-8")
    rendered_html, toc = render_help(source)
    # One topic for each top heading. The page shows one at a time; without
    # JavaScript every topic shows, one below the other.
    titles = {h.id: h.title for h in toc if h.level == 1}
    topics = []
    for chunk in _HELP_TOPIC_START.split(rendered_html):
        found = re.match(r'<h2 id="([^"]+)">', chunk)
        if found is None:
            continue
        slug = found.group(1)
        topics.append(
            {"id": slug, "title": titles.get(slug, slug), "line": _HELP_LINES.get(slug, ""),
             "html": chunk}
        )
    return {
        "help_html": rendered_html,
        "help_topics": topics,
        "help_toc": toc,
        "harness_prompts": HARNESS_PROMPTS,
        "maintenance_prompts": MAINTENANCE_PROMPTS,
    }


@router.get("/help")
def help_page(request: Request) -> Response:
    ctx = _common_context(request, title="Help", active="help")
    # Nothing mutates Help: an arbitrary ?notice=... query is ignored, and
    # the session check decides only whether the signed-in navigation shell
    # renders — without touching session metadata (touch=False), so viewing
    # Help never refreshes a session's last-seen time. The Help content
    # itself never varies with the session, the vault state or any owner
    # data.
    ctx["notice"] = ""
    session = _session(request, touch=False)
    if session is not None:
        ctx["csrf_token"] = session[2]
    ctx.update(_help_page_context())
    ctx["no_expand_all"] = True
    return _render("help.html", ctx)


# ---- first run, sign-in, recovery ----------------------------------------


@router.get("/")
@ENTRANCE
def root(request: Request) -> Response:
    state = _state(request)
    if state.vault.first_run:
        return _redirect("/setup")
    return _redirect("/entries" if _signed_in(request) else "/sign-in")


@router.get("/setup")
def setup_page(request: Request) -> Response:
    state = _state(request)
    if not state.vault.first_run:
        return _redirect("/sign-in")
    ctx = _common_context(request, title="Set up the hub")
    ctx["bootstrap_allowed"] = is_loopback(request)
    return _render("setup.html", ctx)


def _cross_site(request: Request) -> bool:
    """True when the browser says the form came from another site.

    Modern browsers send Sec-Fetch-Site, and it decides. The hub's no-referrer
    policy makes a browser send "Origin: null" even for its own pages, so the
    Origin header is only used when Sec-Fetch-Site is missing, and then only a
    real, different origin counts as another site."""
    fetch_site = request.headers.get("sec-fetch-site", "").lower()
    if fetch_site:
        return fetch_site not in {"same-origin", "none"}
    origin = request.headers.get("origin")
    if origin is None or origin == "null":
        return False
    host = request.headers.get("host", "").lower()
    return urlsplit(origin).netloc.lower() != host


@router.post("/setup")
def setup_submit(request: Request, form: SmallFormDep) -> Response:
    state = _state(request)
    if state.vault.blocked_by is not None:
        return _redirect("/sign-in")
    if not state.vault.first_run:
        return _error_page(request, "The hub is already configured.", 409)
    if not is_loopback(request):
        return _error_page(
            request, "First-run setup is only allowed from loopback on the server.", 403
        )
    if _cross_site(request):
        # Before setup there is no session and no CSRF token. A page from another
        # site, open in a browser on the hub computer, must not choose the password.
        return _error_page(request, "Setup must come from the hub's own setup page.", 403)
    password = str(form.get("password", ""))
    # The website form asks for the password two times, against typing errors.
    again = form.get("password_again")
    if again is not None and str(again) != password:
        ctx = _common_context(request, title="Set up the hub")
        ctx["bootstrap_allowed"] = True
        ctx["error"] = "The two passwords are not the same. Type them again."
        return _render("setup.html", ctx, status_code=400)
    if not password:
        ctx = _common_context(request, title="Set up the hub")
        ctx["bootstrap_allowed"] = True
        ctx["error"] = "An owner password is required."
        return _render("setup.html", ctx, status_code=400)
    try:
        from .vault import Vault

        vault, recovery_key = Vault.create(state.vault.db_path, password)
        state.replace_vault(vault)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc))
    ctx = _common_context(request, title="Store your recovery key")
    ctx["recovery_key"] = recovery_key
    ctx["recovery_key_shown_once"] = True
    return _render("recovery_key.html", ctx, status_code=201)


@router.get("/sign-in")
@ENTRANCE
def sign_in_page(request: Request) -> Response:
    state = _state(request)
    if state.vault.first_run:
        return _redirect("/setup")
    if _signed_in(request):
        return _redirect("/entries")
    ctx = _common_context(request, title="Sign in")
    if (blocked := state.vault.blocked_by) is not None:
        ctx["error"] = blocked.message
    return _render("sign_in.html", ctx)


@router.post("/sign-in")
@ENTRANCE
def sign_in_submit(request: Request, form: SmallFormDep) -> Response:
    state = _state(request)
    password = str(form.get("password", ""))
    try:
        _check_login_rate(state, request)
        credentials = state.sessions.sign_in(password)
    except HubError as exc:
        ctx = _common_context(request, title="Sign in")
        if exc.code in UNAVAILABLE_STATUS:
            ctx["error"] = exc.message
        elif exc.code == "RATE_LIMITED":
            ctx["error"] = "Too many tries. Wait one minute, then try again."
        else:
            left = _login_tries_left(state, request)
            if left is None:
                tries = ""
            elif left == 0:
                tries = " No tries left. Wait one minute."
            else:
                tries = f" {left} {'try' if left == 1 else 'tries'} left this minute."
            ctx["error"] = "That password is not right." + tries
        return _render(
            "sign_in.html", ctx, status_code=_status(exc, 401)
        )
    response = _redirect("/entries")
    _set_session_cookies(response, state, credentials)
    return response


@router.get("/recover")
@ENTRANCE
def recover_page(request: Request) -> Response:
    ctx = _common_context(request, title="Use the recovery key")
    return _render("recover.html", ctx)


@router.post("/recover")
@ENTRANCE
def recover_submit(request: Request, form: SmallFormDep) -> Response:
    state = _state(request)
    recovery_key = str(form.get("recovery_key", "")).strip()
    new_password = str(form.get("new_password", ""))
    again = form.get("new_password_again")
    if again is not None and str(again) != new_password:
        ctx = _common_context(request, title="Use the recovery key")
        ctx["error"] = "The two new passwords are not the same. Type them again."
        return _render("recover.html", ctx, status_code=400)
    try:
        new_recovery_key = state.vault.recover(recovery_key, new_password)
    except HubError as exc:
        ctx = _common_context(request, title="Use the recovery key")
        if exc.code in UNAVAILABLE_STATUS:
            ctx["error"] = exc.message
        else:
            ctx["error"] = "That did not work. Check the recovery key and try again."
            ctx["message"] = exc.message
        return _render(
            "recover.html", ctx, status_code=_status(exc)
        )
    ctx = _common_context(request, title="New recovery key")
    ctx["recovery_key"] = new_recovery_key
    ctx["recovery_key_shown_once"] = True
    ctx["recovered"] = True
    response = _render("recovery_key.html", ctx)
    _clear_session_cookies(response, state)
    return response


@router.post("/lock")
@LOCK
def lock_submit(request: Request, form: FormDep) -> Response:
    if not _signed_in(request):
        return _redirect("/sign-in")
    state = _state(request)
    value = _form_csrf(request, state, form)
    state.sessions.recall(request.cookies.get(state.config.cookie_name), value)
    state.vault.lock()
    response = _redirect("/sign-in")
    _clear_session_cookies(response, state)
    return response


@router.post("/logout")
def logout_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, _csrf = session
    _check_form_csrf(request, state, token, form)
    state.sessions.delete(token)
    response = _redirect("/sign-in")
    _clear_session_cookies(response, state)
    return response


# ---- entries -------------------------------------------------------------


def _entry_row(entry: Entry, type_display: str) -> dict[str, Any]:
    return {
        "id": entry.id,
        "name": entry.name,
        "type": entry.type,
        "type_display": type_display,
        "environment": entry.environment or "—",
        "modes": ", ".join(sorted(entry.allowed_modes)),
        "updated_at": entry.updated_at,
        "last_used_at": entry.last_used_at,
        "last_used_by_token": entry.last_used_by_token or "—",
        "state": entry.state,
        "search": normalize(
            " ".join(
                [
                    entry.name,
                    " ".join(entry.aliases),
                    entry.description,
                    entry.usage_notes,
                    entry.environment or "",
                    entry.type,
                    type_display,
                ]
            )
        ),
    }


def _creator_context(tokens: list[AgentToken]) -> dict[str, Any]:
    """Tools that an owner can ask to add an entry. Never the token objects or hashes."""
    return {
        "quick_tokens": [
            {
                "id": t.id,
                "name": t.name,
                "state": token_state(t),
                "can_create": t.grants.get("create_entry", False) and token_state(t) == "active",
                "includes_future": t.entry_limit is None,
            }
            for t in tokens if token_state(t) != "revoked"
        ],
    }


_PAGE_SIZES = (10, 25, 50, 100)
_DEFAULT_PAGE_SIZE = 25
_WHO_FILTERS = ("none", "all", "chosen")


_TYPE_ICONS = {
    "api_key_or_token": "api",
    "ssh_access": "console",
    "sudo_linux_admin": "shield-account-outline",
    "database": "database-outline",
    "file_credential": "file-key-outline",
    "website_login": "web",
    "recovery_codes": "numeric",
    "secure_note": "note-text-outline",
}


def _tool_marks(tokens: list[AgentToken]) -> dict[str, dict[str, Any]]:
    """Name and logo for each token that still works or can work again."""
    return {
        t.id: {
            "id": t.id,
            "name": t.name,
            "client": t.client_name or "",
            "icon": _CLIENT_ICONS.get(t.client_name or "", ""),
        }
        for t in tokens
        if token_state(t) != "revoked"
    }


def _who_can_use(
    entry: Entry, tokens: list[AgentToken], marks: dict[str, dict[str, Any]], show: bool
) -> dict[str, Any]:
    """Who can use an entry, from the core access rule: no tools, all tools or a list."""
    if entry.state != "active" or is_owner_only_entry(entry.type, entry.allowed_modes):
        return {"kind": "none", "tools": []}
    if entry.allowed_token_ids is None:
        return {"kind": "all", "tools": []}
    tools = []
    for token in tokens:
        if token.id not in marks or token_state(token) != "active":
            continue
        decision = entry_access_decision(token, entry, show_owner_only_metadata=show)
        if decision.hub or decision.fetch:
            tools.append(marks[token.id])
    return {"kind": "chosen" if tools else "none", "tools": tools}


@router.get("/entries")
def entries_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    return _render("entries.html", _entries_context(request, state, csrf))


def _query_int(request: Request, name: str, default: int) -> int:
    try:
        return int(request.query_params.get(name, "") or default)
    except ValueError:
        return default


def _entries_context(request: Request, state: HubState, csrf: str) -> dict[str, Any]:
    include_retired = request.query_params.get("include_retired") in {"1", "true", "on"}
    query_raw = request.query_params.get("q", "")
    filter_type = request.query_params.get("type", "")
    filter_environment = request.query_params.get("environment", "")
    filter_who = request.query_params.get("who", "")
    if filter_who not in _WHO_FILTERS:
        filter_who = ""
    per_page = _query_int(request, "per", _DEFAULT_PAGE_SIZE)
    if per_page not in _PAGE_SIZES:
        per_page = _DEFAULT_PAGE_SIZE
    entries = state.vault.list_entries(include_retired=include_retired)
    saved_tokens = state.vault.list_tokens()
    marks = _tool_marks(saved_tokens)
    show = state.settings.get().show_owner_only_metadata
    types = {t.name: t.display_name for t in all_types()}
    environments = sorted({e.environment for e in entries if e.environment})
    rows: list[dict[str, Any]] = []
    for entry in entries:
        if filter_type and entry.type != filter_type:
            continue
        if filter_environment and (entry.environment or "") != filter_environment:
            continue
        row = _entry_row(entry, types.get(entry.type, entry.type))
        if query_raw:
            q = normalize(query_raw)
            tokens = [t for t in q.split(" ") if t]
            if q not in row["search"] and not (tokens and all(t in row["search"] for t in tokens)):
                continue
        row["who"] = _who_can_use(entry, saved_tokens, marks, show)
        if filter_who and row["who"]["kind"] != filter_who:
            continue
        rows.append(row)
    total = len(rows)
    pages = max(1, -(-total // per_page))
    page = min(max(1, _query_int(request, "page", 1)), pages)
    first = (page - 1) * per_page
    shown = rows[first : first + per_page]
    kept = {
        "q": query_raw,
        "type": filter_type,
        "environment": filter_environment,
        "who": filter_who,
        "include_retired": "1" if include_retired else "",
        "per": str(per_page) if per_page != _DEFAULT_PAGE_SIZE else "",
    }

    def page_url(number: int) -> str:
        params = {k: v for k, v in kept.items() if v}
        if number > 1:
            params["page"] = str(number)
        return "/entries" + ("?" + urlencode(params) if params else "")

    events = state.vault.list_activity(limit=500)
    warnings = [e for e in events if e.action == "link_refused"]
    ctx = _common_context(request, title="Entries", csrf=csrf, active="entries")
    ctx.update(
        {
            "entries": shown,
            "total": total,
            "first": first + 1 if shown else 0,
            "last": first + len(shown),
            "page": page,
            "pages": pages,
            "per_page": per_page,
            "page_sizes": _PAGE_SIZES,
            "previous_url": page_url(page - 1) if page > 1 else "",
            "next_url": page_url(page + 1) if page < pages else "",
            "query": query_raw,
            "include_retired": include_retired,
            "filter_type": filter_type,
            "filter_environment": filter_environment,
            "filter_who": filter_who,
            "entry_types": [{"name": t.name, "display_name": t.display_name} for t in all_types()],
            "environments": environments,
            "warnings": warnings[:10],
            "warning_count": len(warnings),
        }
    )
    return ctx


def _token_scope_note(token: Any) -> str:
    """Stored-state summary of one token's entry scope (no policy math)."""
    if token.entry_limit is None:
        return "Every active entry, including entries created later."
    if not token.entry_limit:
        return "No entries selected — this token cannot access any entry."
    count = len(token.entry_limit)
    return f"Restricted to {count} selected {'entry' if count == 1 else 'entries'}."


def _entry_scope_note(entry: Entry) -> str:
    """Stored-state summary of one entry's token scope (no policy math)."""
    if entry.allowed_token_ids is None:
        return "Open to every active token, including tokens added later."
    if not entry.allowed_token_ids:
        return "No agent token can access this entry."
    count = len(entry.allowed_token_ids)
    return (
        f"Restricted to {count} selected {'token' if count == 1 else 'tokens'}; "
        "revoked and expired ones stay listed but cannot act."
    )


def _access_rows(
    state: HubState,
    *,
    token: AgentToken | None = None,
    entry: Entry | None = None,
    entries: list[Entry] | None = None,
) -> list[dict[str, Any]]:
    """Effective-access rows through the core policy function.

    Entry side: one row per token against one entry. Token side: one row per
    entry (retired included) against one token. Every presented value comes
    from ``access_preview``; the website never recalculates policy.
    """
    rows: list[dict[str, Any]] = []
    show = state.settings.get().show_owner_only_metadata
    if entry is not None:
        for subject in state.vault.list_tokens():
            preview = access_preview(subject, entry, show_owner_only_metadata=show)
            rows.append(
                {
                    "id": subject.id,
                    "name": subject.name,
                    "state": token_state(subject),
                    "discover": bool(preview.get("discover")),
                    "hub": bool(preview.get("hub")),
                    "fetch": bool(preview.get("fetch")),
                    "grants": _access_grant_rows(preview.get("grants") or {}),
                    "preview": preview,
                }
            )
    else:
        assert token is not None
        if entries is None:
            entries = state.vault.list_entries(include_retired=True)
        for item in entries:
            preview = access_preview(token, item, show_owner_only_metadata=show)
            rows.append(
                {
                    "id": item.id,
                    "name": item.name,
                    "state": item.state,
                    "discover": bool(preview.get("discover")),
                    "hub": bool(preview.get("hub")),
                    "fetch": bool(preview.get("fetch")),
                    "grants": _access_grant_rows(preview.get("grants") or {}),
                    "preview": preview,
                }
            )
    return rows


def _access_grant_rows(grants: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize the policy function's grant block for the matrix renderer."""
    rows = []
    for scope in SCOPES:
        details = grants.get(scope) or {}
        rows.append(
            {
                "name": scope,
                "label": _GRANT_DESCRIPTIONS[scope]["label"],
                "granted": bool(details.get("granted")),
                "applicable": details.get("applicable"),
            }
        )
    return rows


def _render_access_fragment(
    rows: list[dict[str, Any]] | None,
    *,
    subject_heading: str,
    scope_note: str,
    create_entry_granted: bool | None = None,
) -> str:
    """Server-rendered fragment for the before-save preview. The browser only
    injects it; every presented value was computed by the core policy."""
    template = _env.get_template("access_preview.html")
    macro = getattr(template.module, "access_matrix", None)
    if not isinstance(macro, Macro):
        raise RuntimeError("Access preview template is missing its macro")
    rendered = macro(
        rows=rows or [],
        subject_heading=subject_heading,
        scope_note=scope_note,
        create_entry_granted=create_entry_granted,
        empty_text="No agent token can access this configuration."
        if subject_heading == "Token"
        else "No entry matches this configuration.",
    )
    return str(rendered)


def _form_tokens(state: HubState) -> list[dict[str, Any]]:
    """The tokens an entry can allow. An expired one counts again once it is extended."""
    return [
        {"id": token.id, "name": token.name, "state": token_state(token)}
        for token in state.vault.list_tokens()
        if token_state(token) != "revoked"
    ]


def _edit_form_fields(entry: Entry | None) -> list[Any]:
    if entry is None:
        return []
    fields = list(entry.fields)
    existing = {f.label for f in fields}
    spec = get_type(entry.type)
    for type_field in spec.fields:
        if type_field.label in existing:
            continue
        fields.append(
            Field(
                id="",
                label=type_field.label,
                description=type_field.description,
                kind=type_field.kind,
                value=None,
                has_value=False,
            )
        )
    return fields


def _entry_form_context(
    state: HubState,
    *,
    title: str,
    csrf: str,
    entry: Entry | None = None,
    error: str | None = None,
    warning: str | None = None,
    conflict: bool = False,
    duplicate: dict[str, Any] | None = None,
    draft_type: str | None = None,
    draft_custom: list[dict[str, Any]] | None = None,
    draft_is_duplicate: bool = False,
    draft_modes: set[str] | None = None,
    draft_token_ids: list[str] | None = None,
    draft_token_scope: str | None = None,
    draft_who: str | None = None,
    draft_writes: bool = False,
    draft_ask_first: bool = False,
    draft_text: dict[str, str] | None = None,
) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "product_title": "Giljo Agent Password HUB",
        "title": title,
        "csrf_token": csrf,
        "csrf_cookie_name": state.config.csrf_cookie_name,
        "lock_note": lambda: _lock_note(state),
        "status_line": lambda: _status_line(state),
        "backup_warning": state.backups.warning,
        "disk_warning": lambda: state.vault.disk_warning,
        "active": "entries",
        "notice": "",
    }
    catalog = []
    for spec in all_types():
        catalog.append(
            {
                "name": spec.name,
                "display_name": spec.display_name,
                "fields": [
                    {
                        "label": fs.label,
                        "title": _field_title(fs.label),
                        "hint": _FIELD_HINTS.get(fs.label, fs.description),
                        "kind": fs.kind,
                        "required": fs.required,
                        "description": fs.description,
                        "default": fs.default,
                        "generate": fs.generate,
                    }
                    for fs in spec.fields
                ],
                "default_modes": {
                    "hub": bool(spec.default_modes.get("hub")),
                    "fetch": bool(spec.default_modes.get("fetch")),
                    "owner_only": not any(spec.default_modes.values()),
                },
                "guidance": spec.guidance,
                "actions": list(spec.actions),
                "command_templates": dict(spec.command_templates),
            }
        )
    # Presentation metadata for the relevant type: which declared fields are
    # required and which must not offer the password generator. Custom fields
    # are never required and always may use the generator.
    relevant_type = (
        entry.type if entry is not None else (duplicate or {}).get("type") or draft_type or ""
    )
    declared_required: dict[str, bool] = {}
    generate_exempt: set[str] = set()
    spec_display_name = relevant_type
    spec_guidance = ""
    if relevant_type:
        try:
            form_spec = get_type(relevant_type)
        except HubError:
            form_spec = None
        if form_spec is not None:
            declared_required = {fs.label: fs.required for fs in form_spec.fields}
            generate_exempt = {fs.label for fs in form_spec.fields if not fs.generate}
            spec_display_name = form_spec.display_name
            spec_guidance = form_spec.guidance
    original_allowed_token_ids = ""
    if entry is not None and entry.allowed_token_ids is not None:
        active_ids = {t["id"] for t in _form_tokens(state)}
        original_allowed_token_ids = ",".join(
            tid for tid in entry.allowed_token_ids if tid in active_ids
        )
    # The scope radio starts from the stored restriction on edit and from the
    # safe selected-only default on create; an error re-render keeps the
    # choice the owner submitted.
    if entry is not None:
        token_scope = "all_active" if entry.allowed_token_ids is None else "selected_only"
    else:
        token_scope = draft_token_scope or "selected_only"
    token_scope_summary = (
        "All tools"
        if token_scope == "all_active"
        else "Chosen tools"
    )
    ctx.update(
        {
            "catalog": catalog,
            "tokens": _form_tokens(state),
            "entry": entry,
            "entry_fields": _edit_form_fields(entry),
            "error": error,
            "source_warning": warning,
            "conflict": conflict,
            "environments": _ENVIRONMENTS,
            "entry_modes": sorted(entry.allowed_modes) if entry is not None else [],
            "entry_token_ids": list(entry.allowed_token_ids)
            if entry is not None and entry.allowed_token_ids is not None
            else [],
            "has_token_limit": entry is not None and entry.allowed_token_ids is not None,
            "token_scope": token_scope,
            "token_scope_summary": token_scope_summary,
            "spec_guidance": spec_guidance,
            "spec_display_name": spec_display_name,
            "declared_required": declared_required,
            "generate_exempt": generate_exempt,
            "original_allowed_token_ids": original_allowed_token_ids,
            "duplicate": duplicate,
            "draft_type": draft_type,
            "draft_custom": draft_custom,
            "draft_is_duplicate": draft_is_duplicate,
            "draft_modes": draft_modes,
            "draft_token_ids": draft_token_ids,
            "draft_who": draft_who,
            "draft_writes": draft_writes,
            "draft_ask_first": draft_ask_first,
            "draft_text": draft_text,
        }
    )
    if entry is None:
        saved_tokens = state.vault.list_tokens()
        marks = _tool_marks(saved_tokens)
        ctx["type_icons"] = _TYPE_ICONS
        ctx["no_expand_all"] = True
        ctx["tools"] = [
            {
                **marks[t.id],
                "state": token_state(t),
                "blocked": t.entry_limit is not None,
            }
            for t in saved_tokens
            if t.id in marks
        ]
        ctx.update(_creator_context(saved_tokens))
    return ctx


def _parse_field_payload(
    field_label: str,
    kind: str,
    value: str | bytes | None,
    description: str,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "label": field_label,
        "kind": kind,
        "description": description,
    }
    if value is not None:
        payload["value"] = value
    return payload


def _custom_kind(raw_kind: str | None) -> str:
    """Resolve a submitted custom-field kind. An absent or empty kind keeps
    the historical default (secret) so older submissions keep working; an
    explicitly invalid kind is rejected with generic text that never echoes
    the submitted value."""
    if raw_kind is None or raw_kind == "":
        return "secret"
    if raw_kind not in {"secret", "plain"}:
        raise ValidationError("Custom field kind must be secret or plain")
    return raw_kind


def _draft_custom_rows(form: Any) -> list[dict[str, Any]]:
    """Submitted custom rows for an error re-render: labels, kinds and
    descriptions only. Values are deliberately discarded so a secret typed
    into an invalid form is never reflected back into the page."""
    labels = _form_list(form, "custom_label")
    kinds = _form_list(form, "custom_kind")
    values = _form_list(form, "custom_value")
    descs = _form_list(form, "custom_desc")
    rows: list[dict[str, Any]] = []
    for idx in range(max(len(labels), len(kinds), len(values), len(descs))):
        label = labels[idx].strip() if idx < len(labels) else ""
        value = values[idx] if idx < len(values) else ""
        if not label and not value:
            continue
        kind = (
            kinds[idx]
            if idx < len(kinds) and kinds[idx] in {"secret", "plain"}
            else "secret"
        )
        desc = descs[idx] if idx < len(descs) else ""
        rows.append({"label": label, "kind": kind, "description": desc})
    return rows


def _parse_field_order(form: Any) -> list[str] | None:
    """Opt-in ordered label list from the owner website edit form.

    The form carries one hidden ``field_order`` input holding a JSON array of
    the exact custom field labels in display order — existing fields and rows
    typed into the add section alike. Absent or empty means "no reorder"
    (older form payloads keep their current behavior). A malformed payload is
    rejected without echoing it back."""
    raw = form.get("field_order")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        raise ValidationError("Field order payload is invalid") from None
    if not isinstance(parsed, list) or not all(isinstance(label, str) for label in parsed):
        raise ValidationError("Field order payload is invalid")
    return parsed


@router.get("/entries/new")
def new_entry_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    ctx = _entry_form_context(state, title="Add entry", csrf=csrf)
    return _render("entry_new.html", ctx)


def _resolve_entry_scope(
    *,
    scope: str,
    checked: list[str],
    stored: list[str] | None,
    stored_active: set[str],
) -> dict[str, Any]:
    """Map the entry form's explicit token scope onto the storage kwargs.

    Shared by the edit path and the before-save preview so both describe the
    same outcome. Explicit all-active is the only path that clears an existing
    restriction; an unchanged selected subset preserves the stored restriction
    verbatim, including revoked-only and empty ones; a legacy submission
    without the scope marker never widens a restriction.
    """
    if scope == "all_active":
        if checked:
            raise ValidationError(
                "Choose either all active tokens or a selected list, not both"
            )
        return {"clear_allowed_token_ids": True}
    if scope == "selected_only":
        if stored is not None and set(checked) == stored_active:
            return {}  # untouched: keep the stored restriction exactly as-is
        return {"allowed_token_ids": checked}
    if stored is not None:
        # Older forms can still save entry fields without changing a restriction.
        return {}
    if checked:
        return {"allowed_token_ids": checked}
    return {}


def _add_to_fixed_lists(state: HubState, entry_id: str, tool_ids: list[str]) -> None:
    """A ticked tool with its own fixed list gets this entry on that list too."""
    for tool_id in tool_ids:
        tool = state.vault.get_token(tool_id)
        if tool.entry_limit is not None and entry_id not in tool.entry_limit:
            state.vault.set_token_entries(
                tool_id,
                entry_scope="selected_only",
                entry_limit=[*tool.entry_limit, entry_id],
            )


@router.post("/entries")
def create_entry_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    entry_type = ""
    who = str(form.get("who", "") or "")
    make_key = False
    try:
        _check_form_csrf(request, state, token, form)
        entry_type = str(form.get("entry_type", ""))
        spec = get_type(entry_type)
        name = str(form.get("name", "")).strip()
        if not name:
            raise ValidationError("Entry name is required")
        fields: list[dict[str, Any]] = []
        warnings: list[str] = []
        for fs in spec.fields:
            value: str | bytes | None = None
            upload = form.get(f"file__{entry_type}__{fs.label}")
            if isinstance(upload, StarletteUploadFile) and upload.filename:
                value = upload.file.read()
                if isinstance(value, bytes) and len(value) == 0:
                    value = None
            if value is None:
                raw = form.get(f"field__{entry_type}__{fs.label}")
                text = str(raw) if isinstance(raw, str) else ""
                if text == "":
                    if fs.default is not None:
                        text = fs.default
                    elif entry_type == "ssh_access" and fs.label == "private_key":
                        # Every SSH entry needs a key. This one is new and unused; the owner
                        # makes the real one on the next page, which shows its public half.
                        text = new_private_key()
                        make_key = True
                    elif fs.required and fs.kind in {"plain", "secret"}:
                        raise ValidationError(f"Missing required field: {fs.label}")
                    else:
                        continue
                value = text
            description = str(form.get(f"desc__{entry_type}__{fs.label}", "") or "")
            if (
                fs.kind == "plain"
                and isinstance(value, str)
                and _is_secret_looking(fs.label, value)
            ):
                warnings.append(
                        f"Plain field '{fs.label}' looks like it may contain a secret. "
                        "Plain fields are visible to agents; use a secret field instead."
                    )
            fields.append(
                _parse_field_payload(fs.label, fs.kind, value, description)
            )
        labels = _form_list(form, "custom_label")
        kinds = _form_list(form, "custom_kind")
        values = _form_list(form, "custom_value")
        descs = _form_list(form, "custom_desc")
        max_len = max(len(labels), len(kinds), len(values), len(descs))
        for idx in range(max_len):
            label = labels[idx].strip() if idx < len(labels) else ""
            value = values[idx] if idx < len(values) else ""
            if not label and not value:
                continue
            if not label:
                raise ValidationError("Custom field needs a label")
            kind = _custom_kind(kinds[idx] if idx < len(kinds) else None)
            desc = descs[idx] if idx < len(descs) else ""
            if kind == "plain" and _is_secret_looking(label, value):
                warnings.append(
                    f"Plain field '{label}' looks like it may contain a secret. "
                    "Plain fields are visible to agents; use a secret field instead."
                )
            fields.append(_parse_field_payload(label, kind, value, desc))
        if entry_type == "other" and not any(f.get("value") for f in fields):
            # This type has no required field, so an empty form would save an empty entry.
            raise ValidationError("Step 3 is empty. Give the secret a name and type its value.")
        modes = set(_form_values(form, "modes"))
        entry_scope = str(form.get("token_scope", "") or "")
        checked_tokens = _form_values(form, "allowed_token_ids")
        if who:
            # The Add entry page asks one question. Map it onto the stored shape.
            if who not in {"none", "all", "chosen"}:
                raise ValidationError("Choose who can use this entry")
            entry_scope = "all_active" if who == "all" else "selected_only"
            if who == "none":
                # Closed by an empty tool list, not by owner_only: the owner can still
                # test the connection, and no tool can see or use the entry.
                modes = set(default_modes_for_type(entry_type))
            if who != "chosen":
                checked_tokens = []
            if entry_type == "api_key_or_token" and who != "none":
                writes = "true" if form.get("allow_writes") == "1" else "false"
                fields.append({"label": "allow_writes", "kind": "plain", "value": writes})
        if form.get("ask_first") == "1":
            fields.append({"label": ASK_FIRST_FIELD, "kind": "plain", "value": "true"})
        if not modes:
            raise ValidationError("Choose how the tools use this entry")
        if entry_scope and entry_scope not in {"selected_only", "all_active"}:
            raise ValidationError("Choose which tools may use this entry")
        if entry_scope == "all_active":
            if checked_tokens:
                raise ValidationError(
                    "Choose either all active tokens or a selected list, not both"
                )
            allowed_token_ids = None
        elif entry_scope == "selected_only":
            # An empty selected list is the safe default: the entry starts
            # closed to every agent token until the owner selects some.
            allowed_token_ids = checked_tokens
        else:
            # A submission without the scope marker keeps the older default.
            allowed_token_ids = checked_tokens or None
        environment = str(form.get("environment", "")).strip() or None
        with state.vault.change():  # the entry and the tool lists are saved together
            entry = state.vault.create_entry(
                name=name,
                entry_type=entry_type,
                fields=fields,
                aliases=_split_aliases(str(form.get("aliases", ""))),
                description=str(form.get("description", "")),
                usage_notes=str(form.get("usage_notes", "")),
                environment=environment,
                allowed_modes=modes,
                allowed_token_ids=allowed_token_ids,
                state="active",
            )
            if who == "chosen":
                _add_to_fixed_lists(state, entry.id, checked_tokens)
    except HubError as exc:
        # Re-render the structure the owner submitted: the selected type, the
        # custom labels/kinds/descriptions in order and the use-mode/token
        # checkboxes. Field values are deliberately discarded so a secret
        # typed into an invalid form is never reflected back into the page.
        ctx = _entry_form_context(
            state,
            title="Add entry",
            csrf=csrf,
            error=exc.message,
            draft_type=entry_type or None,
            draft_custom=_draft_custom_rows(form),
            draft_is_duplicate=bool(form.get("duplicate_draft")),
            draft_modes=set(_form_values(form, "modes")) or None,
            draft_token_ids=_form_values(form, "allowed_token_ids") or None,
            draft_token_scope=str(form.get("token_scope", "") or "") or None,
            draft_who=who if who in {"none", "all", "chosen"} else None,
            draft_writes=form.get("allow_writes") == "1",
            draft_ask_first=form.get("ask_first") == "1",
            # Names and notes are not secret fields. Nothing from the value fields comes back.
            draft_text={
                key: str(form.get(key, "") or "")
                for key in ("name", "description", "aliases", "usage_notes", "environment")
            },
        )
        return _render("entry_new.html", ctx, status_code=_status(exc))
    notice = "created"
    if warnings:
        notice = "created_warning"
    if make_key:
        return _redirect(f"/entries/{entry.id}?notice={notice}&change=connection#connection")
    return _redirect(f"/entries/{entry.id}?notice={notice}")


_ENTRY_CARDS = ("name", "description", "access", "secret", "add_secret", "connection", "details")

# The stored labels are for agents. These are the owner's words for the same fields.
_FIELD_TITLES = {
    "service": "Service name",
    "base_url": "Address of the service",
    "token": "Key",
    "host": "Server address",
    "port": "Port",
    "username": "User name",
    "private_key": "SSH private key",
    "machine": "Server",
    "account": "Account",
    "password": "Password",
    "database": "Database name",
    "file": "File",
    "description": "What the file is for",
    "url": "Web address",
    "codes": "Recovery codes",
    "note": "Note",
    "ip_address": "IP address",
}
# Help text on the Add entry page, where the stored description is for agents.
_FIELD_HINTS = {
    "base_url": "The hub sends the key to this address only. Example: https://api.example.com",
    "token": "Paste the key that the service gave you.",
    "attach_mode": "Leave it empty for the standard way: bearer. Others: basic, header, query.",
    "machine": "The server this password is for.",
}
# The Connection card shows and changes these. The value list does not repeat them.
_CONNECTION_FIELDS = {
    "api_key_or_token": {
        "base_url", "attach_mode", "allow_writes", "header_name", "custom_header_name",
        "header_prefix", "query_param_name", "username",
    },
    "ssh_access": {"allow_sudo"},
}


def _shown_elsewhere(entry_type: str) -> set[str]:
    """Fields with a control of their own. The lists of values do not repeat them."""
    return _CONNECTION_FIELDS.get(entry_type, set()) | {ASK_FIRST_FIELD}


def _field_title(label: str) -> str:
    return _FIELD_TITLES.get(label) or label.replace("_", " ").strip().capitalize() or label


def _field_text(entry: Entry, label: str) -> str:
    for field in entry.fields:
        if field.label == label and field.kind == "plain":
            return _decode_value(field.value)
    return ""


def _entry_access_view(state: HubState, entry: Entry) -> dict[str, Any]:
    """Who can use the entry, in the owner's words, and the tools that can be ticked."""
    saved_tokens = state.vault.list_tokens()
    marks = _tool_marks(saved_tokens)
    show = state.settings.get().show_owner_only_metadata
    allowed = set(entry.allowed_token_ids or [])
    tools = []
    for token in saved_tokens:
        if token.id not in marks:
            continue
        tools.append(
            {
                **marks[token.id],
                "state": token_state(token),
                "checked": token.id in allowed,
                # The tool has its own fixed list, and this entry is not in it.
                "blocked": token.entry_limit is not None and entry.id not in token.entry_limit,
            }
        )
    closed = is_owner_only_entry(entry.type, entry.allowed_modes)
    return {
        "who": _who_can_use(entry, saved_tokens, marks, show),
        "choice": "none"
        if closed or entry.allowed_token_ids == []
        else ("all" if entry.allowed_token_ids is None else "chosen"),
        "tools": tools,
        "hub": "hub" in entry.allowed_modes,
        "fetch": "fetch" in entry.allowed_modes,
        # Some types are for the owner only. No tool can ever use them.
        "owner_type": entry.type in OWNER_ONLY_TYPES
        or default_modes_for_type(entry.type) == {"owner_only"},
        "original_ids": ",".join(t["id"] for t in tools if t["checked"]),
    }


def _entry_detail_context(
    request: Request,
    state: HubState,
    token: str,
    csrf: str,
    entry: Entry,
    *,
    error: str | None = None,
    change: str | None = None,
) -> dict[str, Any]:
    if change is None:
        change = request.query_params.get("change", "")
    if change not in _ENTRY_CARDS or entry.state != "active":
        change = ""
    spec = get_type(entry.type)
    tokens = {t.id: t.name for t in state.vault.list_tokens()}
    field_views: list[dict[str, Any]] = []
    for field in entry.fields:
        field_views.append(
            {
                "label": field.label,
                "title": _field_title(field.label),
                "index": len(field_views) + 1,
                "kind": field.kind,
                "description": field.description,
                "has_value": field.has_value,
                "value": _decode_value(field.value) if field.kind == "plain" else None,
            }
        )
    host_key: dict[str, Any] | None = None
    if entry.type == "ssh_access":
        # Host key status is local metadata in the vault; call the engine helper directly.
        try:
            from .operations import HostKeyStore

            pin = HostKeyStore(state.vault).get(entry.id)
            host_key = {
                "pinned": pin is not None,
                "fingerprint": pin.fingerprint if pin else None,
                "verified_at": pin.verified_at if pin else None,
                "accepted_at": pin.accepted_at if pin else None,
                "pending": bool(pin.pending_host_key) if pin else False,
                "pending_fingerprint": pin.pending_fingerprint if pin else None,
            }
        except Exception:
            host_key = None
    pending_retirements: list[dict[str, Any]] = []
    with contextlib.suppress(HubError):
        for item in state.maintenance.list_retirement_requests(status="pending"):
            if item.entry_id == entry.id:
                pending_retirements.append(
                    {
                        "id": item.id,
                        "token_name": item.token_name,
                        "reason": item.reason,
                        "created_at": item.created_at,
                    }
                )
    ctx = _common_context(request, title=entry.name, csrf=csrf, active="entries")
    ctx.update(
        {
            "entry": entry,
            "spec": spec,
            "fields": field_views,
            "ip_address": entry_ip_address(entry),
            "plain_warnings": _plain_warnings(entry),
            "tokens": tokens,
            "allowed_token_names": [
                tokens.get(tid, tid) for tid in (entry.allowed_token_ids or [])
            ]
            if entry.allowed_token_ids is not None
            else None,
            "entry_scope_note": _entry_scope_note(entry),
            "access_rows": _access_rows(state, entry=entry),
            "host_key": host_key,
            "is_ssh": entry.type == "ssh_access",
            "is_api": entry.type == "api_key_or_token",
            "reauth_required": state.sessions.requires_reauth(token),
            "notice": request.query_params.get("notice", ""),
            "secret_fields": [f for f in entry.fields if f.kind == "secret"],
            "pending_retirements": pending_retirements,
            "declared_required": {fs.label: fs.required for fs in spec.fields},
        }
    )
    ctx.update(
        {
            "access": _entry_access_view(state, entry),
            "detail_fields": _detail_fields(entry),
            "own_fields": [
                f
                for f in field_views
                if f["label"] not in {fs.label for fs in spec.fields}
                and f["label"] not in _shown_elsewhere(entry.type)
            ],
            "environments": sorted(
                {*_ENVIRONMENTS, *([entry.environment] if entry.environment else [])}
            ),
            "no_expand_all": True,
            "change": change,
            "change_field": request.query_params.get("field", ""),
            "error": error,
            "base_url": _field_text(entry, "base_url"),
            "attach_mode": _field_text(entry, "attach_mode") or "bearer",
            "allow_writes": _field_text(entry, "allow_writes").strip().lower()
            in {"1", "true", "yes", "on"},
            "ask_first": needs_approval(entry),
            "ssh_host": _field_text(entry, "host") or _field_text(entry, "hostname"),
            "secret_views": [f for f in field_views if f["kind"] == "secret"],
            "value_views": [
                f
                for f in field_views
                if f["kind"] == "plain"
                and f["value"]
                and f["label"] not in _shown_elsewhere(entry.type)
            ],
            "api_host": urlsplit(_field_text(entry, "base_url")).hostname or "",
        }
    )
    return ctx


@router.get("/entries/{entry_id}")
def entry_detail_page(request: Request, entry_id: str) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        entry = state.vault.get_entry(entry_id, reveal_secrets=False)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc, 404))
    return _render(
        "entry_detail.html", _entry_detail_context(request, state, token, csrf, entry)
    )


def _entry_change(
    request: Request, entry_id: str, form: Any, card: str, change: Any, notice: str
) -> Response:
    """One card of the entry page: check, save with the revision the owner saw, go back."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        current = state.vault.get_entry(entry_id, reveal_secrets=False)
        kwargs = change(state, current)
        add_to_tools = kwargs.pop("add_to_tools", [])
        with state.vault.change():  # the entry and the tool lists change together or not at all
            state.vault.update_entry(
                entry_id, expected_revision=_form_int(form, "expected_revision", 0), **kwargs
            )
            _add_to_fixed_lists(state, entry_id, add_to_tools)
    except HubError as exc:
        try:
            fresh = state.vault.get_entry(entry_id, reveal_secrets=False)
        except HubError:
            return _error_page(request, exc.message, _status(exc, 404))
        message = exc.message
        if isinstance(exc, ConflictError):
            message = "This entry changed after you opened the page. Check it and save again."
        ctx = _entry_detail_context(
            request, state, token, csrf, fresh, error=message, change=card
        )
        code = 409 if isinstance(exc, ConflictError) else _status(exc)
        return _render("entry_detail.html", ctx, status_code=code)
    return _redirect(f"/entries/{entry_id}?notice={notice}")


@router.post("/entries/{entry_id}/name")
def rename_entry_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    def change(_state: HubState, _current: Entry) -> dict[str, Any]:
        name = str(form.get("name", "")).strip()
        if not name:
            raise ValidationError("Entry name is required")
        return {"name": name}

    return _entry_change(request, entry_id, form, "name", change, "name_saved")


@router.post("/entries/{entry_id}/description")
def describe_entry_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    def change(_state: HubState, _current: Entry) -> dict[str, Any]:
        return {"description": str(form.get("description", ""))}

    return _entry_change(request, entry_id, form, "description", change, "description_saved")


@router.post("/entries/{entry_id}/access")
def entry_access_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    """Who can use the entry: no tools, all tools or a chosen list, and how."""

    def change(state: HubState, current: Entry) -> dict[str, Any]:
        who = str(form.get("who", ""))
        if who not in {"none", "all", "chosen"}:
            raise ValidationError("Choose who can use this entry")
        if who == "none":
            # An empty list closes the entry to every tool. The owner can still test it.
            return {"allowed_token_ids": []}
        modes = set(_form_values(form, "modes")) & {"hub", "fetch"}
        if not modes:
            raise ValidationError("Choose how the tools use this entry")
        kwargs: dict[str, Any] = {"allowed_modes": modes}
        ask = form.get("ask_first") == "1"
        kwargs["fields"] = (
            [{"label": ASK_FIRST_FIELD, "kind": "plain", "value": "true" if ask else "false"}]
            if ask or needs_approval(current)
            else []
        )
        if current.type == "api_key_or_token":
            writes = "true" if form.get("allow_writes") == "1" else "false"
            kwargs["fields"].append({"label": "allow_writes", "kind": "plain", "value": writes})
        if who == "all":
            kwargs["clear_allowed_token_ids"] = True
            return kwargs
        original_raw = str(form.get("original_allowed_token_ids") or "")
        original = {tid for tid in original_raw.split(",") if tid}
        checked = _form_values(form, "allowed_token_ids")
        kwargs.update(
            _resolve_entry_scope(
                scope="selected_only",
                checked=checked,
                stored=current.allowed_token_ids,
                stored_active=original,
            )
        )
        # A tool that the owner ticks now, and that has its own fixed list, gets this entry
        # on that list too. A tool that was ticked already keeps its list as the owner set it.
        live = {t.id for t in state.vault.list_tokens() if token_state(t) != "revoked"}
        newly = set(checked) - set(current.allowed_token_ids or [])
        kwargs["add_to_tools"] = [tid for tid in checked if tid in live and tid in newly]
        return kwargs

    return _entry_change(request, entry_id, form, "access", change, "access_saved")


def _detail_fields(entry: Entry) -> list[dict[str, Any]]:
    """The values the Details card can change: not secret, and not on the Connection card."""
    declared = {fs.label: fs for fs in get_type(entry.type).fields}
    elsewhere = _shown_elsewhere(entry.type)
    return [
        {
            "label": field.label,
            "title": _field_title(field.label),
            "value": _decode_value(field.value),
            "required": field.label in declared and declared[field.label].required,
        }
        for field in _edit_form_fields(entry)
        if field.kind == "plain" and field.label not in elsewhere
    ]


def _custom_fields_from(form: Any, taken: set[str]) -> list[dict[str, Any]]:
    """New fields of the owner's own from the shared field rows. Empty rows are skipped."""
    names = ("custom_label", "custom_kind", "custom_value", "custom_desc")
    fields: list[dict[str, Any]] = []
    for label, kind, value, desc in itertools.zip_longest(
        *(_form_list(form, name) for name in names), fillvalue=""
    ):
        label = label.strip()
        if not label and not value:
            continue
        if not label:
            raise ValidationError("Give the new field a name")
        if label in taken:
            raise ValidationError(f"This entry already has a field named {label}")
        taken.add(label)
        fields.append(_parse_field_payload(label, _custom_kind(kind or None), value, desc))
    return fields


@router.post("/entries/{entry_id}/details")
def entry_details_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    """Other names, notes, where it is used, the readable values, and the owner's own fields."""

    def change(_state: HubState, current: Entry) -> dict[str, Any]:
        declared = {fs.label for fs in get_type(current.type).fields}
        stored = {f.label for f in current.fields}
        own = {f.label for f in current.fields if f.label not in declared}
        own -= _shown_elsewhere(current.type)
        removed = _form_values(form, "remove_fields")
        if not set(removed) <= own:
            raise ValidationError("Only a field that you added can be removed")
        fields: list[dict[str, Any]] = []
        for field in _detail_fields(current):
            raw = form.get(f"plain__{field['label']}")
            if not isinstance(raw, str) or field["label"] in removed:
                continue
            if raw == "" and field["label"] not in stored:
                continue  # an optional field that was never filled in
            if raw != field["value"]:
                fields.append({"label": field["label"], "kind": "plain", "value": raw})
        # Connection settings have their own card; a field of the owner's own cannot set them.
        elsewhere = _shown_elsewhere(current.type)
        fields += _custom_fields_from(form, stored | declared | elsewhere)
        environment = str(form.get("environment", "")).strip()
        kwargs: dict[str, Any] = {
            "aliases": _split_aliases(str(form.get("aliases", ""))),
            "usage_notes": str(form.get("usage_notes", "")),
            "fields": fields,
            "remove_fields": removed,
        }
        kwargs.update({"environment": environment} if environment else {"clear_environment": True})
        return kwargs

    return _entry_change(request, entry_id, form, "details", change, "details_saved")


@router.post("/entries/{entry_id}/secret")
def replace_secret_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    """Put a new value in one secret field. The old value stays in its version history."""

    def change(_state: HubState, current: Entry) -> dict[str, Any]:
        label = str(form.get("field", ""))
        if not any(f.label == label and f.kind == "secret" for f in current.fields):
            raise NotFoundError("Field not found")
        value = form.get("value")
        if not isinstance(value, str) or not value:
            raise ValidationError("Type the new secret")
        return {"fields": [{"label": label, "kind": "secret", "value": value}]}

    return _entry_change(request, entry_id, form, "secret", change, "secret_replaced")


@router.post("/entries/{entry_id}/secret/add")
def add_secret_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    """Put one more secret in the entry, also when it was saved with none."""

    def change(_state: HubState, current: Entry) -> dict[str, Any]:
        label = str(form.get("label", "")).strip()
        value = form.get("value")
        if not label:
            raise ValidationError("Give the secret a name")
        if not isinstance(value, str) or not value:
            raise ValidationError("Type the secret")
        taken = {f.label for f in current.fields} | _shown_elsewhere(current.type)
        taken |= {fs.label for fs in get_type(current.type).fields if fs.kind != "secret"}
        if label in taken:
            raise ValidationError(f"This entry already has a field named {label}")
        return {"fields": [{"label": label, "kind": "secret", "value": value}]}

    return _entry_change(request, entry_id, form, "add_secret", change, "secret_added")


@router.get("/entries/{entry_id}/edit")
def edit_entry_page(request: Request, entry_id: str) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    try:
        entry = state.vault.get_entry(entry_id, reveal_secrets=False)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc, 404))
    ctx = _entry_form_context(state, title=f"Edit {entry.name}", csrf=csrf, entry=entry)
    ctx["is_edit"] = True
    ctx["source_warning"] = " ".join(_plain_warnings(entry)) or None
    return _render("entry_form.html", ctx)


@router.post("/entries/{entry_id}/edit")
def edit_entry_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        current = state.vault.get_entry(entry_id, reveal_secrets=False)
        expected_revision = _form_int(form, "expected_revision", 0)
        fields_payload: list[dict[str, Any]] = []
        remove_fields = _form_values(form, "remove_fields")
        for field in current.fields:
            if field.label in remove_fields:
                continue
            upload = form.get(f"file__edit__{field.label}")
            if isinstance(upload, StarletteUploadFile) and upload.filename:
                data = upload.file.read()
                if data:
                    fields_payload.append(
                        _parse_field_payload(field.label, field.kind, data, field.description)
                    )
                    continue
            raw = form.get(f"field__edit__{field.label}")
            text = str(raw) if isinstance(raw, str) else ""
            description = str(form.get(f"desc__edit__{field.label}", field.description) or "")
            if field.kind == "secret":
                if text == "":
                    fields_payload.append(
                        {
                            "label": field.label,
                            "kind": "secret",
                            "description": description,
                        }
                    )
                else:
                    fields_payload.append(
                        _parse_field_payload(field.label, "secret", text, description)
                    )
            else:
                fields_payload.append(
                    _parse_field_payload(field.label, "plain", text, description)
                )
        known_labels = {field.label for field in current.fields}
        for type_field in get_type(current.type).fields:
            if type_field.label in known_labels:
                continue
            raw = form.get(f"field__edit__{type_field.label}")
            text = str(raw) if isinstance(raw, str) else ""
            if text == "":
                continue
            description = str(
                form.get(f"desc__edit__{type_field.label}", type_field.description) or ""
            )
            fields_payload.append(
                _parse_field_payload(type_field.label, type_field.kind, text, description)
            )
        labels = _form_list(form, "custom_label")
        kinds = _form_list(form, "custom_kind")
        values = _form_list(form, "custom_value")
        descs = _form_list(form, "custom_desc")
        for idx in range(max(len(labels), len(kinds), len(values), len(descs))):
            label = labels[idx].strip() if idx < len(labels) else ""
            value = values[idx] if idx < len(values) else ""
            if not label and not value:
                continue
            if not label:
                raise ValidationError("Custom field needs a label")
            if any(existing["label"] == label for existing in fields_payload):
                raise ValidationError(f"Duplicate field label: {label}")
            kind = _custom_kind(kinds[idx] if idx < len(kinds) else None)
            desc = descs[idx] if idx < len(descs) else ""
            fields_payload.append(_parse_field_payload(label, kind, value, desc))
        modes = set(_form_values(form, "modes"))
        if not modes:
            raise ValidationError("Choose at least one allowed use mode")
        allowed_tokens = _form_values(form, "allowed_token_ids")
        environment = str(form.get("environment", "")).strip()
        kwargs: dict[str, Any] = {
            "expected_revision": expected_revision,
            "name": str(form.get("name", "")).strip(),
            "aliases": _split_aliases(str(form.get("aliases", ""))),
            "description": str(form.get("description", "")),
            "usage_notes": str(form.get("usage_notes", "")),
            "allowed_modes": modes,
            "fields": fields_payload,
            "remove_fields": remove_fields,
        }
        if environment:
            kwargs["environment"] = environment
        else:
            kwargs["clear_environment"] = True
        # The scope radio decides the restriction. Explicit all-active is the
        # only path that clears it; an unchanged selected subset preserves the
        # stored restriction verbatim (including revoked-only and empty ones);
        # a legacy submission without the marker never widens.
        scope_raw = str(form.get("token_scope", "") or "")
        if scope_raw and scope_raw not in {"selected_only", "all_active"}:
            raise ValidationError("Choose which tools may use this entry")
        original_raw = str(form.get("original_allowed_token_ids") or "")
        original_active = {tid for tid in original_raw.split(",") if tid}
        kwargs.update(
            _resolve_entry_scope(
                scope=scope_raw,
                checked=allowed_tokens,
                stored=current.allowed_token_ids,
                stored_active=original_active,
            )
        )
        field_order = _parse_field_order(form)
        if field_order is not None:
            kwargs["field_order"] = field_order
        entry = state.vault.update_entry(entry_id, **kwargs)
    except ConflictError as exc:
        fresh = state.vault.get_entry(entry_id, reveal_secrets=False)
        ctx = _entry_form_context(
            state,
            title=f"Edit {fresh.name}",
            csrf=csrf,
            entry=fresh,
            error=exc.message,
            conflict=True,
            draft_custom=_draft_custom_rows(form),
        )
        ctx["is_edit"] = True
        return _render("entry_form.html", ctx, status_code=409)
    except HubError as exc:
        try:
            fresh = state.vault.get_entry(entry_id, reveal_secrets=False)
        except HubError:
            return _error_page(request, exc.message, _status(exc, 404))
        ctx = _entry_form_context(
            state,
            title=f"Edit {fresh.name}",
            csrf=csrf,
            entry=fresh,
            error=exc.message,
            draft_custom=_draft_custom_rows(form),
        )
        ctx["is_edit"] = True
        return _render("entry_form.html", ctx, status_code=_status(exc))
    notice = "updated_warning" if _plain_warnings(entry) else "updated"
    return _redirect(f"/entries/{entry_id}?notice={notice}")


@router.get("/entries/{entry_id}/duplicate")
def duplicate_entry_page(request: Request, entry_id: str) -> Response:
    """Open an unsaved create draft carrying only the source's entry type and
    custom field schema (labels, kinds, descriptions, in order).

    No source values, identity, aliases, freeform notes, permissions, modes,
    token ids, operation settings, history, linked ids or pin data are copied.
    The source is read through the existing owner-only session with secrets
    unrevealed, and the draft starts owner_only so nothing is usable until the
    owner enters new values and authorizes access through the ordinary create
    form."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    try:
        entry = state.vault.get_entry(entry_id, reveal_secrets=False)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc, 404))
    spec = get_type(entry.type)
    declared = {fs.label for fs in spec.fields}
    custom_schema = [
        {"label": f.label, "kind": f.kind, "description": f.description}
        for f in entry.fields
        if f.label not in declared
    ]
    ctx = _entry_form_context(
        state,
        title="Duplicate structure",
        csrf=csrf,
        duplicate={
            "type": entry.type,
            "display_name": spec.display_name,
            "source_name": entry.name,
            "source_id": entry.id,
            "custom_fields": custom_schema,
        },
        draft_modes={"hub" if spec.default_modes.get("hub") else "fetch"},
    )
    return _render("entry_new.html", ctx)


@router.post("/entries/{entry_id}/retire")
def retire_entry_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        expected_revision = _form_int(form, "expected_revision", 0)
        state.vault.retire_entry(entry_id, expected_revision=expected_revision)
    except HubError as exc:
        return _error_page(request, exc.message, 409 if exc.code == "CONFLICT" else _status(exc))
    return _redirect(f"/entries/{entry_id}?notice=retired")


@router.post("/entries/{entry_id}/reactivate")
def reactivate_entry_submit(request: Request, entry_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        expected_revision = _form_int(form, "expected_revision", 0)
        state.vault.reactivate_entry(entry_id, expected_revision=expected_revision)
    except HubError as exc:
        return _error_page(request, exc.message, 409 if exc.code == "CONFLICT" else _status(exc))
    return _redirect(f"/entries/{entry_id}?notice=reactivated")


# ---- tokens --------------------------------------------------------------


def _mcp_snippets() -> list[dict[str, str]]:
    """Manual setup examples contain no request data or live credential."""
    mcp_url = "https://<owner-confirmed-host>:<port>/mcp"
    auth = "Bearer <private-token>"
    return [
        {
            "name": "Hermes",
            "snippet": json.dumps(
                {
                    "mcpServers": {
                        "giljo_aph": {
                            "type": "http",
                            "url": mcp_url,
                            "headers": {"Authorization": auth},
                        }
                    }
                },
                indent=2,
            ),
        },
        {
            "name": "Claude Code",
            "snippet": f"giljo_aph\nStreamable HTTP\n{mcp_url}\nAuthorization: {auth}",
        },
        {
            "name": "Codex",
            "snippet": (
                f'[mcp_servers.giljo_aph]\nurl = "{mcp_url}"\n'
                'bearer_token_env_var = "GILJO_APH_TOKEN"'
            ),
        },
        {
            "name": "OpenCode",
            "snippet": json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
                    "mcp": {
                        "servers": {
                            "giljo_aph": {
                                "type": "remote",
                                "url": mcp_url,
                                "oauth": False,
                                "headers": {
                                    "Authorization": (
                                        "Bearer {file:~/.gph-giljo_aph/token}"
                                    )
                                },
                            }
                        }
                    },
                },
                indent=2,
            ),
        },
        {
            "name": "Antigravity",
            "snippet": json.dumps(
                {
                    "mcpServers": {
                        "giljo_aph": {
                            "serverUrl": mcp_url,
                            "headers": {"Authorization": auth},
                        }
                    }
                },
                indent=2,
            ),
        },
    ]


_GRANT_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "create_entry": {
        "label": "Create entries",
        "verb": "Create entries",
        "title": "Create entries",
        "summary": "Create a new typed entry through a one-time write-only deposit.",
        "detail": (
            "Lets this token ask for a single-use deposit link to create a new "
            "entry. Values post to that link once and are never returned."
        ),
    },
    "update_entry_metadata": {
        "label": "Update entry metadata",
        "verb": "Update entry metadata",
        "title": "Update entry metadata",
        "summary": "Edit aliases, description, usage notes and the last-known IP only.",
        "detail": (
            "Lets this token change aliases, description, usage notes and IP address. "
            "Routing fields, pins, modes, allowed tokens and secrets stay owner-only."
        ),
    },
    "rotate_secret": {
        "label": "Rotate secrets",
        "verb": "Rotate secrets",
        "title": "Rotate secrets",
        "summary": "Replace one secret field value through a one-time write-only deposit.",
        "detail": (
            "Lets this token request a one-time link to replace a secret value without "
            "reading it. The previous value stays in your version history."
        ),
    },
    "request_retirement": {
        "label": "Request retirement",
        "verb": "Request retirement",
        "title": "Request retirement",
        "summary": "Ask you to retire an entry; entry stays active until you approve.",
        "detail": (
            "Lets this token open a retirement request for you to approve or reject. "
            "Nothing is retired by the token itself."
        ),
    },
}


def _grant_catalog(granted: list[str] | set[str]) -> list[dict[str, Any]]:
    current = set(granted)
    return [
        {"name": scope, **details, "granted": scope in current}
        for scope in SCOPES
        for details in (_GRANT_DESCRIPTIONS[scope],)
    ]


def _scope_name_from_form(raw: object) -> str:
    scope = str(raw or "")
    if scope not in SCOPES:
        raise ValidationError("Unknown grant scope")
    return scope


_CLIENT_ICONS = {
    "Claude Code": "claude",
    "Hermes": "hermes",
    "OpenCode": "opencode",
    "Codex": "codex",
    "Gemini CLI": "gemini",
    "Antigravity": "antigravity-color",
    "Cursor": "cursor",
    "VS Code/Copilot": "copilot",
    "Windsurf": "windsurf",
    "Cline": "cline",
    "Roo Code": "roocode",
    "Generic MCP": "mcp",
}


def _tokens_context(
    request: Request,
    state: HubState,
    csrf: str,
    *,
    error: str | None = None,
    created_token: dict[str, Any] | None = None,
    raw_token: str | None = None,
    draft: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tokens = []
    saved_tokens = state.vault.list_tokens()
    saved_entries = state.vault.list_entries(include_retired=True)
    for token in reversed(saved_tokens):
        granted = [scope for scope in SCOPES if token.grants.get(scope)]
        rows = _access_rows(state, token=token, entries=saved_entries)
        tokens.append(
            {
                "id": token.id,
                "name": token.name,
                "client": token.client_name,
                # None (all active), [] (none selected) and a selected list are
                # three different stored scopes; only None means all active.
                "entry_limit": list(token.entry_limit)
                if token.entry_limit is not None
                else None,
                "scope_note": _token_scope_note(token),
                "access_rows": rows,
                "usable": sum(1 for row in rows if row["hub"] or row["fetch"]),
                "create_entry_granted": bool(token.grants.get("create_entry")),
                "created_at": token.created_at,
                "revoked_at": token.revoked_at,
                "expires_at": token.expires_at,
                "state": token_state(token),
                "ends_soon": ends_soon(token),
                "ends_text": _ends_text(token),
                "risk": _token_risk(token),
                "icon": _CLIENT_ICONS.get(token.client_name or "", ""),
                "last_used_at": token.last_used_at,
                "last_used_entry": token.last_used_entry,
                "grants": _grant_catalog(granted),
                "granted_count": len(granted),
            }
        )
    if created_token is not None:
        created_token = dict(created_token)
        created_token["grants"] = _grant_catalog(created_token.get("granted_scopes") or [])
        created_token["usable"] = next(
            (t["usable"] for t in tokens if t["id"] == created_token["id"]), 0
        )
    client = (created_token or draft or {}).get("client")
    default_harness = get_harness(client or DEFAULT_HARNESS)
    # The catalog is fully static: prompts carry a fixed owner-confirmed
    # endpoint placeholder and never derive anything from the request.
    harness_prompts = {
        harness.name: {
            "setup_prompt": harness.setup_prompt,
            "behavior_prompt": harness.behavior_prompt,
        }
        for harness in HARNESS_PROMPTS
    }
    ctx = _common_context(request, title="Connected tools", csrf=csrf, active="tokens")
    # Use the same hypothetical token as the before-save preview so the picker
    # can explain restrictions without duplicating the access policy in JS.
    candidate = AgentToken(id="", name="", token_hash="", entry_limit=None, created_at="")
    entry_choices = _access_rows(state, token=candidate, entries=saved_entries)
    ctx.update(
        {
            "tokens": tokens,
            "entries": entry_choices,
            "grant_catalog": _grant_catalog([]),
            "draft": draft or {},
            "error": error,
            "created_token": created_token,
            "raw_token": raw_token,
            "mcp_snippets": [
                snippet
                for snippet in _mcp_snippets()
                if not client or snippet["name"] == client
            ] if raw_token else [],
            "client_icons": _CLIENT_ICONS,
            "harnesses": harness_names(),
            "default_harness": default_harness.name,
            "setup_prompt": default_harness.setup_prompt,
            "behavior_prompt": default_harness.behavior_prompt,
            "harness_prompts": harness_prompts,
        }
    )
    return ctx


@router.get("/tokens")
def tokens_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    return _render("tokens.html", _tokens_context(request, state, csrf))


def _token_risk(token: AgentToken) -> str:
    """Green up to 30 days left, orange above that, red for a token that never ends."""
    if not token.expires_at:
        return "red"
    with contextlib.suppress(ValueError):
        left = datetime.fromisoformat(token.expires_at) - hub_now()
        return "green" if left.days < 31 else "orange"
    return "orange"


def _ends_text(token: AgentToken) -> str:
    if token.revoked_at:
        return "Stopped"
    if not token.expires_at:
        return "Never ends"
    if token_state(token) == "expired":
        return "Ended " + _friendly_time(token.expires_at)
    with contextlib.suppress(ValueError):
        days = (datetime.fromisoformat(token.expires_at) - hub_now()).days
        return "Ends today" if days < 1 else f"Ends in {days} {'day' if days == 1 else 'days'}"
    return "Ends " + _friendly_time(token.expires_at)


_TOOL_CARDS = ("name", "grants", "entries", "end")


def _tool_context(
    request: Request, state: HubState, csrf: str, token: AgentToken, *, error: str | None = None
) -> dict[str, Any]:
    change = request.query_params.get("change", "")
    if change not in _TOOL_CARDS:
        change = ""
    entries = state.vault.list_entries()
    every = state.vault.list_entries(include_retired=True)
    access_rows = _access_rows(state, token=token, entries=every)
    active_ids = {entry.id for entry in entries}
    rows = [row for row in access_rows if row["id"] in active_ids]
    usable = [row for row in rows if row["hub"] or row["fetch"]]
    granted = [scope for scope in SCOPES if token.grants.get(scope)]
    harness = get_harness(token.client_name or DEFAULT_HARNESS)
    live = token_state(token)
    ctx = _common_context(request, title=token.name, csrf=csrf, active="tokens")
    ctx.update(
        {
            "tool": {
                "id": token.id,
                "name": token.name,
                "client": token.client_name or "",
                "icon": _CLIENT_ICONS.get(token.client_name or "", ""),
                "state": live,
                "last_used_at": token.last_used_at,
                "created_at": token.created_at,
                "all_entries": token.entry_limit is None,
                "entry_limit": list(token.entry_limit or []),
                "ends_text": _ends_text(token),
                "risk": _token_risk(token),
                "ends_soon": ends_soon(token),
            },
            "grants": _grant_catalog(granted),
            "granted_labels": [g["label"] for g in _grant_catalog(granted) if g["granted"]],
            "usable": usable,
            "entry_rows": rows,
            "access_rows": access_rows,
            "create_entry_granted": bool(token.grants.get("create_entry")),
            "entry_total": len(entries),
            "change": change if live != "revoked" else "",
            "error": error,
            "harnesses": harness_names(),
            "default_harness": harness.name,
            "setup_prompt": harness.setup_prompt,
            "behavior_prompt": harness.behavior_prompt,
        }
    )
    return ctx


@router.get("/tokens/{token_id}")
def tool_page(request: Request, token_id: str) -> Response:
    """One connected tool: its name, what it may do, its entries and its end date."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    try:
        token = state.vault.get_token(token_id)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc, 404))
    return _render("tool.html", _tool_context(request, state, csrf, token))


def _tool_change(request: Request, token_id: str, form: Any, change: Any, notice: str) -> Response:
    """One card of the tool page: check, save, and go back to the page."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        change(state)
    except NotFoundError as exc:
        return _error_page(request, exc.message, 404)
    except HubError as exc:
        try:
            current = state.vault.get_token(token_id)
        except HubError:
            return _error_page(request, exc.message, _status(exc))
        ctx = _tool_context(request, state, csrf, current, error=exc.message)
        return _render("tool.html", ctx, status_code=_status(exc))
    return _redirect(f"/tokens/{token_id}?notice={notice}")


@router.post("/tokens/{token_id}/name")
def rename_token_submit(request: Request, token_id: str, form: FormDep) -> Response:
    return _tool_change(
        request,
        token_id,
        form,
        lambda state: state.vault.rename_token(token_id, str(form.get("name", ""))),
        "name_saved",
    )


@router.post("/tokens/{token_id}/entries")
def update_token_entries_submit(request: Request, token_id: str, form: FormDep) -> Response:
    def change(state: HubState) -> None:
        scope = str(form.get("entry_scope", "") or "")
        if scope not in {"selected_only", "all_active"}:
            raise ValidationError("Choose which entries this tool can use")
        # A list that is still ticked while "All entries" is chosen is not sent on.
        limit = None if scope == "all_active" else _form_values(form, "entry_limit")
        state.vault.set_token_entries(token_id, entry_scope=scope, entry_limit=limit)

    return _tool_change(request, token_id, form, change, "entries_saved")


def _token_grants(values: Any) -> list[str]:
    if not isinstance(values, list) or any(
        not isinstance(value, str) or value not in SCOPES for value in values
    ):
        raise ValidationError("Unknown grant scope")
    if len(values) != len(set(values)):
        raise ValidationError("Grants must not repeat a scope")
    return values


_TOKEN_ENDS = {"never": None, "30": 30, "90": 90}


def _token_end(form: Any, default: str = "") -> int | None:
    choice = str(form.get("expires_in_days") or default)
    if choice not in _TOKEN_ENDS:
        raise ValidationError("Choose 30 days, 90 days or Never")
    return _TOKEN_ENDS[choice]


@router.post("/tokens")
def create_token_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        name = str(form.get("name", "")).strip()
        if not name:
            raise ValidationError("Token name is required")
        # The token form names the field entry_scope, consistently with the
        # owner API and the draft-token endpoint; the entry form keeps
        # token_scope for its token-facing choice. A submission without the
        # field keeps the legacy shape: the agreed interface maps omitted
        # scope plus an omitted/null/empty limit to none selected, and an
        # existing caller-supplied non-empty list stays selected-only.
        entry_scope_raw = str(form.get("entry_scope", "") or "")
        entry_scope: str | None = None
        if entry_scope_raw:
            if entry_scope_raw not in {"selected_only", "all_active"}:
                raise ValidationError("Choose which entries this token may access")
            entry_scope = entry_scope_raw
        entry_limit: list[str] | None = _form_values(form, "entry_limit")
        if entry_scope == "all_active":
            # All-active is stored as SQL NULL and deliberately excludes a
            # selected list: the two choices are mutually exclusive.
            if entry_limit:
                raise ValidationError(
                    "Choose either all active entries or a selected list, not both"
                )
            entry_limit = None
        grants = _token_grants(_form_values(form, "grants"))
        client = str(form.get("client", "")).strip() or None
        if client and client not in harness_names():
            raise ValidationError("Choose an agent from the list")
        expires_in_days = _token_end(form, "never")
        # One transaction with the reads for the page: no token without its page.
        with state.vault.change():
            created, raw = state.vault.create_token(
                name, entry_scope=entry_scope, entry_limit=entry_limit, grants=grants,
                client_name=client, expires_in_days=expires_in_days,
            )
            ctx = _tokens_context(
                request,
                state,
                csrf,
                created_token={
                    "id": created.id,
                    "name": created.name,
                    "client": created.client_name,
                    "expires_at": created.expires_at,
                    "entry_limit": created.entry_limit,
                    "granted_scopes": [
                        scope for scope in SCOPES if created.grants.get(scope)
                    ],
                },
                raw_token=raw,
            )
            return _render("tokens.html", ctx, status_code=201)
    except HubError as exc:
        draft = {
            "name": str(form.get("name", "")).strip(),
            "client": str(form.get("client", "")),
            "entry_scope": form.get("entry_scope"),
            "entry_limit": _form_values(form, "entry_limit"),
            "grants": _form_values(form, "grants"),
            "expires_in_days": str(form.get("expires_in_days", "")),
        }
        return _render(
            "tokens.html",
            _tokens_context(request, state, csrf, error=exc.message, draft=draft),
            status_code=_status(exc),
        )


@router.post("/tokens/{token_id}/grants")
def update_token_grants_submit(request: Request, token_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        scope = _scope_name_from_form(form.get("scope"))
        action = str(form.get("action", "")).strip()
        if action not in {"grant", "revoke"}:
            raise ValidationError("Choose grant or revoke")
        state.vault.set_token_grants(token_id, {scope: action == "grant"})
    except ConflictError as exc:
        return _error_page(request, exc.message, 409)
    except NotFoundError as exc:
        return _error_page(request, exc.message, 404)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc))
    notice = "granted_" + scope if action == "grant" else "revoked_" + scope
    return _redirect(f"/tokens/{token_id}?notice={notice}&change=grants#grants")


@router.post("/tokens/{token_id}/expiry")
def update_token_end_submit(request: Request, token_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, _csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        state.vault.set_token_end(token_id, _token_end(form))
    except NotFoundError as exc:
        return _error_page(request, exc.message, 404)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc))
    return _redirect(f"/tokens/{token_id}?notice=end_date_saved")


@router.post("/tokens/{token_id}/revoke")
def revoke_token_submit(request: Request, token_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, _csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        state.vault.revoke_token(token_id)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc))
    return _redirect("/tokens?notice=revoked")


# ---- effective-access preview (before-save, metadata only) --------------
# The preview evaluates only scope, IDs, modes and grant names. It does not
# update entries, tokens or their activity.

def _preview_payload(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValidationError("Invalid JSON body")
    return data


def _json_error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": message}}, status_code=status_code
    )


def _preview_scope_ids(data: dict[str, Any], key: str, scope: str) -> list[str] | None:
    ids = data.get(key)
    if ids is None:
        ids = []
    if not isinstance(ids, list) or not all(isinstance(item, str) and item for item in ids):
        raise ValidationError("Choose valid IDs for the selected scope")
    if scope == "all_active":
        if ids:
            raise ValidationError("Choose either all active or a selected list, not both")
        return None
    return ids


def _preview_error(exc: HubError) -> JSONResponse:
    if isinstance(exc, ConflictError):
        return _json_error(409, exc.code, exc.message)
    if exc.code == "CSRF_FAILED":
        return _json_error(403, exc.code, exc.message)
    return _json_error(_status(exc), exc.code, exc.message)


@router.post("/entries/preview-access")
def preview_entry_access(request: Request, body: OwnerJsonDep) -> Response:
    """Which agent tokens could use this entry as configured right now."""
    session = _session(request)
    if session is None:
        return _json_error(401, "AUTH_FAILED", "Sign in to preview access")
    state, token, _csrf = session
    try:
        _check_header_csrf(request, state, token)
        data = _preview_payload(body)
        scope = str(data.get("token_scope", "") or "")
        if scope not in {"selected_only", "all_active"}:
            raise ValidationError("Choose which tools may use this entry")
        token_ids = _preview_scope_ids(data, "token_ids", scope)
        modes = data.get("modes")
        if not isinstance(modes, list) or any(
            not isinstance(mode, str) or mode not in _MODES for mode in modes
        ):
            raise ValidationError("Choose at least one allowed use mode")
        entry_id = str(data.get("entry_id") or "")
        if entry_id:
            try:
                current = state.vault.get_entry(entry_id, reveal_secrets=False)
            except NotFoundError as exc:
                return _json_error(404, "NOT_FOUND", exc.message)
            expected_revision = data.get("expected_revision")
            if isinstance(expected_revision, bool) or not isinstance(expected_revision, int):
                raise ValidationError("expected_revision must be a whole number")
            if expected_revision != current.revision:
                raise revision_conflict(expected_revision, current.revision)
            # The preview resolves the scope exactly like the save path, so an
            # untouched selected subset is judged against the stored
            # restriction rather than only the rendered checkboxes.
            active_now = {t["id"] for t in _form_tokens(state)}
            resolved = _resolve_entry_scope(
                scope=scope,
                checked=token_ids or [],
                stored=current.allowed_token_ids,
                stored_active={
                    tid
                    for tid in (current.allowed_token_ids or [])
                    if tid in active_now
                },
            )
            resolved_ids = resolved.get("allowed_token_ids", current.allowed_token_ids)
            if resolved.get("clear_allowed_token_ids"):
                resolved_ids = None
            hypothetical = replace(
                current,
                allowed_modes=validate_modes(set(modes), entry_type=current.type),
                allowed_token_ids=resolved_ids,
            )
        else:
            entry_type = str(data.get("entry_type", "") or "")
            try:
                get_type(entry_type)
            except ValidationError as exc:
                raise ValidationError("Choose a valid entry type", code=exc.code) from None
            hypothetical = Entry(
                id="",
                name="",
                aliases=[],
                type=entry_type,
                description="",
                usage_notes="",
                environment=None,
                allowed_modes=validate_modes(set(modes), entry_type=entry_type),
                state="active",
                revision=0,
                created_at="",
                updated_at="",
                fields=[],
                allowed_token_ids=token_ids,
            )
        rows = _access_rows(state, entry=hypothetical)
        return HTMLResponse(
            _render_access_fragment(
                rows, subject_heading="Token", scope_note=_entry_scope_note(hypothetical)
            )
        )
    except HubError as exc:
        return _preview_error(exc)


@router.post("/tokens/preview-access")
def preview_token_access(request: Request, body: OwnerJsonDep) -> Response:
    """What a token with this scope and these grants could reach right now."""
    session = _session(request)
    if session is None:
        return _json_error(401, "AUTH_FAILED", "Sign in to preview access")
    state, token, _csrf = session
    try:
        _check_header_csrf(request, state, token)
        data = _preview_payload(body)
        scope = str(data.get("entry_scope", "") or "")
        if scope not in {"selected_only", "all_active"}:
            raise ValidationError("Choose which entries this token may access")
        entry_ids = _preview_scope_ids(data, "entry_ids", scope)
        requested_grants = _token_grants(data.get("grants"))
        grants = {scope_name: True for scope_name in requested_grants}
        hypothetical = AgentToken(
            id="",
            name="",
            token_hash="",
            entry_limit=entry_ids,
            created_at="",
            grants=grants,
        )
        rows = _access_rows(state, token=hypothetical)
        return HTMLResponse(
            _render_access_fragment(
                rows,
                subject_heading="Entry",
                scope_note=_token_scope_note(hypothetical),
                create_entry_granted=bool(grants.get("create_entry")),
            )
        )
    except HubError as exc:
        return _preview_error(exc)


# ---- retirement review ---------------------------------------------------

_RETIREMENT_STATUS_FILTERS = ("pending", "approved", "rejected")


def _retirement_stale_info(state: HubState, item: Any) -> tuple[bool, str | None]:
    """Return (is_stale, explanation) for a pending retirement request.

    Approval is strict in the maintenance service: the entry must still be active at
    the recorded revision and the requesting token must still hold the grant.
    The page mirrors those checks read-only so the owner can see why approval
    would be refused and can reject instead.
    """
    try:
        entry = state.vault.get_entry(item.entry_id, reveal_secrets=False)
    except HubError:
        return True, "The entry this request referred to no longer exists."
    if entry.state != "active":
        return True, "The entry is no longer active, so it cannot be retired again."
    if entry.revision != item.entry_revision:
        return True, (
            f"The entry was edited after this request was filed (request revision "
            f"{item.entry_revision}, current revision {entry.revision}). Approval "
            "would be refused; reject this request and ask for a fresh one."
        )
    try:
        requesting_token = state.vault.get_token(item.token_id)
    except HubError:
        return True, "The requesting token no longer exists."
    if requesting_token.revoked_at is not None:
        return True, "The requesting token was revoked after this request was filed."
    if token_state(requesting_token) == "expired":
        return True, (
            "The requesting token has ended. Choose a new end date on its page under "
            "Connected tools if you want to "
            "approve this request."
        )
    if not requesting_token.grants.get("request_retirement"):
        return True, (
            "The requesting token no longer holds the request_retirement grant, "
            "so approval would be refused."
        )
    # The token scope policy adds two approval preconditions the page
    # mirrors read-only: the requesting token's entry scope must still cover
    # this entry and the entry must not be owner-only. The shared decision
    # function is the authority; there is no separate ACL calculation here.
    decision = entry_access_decision(requesting_token, entry)
    if not decision.in_scope:
        return True, (
            "The requesting token's entry scope no longer covers this entry, "
            "so approval would be refused."
        )
    if not decision.non_owner_only:
        return True, "Owner-only entries cannot be retired through an agent request."
    return False, None


def _retirement_request_view(state: HubState, item: Any) -> dict[str, Any]:
    stale, stale_reason = (
        _retirement_stale_info(state, item) if item.status == "pending" else (False, None)
    )
    entry_name = item.entry_name
    try:
        entry = state.vault.get_entry(item.entry_id, reveal_secrets=False)
        entry_name = entry.name
    except HubError:
        pass
    return {
        "id": item.id,
        "entry_id": item.entry_id,
        "entry_name": entry_name,
        "entry_revision": item.entry_revision,
        "token_id": item.token_id,
        "token_name": item.token_name or "unknown token",
        "source_ip": item.source_ip,
        "reason": item.reason,
        "status": item.status,
        "created_at": item.created_at,
        "decided_at": item.decided_at,
        "decided_by": item.decided_by,
        "decision_note": item.decision_note,
        "stale": stale,
        "stale_reason": stale_reason,
    }


def _retirement_counts(items: list[Any]) -> dict[str, int]:
    return {
        "pending": sum(1 for item in items if item.status == "pending"),
        "approved": sum(1 for item in items if item.status == "approved"),
        "rejected": sum(1 for item in items if item.status == "rejected"),
    }


def _retirement_context(
    request: Request,
    state: HubState,
    csrf: str,
    *,
    status_filter: str = "",
    error: str | None = None,
    conflict: bool = False,
    conflict_request: dict[str, Any] | None = None,
) -> dict[str, Any]:
    all_items = state.maintenance.list_retirement_requests()
    counts = _retirement_counts(all_items)
    if status_filter in _RETIREMENT_STATUS_FILTERS:
        items = [item for item in all_items if item.status == status_filter]
    else:
        status_filter = ""
        items = all_items
    requests = [_retirement_request_view(state, item) for item in items]
    ctx = _common_context(
        request, title="Retirement review", csrf=csrf, active="retirement"
    )
    ctx.update(
        {
            "requests": requests,
            "counts": counts,
            "status_filter": status_filter,
            "status_filters": list(_RETIREMENT_STATUS_FILTERS),
            # The conflict is rendered once in its own card: drop the page-top
            # error banner so the same explanation is not shown twice.
            "error": None if conflict else error,
            "conflict": conflict,
            "conflict_request": conflict_request,
            "pending_count": counts["pending"],
        }
    )
    return ctx


@router.get("/retirement-requests")
def retirement_requests_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    status_filter = request.query_params.get("status", "")
    return _render(
        "retirement_requests.html",
        _retirement_context(request, state, csrf, status_filter=status_filter),
    )


@router.post("/retirement-requests/{request_id}/approve")
def approve_retirement_submit(request: Request, request_id: str, form: FormDep) -> Response:
    return _decide_retirement(request, request_id, form, approve=True)


@router.post("/retirement-requests/{request_id}/reject")
def reject_retirement_submit(request: Request, request_id: str, form: FormDep) -> Response:
    return _decide_retirement(request, request_id, form, approve=False)


def _decide_retirement(
    request: Request, request_id: str, form: Any, *, approve: bool
) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    status_filter = str(form.get("status", "")).strip()
    if status_filter not in _RETIREMENT_STATUS_FILTERS:
        status_filter = ""
    try:
        _check_form_csrf(request, state, token, form)
        note = str(form.get("note", "")).strip()
        state.maintenance.decide_retirement(
            request_id,
            approve=approve,
            decided_by="owner",
            note=note or None,
        )
    except ConflictError as exc:
        # The service refused the decision atomically and changed nothing: in
        # particular a stale approval leaves the entry active and the request
        # pending. Re-render the queue with the current state and the conflict
        # explanation, and highlight the request that needs the owner's choice.
        conflict_request: dict[str, Any] | None = None
        status_code = 409
        if exc.code == "CONFLICT":
            with contextlib.suppress(HubError):
                current = state.maintenance.get_retirement_request(request_id)
                conflict_request = _retirement_request_view(state, current)
        else:
            status_code = 400
        ctx = _retirement_context(
            request,
            state,
            csrf,
            status_filter=status_filter,
            error=_retirement_conflict_message(exc, approve=approve),
            conflict=conflict_request is not None,
            conflict_request=conflict_request,
        )
        return _render("retirement_requests.html", ctx, status_code=status_code)
    except NotFoundError as exc:
        return _error_page(request, exc.message, 404)
    except HubError as exc:
        ctx = _retirement_context(
            request, state, csrf, status_filter=status_filter, error=exc.message
        )
        return _render("retirement_requests.html", ctx, status_code=_status(exc))
    notice = "retirement_approved" if approve else "retirement_rejected"
    suffix = f"&status={status_filter}" if status_filter else ""
    return _redirect(f"/retirement-requests?notice={notice}{suffix}#request-{request_id}")


def _retirement_conflict_message(exc: HubError, *, approve: bool) -> str:
    if approve:
        return (
            f"Stale request conflict: {exc.message}. Nothing was changed; the entry "
            "stays active and the request stays pending. Reject it instead."
        )
    return exc.message


# ---- approvals ("Ask me first") --------------------------------------------

# What will happen, in the owner's words. The stored tool name stays in small print.
_APPROVAL_WORDS = {
    "ssh_run": "Run this command on the server",
    "call_api": "Send this request to the service",
    "use_secret": "Make a one-time link to this secret",
    "run_with_secret": "Run a program with this secret",
}
_APPROVAL_RESULTS = {
    "allowed": "You allowed it. Not used yet.",
    "used": "You allowed it. Used one time.",
    "refused": "You refused it.",
}
_APPROVAL_ENDINGS = {
    "no_answer": "Ended without your answer.",
    "not_used": "You allowed it. It ended unused.",
    "token": "Ended, because the tool was stopped or its token ended.",
    "entry": "Ended, because the entry changed.",
}


def _approval_view(item: Any) -> dict[str, Any]:
    return {
        "id": item.id,
        "tool": item.tool,
        "what": _APPROVAL_WORDS.get(item.tool, "Use this entry"),
        "entry_id": item.entry_id,
        "entry_name": item.entry_name,
        "token_name": item.token_name or "unknown tool",
        "source_ip": item.source_ip,
        "summary": item.summary,
        "status": item.status,
        "created_at": item.created_at,
        "result": _APPROVAL_ENDINGS.get(item.ended_reason or "", "Ended.")
        if item.status == "ended"
        else _APPROVAL_RESULTS.get(item.status, ""),
    }


def _approvals_page(
    request: Request, state: HubState, csrf: str, *, error: str | None = None, code: int = 200
) -> Response:
    ctx = _common_context(request, title="Approvals", csrf=csrf, active="approvals")
    ctx.update(
        {
            "waiting": [_approval_view(item) for item in state.approvals.waiting()],
            "recent": [_approval_view(item) for item in state.approvals.recent()],
            "error": error,
            "no_expand_all": True,
        }
    )
    return _render("approvals.html", ctx, status_code=code)


@router.get("/approvals")
def approvals_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    return _approvals_page(request, state, csrf)


@router.post("/approvals/{approval_id}/allow")
def allow_approval_submit(request: Request, approval_id: str, form: FormDep) -> Response:
    return _decide_approval(request, approval_id, form, allow=True)


@router.post("/approvals/{approval_id}/refuse")
def refuse_approval_submit(request: Request, approval_id: str, form: FormDep) -> Response:
    return _decide_approval(request, approval_id, form, allow=False)


def _decide_approval(request: Request, request_id: str, form: Any, *, allow: bool) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        state.approvals.decide(request_id, allow=allow)
    except NotFoundError as exc:
        return _error_page(request, exc.message, 404)
    except HubError as exc:
        code = {"CONFLICT": 409, "CSRF_FAILED": 403}.get(exc.code) or _status(exc)
        return _approvals_page(request, state, csrf, error=exc.message, code=code)
    return _redirect(f"/approvals?notice={'allowed_once' if allow else 'refused'}")


# ---- activity ------------------------------------------------------------

_USER_ACTIVITY_FILTERS: list[tuple[str, str, tuple[str, ...]]] = [
    (
        "grants",
        "What tools may do",
        ("grant_updated",),
    ),
    (
        "deposits",
        "Private links for new secrets",
        ("deposit_issued", "deposit_redeemed", "deposit_refused"),
    ),
    (
        "maintenance",
        "Changes made by tools",
        ("create_entry", "update_entry_metadata", "rotate_secret"),
    ),
    (
        "retirement",
        "Retirement requests",
        ("retirement_requested", "retirement_approved", "retirement_rejected"),
    ),
    (
        "approvals",
        "Ask me first",
        (
            "approval_requested",
            "approval_allowed",
            "approval_refused",
            "approval_used",
            "approval_ended",
        ),
    ),
    (
        "tokens",
        "Connected tools",
        (
            "token_created",
            "token_revoked",
            "token_end_changed",
            "token_expired",
            "token_renamed",
            "token_entries_changed",
        ),
    ),
    (
        "access",
        "Use of entries",
        ("search", "get", "call_api", "ssh_run", "use_secret"),
    ),
    (
        "links",
        "One-time links",
        ("link_issued", "link_redeemed", "link_refused"),
    ),
]
ACTIVITY_FILTERS: dict[str, tuple[str, ...]] = {
    name: actions for name, _label, actions in _USER_ACTIVITY_FILTERS
}


# What happened, in the owner's words. The stored action name stays in small print.
_ACTIVITY_WORDS = {
    "search": "Searched the entries",
    "get": "Read an entry",
    "call_api": "Called a service through the hub",
    "ssh_run": "Ran a server command through the hub",
    "use_secret": "Used a secret",
    "test_connection": "Tested the connection",
    "ssh_key_generated": "Made a new SSH key",
    "ssh_key_imported": "Put in an SSH key",
    "host_key_accepted": "Accepted a new server key",
    "link_issued": "Made a one-time link",
    "link_redeemed": "Opened a one-time link",
    "link_refused": "A one-time link was refused",
    "entry_created": "Added the entry",
    "entry_updated": "Changed the entry",
    "entry_retired": "Retired the entry",
    "entry_deleted": "Deleted the entry for good",
    "version_restored": "Brought back an older secret",
    "token_created": "Connected a tool",
    "token_revoked": "Stopped a tool",
    "token_renamed": "Renamed a tool",
    "token_entries_changed": "Changed which entries a tool can use",
    "token_end_changed": "Changed the end date of a tool",
    "token_expired": "Refused a tool whose token has ended",
    "import": "Imported files",
    "backup": "Made a backup to download",
    "automatic_backup": "Made the nightly backup",
    "restore": "Restored a backup",
    "unlock": "Opened the hub",
    "recovery": "Used the recovery key",
    "grant_updated": "Changed what a tool may do",
    "create_entry": "A tool added an entry",
    "update_entry_metadata": "A tool changed entry details",
    "rotate_secret": "A tool replaced a secret",
    "deposit_issued": "Made a private link for a new secret",
    "deposit_redeemed": "A new secret came in through a private link",
    "deposit_refused": "A private link for a new secret was refused",
    "retirement_requested": "A tool asked to retire the entry",
    "retirement_approved": "You retired the entry on request",
    "retirement_rejected": "You kept the entry",
    "approval_requested": "A tool asked you to allow a use",
    "approval_allowed": "You allowed a use one time",
    "approval_refused": "You refused a use",
    "approval_used": "A tool used what you allowed",
    "approval_ended": "A request to you ended unused",
}
# Stoplight: green done, orange needs a look, red refused. A permission turned off is quiet.
_NEEDS_A_LOOK = {
    "link_refused", "token_expired", "deposit_refused", "retirement_requested",
    "approval_requested",
}
_PAGE_ROWS = (25, 50, 100)


def _activity_row(event: Any) -> dict[str, Any]:
    outcome = event.outcome or ""
    if outcome in {"denied", "refused", "error", "failed"} or event.action == "link_refused":
        result, tone = "Refused", "red"
    elif outcome == "warning" or event.action in _NEEDS_A_LOOK:
        result, tone = "Needs a look", "orange"
    elif outcome == "revoked":
        result, tone = "Turned off", "quiet"
    elif outcome == "ok":
        result, tone = "Done", "green"
    else:
        result, tone = outcome.replace("_", " ").capitalize() or "Done", "quiet"
    who = event.token_name or ("The hub" if event.action == "automatic_backup" else "You")
    code = " · ".join(
        part for part in (event.action, event.field, outcome, event.source_address) if part
    )
    return {
        "when": event.occurred_at,
        "who": who,
        "entry": event.entry_name or "",
        "what": _ACTIVITY_WORDS.get(event.action, event.action.replace("_", " ").capitalize()),
        "field": event.field or "",
        "code": code,
        "result": result,
        "tone": tone,
        "search": normalize(" ".join([who, event.entry_name or "", event.action])),
    }


@router.get("/activity")
def activity_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    try:
        limit = int(request.query_params.get("limit", "1000"))
    except ValueError:
        limit = 1000
    limit = max(1, min(1000, limit))
    category = request.query_params.get("category", "")
    if category not in ACTIVITY_FILTERS:
        category = ""
    outcome = request.query_params.get("outcome", "")
    if outcome not in {"ok", "denied", "warning", "revoked"}:
        outcome = ""
    problems = request.query_params.get("problems") == "1"
    query = request.query_params.get("q", "").strip()
    per_page = _query_int(request, "per", _PAGE_ROWS[0])
    if per_page not in _PAGE_ROWS:
        per_page = _PAGE_ROWS[0]
    all_events = state.vault.list_activity(limit=limit)
    events = all_events
    if category:
        allowed_actions = ACTIVITY_FILTERS[category]
        events = [e for e in events if e.action in allowed_actions]
    if outcome:
        events = [e for e in events if e.outcome == outcome]
    rows = [_activity_row(e) for e in events]
    if problems:
        rows = [r for r in rows if r["tone"] in {"red", "orange"}]
    if query:
        wanted = normalize(query)
        rows = [r for r in rows if wanted in r["search"]]
    total = len(rows)
    pages = max(1, -(-total // per_page))
    page = min(max(1, _query_int(request, "page", 1)), pages)
    first = (page - 1) * per_page
    kept = {"q": query, "category": category, "outcome": outcome,
            "problems": "1" if problems else "", "per": str(per_page)}

    def page_url(number: int) -> str:
        params = {k: v for k, v in kept.items() if v}
        if number > 1:
            params["page"] = str(number)
        return "/activity?" + urlencode(params)

    ctx = _common_context(request, title="Activity", csrf=csrf, active="activity")
    ctx.update(
        {
            "rows": rows[first : first + per_page],
            "total": total,
            "first": first + 1 if total else 0,
            "last": min(first + per_page, total),
            "previous_url": page_url(page - 1) if page > 1 else "",
            "next_url": page_url(page + 1) if page < pages else "",
            "per_page": per_page,
            "page_sizes": _PAGE_ROWS,
            "category": category,
            "outcome": outcome,
            "problems": problems,
            "query": query,
            "filtered": bool(category or outcome or problems or query),
            "categories": [
                {
                    "name": name,
                    "label": label,
                    "count": sum(1 for e in all_events if e.action in actions),
                }
                for name, label, actions in _USER_ACTIVITY_FILTERS
            ],
        }
    )
    return _render("activity.html", ctx)


# ---- settings ------------------------------------------------------------


@router.get("/settings")
def settings_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    ctx = _common_context(request, title="Settings", csrf=csrf, active="settings")
    ctx.update(_settings_context(request, state))
    ctx["reauth_required"] = state.sessions.requires_reauth(token)
    ctx["limit_names"] = sorted(ctx["limits"].keys())
    ctx["retired_count"] = sum(
        1 for entry in state.vault.list_entries(include_retired=True) if entry.state == "retired"
    )
    ctx["no_expand_all"] = True
    return _render("settings.html", ctx)


@router.get("/settings/retired")
def retired_entries_page(request: Request) -> Response:
    """Retired entries: bring one back, or delete it for good. Tucked into Settings."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    types = {t.name: t.display_name for t in all_types()}
    retired = [
        {
            "id": entry.id,
            "name": entry.name,
            "type_display": types.get(entry.type, entry.type),
            "retired_at": entry.updated_at,
            "revision": entry.revision,
        }
        for entry in state.vault.list_entries(include_retired=True)
        if entry.state == "retired"
    ]
    ctx = _common_context(request, title="Retired entries", csrf=csrf, active="settings")
    ctx["retired"] = retired
    return _render("retired.html", ctx)


@router.get("/entries/{entry_id}/delete")
def delete_entry_page(request: Request, entry_id: str) -> Response:
    """The warning before a delete for good. The delete itself is the owner API call,
    which checks the exact name and asks for the password again."""
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    try:
        entry = state.vault.get_entry(entry_id, reveal_secrets=False)
    except HubError as exc:
        return _error_page(request, exc.message, _status(exc, 404))
    if entry.state != "retired":
        return _error_page(
            request, "Retire the entry first. Only a retired entry can be deleted.", 409
        )
    ctx = _common_context(request, title=f"Delete {entry.name}", csrf=csrf, active="settings")
    ctx["entry"] = entry
    ctx["has_backups"] = bool(state.backups.info().get("enabled"))
    return _render("entry_delete.html", ctx)


@router.post("/settings")
def settings_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        _save_settings(state, form)
    except HubError as exc:
        return _settings_error(request, state, token, csrf, exc.message, _status(exc))
    topic = str(form.get("topic", ""))
    if topic in _SETTINGS_TOPICS:
        return _redirect(f"/settings?notice=saved#{topic}")
    return _redirect("/settings?notice=saved")


_SETTINGS_TOPICS = ("startup", "instructions", "links", "limits")


def _save_settings(state: HubState, form: Any) -> None:
    """Save what the form holds. A topic form holds one topic; the old full form holds all."""
    topic = str(form.get("topic", ""))
    if topic in _SETTINGS_TOPICS:
        _save_settings_topic(state, form, topic)
        return
    instructions = str(form.get("server_instructions", ""))
    lifetime = _form_int(form, "link_lifetime_seconds", 60)
    address_binding = form.get("address_binding_enabled") is not None
    limits: dict[str, int] = {}
    for key in state.settings.get_limits():
        raw = form.get(f"limit__{key}")
        if raw is not None and str(raw).strip() != "":
            try:
                limits[key] = int(str(raw))
            except ValueError as exc:
                raise ValidationError(f"Limit {key} must be a whole number") from exc
    state.settings.update(
        server_instructions=instructions,
        link_lifetime_seconds=lifetime,
        address_binding_enabled=address_binding,
        show_owner_only_metadata=form.get("show_owner_only_metadata") == "1",
        limits=limits if limits else None,
    )
    if form.get("key_file_submitted") is not None:
        save_key_file_setting(
            state,
            form.get("key_file_enabled") is not None,
            str(form.get("key_file_path", "")).strip(),
        )


def _form_limits(state: HubState, form: Any) -> dict[str, int]:
    limits: dict[str, int] = {}
    for key in state.settings.get_limits():
        raw = form.get(f"limit__{key}")
        if raw is not None and str(raw).strip() != "":
            try:
                limits[key] = int(str(raw))
            except ValueError as exc:
                raise ValidationError(f"Limit {key} must be a whole number") from exc
    return limits


def _save_settings_topic(state: HubState, form: Any, topic: str) -> None:
    """One topic only. Every setting that the form does not show stays as it is."""
    if topic == "instructions":
        state.settings.update(server_instructions=str(form.get("server_instructions", "")))
    elif topic == "links":
        state.settings.update(
            link_lifetime_seconds=_form_int(form, "link_lifetime_seconds", 60),
            address_binding_enabled=form.get("address_binding_enabled") is not None,
            show_owner_only_metadata=form.get("show_owner_only_metadata") == "1",
        )
    elif topic == "limits":
        limits = _form_limits(state, form)
        if limits:
            state.settings.update(limits=limits)
    elif topic == "startup" and form.get("key_file_submitted") is not None:
        save_key_file_setting(
            state,
            form.get("key_file_enabled") is not None,
            str(form.get("key_file_path", "")).strip(),
        )


def _settings_error(
    request: Request, state: HubState, token: str, csrf: str, message: str, status_code: int
) -> Response:
    ctx = _common_context(request, title="Settings", csrf=csrf, active="settings")
    ctx.update(_settings_context(request, state))
    ctx["error"] = message
    ctx["reauth_required"] = state.sessions.requires_reauth(token)
    ctx["limit_names"] = sorted(ctx["limits"].keys())
    ctx["retired_count"] = sum(
        1 for entry in state.vault.list_entries(include_retired=True) if entry.state == "retired"
    )
    ctx["no_expand_all"] = True
    return _render("settings.html", ctx, status_code=status_code)


@router.post("/settings/backup-now")
def backup_now_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    _check_form_csrf(request, state, token, form)
    try:
        state.backups.back_up_now(confirm_folder=form.get("confirm_folder") == "1")
    except HubLockedError:
        raise  # no page for a signed-in owner any more
    except HubError as exc:
        message = exc.message if exc.details.get("file_saved") else f"No new backup. {exc.message}"
        return _settings_error(request, state, token, csrf, message, _status(exc))
    return _redirect("/settings?notice=backup_saved#backup")


@router.get("/settings/ca-certificate")
def ca_certificate(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state = _state(request)
    candidate = state.vault.db_path.parent / "tls" / "ca.crt"
    if _tls_status(request, state)["mode"] == "local_ca" and candidate.is_file():
        return FileResponse(
            candidate,
            media_type="application/x-pem-file",
            filename="giljo-aph-ca.crt",
        )
    return _error_page(
        request,
        "A local CA certificate download is not available for this connection.",
        404,
    )


# ---- import wizard -------------------------------------------------------


def _import_page_context(
    request: Request, state: HubState, csrf: str, *, error: str | None = None
) -> dict[str, Any]:
    ctx = _common_context(request, title="Import", csrf=csrf, active="entries")
    ctx.update({"error": error, "import_types": all_types()})
    return ctx


@router.get("/import")
def import_page(request: Request) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, _token, csrf = session
    return _render("import.html", _import_page_context(request, state, csrf))


@router.post("/import/propose")
def import_propose_submit(request: Request, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        directory = str(form.get("directory", "")).strip()
        proposals: list[ImportProposal]
        skipped_files: list[tuple[str, str]] = []
        if directory:
            directory_path = Path(directory)
            if not directory_path.is_dir():
                raise ValidationError("Import directory does not exist")
            proposals = state.vault.import_scan_directory(directory_path, skipped=skipped_files)
        else:
            uploads = [
                u for u in form.getlist("files") if isinstance(u, StarletteUploadFile)
            ]
            if not uploads:
                single = form.get("file")
                if isinstance(single, StarletteUploadFile):
                    uploads = [single]
            if not uploads:
                raise ValidationError("Upload at least one file or enter a mounted directory")
            with tempfile.TemporaryDirectory(prefix="gph-web-import-") as tmp:
                tmp_path = Path(tmp)
                paths: list[Path | str] = []
                used: set[str] = set()
                for index, upload in enumerate(uploads):
                    filename = Path(upload.filename or f"upload-{index}").name
                    if not filename or filename in {".", ".."}:
                        filename = f"upload-{index}"
                    if filename in used:
                        filename = f"{index}-{filename}"
                    used.add(filename)
                    data = upload.file.read()
                    if len(data) > state.config.max_body_bytes:
                        raise HubError("Uploaded file is too large", code="PAYLOAD_TOO_LARGE")
                    target = tmp_path / filename
                    target.write_bytes(data)
                    paths.append(target)
                proposals = state.vault.import_scan_files(paths, skipped=skipped_files)
        preview = state.vault.import_preview(proposals)
        state.purge_import_proposals()
        import_id = str(uuid.uuid4())
        state.import_proposals[import_id] = (proposals, time.time())
        state.import_skipped[import_id] = skipped_files
    except HubError as exc:
        return _render(
            "import.html",
            _import_page_context(request, state, csrf, error=exc.message),
            status_code=_status(exc),
        )
    ctx = _common_context(request, title="Review import", csrf=csrf, active="entries")
    ctx.update(
        {
            "import_id": import_id,
            "proposals": preview,
            "import_types": all_types(),
            "count": len(preview),
            "skipped_files": skipped_files,
            "no_expand_all": True,
        }
    )
    return _render("import_preview.html", ctx)


@router.post("/import/{import_id}/confirm")
def import_confirm_submit(request: Request, import_id: str, form: FormDep) -> Response:
    session = _session(request)
    if session is None:
        return _redirect("/sign-in")
    state, token, csrf = session
    try:
        _check_form_csrf(request, state, token, form)
        state.purge_import_proposals()
        # The server's own list, never what the form says.
        skipped_files = list(state.import_skipped.get(import_id, []))
        with state.import_proposal(import_id) as proposals:
            response = _apply_edited_import(
                request, state, csrf, form, proposals, skipped_files
            )
        state.import_skipped.pop(import_id, None)
        return response
    except HubError as exc:
        return _render(
            "import.html",
            _import_page_context(request, state, csrf, error=exc.message),
            status_code=_status(exc),
        )


def _apply_edited_import(
    request: Request,
    state: HubState,
    csrf: str,
    form: Any,
    proposals: list[ImportProposal],
    skipped_files: list[tuple[str, str]],
) -> Response:
    if form.get("confirm") is None:
        raise ValidationError("Confirm the import to write entries")
    edited: list[tuple[int, ImportProposal]] = []
    for idx, proposal in enumerate(proposals):
        if form.get(f"skip_{idx}") is not None:
            continue
        new_name = str(form.get(f"name_{idx}", proposal.name)).strip()
        new_type = str(form.get(f"type_{idx}", proposal.entry_type))
        get_type(new_type)
        retired = form.get(f"retired_{idx}") is not None
        updated = replace(
            proposal,
            name=new_name,
            entry_type=new_type,
            retired=retired,
            older_version_of=proposal.older_version_of,
        )
        edited.append((idx, updated))
    # Optional merge: merge_into_<idx> = target original index.
    merged_out: list[tuple[int, ImportProposal]] = []
    by_original = {idx: p for idx, p in edited}
    merged_into: dict[int, int] = {}
    for idx, _prop in edited:
        target_raw = str(form.get(f"merge_into_{idx}", "")).strip()
        if target_raw:
            try:
                target_idx = int(target_raw)
            except ValueError as exc:
                raise ValidationError("Merge target must be a proposal") from exc
            if target_idx == idx or target_idx not in by_original:
                raise ValidationError("Choose a different proposal to merge into")
            merged_into[idx] = target_idx
    def _resolve_merge_target(start: int) -> int:
        seen = [start]
        current = start
        while current in merged_into:
            current = merged_into[current]
            if current in seen:
                raise ValidationError("Merge cycle detected")
            seen.append(current)
        return current

    resolved_merge: dict[int, int] = {
        idx: _resolve_merge_target(target) for idx, target in merged_into.items()
    }
    for idx, prop in edited:
        if idx in merged_into:
            continue
        combined = replace(prop)
        fields = dict(combined.fields)
        metadata = dict(combined.metadata)
        for source_idx, source_prop in edited:
            if resolved_merge.get(source_idx) != idx:
                continue
            for label, value in source_prop.fields.items():
                if label in fields:
                    raise ValidationError(
                        f"Merge conflict on field '{label}'; rename or skip one proposal"
                    )
                fields[label] = value
            for meta_key, meta_val in source_prop.metadata.items():
                if meta_key.startswith(("kind:", "desc:")) and meta_key not in metadata:
                    metadata[meta_key] = meta_val
        combined.fields = fields
        combined.metadata = metadata
        merged_out.append((idx, combined))
    # Optional split: split_<idx> creates one "other" entry per field.
    final_proposals: list[ImportProposal] = []
    for original_idx, prop in merged_out:
        if form.get(f"split_{original_idx}") is not None:
            if prop.entry_type != "other" or len(prop.fields) < 2:
                raise ValidationError(
                    "Split is only available for Other entries with two or more fields"
                )
            for label, value in prop.fields.items():
                base_meta = {
                    k: v
                    for k, v in prop.metadata.items()
                    if not k.startswith(("kind:", "desc:"))
                }
                kind = prop.metadata.get(f"kind:{label}", "secret")
                final_proposals.append(
                    replace(
                        prop,
                        name=f"{prop.name} {label}",
                        fields={label: value},
                        metadata={
                            **base_meta,
                            f"kind:{label}": kind,
                            **(
                                {f"desc:{label}": prop.metadata[f"desc:{label}"]}
                                if f"desc:{label}" in prop.metadata
                                else {}
                            ),
                        },
                        retired=False,
                        older_version_of=None,
                    )
                )
        else:
            final_proposals.append(prop)
    # One transaction with the reads for the page: no import without its result.
    with state.vault.change():
        result = state.vault.import_apply(final_proposals, confirm=True)
        ctx = _common_context(request, title="Import result", csrf=csrf, active="entries")
        ctx.update(
            {
                "created": result.created,
                "updated": result.updated,
                "skipped": result.skipped,
                "retired": result.retired,
                # File names and reasons only, from the server's own scan. Never a value.
                "skipped_files": [f"{name}: {reason}" for name, reason in skipped_files],
            }
        )
        return _render("import_result.html", ctx)
