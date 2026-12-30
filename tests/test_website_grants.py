"""Playwright + synthetic MCP lifecycle tests for owner controls.

Synthetic fixtures only. Covers the owner website controls for the four
maintenance permissions (grant/revoke on new and existing tokens), the
retirement review queue (retire/keep, changed entry, CSRF) and the
redacted activity view (category/outcome filters, per-row highlight), plus a
real Streamable HTTP MCP lifecycle driven alongside the website:

    owner creates a token in the browser -> the agent is denied by default ->
    owner grants permissions in the browser -> granted MCP tools work through
    /mcp and the write-only /deposit/<ticket> -> the agent files a retirement
    request -> the owner revokes the grant in the browser -> the agent is
    denied immediately and nothing changes -> the owner approves the
    retirement in the browser -> the entry is retired and hidden -> the
    activity view shows the redacted trail with no secret or raw token.

These assertions target controls and outcomes that did not exist before the
change (no ``input[name='grants']`` checkboxes, no per-token permission
toggles, no ``/retirement-requests`` queue, no activity filters), so they
cannot pass vacuously.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from fastapi import FastAPI
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from playwright.sync_api import Browser, Page, expect

from password_hub.grants import SCOPES

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"
ROTATED = "SYNTH_ROTATED_SECRET_VALUE_1122334455"
CREATED_SECRET = "SYNTH_CREATED_SECRET_VALUE_aabbccddeeff0011"
AUTH_IP = "10.0.0.5"
LIFECYCLE = "Synthetic lifecycle"
LIFECYCLE_ALIAS = "lifecycle alias one"


# ---- live server helpers ---------------------------------------------------


class _LifespanServerThread(threading.Thread):
    """uvicorn in a thread with lifespan ON so the MCP session manager runs."""

    def __init__(self, app: FastAPI, sock: socket.socket):
        super().__init__(daemon=True)
        self.server = uvicorn.Server(
            uvicorn.Config(app, log_level="warning", access_log=False, lifespan="on")
        )
        self.sock = sock

    def run(self) -> None:
        self.server.run(sockets=[self.sock])

    def stop(self) -> None:
        self.server.should_exit = True
        self.join(timeout=10)


@pytest.fixture()
def live_full_site(tmp_path: Path) -> Iterator[tuple[str, FastAPI, int]]:
    """Full app (website + owner API + /mcp + /deposit) on a loopback port."""
    from password_hub.app import create_full_app
    from password_hub.hub_state import AppConfig

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    app = create_full_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    # The MCP session manager needs the app lifespan (``session_manager.run()``).
    thread = _LifespanServerThread(app, sock)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", app, port
    finally:
        thread.stop()
        sock.close()


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(headless=True)
        except Exception:
            instance = playwright.chromium.launch(
                headless=True, executable_path="/usr/bin/google-chrome"
            )
        yield instance
        instance.close()


def _new_page(browser: Browser, *, viewport: Any = None) -> tuple[Any, Page]:
    view: Any = viewport if viewport is not None else {"width": 1280, "height": 900}
    context = browser.new_context(viewport=view)
    return context, context.new_page()


def _setup_and_sign_in(page: Page, base: str, password: str = PASSWORD) -> str:
    page.goto(base + "/setup")
    page.fill("#password", password)
    page.fill("#password_again", password)
    page.click("button[type='submit']")
    recovery_key = page.locator("#recovery-key-value").inner_text().strip()
    assert recovery_key
    page.check("#recovery-key-stored")
    page.click("text=Finish and sign in")
    page.fill("#password", password)
    page.click("button[type='submit']")
    page.wait_for_url("**/entries")
    return recovery_key


def _create_api_entry(page: Page, base: str, name: str, secret: str = CANARY) -> str:
    """Create an API entry through the website form; return its detail URL."""
    page.goto(base + "/entries/new")
    page.select_option("#entry_type", "api_key_or_token")
    # Entries created by this helper historically allowed all agent tokens;
    # opt in explicitly now that the form defaults to selected-only empty.
    page.check("input[name='who'][value='all']")
    page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
    page.fill("[name='field__api_key_or_token__token']", secret)
    page.fill("#name", name)
    page.click("#entry-form button[type='submit']")
    page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
    expect(page.locator("h1")).to_contain_text(name)
    return page.url.split("?")[0]


def _create_token_via_ui(
    page: Page, base: str, name: str, grants: list[str] | None = None
) -> tuple[str, str]:
    """Create a token in the browser; return (token_id, raw_token)."""
    page.goto(base + "/tokens")
    page.click("[data-choose=create]")
    page.click('[data-client="Codex"]')
    page.fill("#token-name", name)
    # Tokens created by this helper historically had broad access; opt in
    # explicitly now that the form defaults to selected-only empty.
    scope_section = page.locator("#disc-token-scope")
    if scope_section.get_attribute("open") is None:
        scope_section.locator("summary").click()
    page.check("input[name='entry_scope'][value='all_active']")
    if grants:
        # The optional permission checkboxes sit in a collapsed disclosure;
        # open it when closed (a previous visit may have persisted it open).
        section = page.locator("#disc-token-grants")
        if section.get_attribute("open") is None:
            section.locator("summary").click()
    for scope in grants or []:
        page.check(f"input[name='grants'][value='{scope}']")
    page.click("button:has-text('Create token')")
    page.wait_for_selector("#raw-agent-token")
    raw = page.locator("#raw-agent-token").inner_text().strip()
    assert raw
    token_id = page.locator("#private-token").get_attribute("data-created-id")
    assert token_id
    expect(page.locator(f"tr[data-token-id='{token_id}']")).to_contain_text(name)
    return token_id, raw


def _grant_button(page: Page, base: str, token_id: str, scope: str) -> Any:
    page.goto(f"{base}/tokens/{token_id}?change=grants")
    form = page.locator("#grants").locator(
        f"form[data-grant-form]:has(input[name='scope'][value='{scope}'])"
    )
    return form.locator("button[type='submit']")


def _toggle_grant(page: Page, base: str, token_id: str, scope: str) -> None:
    """Click the permission switch for ``scope`` on the page of one connected tool."""
    button = _grant_button(page, base, token_id, scope)
    expect(button).to_be_visible()
    button.click()
    page.wait_for_url(re.compile(rf"/tokens/{token_id}\?notice="))
    expect(page.locator("#grants form[data-grant-form]").first).to_be_visible()


def _grant_state(page: Page, base: str, token_id: str, scope: str) -> str:
    button = _grant_button(page, base, token_id, scope)
    expect(button).to_be_visible()
    return str(button.get_attribute("aria-checked"))


def _csrf_from_page(page: Page) -> str:
    return str(page.locator("form[method='post'] input[name='csrf_token']").first.input_value())


# ---- raw MCP client over Streamable HTTP against the live server ---------


class _McpAgent:
    """Minimal MCP client that talks to the live uvicorn server through httpx."""

    def __init__(self, base: str, raw_token: str):
        self.base = base
        self.raw_token = raw_token

    def run(self, coro_fn: Any) -> Any:
        async def runner() -> Any:
            headers = {"Authorization": f"Bearer {self.raw_token}"}
            async with (
                httpx2.AsyncClient(base_url=self.base, headers=headers) as http,
                Client(streamable_http_client(self.base + "/mcp", http_client=http)) as client,
            ):
                return await coro_fn(client, http)

        return asyncio.run(runner())

    def run_dict(self, coro_fn: Any) -> dict[str, Any]:
        result: dict[str, Any] = self.run(coro_fn)
        return result

    def create_entry(self, *, name: str, secret: str) -> dict[str, Any]:
        """Call create_entry over MCP and redeem its write-only deposit."""

        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool(
                "create_entry",
                {
                    "entry_type": "api_key_or_token",
                    "metadata": {"name": name, "description": "created by agent"},
                    "fields": ["base_url", "token"],
                },
            )
            if result.is_error:
                return {"error": _tool_text(result)}
            text = _tool_text(result)
            payload = json.loads(text)
            assert secret not in text
            deposit_path = "/" + payload["deposit_url"].split("://", 1)[1].split("/", 1)[1]
            # The deposit is authenticated by its ticket alone, not the bearer.
            async with httpx2.AsyncClient(base_url=self.base) as plain:
                redeemed = await plain.post(
                    deposit_path,
                    json={
                        "fields": [
                            {"label": "service", "value": "Agent Service"},
                            {"label": "base_url", "value": "https://api.example.test"},
                            {"label": "token", "value": secret},
                        ]
                    },
                )
            assert secret not in redeemed.text
            return {
                "tool_text": text,
                "deposit_http_status": redeemed.status_code,
                "deposit_body": redeemed.json(),
            }

        return self.run_dict(scenario)

    def update_metadata(
        self, entry: str, expected_revision: int, **metadata: Any
    ) -> dict[str, Any]:
        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": entry,
                    "metadata": metadata,
                    "expected_revision": expected_revision,
                },
            )
            if result.is_error:
                return {"error": _tool_text(result)}
            return {"payload": json.loads(_tool_text(result)), "text": _tool_text(result)}

        return self.run_dict(scenario)

    def rotate_secret(
        self, entry: str, field: str, expected_revision: int, value: str
    ) -> dict[str, Any]:
        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool(
                "rotate_secret",
                {"entry": entry, "field": field, "expected_revision": expected_revision},
            )
            if result.is_error:
                return {"error": _tool_text(result)}
            text = _tool_text(result)
            assert value not in text
            payload = json.loads(text)
            deposit_path = "/" + payload["deposit_url"].split("://", 1)[1].split("/", 1)[1]
            async with httpx2.AsyncClient(base_url=self.base) as plain:
                redeemed = await plain.post(deposit_path, json={"value": value})
            assert value not in redeemed.text
            return {"tool_text": text, "deposit_http_status": redeemed.status_code,
                    "deposit_body": redeemed.json()}

        return self.run_dict(scenario)

    def request_retirement(self, entry: str, reason: str) -> dict[str, Any]:
        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool(
                "request_retirement", {"entry": entry, "reason": reason}
            )
            if result.is_error:
                return {"error": _tool_text(result)}
            return {"payload": json.loads(_tool_text(result)), "text": _tool_text(result)}

        return self.run_dict(scenario)

    def get_entry(self, entry: str) -> dict[str, Any]:
        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool("get_entry", {"entry": entry})
            if result.is_error:
                return {"error": _tool_text(result)}
            return {"text": _tool_text(result)}

        return self.run_dict(scenario)

    def search(self, query: str) -> dict[str, Any]:
        async def scenario(client: Client, _http: Any) -> dict[str, Any]:
            result = await client.call_tool("search", {"query": query})
            if result.is_error:
                return {"error": _tool_text(result)}
            return {"text": _tool_text(result)}

        return self.run_dict(scenario)


class _InThreadAgent:
    """Runs each _McpAgent call on a worker thread so the Playwright sync API
    (which owns the main thread's event loop) and MCP's anyio tasks never mix."""

    def __init__(self, agent: _McpAgent):
        self._agent = agent

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._agent, name)

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            box: dict[str, Any] = {}

            def target() -> None:
                try:
                    box["value"] = method(*args, **kwargs)
                except BaseException as exc:  # noqa: BLE001 - surfaced below
                    box["error"] = exc

            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            thread.join(120)
            if thread.is_alive():
                raise TimeoutError(f"MCP call {name} did not finish")
            if "error" in box:
                raise box["error"]
            return box["value"]

        return wrapper


def _tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


# ---- tests -----------------------------------------------------------------


def test_owner_grants_on_new_and_existing_tokens(
    live_full_site: tuple[str, FastAPI, int], browser: Browser
) -> None:
    base, app, _port = live_full_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        _create_api_entry(page, base, "Grant Target")

        # 1) Create a token with explicit permissions in the browser.
        token_id, raw = _create_token_via_ui(
            page, base, "grant-agent", ["update_entry_metadata", "request_retirement"]
        )
        token = app.state.hub.vault.authenticate_token(raw)
        assert token.grants["update_entry_metadata"] is True
        assert token.grants["request_retirement"] is True
        assert token.grants["create_entry"] is False
        assert token.grants["rotate_secret"] is False

        # New-token card reflects granted/off states.
        card = page.locator("#created-permissions")
        card.locator("summary").click()
        expect(card.locator("p", has_text="Update entry metadata")).to_contain_text(
            "granted"
        )
        expect(card.locator("p", has_text="Create entries")).to_contain_text("off")

        # 2) Default-off: a token created without ticks has all four permissions off.
        plain_id, raw2 = _create_token_via_ui(page, base, "plain-agent")
        plain = app.state.hub.vault.authenticate_token(raw2)
        assert all(plain.grants[scope] is False for scope in SCOPES)
        assert _grant_state(page, base, plain_id, "create_entry") == "false"

        # 3) Existing token: toggle one permission on through the browser.
        _toggle_grant(page, base, plain_id, "rotate_secret")
        expect(page.locator(".notice")).to_contain_text("Action completed")
        assert _grant_state(page, base, plain_id, "rotate_secret") == "true"
        refreshed = app.state.hub.vault.authenticate_token(raw2)
        assert refreshed.grants["rotate_secret"] is True
        assert refreshed.grants["create_entry"] is False
        # Toggling is independent: the other permissions stay off.
        assert _grant_state(page, base, plain_id, "create_entry") == "false"

        # 4) Revoke it again.
        _toggle_grant(page, base, plain_id, "rotate_secret")
        assert _grant_state(page, base, plain_id, "rotate_secret") == "false"
        revoked = app.state.hub.vault.authenticate_token(raw2)
        assert revoked.grants["rotate_secret"] is False

        # 5) The grant page state survives a reload (persisted in DB, not the form).
        assert _grant_state(page, base, token_id, "update_entry_metadata") == "true"
        assert _grant_state(page, base, token_id, "create_entry") == "false"

        # 6) Permissions for a revoked token are shown read-only and cannot be toggled.
        page.goto(base + "/tokens")
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(f"{base}/tokens/{plain_id}")
        page.click('button[aria-label="Stop plain-agent"]')
        page.wait_for_url("**/tokens?notice=revoked*")
        expect(page.locator("body")).to_contain_text("Action completed")
        forbidden = page.request.post(
            f"{base}/tokens/{plain_id}/grants",
            form={"csrf_token": _csrf_from_page(page), "scope": "rotate_secret", "action": "grant"},
            headers={"Origin": base},
        )
        assert forbidden.status == 400
        revoked_token = app.state.hub.vault.get_token(plain_id)
        assert revoked_token.revoked_at is not None
        page.click("[data-status=revoked]")
        page.click(f"tr[data-token-id='{plain_id}'] a.tool-link")
        expect(page.locator("#grants")).to_be_visible()
        assert page.locator("#main form").count() == 0
        page.goto(base + "/tokens")
        page.click("[data-status=revoked]")
        revoked_row_count = page.locator(
            "xpath=//tr[@data-token-id]"
        ).filter(has_text="plain-agent").count()
        assert revoked_row_count == 1
        page.goto(f"{base}/tokens/{token_id}?change=grants")
        assert page.locator("form[data-grant-form]").count() == 4  # only grant-agent

        # 7) CSRF: a grant POST without the session CSRF token is refused and changes
        #    nothing. A forged scope is refused too.
        post = page.request.post(
            f"{base}/tokens/{token_id}/grants",
            form={"scope": "create_entry", "action": "grant"},
            headers={"Origin": base},
        )
        assert post.status == 400, post.text()
        assert app.state.hub.vault.authenticate_token(raw).grants["create_entry"] is False
        csrf = _csrf_from_page(page)
        forged = page.request.post(
            f"{base}/tokens/{token_id}/grants",
            form={"csrf_token": csrf, "scope": "not_a_scope", "action": "grant"},
            headers={"Origin": base},
        )
        assert forged.status == 400
        assert app.state.hub.vault.authenticate_token(raw).grants["create_entry"] is False

        # 8) Confirmation notice names the permission that changed.
        button = _grant_button(page, base, token_id, "create_entry")
        button.click()
        page.wait_for_url(re.compile(r"/tokens/[^?]+\?notice=granted_create_entry"))
        expect(page.locator(".notice")).to_contain_text("granted create entry")
        assert app.state.hub.vault.authenticate_token(raw).grants["create_entry"] is True
        button = _grant_button(page, base, token_id, "create_entry")
        button.click()
        page.wait_for_url(re.compile(r"/tokens/[^?]+\?notice=revoked_create_entry"))
        expect(page.locator(".notice")).to_contain_text("revoked create entry")
        assert app.state.hub.vault.authenticate_token(raw).grants["create_entry"] is False

        # 9) Activity shows the permission changes with the scope in Field.
        page.goto(base + "/activity?category=grants")
        expect(page.locator("#activity-heading")).to_be_visible()
        body = page.locator("#activity-table").inner_text()
        assert "grant_updated" in body
        assert "rotate_secret" in body
        # Revocations are recorded as grant_updated rows with outcome revoked.
        page.goto(base + "/activity?category=grants&outcome=revoked")
        rows = page.locator("#activity-table tbody tr")
        expect(rows.first).to_be_visible()
        revoked_body = page.locator("#activity-table").inner_text()
        assert "rotate_secret" in revoked_body
        assert "revoked" in revoked_body.lower()
        page.goto(base + "/tokens")
        assert raw not in page.content()
        assert CANARY not in page.content()
    finally:
        context.close()


def test_retirement_queue_retire_keep_and_changed_entry(
    live_full_site: tuple[str, FastAPI, int], browser: Browser
) -> None:
    base, app, _port = live_full_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        entry_a = _create_api_entry(page, base, "Queue A")
        entry_b = _create_api_entry(page, base, "Queue B")
        # A token granted request_retirement only, created in the browser.
        _token_id, raw = _create_token_via_ui(page, base, "requester", ["request_retirement"])
        token = app.state.hub.vault.authenticate_token(raw)
        hub = app.state.hub
        entry_a_id = entry_a.rsplit("/", 1)[-1]
        entry_b_id = entry_b.rsplit("/", 1)[-1]
        # File pending requests through the same service the MCP tool calls (the
        # full MCP path is exercised in the lifecycle test below).
        req_a = hub.maintenance.request_retirement(
            token=token, entry_ref=entry_a_id, reason="rotated by script", source_ip=AUTH_IP
        )
        req_b = hub.maintenance.request_retirement(
            token=token, entry_ref=entry_b_id, reason="stale entry", source_ip=AUTH_IP
        )

        # Queue page: pending requests visible with requester, target and reason.
        page.goto(base + "/retirement-requests")
        expect(page.locator("h1")).to_contain_text("Retirement requests")
        card_a = page.locator(f"article.request-card[data-request-id='{req_a.id}']")
        expect(card_a).to_be_visible()
        expect(card_a).to_contain_text("requester")
        expect(card_a).to_contain_text("Queue A")
        expect(card_a).to_contain_text("rotated by script")
        expect(card_a).to_contain_text(AUTH_IP)
        counts_text = page.locator("nav.wf-links").inner_text()
        assert "Waiting (2)" in counts_text
        # A waiting request shows on every page, in the status line. Settings always links it.
        expect(page.locator(".statusline a[href='/retirement-requests']")).to_contain_text(
            "2 retirement requests wait"
        )
        page.goto(base + "/settings")
        expect(page.locator(".topics a[href='/retirement-requests']")).to_be_visible()
        page.goto(base + "/retirement-requests")

        # Approving without the CSRF token is refused and changes nothing.
        no_csrf = page.request.post(
            f"{base}/retirement-requests/{req_a.id}/approve",
            form={"note": "forged"},
            headers={"Origin": base},
        )
        assert no_csrf.status == 400
        assert hub.maintenance.get_retirement_request(req_a.id).status == "pending"
        assert hub.vault.get_entry(entry_a_id).state == "active"

        # Approve request A in the browser: entry A becomes retired.
        page.on("dialog", lambda dialog: dialog.accept())
        card_a.locator("button[data-approve-request]").click()
        page.wait_for_url(re.compile(r"/retirement-requests\?notice=entry_retired"))
        expect(page.locator(".notice")).to_contain_text("Action completed")
        expect(page.locator("#retirement-heading")).to_be_visible()
        assert hub.vault.get_entry(entry_a_id).state == "retired"
        assert hub.maintenance.get_retirement_request(req_a.id).status == "approved"

        # Reject request B in the browser: entry B stays active.
        card_b = page.locator(f"article.request-card[data-request-id='{req_b.id}']")
        card_b = page.locator(f"article.request-card[data-request-id='{req_b.id}']")
        card_b.locator("button[data-reject-request]").click()
        page.wait_for_url(re.compile(r"/retirement-requests\?notice=entry_kept"))
        expect(page.locator("#retirement-heading")).to_be_visible()
        assert hub.vault.get_entry(entry_b_id).state == "active"
        assert hub.maintenance.get_retirement_request(req_b.id).status == "rejected"

        # ---- the entry was edited after the tool asked: the owner still decides ----
        entry_c = _create_api_entry(page, base, "Queue C")
        entry_c_id = entry_c.rsplit("/", 1)[-1]
        req_c = hub.maintenance.request_retirement(
            token=token, entry_ref=entry_c_id, reason="first ask", source_ip=AUTH_IP
        )

        def edit(text: str) -> None:
            revision = hub.vault.get_entry(entry_c_id).revision
            hub.vault.update_entry(entry_c_id, expected_revision=revision, description=text)

        edit("owner edited after request")
        page.goto(base + "/retirement-requests?status=pending")
        card_c = page.locator(f"article.request-card[data-request-id='{req_c.id}']")
        expect(card_c.locator("h2")).to_have_text("requester wants to retire Queue C")
        expect(card_c).to_contain_text(
            "This entry changed after the tool asked. Do you still want to retire the entry?"
        )
        assert "stale" not in page.inner_text("main").lower()
        # It changes again while the page is open: nothing is done, and the page says so.
        edit("edited once more")
        with page.expect_response(re.compile("/approve$")) as answer:
            card_c.locator("button[data-approve-request]").click()
        assert answer.value.status == 409
        expect(page.locator("main [role=alert]")).to_have_count(1)
        expect(page.locator("main [role=alert]")).to_contain_text("nothing was done")
        assert hub.maintenance.get_retirement_request(req_c.id).status == "pending"
        assert hub.vault.get_entry(entry_c_id).state == "active"
        # The new page shows the entry as it is now. The tool is stopped: no matter.
        hub.vault.set_token_grants(token.id, {"request_retirement": False})
        page.goto(base + "/retirement-requests?status=pending")
        expect(card_c).to_contain_text("The tool is no longer allowed to ask for this.")
        card_c.locator("button[data-approve-request]").click()
        page.wait_for_url(re.compile(r"/retirement-requests\?notice=entry_retired"))
        assert hub.maintenance.get_retirement_request(req_c.id).status == "approved"
        assert hub.vault.get_entry(entry_c_id).state == "retired"
        hub.vault.set_token_grants(token.id, {"request_retirement": True})
        token = hub.vault.authenticate_token(raw)
        csrf = _csrf_from_page(page)

        # Entry detail page shows a pending request targeted at the entry.
        entry_d = _create_api_entry(page, base, "Queue D")
        entry_d_id = entry_d.rsplit("/", 1)[-1]
        hub.maintenance.request_retirement(
            token=token, entry_ref=entry_d_id, reason="please retire", source_ip=AUTH_IP
        )
        page.goto(entry_d)
        pending_section = page.locator("section.card", has_text="A tool wants to retire this entry")
        expect(pending_section).to_contain_text("requester")
        expect(pending_section).to_contain_text("please retire")
        # Retired on its own page: nothing waits any more.
        page.locator(".danger-zone button[type='submit']").click()
        page.wait_for_url(re.compile(r"notice="))
        expect(page.locator(".statusline a[href='/retirement-requests']")).to_have_count(0)
        # Unknown request id is a 404 problem page (not a crash).
        missing = page.request.post(
            f"{base}/retirement-requests/does-not-exist/reject",
            form={"csrf_token": csrf},
            headers={"Origin": base},
        )
        assert missing.status == 404
    finally:
        context.close()


def test_real_mcp_lifecycle_with_owner_grants_and_revocation(
    live_full_site: tuple[str, FastAPI, int], browser: Browser
) -> None:
    base, app, _port = live_full_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        # 0) Owner creates the target entry and a token with NO grants (default off).
        target_url = _create_api_entry(page, base, LIFECYCLE, CANARY)
        target_id = target_url.rsplit("/", 1)[-1]
        token_id, raw = _create_token_via_ui(page, base, "mcp-agent")
        agent = _InThreadAgent(_McpAgent(base, raw))
        hub = app.state.hub

        # Default off: all four maintenance tools are denied over real /mcp.
        denied_create = agent.create_entry(name="Denied Create", secret=CREATED_SECRET)
        assert "GRANT_DENIED" in denied_create["error"]
        assert CREATED_SECRET not in denied_create["error"]
        entry0 = hub.vault.get_entry(target_id)
        denied_update = agent.update_metadata(LIFECYCLE, entry0.revision, description="nope")
        assert "GRANT_DENIED" in denied_update["error"]
        denied_rotate = agent.rotate_secret(LIFECYCLE, "token", entry0.revision, ROTATED)
        assert "GRANT_DENIED" in denied_rotate["error"]
        denied_retire = agent.request_retirement(LIFECYCLE, "nope")
        assert "GRANT_DENIED" in denied_retire["error"]
        assert all(e.name != "Denied Create" for e in hub.vault.list_entries())

        # 1) Owner grants two permissions in the browser.
        _toggle_grant(page, base, token_id, "update_entry_metadata")
        _toggle_grant(page, base, token_id, "request_retirement")
        assert _grant_state(page, base, token_id, "update_entry_metadata") == "true"
        assert _grant_state(page, base, token_id, "request_retirement") == "true"
        assert _grant_state(page, base, token_id, "create_entry") == "false"
        assert _grant_state(page, base, token_id, "rotate_secret") == "false"

        # 2) The granted metadata tool works over real MCP; no secret is echoed.
        entry1 = hub.vault.get_entry(target_id)
        updated = agent.update_metadata(
            LIFECYCLE,
            entry1.revision,
            aliases=[LIFECYCLE_ALIAS],
            description="updated by agent",
            usage_notes="read-only key",
            ip_address="10.2.3.4",
        )
        assert "payload" in updated, updated
        payload = updated["payload"]
        assert payload["revision"] == entry1.revision + 1
        assert payload["description"] == "updated by agent"
        assert payload["ip_address"] == "10.2.3.4"
        assert CANARY not in updated["text"]

        # 3) Un-granted tools stay denied: create_entry and rotate_secret.
        denied_create2 = agent.create_entry(name="Still Denied", secret=CREATED_SECRET)
        assert "GRANT_DENIED" in denied_create2["error"]
        entry2 = hub.vault.get_entry(target_id)
        denied_rotate2 = agent.rotate_secret(LIFECYCLE, "token", entry2.revision, ROTATED)
        assert "GRANT_DENIED" in denied_rotate2["error"]

        # 4) The granted request_retirement tool files a pending request over MCP.
        request_result = agent.request_retirement(LIFECYCLE, "superseded by new API key")
        assert "payload" in request_result, request_result
        request_payload = request_result["payload"]
        assert request_payload["status"] == "pending"
        assert request_payload["owner_decision_required"] is True
        request_id = request_payload["request_id"]
        # The entry stays active until the owner approves.
        assert hub.vault.get_entry(target_id).state == "active"

        # 5) Owner revokes update_entry_metadata in the browser; the agent is
        #    denied on its very next call and nothing changes.
        _toggle_grant(page, base, token_id, "update_entry_metadata")
        expect(page.locator(".notice")).to_contain_text("Action completed")
        entry3 = hub.vault.get_entry(target_id)
        denied_again = agent.update_metadata(
            LIFECYCLE, entry3.revision, description="after revoke"
        )
        assert "GRANT_DENIED" in denied_again["error"]
        entry4 = hub.vault.get_entry(target_id)
        assert entry4.revision == entry3.revision
        assert entry4.description == entry3.description == "updated by agent"

        # request_retirement is still granted independently (not revoked by mistake).
        assert _grant_state(page, base, token_id, "request_retirement") == "true"

        # 6) Owner reviews the pending request in the queue: requester, target
        #    and reason are named; approval retires the entry.
        page.goto(base + "/retirement-requests?status=pending")
        card = page.locator(f"article.request-card[data-request-id='{request_id}']")
        expect(card).to_contain_text("mcp-agent")
        expect(card).to_contain_text(LIFECYCLE)
        expect(card).to_contain_text("superseded by new API key")
        expect(card).not_to_contain_text("Do you still want")
        page.on("dialog", lambda dialog: dialog.accept())
        card.locator("button[data-approve-request]").click()
        page.wait_for_url(re.compile(r"/retirement-requests\?notice=entry_retired"))
        expect(page.locator("#retirement-heading")).to_be_visible()
        assert hub.maintenance.get_retirement_request(request_id).status == "approved"
        assert hub.vault.get_entry(target_id).state == "retired"

        # 7) Retired: the agent can no longer read the entry, and the secret is
        #    absent from every tool result and page.
        gone = agent.get_entry(target_id)
        assert "error" in gone
        assert CANARY not in gone["error"]
        searched = agent.search(LIFECYCLE)
        assert LIFECYCLE not in searched.get("text", "")
        assert CANARY not in searched.get("text", "")

        # 8) Activity: the redacted trail is visible and filterable, and free of
        #    every secret value and the raw token.
        page.goto(base + "/activity?category=maintenance")
        maintenance_body = page.locator("#activity-table").inner_text()
        assert "update_entry_metadata" in maintenance_body
        assert "denied" in maintenance_body.lower()
        page.goto(base + "/activity?category=retirement")
        retirement_body = page.locator("#activity-table").inner_text()
        assert "retirement_requested" in retirement_body
        assert "retirement_approved" in retirement_body
        assert LIFECYCLE in retirement_body
        page.goto(base + "/activity?category=grants")
        grants_body = page.locator("#activity-table").inner_text()
        assert "grant_updated" in grants_body
        assert "revoked" in grants_body.lower()
        assert "request_retirement" in grants_body
        page.goto(base + "/activity?category=maintenance&outcome=denied")
        denied_rows = page.locator("#activity-table tbody tr")
        expect(denied_rows.first).to_be_visible()
        assert "denied" in denied_rows.first.inner_text().lower()
        assert page.locator("#activity-table tbody tr").count() >= 2
        page.goto(base + "/activity")
        html = page.content()
        assert CANARY not in html
        assert CREATED_SECRET not in html
        assert ROTATED not in html
        assert raw not in html
        assert CANARY not in page.url
        # Redacted outcome highlight is present for denied / revoked rows.
        assert page.locator("tr.tone-red").count() >= 1
    finally:
        context.close()


def test_new_pages_accessible_and_responsive(
    live_full_site: tuple[str, FastAPI, int], browser: Browser
) -> None:
    base, app, _port = live_full_site
    context, page = _new_page(browser, viewport={"width": 390, "height": 844})
    try:
        _setup_and_sign_in(page, base)
        hub = app.state.hub
        vault = hub.vault
        entry = vault.create_entry(
            name="Responsive Entry",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
            allowed_modes={"hub"},
        )
        _token, raw = vault.create_token(
            "responsive-agent", entry_scope="all_active", grants=["request_retirement"]
        )
        hub.maintenance.request_retirement(
            token=vault.authenticate_token(raw), entry_ref=entry.id, reason="responsive check"
        )
        _token2, _raw2 = vault.create_token("plain-token")
        for path in ("/tokens", "/retirement-requests", "/activity"):
            page.goto(base + path)
            overflow = page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth + 1"
            )
            assert overflow, path
            # First Tab lands on the skip link with a visible focus outline.
            page.keyboard.press("Tab")
            outline = page.evaluate(
                "getComputedStyle(document.activeElement).outlineStyle + ' ' + "
                "getComputedStyle(document.activeElement).outlineWidth"
            )
            assert "solid" in outline, path
        # The retirement page shows the named requester and target at narrow width.
        page.goto(base + "/retirement-requests")
        expect(page.locator("article.request-card").first).to_contain_text("responsive-agent")
        expect(page.locator("article.request-card").first).to_contain_text("Responsive Entry")
        # The tokens page permission toggles are reachable and labelled for AT.
        page.goto(base + "/tokens")
        page.click(".token-list a.tool-link")
        page.click("#grants a:has-text('Change')")
        toggle = page.locator("form[data-grant-form] button[type='submit']").first
        expect(toggle).to_be_visible()
        label = toggle.get_attribute("aria-label")
        assert label and " for " in label and toggle.get_attribute("role") == "switch"
        pressed = toggle.get_attribute("aria-checked")
        assert pressed in {"true", "false"}
        assert CANARY not in page.content()
    finally:
        context.close()
