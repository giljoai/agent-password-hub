"""Playwright and HTTP tests for the server-rendered owner website (synthetic data only)."""

from __future__ import annotations

import logging
import re
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI
from playwright.sync_api import Browser, Download, Page, expect, sync_playwright

from password_hub.app import create_app
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "new owner password 42"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"
ROTATED = "SYNTH_ROTATED_SECRET_VALUE_1122334455"


class _ServerThread(threading.Thread):
    def __init__(self, app: FastAPI, sock: socket.socket):
        super().__init__(daemon=True)
        self.server = uvicorn.Server(
            uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off")
        )
        self.sock = sock

    def run(self) -> None:
        self.server.run(sockets=[self.sock])

    def stop(self) -> None:
        self.server.should_exit = True
        self.join(timeout=10)


@pytest.fixture()
def live_site(tmp_path: Path) -> Iterator[tuple[str, FastAPI]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    thread = _ServerThread(app, sock)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", app
    finally:
        thread.stop()
        sock.close()


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(headless=True)
        except Exception:
            instance = playwright.chromium.launch(
                headless=True, executable_path="/usr/bin/google-chrome"
            )
        yield instance
        instance.close()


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


def _new_page(browser: Browser, *, viewport: Any = None) -> Any:
    view: Any = viewport if viewport is not None else {"width": 1280, "height": 900}
    context = browser.new_context(viewport=view, accept_downloads=True)
    page = context.new_page()
    return context, page


def _create_entry(
    page: Page, base: str, name: str, entry_type: str, fields: dict[str, str]
) -> None:
    page.goto(base + "/entries/new")
    page.select_option("#entry_type", entry_type)
    for label, value in fields.items():
        locator = page.locator(f"[name='field__{entry_type}__{label}']")
        locator.fill(value)
    page.fill("#name", name)
    page.click("#entry-form button[type='submit']")
    page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
    expect(page.locator("h1")).to_contain_text(name)


def _open_entry_detail(page: Page, base: str, name: str) -> None:
    page.goto(base + "/entries")
    page.click(f"a:has-text('{name}')")
    page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))


def test_setup_dropdown_types_and_entry_creation(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "ssh_access")
        expect(page.locator("#type-guidance")).to_contain_text(
            "SSH passwords are not supported. Use a key."
        )
        expect(page.locator("[name='field__ssh_access__private_key']")).to_be_visible()
        page.select_option("#entry_type", "database")
        expect(page.locator("[name='field__ssh_access__private_key']")).to_be_hidden()
        expect(page.locator("[name='field__database__password']")).to_be_visible()
        expect(page.locator("#type-guidance")).to_have_text("")

        examples: dict[str, dict[str, str]] = {
            "ssh_access": {
                "host": "host.example.test",
                "username": "deploy",
                "private_key": "SYNTH_SSH_KEY_PLACEHOLDER",
            },
            "sudo_linux_admin": {
                "machine": "host.example.test",
                "account": "deploy",
                "password": "SYNTH_SUDO_PASSWORD",
            },
            "api_key_or_token": {
                "base_url": "https://api.example.test",
                "token": CANARY,
            },
            "database": {
                "host": "db.example.test",
                "port": "5432",
                "database": "synthetic",
                "username": "app",
                "password": "SYNTH_DB_PASSWORD",
            },
            "file_credential": {"file": "{\"synthetic\": true}"},
            "website_login": {
                "url": "https://login.example.test",
                "username": "owner",
                "password": "SYNTH_LOGIN_PASSWORD",
            },
            "recovery_codes": {"codes": "AAAA-BBBB\nCCCC-DDDD"},
            "secure_note": {"note": "Synthetic note text"},
        }
        for entry_type, fields in examples.items():
            name = f"Type {entry_type}"
            _create_entry(page, base, name, entry_type, fields)
        # Other with custom fields.
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "other")
        page.fill("#name", "Type other")
        page.locator("input[name='custom_label']").first.fill("custom_secret")
        page.locator("select[name='custom_kind']").first.select_option("secret")
        page.locator("textarea[name='custom_value']").first.fill("SYNTH_CUSTOM_VALUE")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        expect(page.locator("h1")).to_contain_text("Type other")

        page.goto(base + "/entries")
        # List never renders any secret value or canary.
        html = page.content()
        assert CANARY not in html
        assert "SYNTH_DB_PASSWORD" not in html
        assert "SYNTH_SUDO_PASSWORD" not in html
        expect(page.locator("#entries-table tbody tr")).to_have_count(9)
        # Search-as-you-type filters rows.
        page.fill("#entry-search", "database")
        visible_rows = page.locator("#entries-table tbody tr:visible")
        expect(visible_rows).to_have_count(1)
        expect(visible_rows.first).to_contain_text("Type database")
    finally:
        context.close()


def test_search_while_typing_looks_at_all_pages(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    """The list shows 25 entries. A search must also find number 26 and later."""
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        for number in range(40):
            app.state.hub.vault.create_entry(
                name=f"Alpha {number:02}", entry_type="other",
                fields=[{"label": "note", "kind": "plain", "value": "Synthetic"}],
            )
        late = app.state.hub.vault.create_entry(
            name="Zulu / chat", entry_type="other",
            fields=[{"label": "note", "kind": "plain", "value": "Synthetic"}],
        )
        page.goto(base + "/entries")
        rows = page.locator("#entries-table tbody tr")
        expect(rows).to_have_count(25)
        expect(page.locator("#entry-list")).not_to_contain_text("Zulu")
        search = page.locator("#entry-search")
        search.press_sequentially("zulu")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text("Zulu / chat")
        expect(rows.locator("time")).to_contain_text("today")
        expect(page.locator("#entry-count")).to_have_text("1 to 1 of 1 entry")
        expect(search).to_be_focused()
        # Back from the entry opens the same list.
        rows.locator("a").click()
        page.wait_for_url(re.compile(late.id))
        page.go_back()
        expect(rows).to_have_count(1)
        expect(search).to_have_value("zulu")
        search.fill("nothing like this")
        expect(page.locator("#entry-no-match")).to_be_visible()
        # An empty search brings the whole list back, with a page-size choice that works.
        search.fill("")
        expect(rows).to_have_count(25)
        page.select_option("#per-page", "50")
        expect(rows).to_have_count(41)
        search.fill("alpha")
        expect(rows).to_have_count(40)
        # Words typed before the script is ready count too.
        def slow_script(route: Any) -> None:
            page.wait_for_timeout(300)
            route.continue_()

        page.route("**/static/app.js", slow_script)
        page.goto(base + "/entries", wait_until="commit")
        search.fill("zulu")
        expect(rows).to_have_count(1)
        # A lock while the page is open leads to the sign-in page.
        context.clear_cookies()
        search.fill("zulu")
        page.wait_for_url(re.compile("/sign-in"))
    finally:
        context.close()


def _create_ssh_entry(page: Page, base: str, name: str) -> None:
    page.goto(base + "/entries/new")
    page.select_option("#entry_type", "ssh_access")
    page.fill("[name='field__ssh_access__host']", "host.example.test")
    page.fill("[name='field__ssh_access__username']", "deploy")
    page.fill("[name='field__ssh_access__private_key']", "placeholder-private-key")
    page.fill("#name", name)
    page.click("#entry-form button[type='submit']")
    page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))


def _open_connection(page: Page) -> None:
    """The connection card of an entry is closed until the owner opens it."""
    page.goto(page.url.split("?")[0] + "?change=connection")
    page.wait_for_load_state("load")


def test_ssh_page_actions_and_reveal_reauth_rotation_restore(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        context.grant_permissions(["clipboard-read", "clipboard-write"])
        _setup_and_sign_in(page, base)
        _create_ssh_entry(page, base, "SSH server")
        expect(page.locator("h1")).to_contain_text("SSH server")
        _open_connection(page)
        expect(page.locator("body")).to_contain_text("SSH passwords are not supported. Use a key.")
        # Generate key produces public key and copyable agent instruction.
        page.click("[data-ssh-generate]")
        expect(page.locator("#ssh-public-key-text")).to_contain_text("ssh-ed25519")
        expect(page.locator("#ssh-instruction-text")).to_contain_text(
            "Add this public key to the authorized keys for user deploy"
        )
        expect(page.locator("#ssh-instruction-text")).to_contain_text("SSH server")
        page.click("button:has-text('Copy agent instruction')")
        clip = page.evaluate("navigator.clipboard.readText()")
        assert "Add this public key" in clip
        # Setup guide templates are rendered.
        expect(page.locator("body")).to_contain_text("ssh-add -t 300")

        # Create an API entry with canary; list pages never contain it.
        _create_entry(
            page,
            base,
            "Canary API",
            "api_key_or_token",
            {
                "base_url": "https://api.example.test",
                "token": CANARY,
            },
        )
        detail_html = page.content()
        assert CANARY not in detail_html
        assert CANARY not in page.url
        page.goto(base + "/entries")
        assert CANARY not in page.content()
        assert CANARY not in page.url

        # Make the session stale so reveal triggers the reauth flow via /api/v1/auth/reauth.
        _open_entry_detail(page, base, "Canary API")
        state = app.state.hub
        from datetime import UTC, datetime, timedelta

        base_time = datetime.now(UTC)
        state.sessions._clock = lambda: base_time + timedelta(seconds=400)
        page.click("button:has-text('Reveal')")
        expect(page.locator("#reauth-dialog")).to_be_visible()
        page.fill("#reauth-password", PASSWORD)
        page.click("#reauth-submit")
        expect(page.locator("[data-secret-output='token']")).to_have_text(CANARY)
        assert CANARY not in page.url
        state.sessions._clock = lambda: datetime.now(UTC)

        # Rotate the secret and restore the previous version.
        page.goto(page.url.split("?")[0] + "/edit")
        page.fill("[name='field__edit__token']", ROTATED)
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        expect(page.locator("body")).not_to_contain_text(CANARY)
        assert ROTATED not in page.content()
        page.click("button:has-text('Reveal')")
        expect(page.locator("[data-secret-output='token']")).to_have_text(ROTATED)
        page.click("button:has-text('Older versions')")
        expect(page.locator(".versions-panel")).to_contain_text("Version 1")
        # Show old version value.
        page.locator(".version-row").last.locator("button:has-text('Show')").click()
        expect(page.locator(".version-row").last.locator("code")).to_have_text(CANARY)
        # Restore posts asynchronously, then reloads the same URL. Waiting
        # for the old page's load state can fire Reveal before that reload.
        with page.expect_event("load"):
            page.locator(".version-row").last.locator(
                "button:has-text('Restore this version')"
            ).click()
        expect(page.locator("h1")).to_contain_text("Canary API")
        page.click("button:has-text('Reveal')")
        expect(page.locator("[data-secret-output='token']")).to_have_text(CANARY)
    finally:
        context.close()


def test_stale_edit_conflict_tokens_activity_and_settings(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        _create_entry(
            page,
            base,
            "Locked Note",
            "secure_note",
            {"note": CANARY},
        )
        entry_url = page.url.split("?")[0]
        edit_url = entry_url + "/edit"
        page2 = context.new_page()
        page.goto(edit_url)
        page2.goto(edit_url)
        page.fill("#usage_notes", "first edit")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        page2.fill("#usage_notes", "second stale edit")
        page2.click("#entry-form button[type='submit']")
        expect(page2.locator("body")).to_contain_text(
            "This entry changed after you opened the page"
        )
        assert page2.url.endswith("/edit")
        page2.close()

        # Token create shows raw token once and harness snippets, revoke works.
        page.goto(base + "/tokens")
        page.click("[data-choose=create]")
        page.click('[data-client="Claude Code"]')
        page.fill("#token-name", "Claude Code on synthetic")
        page.click("button:has-text('Create token')")
        expect(page.locator("#raw-agent-token")).to_be_visible()
        raw_token = page.locator("#raw-agent-token").inner_text().strip()
        assert raw_token
        for harness in ["Hermes", "Claude Code", "Codex", "OpenCode", "Antigravity"]:
            expect(page.locator("body")).to_contain_text(harness)
        page.goto(base + "/tokens")
        assert raw_token not in page.content()
        page.on("dialog", lambda dialog: dialog.accept())
        page.click(".token-list a.tool-link")
        page.click("button:has-text('Stop this tool')")
        page.wait_for_url("**/tokens?notice=revoked")
        expect(page.locator("body")).to_contain_text("revoked")

        # Activity page shows metadata columns and no canary.
        page.goto(base + "/activity")
        expect(page.locator("h1")).to_contain_text("Activity")
        assert CANARY not in page.content()
        expect(page.locator("body")).to_contain_text("token_created")

        # Settings save works.
        page.goto(base + "/settings#links")
        page.fill("#link_lifetime_seconds", "90")
        page.click("#links button:has-text('Save')")
        page.wait_for_url("**/settings*")
        expect(page.locator("body")).to_contain_text("Action completed")
        assert page.locator("#link_lifetime_seconds").input_value() == "90"
    finally:
        context.close()


def test_import_wizard_preview_corrections_and_confirm(
    live_site: tuple[str, FastAPI], browser: Browser, tmp_path: Path
) -> None:
    base, _app = live_site
    source_dir = tmp_path / "synthetic_import"
    source_dir.mkdir()
    env_file = source_dir / "demo.env"
    env_file.write_text(
        "# Synthetic API credentials\nSERVICE=Demo\nBASE_URL=https://api.example.test\n"
        f"TOKEN={CANARY}\n",
        encoding="utf-8",
    )
    note_file = source_dir / "notes.txt"
    note_file.write_text("Synthetic secure note body", encoding="utf-8")
    original_env = env_file.read_bytes()
    original_note = note_file.read_bytes()

    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/import")
        page.click("text=Or read a folder on the hub computer")
        page.fill("#import-directory", str(source_dir))
        page.click("button:has-text('Preview import')")
        expect(page.locator("h1")).to_contain_text("Review import")
        html = page.content()
        assert CANARY not in html
        expect(page.locator("body")).to_contain_text("len")
        # Rename first, retype second to secure_note, skip nothing.
        proposals = page.locator("section.proposal")
        expect(proposals).to_have_count(2)
        first = proposals.nth(0)
        first.locator("input[name^='name_']").fill("Imported Demo API")
        second = proposals.nth(1)
        second.locator("select[name^='type_']").select_option("secure_note")
        page.click("button:has-text('Save 2 entries')")
        expect(page.locator("h1")).to_contain_text("Import complete")
        expect(page.locator("body")).to_contain_text("Imported Demo API")
        page.goto(base + "/entries")
        expect(page.locator("body")).to_contain_text("Imported Demo API")
        expect(page.locator("body")).to_contain_text("notes")
        assert CANARY not in page.content()
        assert env_file.read_bytes() == original_env
        assert note_file.read_bytes() == original_note
    finally:
        context.close()


def _open_disclosure(page: Page, section_id: str) -> None:
    """Open a disclosure section if it is not already open."""
    if section_id.startswith("disc-settings-"):
        # Settings shows one topic at a time, chosen by the address.
        topic = section_id.removeprefix("disc-settings-")
        page.evaluate("t => { location.hash = t; }", topic)
        expect(page.locator(f"#{topic}")).to_be_visible()
        return
    section = page.locator(f"#{section_id}")
    if section.get_attribute("open") is None:
        section.locator("summary").first.click()


def test_recovery_backup_restore_canary_and_responsive(
    live_site: tuple[str, FastAPI],
    browser: Browser,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    base, app = live_site
    caplog.set_level(logging.DEBUG)
    context, page = _new_page(browser)
    responses: list[str] = []

    def capture(response: Any) -> None:
        try:
            if "/api/v1/entries" in response.url or response.url.endswith("/entries"):
                responses.append(response.text())
        except Exception:
            pass

    page.on("response", capture)
    try:
        recovery_key = _setup_and_sign_in(page, base)
        _create_entry(
            page,
            base,
            "Restore Me",
            "api_key_or_token",
            {
                "base_url": "https://api.example.test",
                "token": CANARY,
            },
        )
        # Download backup through the website button.
        page.goto(base + "/settings")
        _open_disclosure(page, "disc-settings-backup")
        with page.expect_download() as download_info:
            page.click("[data-download-backup]")
        download: Download = download_info.value
        backup_path = tmp_path / "backup.gphbackup"
        download.save_as(str(backup_path))
        assert backup_path.stat().st_size > 0

        # Create another entry after backup, then restore the backup.
        _create_entry(
            page,
            base,
            "After Backup",
            "secure_note",
            {"note": "temporary note"},
        )
        page.goto(base + "/settings")
        _open_disclosure(page, "disc-settings-backup")
        page.set_input_files("#backup-file", str(backup_path))
        page.fill("#backup-password", PASSWORD)
        page.check("form#restore-form input[name='confirm']")
        page.click("button:has-text('Restore backup')")
        page.wait_for_url("**/sign-in*")
        page.fill("#password", PASSWORD)
        page.click("button[type='submit']")
        page.wait_for_url("**/entries")
        expect(page.locator("body")).to_contain_text("Restore Me")
        expect(page.locator("body")).not_to_contain_text("After Backup")

        # Recovery with the original recovery key sets a new password and key.
        page.goto(base + "/recover")
        page.fill("#recovery_key", recovery_key)
        page.fill("#new_password", NEW_PASSWORD)
        page.fill("#new_password_again", NEW_PASSWORD)
        page.click("button[type='submit']")
        expect(page.locator("h1")).to_contain_text("new recovery key")
        new_recovery_key = page.locator("#recovery-key-value").inner_text().strip()
        assert new_recovery_key and new_recovery_key != recovery_key
        page.check("#recovery-key-stored")
        page.click("text=Finish and sign in")
        page.fill("#password", NEW_PASSWORD)
        page.click("button[type='submit']")
        page.wait_for_url("**/entries")

        # Canary absent from list payloads, page source, history URL and logs.
        page.goto(base + "/entries")
        assert CANARY not in page.content()
        assert CANARY not in page.url
        assert all(CANARY not in body for body in responses)
        assert CANARY not in caplog.text
        assert CANARY not in str(app.state.hub.vault.list_entries())

        # Narrow layout and visible keyboard focus.
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(base + "/entries")
        overflow = page.evaluate(
            "document.documentElement.scrollWidth <= window.innerWidth + 1"
        )
        assert overflow
        page.keyboard.press("Tab")
        outline = page.evaluate(
            "getComputedStyle(document.activeElement).outlineStyle + ' ' + "
            "getComputedStyle(document.activeElement).outlineWidth"
        )
        assert "solid" in outline
        assert page.locator(".nav").is_visible()
    finally:
        context.close()


def test_custom_csrf_cookie_name_used_by_js_actions(
    tmp_path: Path, browser: Browser
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
            csrf_cookie_name="custom_csrf",
        )
    )
    thread = _ServerThread(app, sock)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        assert any(cookie["name"] == "custom_csrf" for cookie in context.cookies())
        assert not any(cookie["name"] == "gph_csrf" for cookie in context.cookies())
        _create_entry(
            page,
            base,
            "Custom CSRF API",
            "api_key_or_token",
            {
                "base_url": "https://api.example.test",
                "token": CANARY,
            },
        )
        page.click("button:has-text('Reveal')")
        expect(page.locator("[data-secret-output='token']")).to_have_text(CANARY)
        assert CANARY not in page.url
    finally:
        context.close()
        thread.stop()
        sock.close()


@pytest.mark.parametrize(
    ("entry_type", "setting", "save_label"),
    [
        ("api_key_or_token", "allow_writes", "Save"),
        ("ssh_access", "allow_sudo", "Save SSH settings"),
    ],
)
def test_operation_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser,
    entry_type: str, setting: str, save_label: str,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        if entry_type == "ssh_access":
            _create_ssh_entry(page, base, "Checkbox SSH")
        else:
            _create_entry(page, base, "Checkbox API", entry_type, {
                "base_url": "https://api.example.test", "token": CANARY,
            })
        detail_url = page.url.split("?")[0]
        entry_id = detail_url.rsplit("/", 1)[1]
        if entry_type == "ssh_access":
            _open_connection(page)
        else:
            vault = app.state.hub.vault
            vault.update_entry(
                entry_id, expected_revision=vault.get_entry(entry_id).revision,
                allowed_modes={"hub"}, clear_allowed_token_ids=True,
            )
        for enabled in (True, False):
            if entry_type == "ssh_access":
                _open_disclosure(page, "disc-ssh-settings")
            else:
                page.goto(detail_url + "?change=access")
            page.locator(f"input[name='{setting}']").set_checked(enabled)
            with page.expect_navigation(wait_until="load"):
                page.get_by_role("button", name=save_label, exact=True).click()
            if entry_type == "ssh_access":
                page.reload()
            else:
                page.goto(detail_url + "?change=access")
            expect(page.locator(f"input[name='{setting}']")).to_be_checked(checked=enabled)
            entry = app.state.hub.vault.get_entry(entry_id)
            assert next(f.value for f in entry.fields if f.label == setting) == str(enabled).lower()
    finally:
        context.close()


@pytest.mark.parametrize(
    "setting", ["address_binding_enabled", "show_owner_only_metadata", "key_file_enabled"]
)
def test_settings_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser, tmp_path: Path, setting: str,
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        topic = "startup" if setting == "key_file_enabled" else "links"
        page.goto(base + f"/settings#{topic}")
        for enabled in (True, False):
            if setting == "key_file_enabled":
                page.fill("#key_file_path", str(tmp_path / "synthetic-startup.key"))
            page.locator(f"input[name='{setting}']").set_checked(enabled)
            with page.expect_navigation(wait_until="load"):
                page.locator(f"#{topic}").get_by_role("button", name="Save", exact=True).click()
            assert page.url.endswith(f"#{topic}")
            assert "notice=saved" in page.url
            page.reload()
            expect(page.locator(f"input[name='{setting}']")).to_be_checked(checked=enabled)
    finally:
        context.close()


@pytest.mark.parametrize("mode", ["hub", "fetch"])
def test_entry_mode_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser, mode: str,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        _create_entry(page, base, "Checkbox modes", "api_key_or_token", {
            "base_url": "https://api.example.test", "token": CANARY,
        })
        detail_url = page.url.split("?")[0]
        entry_id = detail_url.rsplit("/", 1)[1]
        for enabled in (True, False):
            page.goto(detail_url + "/edit")
            page.check("input[name='who'][value='all']")
            # The form asks for at least one way to use the entry.
            other = "fetch" if mode == "hub" else "hub"
            page.check(f"input[name='modes'][value='{mode if enabled else other}']")
            page.uncheck(f"input[name='modes'][value='{other if enabled else mode}']")
            with page.expect_navigation(wait_until="load"):
                page.get_by_role("button", name="Save changes", exact=True).click()
            assert "/edit" not in page.url
            page.goto(detail_url + "/edit")
            page.reload()
            expect(page.locator(f"input[name='modes'][value='{mode}']")).to_be_checked(
                checked=enabled
            )
            assert (mode in app.state.hub.vault.get_entry(entry_id).allowed_modes) is enabled
    finally:
        context.close()


def test_entry_agent_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        token, _ = app.state.hub.vault.create_token("Checkbox agent", entry_scope="all_active")
        _create_entry(page, base, "Checkbox access", "api_key_or_token", {
            "base_url": "https://api.example.test", "token": CANARY,
        })
        detail_url = page.url.split("?")[0]
        entry_id = detail_url.rsplit("/", 1)[1]
        selector = f"input[name='allowed_token_ids'][value='{token.id}']"
        for enabled in (True, False):
            page.goto(detail_url + "/edit")
            page.check("input[name='who'][value='chosen']")
            page.locator(selector).set_checked(enabled)
            with page.expect_navigation(wait_until="load"):
                page.get_by_role("button", name="Save changes", exact=True).click()
            page.goto(detail_url + "/edit")
            page.reload()
            expect(page.locator(selector)).to_be_checked(checked=enabled)
            expect(page.locator(
                f"input[name='who'][value='{'chosen' if enabled else 'none'}']"
            )).to_be_checked()
            assert app.state.hub.vault.get_entry(entry_id).allowed_token_ids == (
                [token.id] if enabled else []
            )
    finally:
        context.close()


def test_retired_filter_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser,
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        vault = _app.state.hub.vault
        entry = vault.create_entry(
            name="Retired synthetic", entry_type="other",
            fields=[{"label": "note", "kind": "plain", "value": "Synthetic"}],
        )
        vault.retire_entry(entry.id, expected_revision=entry.revision)
        # Retired entries left the Entries list. Settings has their own list.
        page.goto(base + "/entries")
        expect(page.locator("body")).not_to_contain_text("Retired synthetic")
        expect(page.locator("input[name='include_retired']")).to_have_count(0)
        page.goto(base + "/settings")
        page.click(".topics a[href='/settings/retired']")
        page.wait_for_url("**/settings/retired")
        page.reload()
        expect(page.locator("table[aria-label='Retired entries']")).to_contain_text(
            "Retired synthetic"
        )
        with page.expect_navigation(wait_until="load"):
            page.get_by_role("button", name="Bring back Retired synthetic").click()
        page.goto(base + "/entries")
        expect(page.locator("#entries-table")).to_contain_text("Retired synthetic")
    finally:
        context.close()


@pytest.mark.parametrize(
    "setting",
    ["entry_limit", "create_entry", "update_entry_metadata", "rotate_secret", "request_retirement"],
)
def test_token_creation_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser, setting: str,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        entry = app.state.hub.vault.create_entry(
            name="Checkbox token target", entry_type="other",
            fields=[{"label": "note", "kind": "plain", "value": "Synthetic"}],
            allowed_modes={"hub", "fetch"}, allowed_token_ids=None,
        )
        for enabled in (True, False):
            page.goto(base + "/tokens")
            page.click("[data-choose=create]")
            page.click('[data-client="Codex"]')
            page.fill("#token-name", f"Checkbox {setting} {enabled}")
            if setting == "entry_limit":
                checkbox = page.locator(f"input[name='entry_limit'][value='{entry.id}']")
            else:
                _open_disclosure(page, "disc-token-grants")
                checkbox = page.locator(f"input[name='grants'][value='{setting}']")
            # Exercise both directions even when the form starts unchecked.
            checkbox.check()
            checkbox.set_checked(enabled)
            with page.expect_navigation(wait_until="load"):
                page.get_by_role("button", name="Create token", exact=True).click()
            token_id = page.locator("#private-token").get_attribute("data-created-id")
            assert token_id
            page.goto(f"{base}/tokens/{token_id}?change=grants")
            page.reload()
            token = next(t for t in app.state.hub.vault.list_tokens() if t.id == token_id)
            if setting == "entry_limit":
                assert token.entry_limit == ([entry.id] if enabled else [])
                expect(page.locator("#entries .fact-line")).to_contain_text(
                    "1 of 1 entry" if enabled else "0 of 1 entry"
                )
            else:
                assert token.grants[setting] is enabled
                button = page.locator(
                    f"form[data-grant-form]:has(input[name='scope'][value='{setting}']) button"
                )
                expect(button).to_have_attribute("aria-checked", str(enabled).lower())
                # The tool page also persists the opposite state after saving.
                with page.expect_navigation(wait_until="load"):
                    button.click()
                page.goto(f"{base}/tokens/{token_id}?change=grants")
                page.reload()
                expect(button).to_have_attribute("aria-checked", str(not enabled).lower())
    finally:
        context.close()


def test_add_entry_tool_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        keep, _ = app.state.hub.vault.create_token("Always selected", entry_scope="all_active")
        target, _ = app.state.hub.vault.create_token("Toggle selection", entry_scope="all_active")
        for enabled in (True, False):
            page.goto(base + "/entries/new")
            page.click("[data-type-tile='other']")
            form = page.locator("#entry-form")
            page.fill("#name", f"Quick checkbox {enabled}")
            form.locator("input[name='custom_label']:visible").fill("password")
            form.locator("textarea[name='custom_value']:visible").fill(CANARY)
            page.check("input[name='who'][value='chosen']")
            form.locator(f"input[name='allowed_token_ids'][value='{keep.id}']").check()
            target_box = form.locator(f"input[name='allowed_token_ids'][value='{target.id}']")
            target_box.check()
            target_box.set_checked(enabled)
            with page.expect_navigation(wait_until="load"):
                form.get_by_role("button", name="Save entry", exact=True).click()
            entry = app.state.hub.vault.get_entry_by_name(f"Quick checkbox {enabled}")
            page.goto(base + f"/entries/{entry.id}/edit")
            page.reload()
            expect(page.locator(
                f"input[name='allowed_token_ids'][value='{target.id}']"
            )).to_be_checked(checked=enabled)
            assert set(entry.allowed_token_ids or []) == (
                {keep.id, target.id} if enabled else {keep.id}
            )
    finally:
        context.close()


def test_import_retired_checkbox_save_reload(
    live_site: tuple[str, FastAPI], browser: Browser, tmp_path: Path,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        for enabled in (True, False):
            source = tmp_path / f"import-{enabled}"
            source.mkdir()
            (source / "sample.env").write_text(
                f"SERVICE=Demo\nBASE_URL=https://api.example.test\nTOKEN={CANARY}\n"
            )
            name = f"Imported checkbox {enabled}"
            page.goto(base + "/import")
            page.click("text=Or read a folder on the hub computer")
            page.fill("#import-directory", str(source))
            page.get_by_role("button", name="Preview import", exact=True).click()
            expect(page.locator("section.proposal")).to_have_count(1)
            page.locator("input[name='name_0']").fill(name)
            page.locator("details.import-more").first.evaluate("d => { d.open = true; }")
            page.locator("input[name='retired_0']").check()
            page.locator("input[name='retired_0']").set_checked(enabled)
            page.get_by_role("button", name="Save 1 entry", exact=True).click()
            expect(page.locator("h1")).to_have_text("Import complete")
            entry = next(
                e for e in app.state.hub.vault.list_entries(include_retired=True) if e.name == name
            )
            assert entry.state == ("retired" if enabled else "active")
            page.goto(base + f"/entries/{entry.id}")
            page.reload()
            expect(page.get_by_role(
                "button", name="Bring back" if enabled else "Retire entry", exact=True,
            )).to_be_visible()
    finally:
        context.close()


def test_api_attach_options_save_reload_and_clear(
    live_site: tuple[str, FastAPI], browser: Browser,
) -> None:
    base, app = live_site
    context, page = _new_page(browser)
    values = {
        "header_name": "X-Synthetic-Key", "header_prefix": "Token ",
        "query_param_name": "synthetic_key", "username": "demo\"<b>",
    }

    def save() -> None:
        with page.expect_navigation(wait_until="load"):
            page.get_by_role("button", name="Save connection", exact=True).click()
        page.reload()

    try:
        _setup_and_sign_in(page, base)
        _create_entry(page, base, "Attach options", "api_key_or_token", {
            "base_url": "https://api.example.test", "token": CANARY,
        })
        entry_id = page.url.split("?")[0].rsplit("/", 1)[1]
        _open_connection(page)

        def stored() -> dict[str, str]:
            return {
                f.label: str(f.value) for f in app.state.hub.vault.get_entry(entry_id).fields
                if f.label in values
            }

        # Untouched blank options must not add empty fields to the entry.
        save()
        assert stored() == {}
        # The standard way asks for nothing more. Each other way shows only its own options.
        for name in values:
            expect(page.locator(f"input[name='{name}']")).to_be_hidden()
        needs = {"header": ["header_name", "header_prefix"], "query": ["query_param_name"],
                 "basic": ["username"]}

        def fill(new: dict[str, str]) -> None:
            for mode, names in needs.items():
                page.select_option("#api-attach-mode", mode)
                for name in values:
                    expect(page.locator(f"input[name='{name}']")).to_be_visible(
                        visible=name in names
                    )
                for name in names:
                    page.locator(f"input[name='{name}']").fill(new[name])

        fill(values)
        save()
        for name, value in values.items():
            expect(page.locator(f"input[name='{name}']")).to_have_value(value)
        # An unrelated save keeps every option.
        page.fill("#api-base-url", "https://other.example.test")
        save()
        assert stored() == values
        fill(dict.fromkeys(values, ""))
        save()
        for name in values:
            expect(page.locator(f"input[name='{name}']")).to_have_value("")
        assert not any(stored().values())
    finally:
        context.close()
