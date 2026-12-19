"""Browser tests for the compact disclosure UI (synthetic data only).

Covers the acceptance behaviors that only exist after the change: keyboard
operable disclosures, the shared Expand all control gated until the script
binds, required and errored sections opening even when previously closed,
presentation-only persistence under one allowlisted storage key, and sticky
primary actions that stay usable at narrow width.
"""

from __future__ import annotations

import json
import re
import socket
import threading
from collections.abc import Iterator
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI
from playwright.sync_api import Browser, Page, Route, expect, sync_playwright

from password_hub.app import create_app
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"

ALLOWED_DISCLOSURE_IDS = {
    "disc-entry-details",
    "disc-entry-access",
    "disc-entry-custom",
    "disc-entry-custom-edit",
    "disc-entry-metadata",
    "disc-ssh-import",
    "disc-ssh-templates",
    "disc-ssh-settings",
    "disc-ssh-run",
    "disc-api-advanced",
    "disc-api-call",
    "disc-settings-limits",
    "disc-settings-startup",
    "disc-settings-password",
    "disc-settings-backup",
    "disc-settings-tls",
    "disc-token-scope",
    "disc-token-grants",
    "disc-token-permissions",
    "disc-import-help",
}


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
def live_site(tmp_path: Any) -> Iterator[tuple[str, FastAPI]]:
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


def _setup_and_sign_in(page: Page, base: str) -> None:
    page.goto(base + "/setup")
    page.fill("#password", PASSWORD)
    page.check("input[name='confirm_recovery_key_stored']")
    page.click("button[type='submit']")
    page.click("text=Continue to sign in")
    page.fill("#password", PASSWORD)
    page.click("button[type='submit']")
    page.wait_for_url("**/entries")


def _disclosure_states(page: Page) -> dict[str, bool]:
    states = page.evaluate(
        "() => Object.fromEntries("
        "Array.from(document.querySelectorAll('[data-disclosure]'))"
        ".map((d) => [d.id, d.open]))"
    )
    assert isinstance(states, dict)
    assert all(isinstance(key, str) and isinstance(value, bool) for key, value in states.items())
    return states


def test_keyboard_expand_all_and_reload(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")

        # Expand all is hidden and disabled until app.js binds, then usable.
        expect(page.locator("#expand-all")).to_be_visible()
        expect(page.locator("#expand-all")).to_be_enabled()
        assert page.locator("#expand-all").get_attribute("aria-expanded") == "false"

        # Keyboard: focus the summary and toggle with Enter, then Space.
        summary = page.locator("summary:has-text('More details')")
        summary.focus()
        page.keyboard.press("Enter")
        expect(page.locator("#disc-entry-details")).to_have_attribute("open", "")
        page.keyboard.press("Enter")
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
        summary.focus()
        page.keyboard.press("Space")
        expect(page.locator("#disc-entry-details")).to_have_attribute("open", "")

        # Expand all opens displayed disclosures without touching hidden types.
        page.click("#expand-all")
        states = _disclosure_states(page)
        assert states == {
            "disc-entry-details": True,
            "disc-entry-access": True,
            "disc-entry-custom": False,
        }
        assert page.locator("#expand-all").inner_text() == "Collapse all"
        expect(page.locator("#expand-all")).to_have_attribute("aria-expanded", "true")
        summary.click()
        expect(page.locator("#expand-all")).to_have_text("Expand all")
        summary.click()
        page.click("#expand-all")
        states = _disclosure_states(page)
        assert states and not any(states.values())
        assert page.locator("#expand-all").inner_text() == "Expand all"

        # Presentation state persists across reloads for fixed sections only.
        page.locator("#disc-entry-details summary").click()
        page.wait_for_function(
            "() => JSON.parse(localStorage.getItem('gph-disclosures') || '{}')"
            "['disc-entry-details'] === true"
        )
        page.reload()
        page.wait_for_load_state("load")
        expect(page.locator("#disc-entry-details")).to_have_attribute("open", "")

        # Closing again persists the closed state too.
        page.locator("#disc-entry-details summary").click()
        page.wait_for_function(
            "() => JSON.parse(localStorage.getItem('gph-disclosures') || '{}')"
            "['disc-entry-details'] === false"
        )
        page.reload()
        page.wait_for_load_state("load")
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
    finally:
        context.close()


def test_poisoned_storage_keys_are_ignored(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        page.add_init_script(
            """
            try {
              localStorage.setItem('gph-disclosures', JSON.stringify({
                'disc-entry-details': 'not-a-boolean',
                'row-7': true,
                'disc-fake-section': true,
                'disc-entry-access': true
              }));
            } catch (err) { /* ignore */ }
            """
        )
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        # Valid boolean for a fixed id is restored; everything else is dropped,
        # including unknown disc-* ids that are not in the allowlist.
        expect(page.locator("#disc-entry-access")).to_have_attribute("open", "")
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
        # The next toggle rewrites the stored state without the junk keys.
        page.locator("#disc-entry-details summary").click()
        page.wait_for_function(
            "() => { try { return JSON.parse(localStorage.getItem('gph-disclosures') || '{}')"
            "['disc-entry-details'] === true; } catch (err) { return false; } }"
        )
        stored = page.evaluate("() => localStorage.getItem('gph-disclosures') || '{}'")
        assert "row-7" not in stored
        assert "disc-fake-section" not in stored
        assert "disc-entry-details" in stored
    finally:
        context.close()


def test_server_error_force_open_beats_stored_closed(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        page.add_init_script(
            """
            try {
              localStorage.setItem(
                'gph-disclosures', JSON.stringify({'disc-entry-access': false}));
            } catch (err) { /* ignore */ }
            """
        )
        _setup_and_sign_in(page, base)
        # Create the entry once, then submit the same name again: the server
        # re-renders with a duplicate-name error. The error banner is outside
        # every disclosure, so the force-open marker must win over the stored
        # closed state.
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Synthetic")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Force Open Probe")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Synthetic")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Force Open Probe")
        expect(page.locator("#disc-entry-access")).not_to_have_attribute("open", "")
        page.click("#entry-form button[type='submit']")
        page.wait_for_load_state("load")
        expect(page.locator("body")).to_contain_text("already exists")
        expect(page.locator("#disc-entry-access")).to_have_attribute("open", "")
        expect(page.locator("#disc-entry-details")).to_have_attribute("open", "")
    finally:
        context.close()


def test_section_anchor_opens_closed_disclosure(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-backup")).not_to_have_attribute("open", "")
        page.click("a[href='#backup']")
        expect(page.locator("#disc-settings-backup")).to_have_attribute("open", "")
        # A malformed fragment must not break the disclosure machinery.
        page.goto(base + "/settings#%zz")
        page.wait_for_load_state("load")
        expect(page.locator("#expand-all")).to_be_enabled()
    finally:
        context.close()


def test_storage_unavailable_degrades_gracefully(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    errors: list[str] = []
    try:
        page.add_init_script(
            """
            Object.defineProperty(window, 'localStorage', {
              get() { throw new Error('storage blocked'); }
            });
            """
        )
        page.on(
            "pageerror", lambda exc: errors.append(str(exc))
        )
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        # Disclosures still toggle without storage.
        page.locator("#disc-entry-details summary").click()
        expect(page.locator("#disc-entry-details")).to_have_attribute("open", "")
        page.locator("#disc-entry-details summary").click()
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
        assert errors == []
    finally:
        context.close()


def test_error_and_required_sections_open(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)

        # Server-side error: a duplicate entry name re-renders the form with
        # every disclosure open, even ones stored closed.
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "secure_note")
        page.fill("[name='field__secure_note__note']", "first")
        page.fill("#name", "Duplicate Target")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "secure_note")
        page.fill("[name='field__secure_note__note']", "second")
        page.fill("#name", "Duplicate Target")
        page.click("#entry-form button[type='submit']")
        page.wait_for_load_state("load")
        expect(page.locator("body")).to_contain_text("already exists")
        states = _disclosure_states(page)
        assert states and all(states.values())

        # Client-side: a required control inside a closed disclosure (the SSH
        # run command) opens its section and takes focus on invalid.
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "ssh_access")
        page.fill("[name='field__ssh_access__host']", "host.example.test")
        page.fill("[name='field__ssh_access__username']", "deploy")
        page.fill("[name='field__ssh_access__private_key']", "SYNTH_KEY_PLACEHOLDER")
        page.fill("#name", "Invalid Target")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        expect(page.locator("#disc-ssh-run")).not_to_have_attribute("open", "")
        page.evaluate(
            "() => document.querySelector('#disc-ssh-run form').requestSubmit()"
        )
        expect(page.locator("#disc-ssh-run")).to_have_attribute("open", "")
        assert page.evaluate("() => document.activeElement && document.activeElement.id") == (
            "ssh-run-command"
        )
    finally:
        context.close()


def test_sticky_actions_and_entries_home_intact(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser, viewport={"width": 390, "height": 844})
    try:
        _setup_and_sign_in(page, base)

        # Entries stays the home page with its table and primary action.
        page.goto(base + "/entries")
        expect(page.locator("h1")).to_contain_text("Entries")
        expect(page.locator("a:has-text('Add entry')")).to_be_visible()

        # The sticky action bar is visible on a narrow viewport and the
        # submit button stays reachable while the form scrolls.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        bar = page.locator("#entry-form .sticky-actions")
        expect(bar).to_be_visible()
        submit = page.locator("#entry-form button[type='submit']")
        expect(submit).to_be_visible()
        page.evaluate(
            "() => document.querySelector('#entry-form').scrollIntoView({block: 'end'})"
        )
        page.wait_for_timeout(150)
        box = bar.bounding_box()
        viewport = page.viewport_size
        assert box is not None and viewport is not None
        assert box["y"] + box["height"] <= viewport["height"] + 1
        assert box["y"] + box["height"] > 0

        # Native validation still guards the empty required name.
        page.click("#entry-form button[type='submit']")
        assert page.url.endswith("/entries/new")
    finally:
        context.close()


def _new_page(browser: Browser, *, viewport: Any = None) -> Any:
    view: Any = viewport if viewport is not None else {"width": 1280, "height": 900}
    context = browser.new_context(viewport=view, accept_downloads=True)
    page = context.new_page()
    return context, page


def _assert_control_clear_of_sticky_bar(
    field: dict[str, float], bar: dict[str, float]
) -> None:
    overlap = (
        field["y"] + field["height"] > bar["y"] + 0.5
        and field["y"] < bar["y"] + bar["height"] - 0.5
    )
    assert not overlap, f"focused control overlaps sticky bar: field={field} bar={bar}"


def test_one_storage_key_allowlisted_booleans_and_no_canary(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    writes: list[list[str]] = []
    marker = "__VERIFY_STORAGE_WRITE__"
    try:
        page.on(
            "console",
            lambda msg: (
                writes.append(json.loads(msg.text[len(marker):]))
                if msg.text.startswith(marker)
                else None
            ),
        )
        page.add_init_script(
            """
            (() => {
              const proto = Storage.prototype;
              const setItem = proto.setItem;
              const removeItem = proto.removeItem;
              proto.setItem = function (key, value) {
                console.log("__VERIFY_STORAGE_WRITE__" + JSON.stringify(
                  ["set", String(key), String(value)]));
                return setItem.apply(this, arguments);
              };
              proto.removeItem = function (key) {
                console.log("__VERIFY_STORAGE_WRITE__" + JSON.stringify(
                  ["remove", String(key)]));
                return removeItem.apply(this, arguments);
              };
            })();
            """
        )
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-entry-details")).to_have_count(1)
        page.locator("#disc-entry-details summary").click()
        page.wait_for_function(
            "() => JSON.parse(localStorage.getItem('gph-disclosures') || '{}')"
            "['disc-entry-details'] === true"
        )
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Synthetic")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Storage Hygiene Probe")
        page.fill("#aliases", "alias-marker")
        # Controls inside a closed disclosure must still submit with the form.
        page.locator("#disc-entry-details summary").click()
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        page.wait_for_load_state("load")

        stored_raw = page.evaluate("() => Object.assign({}, localStorage)")
        assert sorted(stored_raw.keys()) == ["gph-disclosures"]
        saved = json.loads(stored_raw["gph-disclosures"])
        assert saved and set(saved) <= ALLOWED_DISCLOSURE_IDS
        assert all(isinstance(value, bool) for value in saved.values())
        assert page.evaluate("() => sessionStorage.length") == 0
        cookie_values = "\n".join(str(c.get("value", "")) for c in context.cookies())
        assert CANARY not in json.dumps(stored_raw)
        assert CANARY not in page.url
        assert CANARY not in cookie_values
        # Every browser-storage write uses the single explicit data key; no
        # transient probe key (including on pages with no disclosures).
        written_keys = {op[1] for op in writes}
        assert written_keys <= {"gph-disclosures"}, written_keys
        assert "gph-disclosures" in written_keys
    finally:
        context.close()


def test_server_error_sections_open_without_javascript(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    setup_context, setup_page = _new_page(browser)
    try:
        _setup_and_sign_in(setup_page, base)
    finally:
        setup_context.close()

    context = browser.new_context(
        java_script_enabled=False, viewport={"width": 1280, "height": 900}
    )
    page = context.new_page()
    try:
        page.goto(base + "/sign-in")
        page.fill("#password", PASSWORD)
        page.click("button[type='submit']")
        page.wait_for_url("**/entries")
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-startup")).to_have_count(1)
        expect(page.locator("#disc-settings-startup")).not_to_have_attribute("open", "")
        page.locator("#disc-settings-startup summary").click()
        expect(page.locator("#disc-settings-startup")).to_have_attribute("open", "")
        expect(page.locator("#key_file_path")).to_be_visible()
        assert page.input_value("#key_file_path") == ""
        page.check("input[name='key_file_enabled']")
        page.click("button:has-text('Save settings')")
        page.wait_for_load_state("load")
        expect(page.locator(".alert-error")).to_contain_text("A key-file path is required")
        # The server must render the errored section open, not rely on JS to
        # re-open it after load (script-disabled and failed-script flows).
        expect(page.locator("#disc-settings-startup")).to_have_attribute("open", "")
        expect(page.locator("#key_file_path")).to_be_visible()
    finally:
        context.close()


def test_api_runner_validation_reopens_closed_section(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Synthetic")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Runner validation")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        panel = page.locator("#disc-api-call")
        panel.locator("summary").click()
        page.fill("#call-method", "BAD METHOD")
        panel.locator("summary").click()
        with page.expect_response("**/api-call") as response_info:
            panel.locator("form").evaluate("(form) => form.requestSubmit()")
        assert response_info.value.status == 400
        output = page.locator("#api-call-output")
        expect(output).to_contain_text("Invalid HTTP method")
        expect(output).to_be_visible()
    finally:
        context.close()


def test_restore_rejection_reopens_closed_backup_panel(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/settings")
        backup = page.locator("#disc-settings-backup")
        backup.locator("summary").click()
        page.locator("#backup-file").set_input_files(
            {
                "name": "synthetic.gphbackup",
                "mimeType": "application/octet-stream",
                "buffer": b"fixture",
            }
        )
        restore_form = page.locator("#restore-form")
        restore_form.locator("input[name='confirm']").check()

        def reject(route: Route) -> None:
            assert route.request.headers.get("x-csrf-token")
            backup.locator("summary").click()
            expect(backup).not_to_have_attribute("open", "")
            route.fulfill(status=400, json={"error": {"message": "Synthetic restore rejection"}})

        page.route("**/api/v1/backup/restore", reject)
        restore_form.locator("button[type='submit']").click()
        feedback = page.locator("#restore-message")
        expect(feedback).to_have_text("Synthetic restore rejection")
        expect(feedback).to_be_visible()
    finally:
        context.close()


def test_sticky_bars_do_not_cover_focused_controls_at_narrow_width(
    live_site: tuple[str, FastAPI], browser: Browser, tmp_path: Any
) -> None:
    base, _app = live_site
    context, page = _new_page(browser, viewport={"width": 390, "height": 844})
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-startup")).to_have_count(1)
        bar = page.locator(".sticky-actions").first
        expect(bar).to_be_visible()
        assert page.evaluate(
            "() => document.documentElement.scrollWidth <= window.innerWidth"
        )
        page.locator("#disc-settings-startup summary").click()
        page.locator("input[name='key_file_enabled']").focus()
        page.keyboard.press("Tab")
        page.wait_for_timeout(150)
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.id"
        ) == "key_file_path"
        field_box = page.locator("#key_file_path").bounding_box()
        bar_box = bar.bounding_box()
        assert field_box is not None and bar_box is not None
        _assert_control_clear_of_sticky_bar(field_box, bar_box)

        source_dir = tmp_path / "synthetic_import_sticky"
        source_dir.mkdir()
        (source_dir / "one.env").write_text(
            "SERVICE=One\nBASE_URL=https://api.example.test\nTOKEN=" + CANARY + "\n",
            encoding="utf-8",
        )
        (source_dir / "two.env").write_text(
            "SERVICE=Two\nBASE_URL=https://api.example.test\nTOKEN=" + CANARY + "\n",
            encoding="utf-8",
        )
        page.goto(base + "/import")
        page.fill("#import-directory", str(source_dir))
        page.click("button:has-text('Preview import')")
        expect(page.locator("h1")).to_contain_text("Review import")
        page.wait_for_load_state("load")
        import_bar = page.locator(".sticky-actions").first
        expect(import_bar).to_be_visible()
        assert page.evaluate(
            "() => document.documentElement.scrollWidth <= window.innerWidth"
        )
        merge_select = page.locator("select[name='merge_into_1']")
        expect(merge_select).to_have_count(1)
        # Place the select behind the bar, then focus it like keyboard Tab.
        page.evaluate(
            """() => {
              const el = document.querySelector("select[name='merge_into_1']");
              const r = el.getBoundingClientRect();
              window.scrollBy(0, r.top - 720);
            }"""
        )
        page.wait_for_timeout(100)
        page.evaluate(
            "() => document.querySelector(\"select[name='merge_into_1']\").focus()"
        )
        page.wait_for_timeout(150)
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.name"
        ) == "merge_into_1"
        field_box = merge_select.bounding_box()
        bar_box = import_bar.bounding_box()
        assert field_box is not None and bar_box is not None
        _assert_control_clear_of_sticky_bar(field_box, bar_box)
    finally:
        context.close()


def test_anchor_targets_visible_focusable_and_hashchange_opens(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-limits")).to_have_count(1)
        limits_target = page.locator("#limits")
        expect(limits_target).to_be_visible()
        box = limits_target.bounding_box()
        assert box is not None and box["width"] > 0 and box["height"] > 0
        assert limits_target.evaluate(
            "el => { el.focus(); return document.activeElement === el; }"
        ) is True

        page.goto(base + "/entries")
        page.goto(base + "/settings#backup")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-backup")).to_have_attribute("open", "")

        page.goto(base + "/entries")
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        expect(page.locator("#disc-settings-tls")).not_to_have_attribute("open", "")
        page.evaluate("() => { location.hash = '#tls'; }")
        expect(page.locator("#disc-settings-tls")).to_have_attribute("open", "")

        page.goto(base + "/entries")
        page.goto(base + "/settings")
        page.wait_for_load_state("load")
        page.click("a[href='#limits']")
        expect(page.locator("#disc-settings-limits")).to_have_attribute("open", "")
        page.goto(base + "/entries")
        page.goto(base + "/settings#%zz")
        page.wait_for_load_state("load")
        expect(page.locator("#expand-all")).to_be_enabled()
    finally:
        context.close()


def test_expand_all_state_tracks_individual_toggles(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_page(browser)
    try:
        _setup_and_sign_in(page, base)
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        expand = page.locator("#expand-all")
        expect(expand).to_have_count(1)
        expect(expand).to_be_visible()
        expect(expand).to_be_enabled()
        page.click("#expand-all")
        expect(expand).to_have_text("Collapse all")
        assert expand.get_attribute("aria-expanded") == "true"
        page.locator("#disc-entry-details summary").click()
        expect(page.locator("#disc-entry-details")).not_to_have_attribute("open", "")
        expect(expand).to_have_text("Expand all")
        assert expand.get_attribute("aria-expanded") == "false"
        page.click("#expand-all")
        expect(expand).to_have_text("Collapse all")
        assert expand.get_attribute("aria-expanded") == "true"
    finally:
        context.close()
