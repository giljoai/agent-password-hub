from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from password_hub import (
    AuthError,
    FetchLinkService,
    HubSettings,
    LinkGoneError,
    RateLimiter,
    SessionService,
    SettingsService,
    Vault,
    all_types,
    ensure_tls,
    get_type,
    use_owner_certificate,
)
from password_hub.errors import NotFoundError, ValidationError
from password_hub.models import Entry
from password_hub.settings import (
    DEFAULT_SERVER_INSTRUCTIONS,
    MAX_LINK_LIFETIME_SECONDS,
    MIN_LINK_LIFETIME_SECONDS,
)

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"


def make_api_entry(vault: Vault) -> Entry:
    entry = vault.create_entry(
        name="EXAMPLE_API",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Example API"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {"label": "token", "kind": "secret", "value": CANARY},
        ],
    )
    return entry


class MutableClock:
    def __init__(self, start: datetime | None = None):
        self.now = start or datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now = self.now + timedelta(seconds=seconds)


def test_migration_adds_foundation_tables(vault: Vault) -> None:
    db = vault._require_unlocked()
    assert db.schema_version == 9
    tables = {
        r["name"]
        for r in db.query("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    assert {"settings", "owner_sessions", "fetch_links", "ssh_host_keys"} <= tables
    assert {
        "token_grants",
        "mcp_deposits",
        "retirement_requests",
        "deposit_invalidations",
    } <= tables


def test_settings_defaults_and_validation(vault: Vault) -> None:
    svc = SettingsService(vault)
    settings = svc.get()
    assert isinstance(settings, HubSettings)
    assert settings.server_instructions == DEFAULT_SERVER_INSTRUCTIONS
    assert "search here" in settings.server_instructions
    assert settings.link_lifetime_seconds == 60
    assert settings.address_binding_enabled is True
    assert settings.limits["fetch_per_ip_per_minute"] >= 1

    updated = svc.update(
        server_instructions="Use the hub first.",
        link_lifetime_seconds=MIN_LINK_LIFETIME_SECONDS,
        address_binding_enabled=False,
        limits={"fetch_per_link_per_minute": 3},
    )
    assert updated.server_instructions == "Use the hub first."
    assert updated.link_lifetime_seconds == 15
    assert updated.address_binding_enabled is False
    assert updated.limits["fetch_per_link_per_minute"] == 3

    svc.set_link_lifetime_seconds(MAX_LINK_LIFETIME_SECONDS)
    assert svc.get_link_lifetime_seconds() == 300
    with pytest.raises(ValidationError):
        svc.set_link_lifetime_seconds(14)
    with pytest.raises(ValidationError):
        svc.set_link_lifetime_seconds(301)
    with pytest.raises(ValidationError):
        svc.set_link_lifetime_seconds(True)
    with pytest.raises(ValidationError):
        svc.set_server_instructions("   ")
    with pytest.raises(ValidationError):
        svc.update(address_binding_enabled="yes")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        svc.set_limits({"x": -1})
    with pytest.raises(ValidationError):
        svc.set_limits({"x": True})


def test_sessions_lifecycle_csrf_and_idle_timeout(vault: Vault) -> None:
    clock = MutableClock()
    sessions = SessionService(vault, idle_timeout_seconds=60, clock=clock)
    creds = sessions.create()
    assert creds.session_token not in creds.record.session_id_hash
    assert len(creds.record.session_id_hash) == 64
    assert creds.csrf_token

    record = sessions.verify(creds.session_token)
    assert record.session_epoch == vault.session_epoch
    assert sessions.verify_csrf(creds.session_token, creds.csrf_token) is True
    assert sessions.verify_csrf(creds.session_token, "wrong") is False
    assert sessions.verify_csrf("not-a-session", creds.csrf_token) is False

    assert sessions.requires_reauth(creds.session_token, max_age_seconds=10) is False
    clock.advance(30)
    assert sessions.requires_reauth(creds.session_token, max_age_seconds=10) is True
    refreshed = sessions.mark_reauthenticated(creds.session_token)
    assert refreshed.reauth_at == refreshed.last_seen_at
    assert sessions.requires_reauth(creds.session_token, max_age_seconds=10) is False

    clock.advance(61)
    with pytest.raises(AuthError):
        sessions.verify(creds.session_token)
    with pytest.raises(AuthError):
        sessions.verify("unknown-session")

    other = sessions.create()
    sessions.delete(other.session_token)
    with pytest.raises(AuthError):
        sessions.verify(other.session_token)
    sessions.delete("missing")


def test_sessions_invalidate_all_on_epoch_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "epoch.db"
    created, _ = Vault.create(path, PASSWORD)
    sessions = SessionService(created)
    creds = sessions.create()
    assert sessions.verify(creds.session_token).session_epoch == created.session_epoch

    created.lock()
    created.unlock(PASSWORD)
    with pytest.raises(AuthError):
        sessions.verify(creds.session_token)
    # Epoch mismatch cleared every stored session.
    db = created._require_unlocked()
    assert db.query_one("SELECT count(*) AS c FROM owner_sessions")["c"] == 0
    created.lock()


def test_sessions_purge_expired(vault: Vault) -> None:
    clock = MutableClock()
    sessions = SessionService(vault, idle_timeout_seconds=10, clock=clock)
    sessions.create()
    clock.advance(20)
    assert sessions.purge_expired() == 1
    assert sessions.purge_expired() == 0


def test_fetch_link_issue_redeem_single_use_and_no_value_storage(vault: Vault) -> None:
    entry = make_api_entry(vault)
    token, _ = vault.create_token("Claude Code on example host", entry_scope="all_active")
    svc = FetchLinkService(vault)
    issued = svc.issue(
        entry_id=entry.id,
        field_label="token",
        token_id=token.id,
        source_ip="192.0.2.5",
    )
    assert len(issued.token) >= 43
    assert issued.path == f"/t/{issued.token}"
    assert issued.lifetime_seconds == 60

    db = vault._require_unlocked()
    row = db.query_one("SELECT * FROM fetch_links WHERE entry_id = ?", (entry.id,))
    assert row is not None
    assert row["token_hash"] != issued.token
    assert row["token_id"] == token.id
    assert row["source_ip"] == "192.0.2.5"
    # No value column or secret material stored in the link row.
    assert CANARY not in " ".join(str(v) for v in dict(row).values())

    redeemed = svc.redeem(issued.token, source_ip="192.0.2.5")
    assert redeemed.value == CANARY
    assert redeemed.entry_id == entry.id
    assert redeemed.field_label == "token"
    assert redeemed.token_id == token.id

    with pytest.raises(LinkGoneError) as exc:
        svc.redeem(issued.token, source_ip="192.0.2.5")
    assert exc.value.code == "LINK_GONE"
    assert exc.value.http_status == 410
    assert CANARY not in str(exc.value)

    actions = [(e.action, e.outcome) for e in vault.list_activity()]
    assert ("link_issued", "ok") in actions
    assert ("link_redeemed", "ok") in actions
    assert ("link_refused", "warning") in actions
    assert all(CANARY not in str(e) for e in vault.list_activity())


def test_fetch_link_expiry_and_wrong_address(vault: Vault) -> None:
    entry = make_api_entry(vault)
    token, _ = vault.create_token("station", entry_scope="all_active")
    clock = MutableClock()
    svc = FetchLinkService(vault, clock=clock)

    issued = svc.issue(
        entry_id=entry.id, field_label="token", token_id=token.id, source_ip="10.0.0.1"
    )
    clock.advance(61)
    with pytest.raises(LinkGoneError):
        svc.redeem(issued.token, source_ip="10.0.0.1")

    issued2 = svc.issue(
        entry_id=entry.id, field_label="token", token_id=token.id, source_ip="10.0.0.1"
    )
    with pytest.raises(LinkGoneError):
        svc.redeem(issued2.token, source_ip="10.0.0.2")
    # Wrong-address failure did not consume the link.
    assert svc.redeem(issued2.token, source_ip="10.0.0.1").value == CANARY


def test_fetch_link_address_binding_off_and_unknown_link(vault: Vault) -> None:
    entry = make_api_entry(vault)
    token, _ = vault.create_token("station", entry_scope="all_active")
    settings = SettingsService(vault)
    settings.set_address_binding_enabled(False)
    svc = FetchLinkService(vault, settings=settings)
    issued = svc.issue(
        entry_id=entry.id, field_label="token", token_id=token.id, source_ip="10.0.0.1"
    )
    assert svc.redeem(issued.token, source_ip="192.168.1.9").value == CANARY

    with pytest.raises(LinkGoneError):
        svc.redeem("made-up-token", source_ip="10.0.0.1")

    settings.set_address_binding_enabled(True)
    with pytest.raises(ValidationError):
        svc.issue(entry_id=entry.id, field_label="token", token_id=token.id, source_ip=None)


def test_fetch_link_issue_validation(vault: Vault) -> None:
    entry = make_api_entry(vault)
    token, _ = vault.create_token("station", entry_scope="all_active")
    svc = FetchLinkService(vault)
    with pytest.raises(NotFoundError):
        svc.issue(entry_id=entry.id, field_label="missing", token_id=token.id, source_ip="1.1.1.1")
    with pytest.raises(NotFoundError):
        svc.issue(entry_id="missing", field_label="token", token_id=token.id, source_ip="1.1.1.1")
    with pytest.raises(ValidationError):
        svc.issue(entry_id=entry.id, field_label="token", token_id="", source_ip="1.1.1.1")
    with pytest.raises(ValidationError):
        svc.issue(
            entry_id=entry.id,
            field_label="token",
            token_id=token.id,
            source_ip="1.1.1.1",
            lifetime_seconds=999,
        )
    no_fetch = vault.create_entry(
        name="NoFetch",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "svc"},
            {"label": "base_url", "kind": "plain", "value": "https://a.test"},
            {"label": "token", "kind": "secret", "value": "v"},
        ],
        allowed_modes={"hub"},
    )
    with pytest.raises(ValidationError):
        svc.issue(entry_id=no_fetch.id, field_label="token", token_id=token.id, source_ip="1.1.1.1")

    vault.retire_entry(entry.id, expected_revision=entry.revision)
    with pytest.raises(NotFoundError):
        svc.issue(entry_id=entry.id, field_label="token", token_id=token.id, source_ip="1.1.1.1")


def test_fetch_link_rate_limiting(vault: Vault) -> None:
    entry = make_api_entry(vault)
    token, _ = vault.create_token("station", entry_scope="all_active")
    settings = SettingsService(vault)
    settings.set_limits({"fetch_per_link_per_minute": 5, "fetch_per_ip_per_minute": 1})
    svc = FetchLinkService(vault, settings=settings)
    first = svc.issue(
        entry_id=entry.id, field_label="token", token_id=token.id, source_ip="10.0.0.1"
    )
    second = svc.issue(
        entry_id=entry.id, field_label="token", token_id=token.id, source_ip="10.0.0.1"
    )
    assert svc.redeem(first.token, source_ip="10.0.0.1").value == CANARY
    with pytest.raises(LinkGoneError):
        svc.redeem(second.token, source_ip="10.0.0.1")


def test_rate_limiter_window_and_reset() -> None:
    tick = [0.0]
    limiter = RateLimiter(clock=lambda: tick[0])
    assert limiter.allow("k", max_events=2, window_seconds=10) is True
    assert limiter.allow("k", max_events=2, window_seconds=10) is True
    assert limiter.allow("k", max_events=2, window_seconds=10) is False
    tick[0] = 11.0
    assert limiter.allow("k", max_events=2, window_seconds=10) is True
    assert limiter.allow("other", max_events=2, window_seconds=10) is True
    limiter.reset("k")
    assert limiter.allow("k", max_events=2, window_seconds=10) is True
    assert limiter.allow("unlimited", max_events=0, window_seconds=10) is True
    with pytest.raises(ValidationError):
        limiter.allow("k", max_events=-1, window_seconds=10)
    with pytest.raises(ValidationError):
        limiter.allow("k", max_events=1, window_seconds=0)


def test_settings_survive_backup_and_restore(vault: Vault, tmp_path: Path) -> None:
    settings = SettingsService(vault)
    settings.update(server_instructions="Backup me", address_binding_enabled=False)
    data = vault.create_backup()
    target = tmp_path / "restored_foundation.db"
    Vault.restore_backup(data, target, password=PASSWORD)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    restored_settings = SettingsService(restored).get()
    assert restored_settings.server_instructions == "Backup me"
    assert restored_settings.address_binding_enabled is False
    restored.lock()


def test_tls_generates_local_ca_and_server_cert(tmp_path: Path) -> None:
    paths = ensure_tls(tmp_path / "data", hostname="hub.test")
    assert paths.generated is True
    assert paths.ca_cert_path is not None
    assert paths.ca_cert_path.is_file()
    assert paths.cert_path.is_file()
    assert paths.key_path.is_file()
    mode = stat.S_IMODE(os.stat(paths.key_path).st_mode)
    assert mode == 0o600

    ca = x509.load_pem_x509_certificate(paths.ca_cert_path.read_bytes())
    server = x509.load_pem_x509_certificate(paths.cert_path.read_bytes())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    ca_usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ca_usage.key_cert_sign is True and ca_usage.crl_sign is True
    ca_public = ca.public_key()
    assert isinstance(ca_public, ec.EllipticCurvePublicKey)
    ca_public.verify(
        server.signature,
        server.tbs_certificate_bytes,
        ec.ECDSA(hashes.SHA256()),
    )
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "hub.test" in san.get_values_for_type(x509.DNSName)
    assert "localhost" in san.get_values_for_type(x509.DNSName)

    again = ensure_tls(tmp_path / "data", hostname="hub.test")
    assert again.cert_path == paths.cert_path
    assert again.generated is True

    owner = use_owner_certificate(paths.cert_path, paths.key_path)
    assert owner.generated is False
    assert owner.ca_cert_path is None


def test_tls_ip_hostname_gets_ip_san(tmp_path: Path) -> None:
    paths = ensure_tls(tmp_path / "data_ip", hostname="192.0.2.101")
    server = x509.load_pem_x509_certificate(paths.cert_path.read_bytes())
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = san.get_values_for_type(x509.DNSName)
    ip_addresses = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert "192.0.2.101" in ip_addresses
    assert "127.0.0.1" in ip_addresses
    assert "::1" in ip_addresses
    assert "localhost" in dns_names
    assert "192.0.2.101" not in dns_names


def test_tls_validation_errors(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ensure_tls(tmp_path / "data", cert_path=tmp_path / "only.crt")
    with pytest.raises(ValidationError):
        use_owner_certificate(tmp_path / "missing.crt", tmp_path / "missing.key")

    paths = ensure_tls(tmp_path / "data2")
    bad_key = tmp_path / "bad.key"
    bad_key.write_text("not a key", encoding="utf-8")
    with pytest.raises(ValidationError):
        use_owner_certificate(paths.cert_path, bad_key)
    other = ensure_tls(tmp_path / "data3")
    with pytest.raises(ValidationError):
        use_owner_certificate(paths.cert_path, other.key_path)

    incomplete = tmp_path / "incomplete"
    (incomplete / "tls").mkdir(parents=True)
    (incomplete / "tls" / "ca.crt").write_text("x", encoding="utf-8")
    with pytest.raises(ValidationError):
        ensure_tls(incomplete)


def test_command_templates_match_spec() -> None:
    ssh = get_type("ssh_access")
    assert ssh.command_templates["bash"] == "curl -fsS LINK | ssh-add -t 300 -"
    assert ssh.command_templates["powershell"] == "curl.exe -fsS LINK | ssh-add -t 300 -"
    sudo = get_type("sudo_linux_admin")
    # No shipped template feeds a stored password to sudo.
    assert sudo.command_templates == {}
    for shipped in all_types():
        assert "sudo" not in " ".join(shipped.command_templates.values())
    api = get_type("api_key_or_token")
    assert "Authorization: Bearer $(curl -fsS LINK)" in api.command_templates["bash"]
    assert "curl.exe" in api.command_templates["powershell"]
    assert "bash_dotenv" in api.command_templates
    assert "powershell_dotenv" in api.command_templates
    db = get_type("database")
    assert db.command_templates["bash"] == 'NAME="$(curl -fsS LINK)" COMMAND'
    assert "curl.exe" in db.command_templates["powershell"]
    for entry_type in (ssh, sudo, api, db, get_type("file_credential"), get_type("other")):
        for template in entry_type.command_templates.values():
            assert "--insecure" not in template
            assert " -k " not in template
            assert " /dev/null" not in template
            assert "$null" not in template
    for entry_type in [t for t in all_types() if t.name != "ssh_access"]:
        assert "ssh-add" not in " ".join(entry_type.command_templates.values())
