from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from password_hub import Vault
from password_hub.db import Database
from password_hub.entries import EntryStore
from password_hub.errors import AuthError, ConflictError, NotFoundError, ValidationError
from password_hub.keyring import keyring_path, read_key_file

ROOT = Path(__file__).resolve().parents[1]
INSTALL_DOCS = (
    ROOT / "README.md",
    ROOT / "INSTALL_WITH_AI.md",
    ROOT / "docs/quickstart.md",
    ROOT / "docs/onboarding.html",
    ROOT / "src/password_hub/data/help.md",
)


def test_entry_allowed_token_ids_enforced_in_search_and_get(vault: Vault) -> None:
    allowed, raw_allowed = vault.create_token("allowed-token", entry_scope="all_active")
    _, raw_other = vault.create_token("other-token", entry_scope="all_active")
    entry = vault.create_entry(
        name="Restricted",
        entry_type="other",
        fields=[{"label": "s", "kind": "secret", "value": "v"}],
        allowed_token_ids=[allowed.id],
    )
    assert [e.id for e in vault.agent_search(raw_allowed, "restricted")] == [entry.id]
    assert vault.agent_get_entry(raw_allowed, entry.id).id == entry.id
    assert vault.agent_search(raw_other, "restricted") == []
    with pytest.raises(NotFoundError):
        vault.agent_get_entry(raw_other, entry.id)

    # clearing allowed_token_ids restores access for all tokens
    vault.update_entry(entry.id, expected_revision=1, clear_allowed_token_ids=True)
    assert vault.agent_get_entry(raw_other, entry.id).id == entry.id


def test_update_can_clear_environment_and_set_flags_conflict(vault: Vault) -> None:
    entry = vault.create_entry(
        name="EnvEntry",
        entry_type="other",
        fields=[],
        environment="production",
    )
    cleared = vault.update_entry(entry.id, expected_revision=1, clear_environment=True)
    assert cleared.environment is None
    with pytest.raises(ValidationError):
        vault.update_entry(
            entry.id,
            expected_revision=2,
            environment="test",
            clear_environment=True,
        )


def test_binary_values_roundtrip_exactly_and_backup(vault: Vault) -> None:
    raw = b"\x00\xff\xfe\x80binary\r\n\x00tail"
    entry = vault.create_entry(
        name="Binary",
        entry_type="other",
        fields=[
            {"label": "blob", "kind": "secret", "value": raw},
            {"label": "plain", "kind": "plain", "value": b"\xff\x00"},
        ],
    )
    revealed = vault.get_entry(entry.id, reveal_secrets=True)
    by_label = {f.label: f for f in revealed.fields}
    assert by_label["blob"].value == raw
    assert by_label["plain"].value == b"\xff\x00"
    # binary value history works too
    updated = vault.update_entry(
        entry.id, expected_revision=1, fields=[{"label": "blob", "value": b"\x01\x02"}]
    )
    assert updated.revision == 2
    rev = vault.get_entry(entry.id, reveal_secrets=True)
    blob = next(f for f in rev.fields if f.label == "blob")
    assert blob.value == b"\x01\x02"
    assert {v.value for v in blob.versions} == {raw, b"\x01\x02"}

    backup = vault.create_backup()
    target = vault.db_path.parent / "binary_restored.db"
    Vault.restore_backup(
        backup, target, password="correct horse battery staple"
    )
    restored = Vault(target)
    restored.unlock("correct horse battery staple")
    got = restored.get_entry(entry.id, reveal_secrets=True)
    values = {f.label: f.value for f in got.fields}
    assert values["blob"] == b"\x01\x02"
    assert values["plain"] == b"\xff\x00"
    restored.lock()


def test_duplicate_field_labels_are_validation_error(vault: Vault) -> None:
    with pytest.raises(ValidationError) as exc:
        vault.create_entry(
            name="DupLabels",
            entry_type="other",
            fields=[
                {"label": "a", "kind": "plain", "value": "1"},
                {"label": "a", "kind": "plain", "value": "2"},
            ],
        )
    assert not isinstance(exc.value, ValidationError) or exc.value.code == "VALIDATION_ERROR"
    entry = vault.create_entry(name="DupUpdate", entry_type="other", fields=[])
    with pytest.raises(ValidationError):
        vault.update_entry(
            entry.id,
            expected_revision=1,
            fields=[
                {"label": "x", "kind": "plain", "value": "1"},
                {"label": "x", "kind": "plain", "value": "2"},
            ],
        )


def test_update_validates_required_type_fields(vault: Vault) -> None:
    entry = vault.create_entry(
        name="Ssh",
        entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "h"},
            {"label": "username", "kind": "plain", "value": "u"},
            {"label": "private_key", "kind": "secret", "value": "k"},
        ],
    )
    with pytest.raises(ValidationError):
        vault.update_entry(entry.id, expected_revision=1, remove_fields=["private_key"])
    with pytest.raises(ValidationError):
        vault.update_entry(
            entry.id,
            expected_revision=1,
            fields=[{"label": "host", "value": ""}],
        )
    # failed update rolled back and revision unchanged
    assert vault.get_entry(entry.id).revision == 1


def test_lost_update_across_connections_is_rejected(vault: Vault) -> None:
    entry = vault.create_entry(name="Concurrent", entry_type="other", fields=[])
    assert vault._db is not None and vault._db_key is not None
    other_db = Database(vault.db_path, vault._db_key)
    try:
        EntryStore(other_db).update(entry.id, expected_revision=1, description="other")
    finally:
        other_db.close()
    with pytest.raises(ConflictError):
        vault.update_entry(entry.id, expected_revision=1, description="stale")
    with pytest.raises(ConflictError):
        vault.retire_entry(entry.id, expected_revision=1)


def test_importer_retired_material_never_suppresses_active_base(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    folder = tmp_path / "import"
    (folder / "_retired").mkdir(parents=True)
    (folder / "service.env").write_text("TOKEN=active-token\n")
    (folder / "_retired" / "service.env").write_text("TOKEN=old-token\n")
    # Ensure retired material sorts first by name too.
    proposals = v.import_scan_directory(folder)
    result = v.import_apply(proposals, confirm=True)
    assert "service.env" in result.created
    active = v.list_entries()
    assert [e.name for e in active] == ["service.env"]
    entry = active[0]
    revealed = v.get_entry(entry.id, reveal_secrets=True)
    token = next(f for f in revealed.fields if f.label == "TOKEN")
    assert token.value == "active-token"
    assert "old-token" in [ver.value for ver in token.versions]


def test_importer_rejects_symlinks_and_path_escape(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    folder = tmp_path / "import"
    (folder / "_retired").mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside secret")
    link = folder / "_retired" / "leak.txt"
    link.symlink_to(outside)
    proposals = v.import_scan_directory(folder)
    assert proposals == []
    # Direct path pointing outside the supplied root is also rejected.
    from password_hub.importer import scan_paths

    assert scan_paths([outside], root=folder) == []


def test_importer_binary_credential_file_read(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    folder = tmp_path / "import"
    folder.mkdir()
    (folder / "cert.der").write_bytes(b"\x30\x82\xff\x00binary-cert")
    proposals = v.import_scan_directory(folder)
    assert len(proposals) == 1
    assert proposals[0].entry_type == "file_credential"
    result = v.import_apply(proposals, confirm=True)
    assert result.created == ["cert.der"]
    entry = v.list_entries()[0]
    revealed = v.get_entry(entry.id, reveal_secrets=True)
    file_field = next(f for f in revealed.fields if f.label == "file")
    assert file_field.value == b"\x30\x82\xff\x00binary-cert"


def test_key_file_symlink_rejected_and_disable_removes_file(vault: Vault, tmp_path: Path) -> None:
    key_path = vault.set_key_file_enabled(True, tmp_path / "db.key")
    assert key_path is not None
    link = tmp_path / "link.key"
    link.symlink_to(key_path)
    with pytest.raises(AuthError):
        read_key_file(link)

    vault.lock()
    fresh = Vault(vault.db_path)
    with pytest.raises(AuthError):
        fresh.unlock_with_key_file(link)
    fresh.unlock_with_key_file(key_path)
    fresh.lock()

    reopened = Vault(vault.db_path)
    reopened.unlock("correct horse battery staple")
    stored = reopened.set_key_file_enabled(True, tmp_path / "auto.key")
    assert stored is not None and stored.exists()
    reopened.set_key_file_enabled(False)
    assert not stored.exists()


def test_malformed_keyring_json_raises_auth_error(vault: Vault) -> None:
    vault.lock()
    keyring_path(vault.db_path).write_text("{not json", encoding="utf-8")
    fresh = Vault(vault.db_path)
    with pytest.raises(AuthError) as exc:
        fresh.unlock("correct horse battery staple")
    assert exc.value.code == "KEYRING_CORRUPT"


def test_recover_on_locked_vault_stays_locked_and_records_activity(tmp_path: Path) -> None:
    path = tmp_path / "recover_locked.db"
    created, rec_key = Vault.create(path, "old")
    created.create_entry(name="One", entry_type="other", fields=[])
    created.lock()
    locked = Vault(path)
    new_rec = locked.recover(rec_key, "new")
    assert locked.locked is True
    locked.unlock("new")
    assert [e.name for e in locked.list_entries()] == ["One"]
    assert any(ev.action == "recovery" for ev in locked.list_activity())
    locked.lock()
    assert new_rec != rec_key


def test_templates_do_not_use_ssh_add_for_api_or_discard_files() -> None:
    from password_hub import get_type

    api = get_type("api_key_or_token")
    assert "ssh-add" not in api.command_templates["bash"]
    assert "ssh-add" not in api.command_templates["powershell"]
    file_type = get_type("file_credential")
    assert "/dev/null" not in file_type.command_templates["bash"]
    assert "$null" not in file_type.command_templates["powershell"]
    assert "COMMAND" in file_type.command_templates["bash"]


def _compose_config(env_file: Path) -> dict[str, Any]:
    if shutil.which("docker") is None:
        pytest.skip("docker CLI is not available")
    version = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    if version.returncode != 0:
        pytest.skip("docker compose is not available")
    skip = ("GPH_BIND_IP", "GPH_TLS_HOSTNAME", "COMPOSE_PROJECT_NAME", "GPH_IMAGE",
            "GPH_BACKUP_HOST_DIR")
    env = {key: value for key, value in os.environ.items() if key not in skip}
    result = subprocess.run(
        ["docker", "compose", "--env-file", str(env_file), "-f", str(ROOT / "docker-compose.yml"),
         "config", "--format", "json"], capture_output=True, text=True, env=env, check=False)
    assert result.returncode == 0, result.stderr
    data: dict[str, Any] = json.loads(result.stdout)
    return data


def test_compose_config_resolves_loopback_optin_and_persisted_project(tmp_path: Path) -> None:
    compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "${GPH_BIND_IP:-127.0.0.1}:8443:8443" in compose_text
    assert '"8443:8443"' not in compose_text
    assert "gph-data:/data" in compose_text and "gph-keyfile:/keyfile" in compose_text
    empty = tmp_path / "empty.env"
    empty.write_text("", encoding="utf-8")
    default = _compose_config(empty)
    assert default["services"]["hub"]["ports"] == [
        {"mode": "ingress", "host_ip": "127.0.0.1", "target": 8443,
         "published": "8443", "protocol": "tcp"}]
    volumes = default["services"]["hub"]["volumes"]
    assert [(v["source"], v["target"]) for v in volumes] == [
        ("gph-data", "/data"), ("gph-keyfile", "/keyfile"), ("gph-backup", "/backup")]
    settings = tmp_path / "hub.env"
    settings.write_text("COMPOSE_PROJECT_NAME=synthetic-project\nGPH_BIND_IP=192.168.1.50\n"
                        "GPH_TLS_HOSTNAME=localhost\nGPH_IMAGE=example:verified\n",
                        encoding="utf-8")
    opt_in = _compose_config(settings)
    assert opt_in["services"]["hub"]["image"] == "example:verified"
    assert opt_in["name"] == "synthetic-project"
    ports = opt_in["services"]["hub"]["ports"]
    assert len(ports) == 1 and ports[0]["host_ip"] == "192.168.1.50"
    assert opt_in["services"]["hub"]["environment"]["GPH_TLS_HOSTNAME"] == "localhost"
    for name in ("compose.test.yml", "compose.offline.yml"):
        assert '"127.0.0.1::8443"' in (ROOT / name).read_text(encoding="utf-8")


def test_install_docs_loopback_default_optin_ca_and_removal() -> None:
    for path in INSTALL_DOCS:
        text = path.read_text(encoding="utf-8")
        for needle in ("127.0.0.1:8443", "GPH_BIND_IP", "GPH_TLS_HOSTNAME",
                       "COMPOSE_PROJECT_NAME", ".env"):
            assert needle in text, (path, needle)
        assert "0.0.0.0" not in text, path
        assert "publishes port 8443 on all interfaces" not in " ".join(text.lower().split()), path
    for path in (ROOT / "INSTALL_WITH_AI.md", ROOT / "docs/quickstart.md",
                 ROOT / "src/password_hub/data/help.md"):
        text = path.read_text(encoding="utf-8")
        assert "GPH_TLS_HOSTNAME=localhost" in text, path
        assert "Refusing to overwrite existing CA file" in text, path
        assert "does not reissue" in text, path
    quickstart = (ROOT / "docs/quickstart.md").read_text(encoding="utf-8")
    assert "explicit owner approval required" in quickstart.lower() and "down -v" in quickstart


def test_install_docs_fix_review_gates_and_commands() -> None:
    install = (ROOT / "INSTALL_WITH_AI.md").read_text(encoding="utf-8")
    install_flat = " ".join(install.split())
    help_text = (ROOT / "src/password_hub/data/help.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    prompt = readme.split("```text\n", 1)[1].split("```", 1)[0]
    prompt_flat = " ".join(prompt.split())
    assert "INSTALL_WITH_AI.md" in prompt and "Before any Docker command" in prompt
    assert len(prompt.splitlines()) <= 22
    assert "explicit approval" in prompt_flat and "secret-free install report" in prompt_flat
    for guide in (install, help_text):
        assert "for attempt in $(seq 1 30)" in guide
    assert "Verify TLS, then go to section 5" in install_flat
    help_prompt = help_text.split("## Install with an agent", 1)[1].split("```prompt", 1)[1]
    help_prompt = help_prompt.split("```", 1)[0]
    assert help_prompt.lstrip().startswith(prompt)
    for guide in (prompt, install, help_prompt):
        flow = " ".join(guide.replace("**", "").split()).lower()
        assert flow.index("connect a tool") < flow.index("copy setup prompt")
        assert flow.index("copy setup prompt") < flow.index("create agent token")
    assert "No second prompt" not in install and "prompt in Help yourself" not in help_prompt
    for term in ("bare machine", "normal harness after restart", "persistent client setup"):
        assert term in prompt_flat
    assert "Verify curl trust" in prompt_flat
    assert install_flat.index("check-curl") < install_flat.index("Create agent token")
    assert "repeat `check-curl` in the harness shell" in install_flat
    quick = (ROOT / "docs/quickstart.md").read_text(encoding="utf-8")
    visual = (ROOT / "docs/onboarding.html").read_text(encoding="utf-8")
    for guide in (prompt, install, help_prompt, quick, visual):
        text = " ".join(guide.lower().replace("**", "").split())
        assert "create a new hub or connect to an existing hub" in text
        assert "this computer only" in text and "private lan" in text
    for guide in (readme, install, help_text.split("# Backup and recovery")[0],
                  quick.split("## 8. Offline upgrade")[0], visual):
        assert not re.search(r"rehears|compose\.(test|offline)\.yml|GPH_TEST_IMAGE", guide, re.I)
    base = "/home/owner/giljo-agent-password-hub"
    expanded = (f"docker --context default compose --env-file {base}/.env "
                f"-p giljo-agent-password-hub -f {base}/docker-compose.yml")
    assert expanded in install
    assert "do not inspect Docker, containers, volumes or host files" in install_flat
    lifecycle = "start (`up -d --no-build --pull never`), stop (`stop`), restart (`restart`)"
    assert lifecycle in install_flat
    assert "For a new installation, never contact" in " ".join(help_text.split())
    assert "\ncertutil -user -delstore Root $ca.Thumbprint" in help_text
    assert "\ncertutil -delstore Root $ca.Thumbprint" in help_text
    removal = help_text.split("## Remove the CA safely", 1)[1].split("Copy this instruction", 1)[0]
    for os_name in ("Linux Debian/Ubuntu", "Linux Fedora/RHEL", "Linux Chromium/NSS",
                    "macOS", "Windows (PowerShell)"):
        assert removal.split(f"### {os_name}", 1)[1].count("```") >= 4, os_name
    assert "openssl x509 -in /usr/local/share/ca-certificates/giljo-aph.crt" in help_text
    assert "openssl x509 -in /etc/pki/ca-trust/source/anchors/giljo-aph.crt" in help_text


def test_developer_rehearsal_keeps_isolated_project_and_refreshes_port() -> None:
    guide = (ROOT / "docs/rehearsal.md").read_text(encoding="utf-8")
    assert "compose.test.yml" in guide and "compose.offline.yml" in guide
    assert "for attempt in $(seq 1 30)" in guide
    assert "password_hub.bootstrap" in guide and "restart hub" in guide
    refresh = next(
        block for block in re.findall(r"```bash\n(.*?)```", guide, re.S)
        if 'binding=$("${dc[@]}" port hub 8443)' in block
    )
    assert refresh.index("binding=$(") < refresh.index(
        'origin="https://$binding"'
    ) < refresh.index('"$origin/healthz"')


def _headings(text: str) -> set[str]:
    found = set()
    for line in text.splitlines():
        if m := re.match(r"^#{1,6}\s+(.*)$", line):
            # "# Plain title {#old-id}" keeps an older link name.
            fixed = re.search(r"\{#([a-z0-9-]+)\}\s*$", m.group(1))
            found.add(fixed.group(1) if fixed else
                      re.sub(r"[^a-z0-9]+", "-", m.group(1).lower()).strip("-"))
    return found


def test_install_docs_relative_links_and_anchors_resolve() -> None:
    template = (ROOT / "src/password_hub/templates/help.html").read_text(encoding="utf-8")
    template_ids = set(re.findall(r'id="([^"]+)"', template))
    docs = (ROOT / "README.md", ROOT / "INSTALL_WITH_AI.md", ROOT / "docs/quickstart.md",
             ROOT / "src/password_hub/data/help.md", ROOT / "docs/rehearsal.md")
    for doc in docs:
        for target in re.findall(r"\[[^\]]+\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, fragment = target.partition("#")
            target_path = (doc.parent / path_part).resolve() if path_part else doc.resolve()
            assert target_path.exists(), (doc, target)
            if not fragment:
                continue
            target_text = target_path.read_text(encoding="utf-8")
            if target_path.suffix == ".html":
                available = set(re.findall(r'id="([^"]+)"', target_text))
            else:
                available = _headings(target_text) | (
                    template_ids if target_path.name == "help.md" else set())
            assert fragment in available, (doc, target)
    onboarding = (ROOT / "docs/onboarding.html").read_text(encoding="utf-8")
    ids = set(re.findall(r'id="([^"]+)"', onboarding))
    hrefs = re.findall(r'href="([^"]+)"', onboarding)
    assert all(h.startswith("#") and h[1:] in ids for h in hrefs)
