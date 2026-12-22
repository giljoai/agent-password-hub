from __future__ import annotations

import pytest

from password_hub import all_types, get_type
from password_hub.entries import is_owner_only_entry
from password_hub.errors import ValidationError


def test_all_spec_types_present() -> None:
    names = {t.name for t in all_types()}
    assert names == {
        "ssh_access",
        "sudo_linux_admin",
        "api_key_or_token",
        "database",
        "file_credential",
        "website_login",
        "recovery_codes",
        "secure_note",
        "other",
    }


def test_type_defaults_and_fields() -> None:
    ssh = get_type("ssh_access")
    assert ssh.display_name == "SSH access"
    assert ssh.default_modes == {"hub": True, "fetch": False}
    assert "SSH passwords are not supported" in ssh.guidance
    assert any(f.label == "private_key" and f.kind == "secret" for f in ssh.fields)
    assert ssh.command_templates["bash"].startswith("curl -fsS LINK")
    # The hub stores no sudo password.
    assert "sudo_password" not in {f.label for f in ssh.fields}

    admin = get_type("sudo_linux_admin")
    assert admin.default_modes == {"hub": False, "fetch": False}
    assert admin.command_templates == {}
    assert "for you only" in admin.guidance
    assert "passwordless sudo rule" in admin.guidance
    assert "NOPASSWD: /usr/bin/systemctl restart myservice" in admin.guidance
    # Also an entry that an old vault saved with agent modes is closed to agents.
    assert is_owner_only_entry("sudo_linux_admin", ["hub", "fetch"]) is True

    api = get_type("api_key_or_token")
    assert api.default_modes == {"hub": True, "fetch": True}
    assert "Describe what each token is for" in api.guidance

    login = get_type("website_login")
    assert login.default_modes == {"hub": False, "fetch": False}
    assert "Agents cannot type this without seeing it" in login.guidance


def test_unknown_type_rejected() -> None:
    with pytest.raises(ValidationError) as exc:
        get_type("nope")
    assert exc.value.code == "UNKNOWN_TYPE"
