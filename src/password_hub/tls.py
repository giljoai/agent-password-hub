"""Hub TLS material: owner-supplied certificate or a local CA and server cert."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .errors import ValidationError

CA_CERT_NAME = "ca.crt"
SERVER_CERT_NAME = "server.crt"
SERVER_KEY_NAME = "server.key"
CA_VALIDITY_DAYS = 3650
SERVER_VALIDITY_DAYS = 825
CA_COMMON_NAME = "GiljoAI Agent Password Hub Local CA"


@dataclass(frozen=True)
class TlsPaths:
    cert_path: Path
    key_path: Path
    ca_cert_path: Path | None
    generated: bool


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _write_public(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, 0o644)


def _cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_to_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_key_der(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _validate_pair(cert_path: Path, key_path: Path) -> tuple[x509.Certificate, object]:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except Exception as exc:
        raise ValidationError("TLS certificate is not valid PEM") from exc
    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception as exc:
        raise ValidationError("TLS private key is not valid PEM") from exc
    key_public = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if key_public != _public_key_der(cert):
        raise ValidationError("TLS certificate and private key do not match")
    return cert, key


def use_owner_certificate(cert_path: Path | str, key_path: Path | str) -> TlsPaths:
    """Validate and expose an owner-supplied certificate and key pair."""
    if not str(cert_path).strip() or not str(key_path).strip():
        raise ValidationError("Both a TLS certificate path and a key path are required")
    cert = Path(cert_path)
    key = Path(key_path)
    if not cert.is_file():
        raise ValidationError("TLS certificate file does not exist")
    if not key.is_file():
        raise ValidationError("TLS private key file does not exist")
    _validate_pair(cert, key)
    return TlsPaths(cert_path=cert, key_path=key, ca_cert_path=None, generated=False)


def _build_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GiljoAI"),
            x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
        ]
    )
    now = datetime.now(UTC).replace(tzinfo=None)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _build_server_cert(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    *,
    hostname: str,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GiljoAI"),
            x509.NameAttribute(NameOID.COMMON_NAME, hostname or "localhost"),
        ]
    )
    san_entries: list[x509.GeneralName] = []
    seen_names: set[str] = set()
    seen_ips: set[str] = set()
    for name in (hostname or "localhost", "localhost"):
        if name in seen_names:
            continue
        seen_names.add(name)
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            san_entries.append(x509.DNSName(name))
        else:
            seen_ips.add(str(address))
            san_entries.append(x509.IPAddress(address))
    for default_ip in ("127.0.0.1", "::1"):
        if default_ip not in seen_ips:
            seen_ips.add(default_ip)
            san_entries.append(x509.IPAddress(ipaddress.ip_address(default_ip)))
    ca_public = ca_cert.public_key()
    assert isinstance(ca_public, ec.EllipticCurvePublicKey)
    now = datetime.now(UTC).replace(tzinfo=None)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=SERVER_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_public),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def ensure_tls(
    data_dir: Path | str,
    *,
    cert_path: Path | str | None = None,
    key_path: Path | str | None = None,
    hostname: str = "localhost",
) -> TlsPaths:
    """Return TLS paths: owner-supplied pair, or local CA + server cert at first run.

    Makes no network calls. Generated files live under data_dir/tls with the
    private key restricted to mode 0600.
    """
    if (cert_path is None) != (key_path is None):
        raise ValidationError("Both cert_path and key_path must be supplied together")
    if cert_path is not None and key_path is not None:
        return use_owner_certificate(cert_path, key_path)

    tls_dir = Path(data_dir) / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_path = tls_dir / CA_CERT_NAME
    server_cert_path = tls_dir / SERVER_CERT_NAME
    server_key_path = tls_dir / SERVER_KEY_NAME
    existing = [p.exists() for p in (ca_path, server_cert_path, server_key_path)]
    if all(existing):
        _validate_pair(server_cert_path, server_key_path)
        try:
            x509.load_pem_x509_certificate(ca_path.read_bytes())
        except Exception as exc:
            raise ValidationError("Local CA certificate is not valid PEM") from exc
        return TlsPaths(
            cert_path=server_cert_path,
            key_path=server_key_path,
            ca_cert_path=ca_path,
            generated=True,
        )
    if any(existing):
        raise ValidationError("Local TLS material is incomplete; remove the tls directory")

    ca_key, ca_cert = _build_ca()
    server_key, server_cert = _build_server_cert(ca_key, ca_cert, hostname=hostname)
    _write_public(ca_path, _cert_to_pem(ca_cert))
    _write_public(server_cert_path, _cert_to_pem(server_cert))
    _write_private(server_key_path, _key_to_pem(server_key))
    return TlsPaths(
        cert_path=server_cert_path,
        key_path=server_key_path,
        ca_cert_path=ca_path,
        generated=True,
    )
