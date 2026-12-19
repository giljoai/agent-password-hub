# Single-container packaging for the self-hosted LAN-only GiljoAI Agent Password Hub.
# Runtime image contains the Python venv, app source data (templates/static/migrations),
# licence, dependency notices, statically-bundled third-party notices and checksums;
# no build toolchain, database service or external runtime asset is included.
#
# The base image is pinned by content digest (multi-arch index digest of
# python:3.13-slim-bookworm). Its layer content is identical to the base of the
# image used for the validated 0.2.0a1 test run; the digest keeps rebuilds on
# that same base instead of following the moving tag.
FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
COPY pyproject.toml README.md LICENSE ./
COPY packaging/constraints.txt ./
COPY src ./src
RUN /opt/venv/bin/pip install --no-cache-dir -c constraints.txt . \
    && /opt/venv/bin/python -c "import importlib.resources as r; import password_hub, jinja2; print('templates', len(list(r.files('password_hub.templates').iterdir())), 'static', len(list(r.files('password_hub.static').iterdir())), 'jinja2', jinja2.__version__)" \
    && rm -f ./constraints.txt

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    GPH_DB_PATH=/data/vault.db \
    GPH_HOST=0.0.0.0 \
    GPH_PORT=8443 \
    GPH_SECURE_COOKIES=1

RUN groupadd --system --gid 10001 gph \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin gph \
    && mkdir -p /app /data /keyfile \
    && chown -R gph:gph /app /data /keyfile

COPY --from=build /opt/venv /opt/venv
COPY LICENSE /app/LICENSE
COPY packaging/THIRD_PARTY_NOTICES.md /app/THIRD_PARTY_NOTICES.md
COPY packaging/entrypoint.sh /usr/local/bin/gph-entrypoint
RUN chmod 0755 /usr/local/bin/gph-entrypoint \
    && /opt/venv/bin/python - <<'PY'
from importlib.metadata import distributions
from pathlib import Path

lines = [
    "GiljoAI Agent Password Hub - dependency notices",
    "MIT License applies to the hub itself; see /app/LICENSE.",
    "Statically bundled upstream components (SQLCipher, OpenSSL) are covered",
    "separately in /app/THIRD_PARTY_NOTICES.md. Product names, the Giljo brand",
    "and logo assets are not licensed under the MIT code license.",
    "Third-party packages are pinned in pyproject.toml. Notices and bundled licence files:",
    "",
]
for dist in sorted(distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
    name = dist.metadata.get("Name") or "unknown"
    version = dist.version
    license_expr = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
    lines.append(f"- {name} {version}" + (f" ({license_expr.strip()})" if license_expr.strip() else ""))
    for file in dist.files or []:
        filename = file.name.upper()
        if filename.startswith(("LICENSE", "COPYING", "NOTICE")):
            try:
                text = Path(dist.locate_file(file)).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines.extend(["", f"--- {name}: {file} ---", text.strip(), ""])
Path("/app/NOTICES.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
RUN sha256sum /app/LICENSE /app/THIRD_PARTY_NOTICES.md /app/NOTICES.txt /usr/local/bin/gph-entrypoint > /app/SHA256SUMS \
    && chown -R gph:gph /app

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/gph-entrypoint"]
