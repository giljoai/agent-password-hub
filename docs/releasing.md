# Preparing a community release

The code is MIT-licensed and contributions are welcome. The running hub is
self-hosted on a private LAN. A source publication is not a hosted service.

## Build and check

From the intended source revision on Linux:

```bash
PYTHON_BIN=.venv/bin/python \
  PYTEST_ARGS="--cov=password_hub --cov-fail-under=80" \
  bash scripts/release.sh verify
.venv/bin/python scripts/acceptance_smoke.py
PYTHON_BIN=.venv/bin/python bash scripts/release.sh check-wheel
bash scripts/release.sh package dist/release
bash scripts/release.sh image dist/release
```

The source archive contains exactly `packaging/candidate-manifest.txt`.
Packaging checks the file list and verifies byte-identical archives rebuilt
under different parent directories. The image is built from that archive.

Verify the resulting image ID with `scripts/rehearsal_smoke.py IMAGE_ID`.
It creates two temporary loopback-only stacks, checks TLS, locked startup and
offline Help, and removes only those stacks and their test volumes.
Keep that verified image for release rather than rebuilding it at publication.
Keep `candidate-SHA256SUMS` with the archives.

## Review what will be public

Review the source archive, images, screenshots and metadata for credentials,
personal paths, private hosts and internal notes. A secret scanner supplements
that review; synthetic canaries and template expressions need manual triage.
The two shipped screenshots contain no deployment or credential data.

**An allowlisted source archive does not sanitize Git history.** For an initial
publication, start with one commit containing the reviewed source snapshot.
Do not include unreviewed history, branches, tags or stash references.

Review the exact outgoing source archive, wheel, image configuration and image
layers, including screenshots and embedded asset metadata. Check comments,
fixtures and agent prompts for personal names, home paths, private hosts,
organization-specific download instructions and development-only references.
Keep generic installation guidance and required third-party notices.
Use a public maintainer identity for the initial commit; check author and
committer names/emails, archive ownership and build provenance as well as files.
Do not attach local audit logs or scanner reports to a public release.

## Publication checklist

After all checks pass:

1. Confirm the destination repository and public maintainer identity.
2. Publish only the reviewed snapshot and verified artifacts. Do not mirror
   all references or publish from an unreviewed checkout.
3. Enable a private vulnerability-reporting channel on the destination.
4. Attach the verified source archive, Docker archive and checksums. Use an
   explicit prerelease label and a Git tag that matches the `pyproject.toml`
   version, for example `v1.0.0rc3`.
5. From a signed-out session, verify the actual download links and hashes before
   putting those URLs into installation instructions. Do not advertise a guessed
   repository or a nonexistent release URL.
6. Include the [observed compatibility](architecture.md#observed-compatibility)
   table with the release notes. Native client success does not establish full
   OS installation, browser trust, or every harness's compatibility.

These files prepare a candidate; they do not create a tag, repository, release,
or automatic public publishing job.
