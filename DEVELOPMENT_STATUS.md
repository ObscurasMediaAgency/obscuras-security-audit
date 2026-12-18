# Development status

Release: 0.2.0

Implemented: core configuration (with validation), findings, redacted private evidence store with hash manifest (including the report), UTC logging, bounded shell-free command runner, CLI orchestration, and system/SSH/users/login/persistence/network/processes audit modules.

Changes in 0.2.0:
- login: secure logs filtered by investigation range, streamed, `.gz` supported; login analysis findings.
- ssh: all account homes (incl. Plesk vhosts), `AuthorizedKeysFile` expansion, symlink/permission/mtime checks, risky sshd settings.
- users: primary-group membership, account-file change indicators.
- auditor: disabled modules reported as `skipped`; coverage flag; root check.
- New modules: persistence, network, processes.
- Hardening after review: symlink-safe file access (only root-owned links followed), bounded secure-log reading (files, bytes, line length, cardinality), in-process SSH fingerprints without storing key blobs, persistence evidence limited to metadata and indicator lines, bounded scandir expansion, report/log redaction, concurrent bounded stderr capture, truncated `sshd -T` reported.

Not implemented yet: Plesk, webshell, integrity, HTML/PDF reporting, and remediation (remediation is intentionally out of scope).
