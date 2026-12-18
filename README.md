# Obscuras Security Audit

**Linux Infrastructure Security Assessment & Incident Response Toolkit**  
Version: `0.2.0` · Status: Early development · Organization: Obscuras Media Agency

## 1. Purpose

Obscuras Security Audit is a modular, Python-based toolkit for authorized, read-only security assessments of Linux servers. The initial target is AlmaLinux 9 / RHEL-compatible systems running Plesk Obsidian.

The current release implements the core framework and seven audit modules:

- System inventory
- SSH configuration and authorized-key inventory
- Local users and administrative group review
- Authentication log review
- Persistence locations (cron, systemd, shell init, sudoers, PAM, `ld.so.preload`)
- Network listeners and established connections
- Processes with deleted, temporary, or memory-only executables

The project is intended to support investigations, not to prove that a system is clean. Findings are indicators requiring interpretation and corroboration.

## 2. Safety model

- **Read-only by design:** the application does not delete files, modify configuration, disable services, terminate processes, change firewall rules, or install packages.
- **No execution of discovered content:** suspicious scripts, PHP files, and binaries are never executed.
- **Private-key protection:** private SSH keys are never read. Public-key fingerprints are collected where possible.
- **Evidence minimization:** evidence records metadata and hashes of collected evidence representations. Raw secrets, password hashes, and private credentials must not be collected.
- **Symlink policy:** files are opened component by component without following symlinks, except links owned by root (or the account running the audit, which is root in a real run). Links owned by other users are recorded but not followed and are reported as a coverage gap. FIFOs, devices, and other non-regular files are never read.
- **Bounded collection:** command output, stderr, log lines, log bytes, file counts, file sizes, and statistics cardinality are capped (see `config/audit.yaml`); reaching any cap is reported as incomplete coverage.
- **No automatic remediation:** recommendations are informational and must be reviewed by an authorized administrator.
- **No clean-system assertion:** absence of findings means only that these checks did not identify indicators within the available scope and logs.

For a real incident, acquire a provider/hypervisor snapshot or forensic image through the authorized infrastructure process before running extensive checks. A live audit changes some system state simply by executing processes and may affect access times, logs, or volatile data. This toolkit is not a substitute for forensic acquisition or expert incident response.

## 3. Initial supported platform

- Python 3.11+
- AlmaLinux 9.x, Rocky Linux 9.x, RHEL 9.x
- Plesk Obsidian (Plesk vhost home directories are covered by the SSH check; a dedicated Plesk module is planned)

The modules use standard Linux tools and files (`sshd`, `journalctl`, `ss`, `systemctl`, `timedatectl`). Most checks require root privileges; a non-root run is marked as incomplete coverage. The application reports permission or collection errors rather than silently treating them as clean results.

## 4. Project layout

```text
obscuras-security-audit/
├── main.py
├── core/
│   ├── __init__.py
│   ├── auditor.py      # orchestration and report structure
│   ├── commands.py     # bounded, shell-free command runner
│   ├── config.py       # loading and validation
│   ├── evidence.py     # private (0700/0600), redacted evidence + manifest
│   ├── fileinfo.py     # symlink-safe file metadata/reads
│   ├── findings.py
│   ├── logger.py       # UTC log timestamps
│   ├── redaction.py
│   ├── registry.py     # module registry
│   └── timerange.py    # investigation range parsing
├── modules/
│   ├── __init__.py
│   ├── base.py
│   ├── system_audit.py
│   ├── ssh_audit.py
│   ├── user_audit.py
│   ├── login_audit.py
│   ├── persistence_audit.py
│   ├── network_audit.py
│   └── process_audit.py
├── config/
│   └── audit.yaml
├── evidence/
├── reports/
├── tests/
│   ├── conftest.py     # fake command runner, synthetic host root
│   └── test_*.py
├── pyproject.toml      # pytest and ruff configuration
├── requirements.txt    # runtime dependency (PyYAML)
├── requirements-dev.txt
├── README.md
└── AGENT.md
```

## 5. Installation

On a development machine or an approved audit workstation:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt   # development (tests, lint)
```

The only runtime dependency is PyYAML. On AlmaLinux 9 it can be provided by the distribution package (`python3.11-pyyaml`) instead of pip.

Copy and adjust `config/audit.yaml` before running an audit. Do not put credentials, private keys, password hashes, or tokens in the configuration.

For a production server, use an approved change/incident process and consider running from a separately prepared audit environment. Do not install development dependencies on a potentially compromised production server without authorization.

## 6. Usage

Run all implemented modules:

```bash
python main.py --audit all
```

Run one module:

```bash
python main.py --audit ssh
python main.py --audit users
python main.py --audit system
python main.py --audit login
python main.py --audit persistence
python main.py --audit network
python main.py --audit processes
```

A module disabled in the configuration is reported as `skipped` when running `--audit all`; explicitly requesting it with `--audit <name>` runs it anyway.

Specify the investigation range (used by the login review and for "changed during the investigation period" indicators). Times are host-local unless an explicit offset is given (e.g. `2026-12-04T00:00:00+00:00`):

```bash
python main.py --audit login \
  --since "2026-12-04 00:00:00" \
  --until "2026-12-18 00:00:00"
```

Select configuration and output directories:

```bash
python main.py --audit all \
  --config config/audit.yaml \
  --output ./case-output
```

Generate JSON report output (default):

```bash
python main.py --audit all --report json
```

The current release generates a JSON report. HTML/PDF reporting is planned for a later phase.

Exit codes: `0` complete coverage, `1` completed with warnings/skipped modules or not run as root (coverage incomplete), `2` a module failed or the audit/configuration could not be processed.

## 7. Implemented modules

### `system`
Collects OS release metadata, kernel, hostname, uptime, time configuration, and running systemd services. It reports collection failures explicitly.

### `ssh`
Collects effective SSH daemon settings (when `sshd` is available; truncated output is reported), SSH configuration metadata, and SHA256 fingerprints for public keys in `authorized_keys` files. Fingerprints are computed in-process from a bounded read (`ssh.max_key_file_bytes`); only key type, fingerprint, options, and comment are stored, never the key blob. Private keys are never read.

### `users`
Inventories local accounts and group memberships, identifies UID 0 accounts, and reports membership in configured administrative groups. Known administrators can be listed in `known_administrators` to avoid treating expected accounts as unknown. Group membership alone is not proof of compromise.

### `login`
Reviews `journalctl` SSH records and `/var/log/secure*` logs (including rotated `.gz` files, streamed and filtered by timestamp; bounded by `login.max_files`, `max_read_bytes`, `max_line_bytes`, and `max_tracked_entries`) for authentication-related events in the selected date range. Reports successful logins by accounts not in `known_administrators`, password-based logins, and successful logins from sources with repeated failures (`login.failed_attempts_threshold`). Missing records are reported as a coverage gap, never as "no access". Log rotation, retention, journal persistence, and provider-side changes can leave gaps.

### `persistence`
Inspects metadata and SHA-256 hashes of cron/at, `/etc/systemd` units, shell init files, sudoers, selected PAM files, and `/etc/ld.so.preload` (bounded by `persistence.max_files` / `max_file_bytes`; directory listings use bounded `scandir`; root-owned symlinks such as systemd `wants` links are followed, others are not). Only lines matching an indicator (and `ld.so.preload` entries) are stored as evidence, never full file content. Flags `ld.so.preload` entries, suspicious patterns (download piped to shell, `/dev/tcp`, netcat exec, base64 decoding, interpreter one-liners, temp-directory references, non-standard PAM modules), and locations changed during the investigation period.

### `network`
Collects listening sockets and established TCP connections via `ss`. Non-loopback listeners on ports outside `network.expected_listening_ports` are reported (the shipped config lists typical Plesk ports).

### `processes`
Reads `/proc/<pid>/exe` links and reports processes running from memory-only (`memfd`) executables, temporary directories, or deleted binaries (the latter is common after updates and rated low).

## 8. Findings and confidence

Severity and confidence are independent fields.

Severity:
- `CRITICAL`
- `HIGH`
- `MEDIUM`
- `LOW`
- `INFO`

Confidence:
- `CONFIRMED`
- `HIGH`
- `MEDIUM`
- `LOW`
- `UNKNOWN`

A suspicious indicator must not be described as a confirmed compromise without supporting evidence. The first release intentionally uses conservative classifications.

## 9. Evidence handling

Each run creates a unique directory under the selected output directory:

```text
case-output/
└── YYYYMMDDTHHMMSSZ_<hostname>/     (mode 0700, files 0600)
    ├── <module>/<evidence-id>.txt
    ├── manifest.json
    └── report.json
```

The manifest records evidence item identifiers, source descriptions, collection method, collection timestamps, redaction counts, and SHA-256 hashes of the stored evidence representations and of `report.json`. The manifest's own SHA-256 is printed at the end of the run; record it out of band. Evidence text is passed through best-effort secret redaction (passwords/tokens in `key=value` form including prefixed names such as `PGPASSWORD`, MySQL `-p` arguments, `curl -u`, `sshpass -p`, URL credentials, private-key blocks) before it is written; `report.json` and logged module errors are redacted the same way. The evidence store is not tamper-proof. A root-compromised host can alter local evidence; export evidence to trusted external storage and preserve acquisition provenance.

The initial modules store minimized evidence (for example, command summaries and relevant log lines), not full copies of sensitive account databases.

## 10. Tests

```bash
pytest
ruff check .
```

Tests use temporary directories, a synthetic host filesystem root, and a fake command runner. They do not require access to a production host.

## 11. Roadmap

1. **Phase 1 — Core + baseline modules:** configuration, logging, findings, evidence manifest, CLI, system, SSH, users, login. *(Done.)*
2. **Phase 2 — Advanced host review:** persistence, network, processes *(0.2.0)*; Plesk *(planned)*.
3. **Phase 3 — Website and integrity review:** static webshell indicators and file integrity baselines.
4. **Phase 4 — Reporting:** HTML/PDF reports, evidence index, bilingual report content.
5. **Phase 5 — Validation:** AlmaLinux/Plesk test matrix, false-positive review, performance and security testing.

## 12. Limitations

- This is an early development release and has not been independently security-reviewed.
- It does not establish whether the InterNetX incident affected a particular VM.
- It does not replace provider-side incident details, EDR telemetry, forensic imaging, or legal/privacy advice.
- Local logs may be incomplete, rotated, altered, or unavailable.
- The tool does not scan other hosts or perform external port scans.
- Findings must be validated by an experienced administrator or incident responder.

**Investigate first. Preserve evidence. Assess risks. Recommend remediation.**
