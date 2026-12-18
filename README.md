# Obscuras Security Audit

**Linux Infrastructure Security Assessment & Incident Response Toolkit**  
Version: `0.1.0` · Status: Initial development · Organization: Obscuras Media Agency

## 1. Purpose

Obscuras Security Audit is a modular, Python-based toolkit for authorized, read-only security assessments of Linux servers. The initial target is AlmaLinux 9 / RHEL-compatible systems running Plesk Obsidian.

The first release implements the core framework and four initial audit modules:

- System inventory
- SSH configuration and authorized-key inventory
- Local users and administrative group review
- Authentication log review

The project is intended to support investigations, not to prove that a system is clean. Findings are indicators requiring interpretation and corroboration.

## 2. Safety model

- **Read-only by design:** the application does not delete files, modify configuration, disable services, terminate processes, change firewall rules, or install packages.
- **No execution of discovered content:** suspicious scripts, PHP files, and binaries are never executed.
- **Private-key protection:** private SSH keys are never read. Public-key fingerprints are collected where possible.
- **Evidence minimization:** evidence records metadata and hashes of collected evidence representations. Raw secrets, password hashes, and private credentials must not be collected.
- **No automatic remediation:** recommendations are informational and must be reviewed by an authorized administrator.
- **No clean-system assertion:** absence of findings means only that these checks did not identify indicators within the available scope and logs.

For a real incident, acquire a provider/hypervisor snapshot or forensic image through the authorized infrastructure process before running extensive checks. A live audit changes some system state simply by executing processes and may affect access times, logs, or volatile data. This toolkit is not a substitute for forensic acquisition or expert incident response.

## 3. Initial supported platform

- Python 3.11+
- AlmaLinux 9.x, Rocky Linux 9.x, RHEL 9.x
- Plesk Obsidian (Plesk-specific module is planned, not implemented in this initial release)

The initial modules use standard Linux tools and files. Some checks require root privileges. The application reports permission or collection errors rather than silently treating them as clean results.

## 4. Project layout

```text
obscuras-security-audit/
├── main.py
├── core/
│   ├── __init__.py
│   ├── auditor.py
│   ├── config.py
│   ├── evidence.py
│   ├── findings.py
│   └── logger.py
├── modules/
│   ├── __init__.py
│   ├── base.py
│   ├── system_audit.py
│   ├── ssh_audit.py
│   ├── user_audit.py
│   └── login_audit.py
├── config/
│   └── audit.yaml
├── evidence/
├── reports/
├── tests/
│   ├── conftest.py
│   ├── test_findings.py
│   └── test_config.py
├── requirements.txt
├── README.md
└── AGENT.md
```

## 5. Installation

On a development machine or an approved audit workstation:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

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
```

Specify a time range for authentication logs:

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

The initial release generates a JSON report. HTML/PDF reporting is planned for a later phase.

## 7. Implemented modules

### `system`
Collects OS release metadata, kernel, hostname, uptime, time configuration, and running systemd services. It reports collection failures explicitly.

### `ssh`
Collects effective SSH daemon settings (when `sshd` is available), SSH configuration metadata, and fingerprints for public keys in `authorized_keys` files. It does not read private keys or include complete public-key material in findings.

### `users`
Inventories local accounts and group memberships, identifies UID 0 accounts, and reports membership in configured administrative groups. Known administrators can be listed in `known_administrators` to avoid treating expected accounts as unknown. Group membership alone is not proof of compromise.

### `login`
Reviews `journalctl` SSH records and available `/var/log/secure*` text logs for authentication-related events in the selected date range. Log rotation, retention, journal persistence, and provider-side changes can leave gaps.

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
└── YYYYMMDDTHHMMSSZ_<hostname>/
    ├── manifest.json
    └── report.json
```

The manifest records evidence item identifiers, source descriptions, collection timestamps, and SHA-256 hashes of the stored evidence representations. The evidence store is not tamper-proof. A root-compromised host can alter local evidence; export evidence to trusted external storage and preserve acquisition provenance.

The initial modules store minimized evidence (for example, command summaries and relevant log lines), not full copies of sensitive account databases.

## 10. Tests

```bash
pytest -q
```

Tests use temporary directories and synthetic data. They do not require access to a production host.

## 11. Roadmap

1. **Phase 1 — Core + baseline modules:** configuration, logging, findings, evidence manifest, CLI, system, SSH, users, login. *(This release.)*
2. **Phase 2 — Advanced host review:** persistence, network, Plesk.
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
