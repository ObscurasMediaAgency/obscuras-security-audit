# AGENT.md — GitHub Copilot Instructions

Project: Obscuras Security Audit  
Language: Python 3.11+  
Initial target: AlmaLinux 9 / RHEL-compatible Linux  
Primary use: authorized read-only incident assessment

## 1. Mission

Build a reliable, modular Linux security assessment toolkit. Prioritize evidence preservation, production stability, minimal data collection, reproducible findings, and explicit limitations.

Do not silently expand scope or claim that a host is clean. Distinguish observed facts, indicators, hypotheses, and conclusions.

## 2. Non-negotiable safety requirements

1. All audit modules must be read-only.
2. Never delete, move, quarantine, modify, chmod, chown, disable, restart, or terminate anything on the target.
3. Never change firewall rules, users, SSH keys, services, packages, or configuration.
4. Never execute discovered scripts, PHP files, binaries, or other untrusted content.
5. Never read private SSH keys, password hashes, passwords, tokens, cookies, database credentials, or private certificates.
6. Do not collect full `/etc/shadow`, private key files, or secret-bearing configuration values.
7. Do not perform external port scans or scan systems outside the explicitly authorized host.
8. Do not use `shell=True` with subprocess.
9. Do not silently skip failed or permission-denied checks. Record a module warning/error and mark coverage as incomplete.
10. Do not describe a system as clean merely because no indicators were found.

If a proposed feature conflicts with these requirements, stop and explain the conflict instead of implementing it.

## 3. Engineering standards

- Python 3.11+
- Type hints for public functions and data structures
- PEP 8, focused functions, docstrings for public interfaces
- Use `pathlib` for filesystem paths
- Prefer the standard library
- Keep dependencies minimal
- Use `subprocess.run()` with explicit argument lists, timeouts, captured output, and `shell=False`
- Validate configuration and CLI input
- Use UTC timestamps in machine-readable records
- Ensure output is deterministic where practical
- Avoid logging sensitive values
- Keep business logic out of `main.py`

## 4. Architecture

Maintain separation between:
- `core/`: orchestration, configuration, findings, evidence, logging
- `modules/`: independent read-only audit modules
- `tests/`: isolated tests with synthetic data
- `config/`: non-secret configuration
- `reports/` and `evidence/`: generated output

Audit modules must use a consistent interface and return structured results. A failure in one module must not prevent other selected modules from running.

## 5. Findings

Every finding must include:
- unique ID
- module
- category
- title
- description
- severity
- confidence
- UTC timestamp
- evidence IDs
- recommendation

Severity and confidence are independent. Use conservative classifications. A configuration weakness is not proof of intrusion. A suspicious filename, PHP function, account, port, or SSH key is not by itself proof of malicious activity.

## 6. Evidence

- Assign unique evidence IDs.
- Record source, collection timestamp, method, and SHA-256.
- Never overwrite prior run output.
- Store only the minimum evidence required.
- Redact secrets before persistence and reporting.
- State clearly that local evidence is not tamper-proof if the host may be compromised.
- Do not claim cryptographic hashes prove the original source was trustworthy.

## 7. External commands

Use a small shared helper where appropriate. Requirements:
- argument list only; no shell
- fixed command names and validated arguments
- timeout
- separate stdout/stderr
- bounded output
- explicit return code handling
- no command built from untrusted log/config content

Only invoke read-only inspection commands. Do not invoke package managers, service-control mutations, or repair commands.

## 8. Initial modules

### system
Read OS release, kernel, hostname, uptime, time configuration, and running services. Do not infer compromise from age or patch level alone.

### ssh
Inspect effective `sshd -T` output and public `authorized_keys` metadata/fingerprints. Never open private keys. Avoid storing complete public-key lines. Respect configured known fingerprints.

### users
Inventory local accounts and groups. Identify UID 0 accounts and administrative group membership. Respect `known_administrators`. Do not assume every system account or wheel member is malicious.

### login
Review SSH authentication records from systemd journal and available secure logs. Support a bounded date range. Report gaps, missing logs, and permission errors. Do not infer absence of access from absence of records.

## 9. Production performance

The first target is a live Plesk server with websites, mailboxes, and databases. Keep the initial checks bounded:
- no unrestricted recursive website scans
- no mail-store traversal
- no database content extraction
- no high-frequency polling
- no unbounded journal reads
- configurable timeouts and output limits

Advanced filesystem scans must be opt-in, scoped, and separately documented.

## 10. Testing

Use pytest, temporary directories, synthetic logs, and mocked subprocess calls. Never test destructive behavior on a real host. Test:
- permission errors
- missing commands/files
- malformed logs
- invalid configuration
- output truncation
- secret redaction
- evidence hashes
- independent module failure handling

## 11. Workflow

Implement incrementally. For each change:
1. Inspect existing architecture.
2. Make the smallest coherent change.
3. Add or update tests.
4. Run the test suite.
5. Review for read-only compliance and secret exposure.
6. Update documentation.

Do not generate the entire roadmap in one pass. Do not add unrequested remediation features.

## 12. Required user-facing language

Use precise language:
- “not observed by these checks” instead of “does not exist”
- “indicator” instead of “proof”
- “collection incomplete” when permissions/log retention limit coverage
- “no findings in the checked scope” instead of “system is clean”

Accuracy over automation. Evidence over assumptions. Security over convenience.
