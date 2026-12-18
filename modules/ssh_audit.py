from __future__ import annotations

import base64
import binascii
import hashlib
import pwd
import re
import stat

from core.fileinfo import TRUSTED_SYMLINK_OWNERS, is_group_or_world_writable, read_regular_file
from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

RELEVANT_SETTINGS = (
    "port", "listenaddress", "permitrootlogin", "pubkeyauthentication",
    "passwordauthentication", "permitemptypasswords", "kbdinteractiveauthentication",
    "authenticationmethods", "authorizedkeysfile", "authorizedkeyscommand",
    "authorizedkeyscommanduser", "allowusers", "denyusers", "allowgroups",
    "denygroups", "maxauthtries", "usepam",
)
DEFAULT_AUTHORIZED_KEYS = (".ssh/authorized_keys", ".ssh/authorized_keys2")
KEY_RE = re.compile(
    r"(?:^|\s)(?P<type>ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com"
    r"|[a-z0-9-]+-cert-v01@openssh\.com)\s+(?P<blob>[A-Za-z0-9+/]+={0,2})(?:\s+(?P<comment>.*))?$"
)


def parse_sshd_settings(output: str) -> dict[str, str]:
    settings: dict[str, str] = {}
    for line in output.splitlines():
        key, _, value = line.strip().partition(" ")
        if key in RELEVANT_SETTINGS:
            settings[key] = f"{settings[key]} {value}".strip() if key in settings else value
    return settings


def expand_authorized_keys(patterns: list[str], user: str, uid: int, home: str) -> list[str]:
    """Expand sshd AuthorizedKeysFile tokens (%h, %u, %U, %%) to host-absolute paths."""
    paths = []
    for pattern in patterns:
        if pattern.lower() == "none":
            continue
        expanded = re.sub(
            r"%[%hUu]",
            lambda m: {"%%": "%", "%h": home, "%u": user, "%U": str(uid)}[m.group(0)],
            pattern,
        )
        if not expanded.startswith("/"):
            expanded = f"{home.rstrip('/')}/{expanded}"
        paths.append(expanded)
    return paths


def parse_authorized_keys(text: str) -> tuple[list[dict[str, str]], int]:
    """Return (keys, unparsed_count). Keys carry type, SHA256 fingerprint, options, and comment only."""
    keys: list[dict[str, str]] = []
    unparsed = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = KEY_RE.search(line)
        blob = _decode_key_blob(match["blob"], match["type"]) if match else None
        if blob is None:
            unparsed += 1
            continue
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        keys.append({
            "type": match["type"],
            "fingerprint": f"SHA256:{digest}",
            "options": line[: match.start()].strip(),
            "comment": (match["comment"] or "").strip(),
        })
    return keys, unparsed


def _decode_key_blob(encoded: str, key_type: str) -> bytes | None:
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None
    # The wire format starts with the length-prefixed key type; reject mismatches.
    if len(blob) < 4:
        return None
    length = int.from_bytes(blob[:4], "big")
    return blob if blob[4:4 + length] == key_type.encode() else None


def _normalize_fingerprint(value: str) -> str:
    value = value.strip()
    return value if value.startswith("SHA256:") else f"SHA256:{value}"


class SSHAudit(BaseAuditModule):
    name = "ssh"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        details: list[str] = []

        sshd = context.run_command(["sshd", "-T"])
        settings: dict[str, str] = {}
        if sshd.ok:
            if sshd.truncated:
                result.errors.append("sshd -T output truncated; effective settings may be incomplete.")
            settings = parse_sshd_settings(sshd.stdout)
            details.append("Effective SSH settings:")
            details.extend(f"{key} {value}" for key, value in sorted(settings.items()))
        else:
            result.errors.append(
                f"Could not collect sshd -T output (root required): {sshd.describe_error()}; "
                "default AuthorizedKeysFile locations were inspected instead."
            )

        patterns = settings.get("authorizedkeysfile", " ".join(DEFAULT_AUTHORIZED_KEYS)).split()
        candidates: dict[str, tuple[str, int]] = {}
        for entry in pwd.getpwall():
            if not entry.pw_dir:
                continue
            for path in expand_authorized_keys(patterns, entry.pw_name, entry.pw_uid, entry.pw_dir):
                candidates.setdefault(path, (entry.pw_name, entry.pw_uid))

        max_key_bytes = context.config["ssh"]["max_key_file_bytes"]
        fingerprints: list[dict[str, str]] = []
        weak_permissions: list[str] = []
        symlinks: list[str] = []
        changed_in_range: list[str] = []
        denied: list[str] = []
        for display, (user, uid) in sorted(candidates.items()):
            path = context.host_path(display)
            try:
                info = path.lstat()
            except (FileNotFoundError, NotADirectoryError):
                continue
            except PermissionError:
                denied.append(display)
                continue
            except OSError as exc:
                result.errors.append(f"Cannot inspect {display}: {exc}")
                continue

            if stat.S_ISLNK(info.st_mode):
                symlinks.append(display)
                details.append(f"authorized_keys symlink: path={display}, owner_uid={info.st_uid}")
                if info.st_uid not in TRUSTED_SYMLINK_OWNERS:
                    result.errors.append(f"{display}: symlink owned by uid {info.st_uid} not followed; keys not read.")
                    continue
                try:
                    info = path.stat()
                except OSError as exc:
                    result.errors.append(f"Cannot inspect {display}: {type(exc).__name__}: {exc}")
                    continue
            if not stat.S_ISREG(info.st_mode):
                continue

            details.append(
                f"authorized_keys file: path={display}, user={user}, owner_uid={info.st_uid}, "
                f"mode={oct(stat.S_IMODE(info.st_mode))}, size={info.st_size}, "
                f"mtime_epoch={int(info.st_mtime)}"
            )
            if context.time_range.contains_epoch(info.st_mtime):
                changed_in_range.append(display)
            if is_group_or_world_writable(info.st_mode) or info.st_uid not in (0, uid):
                weak_permissions.append(display)
            try:
                parent = path.parent.lstat()
                if is_group_or_world_writable(parent.st_mode) or parent.st_uid not in (0, uid):
                    weak_permissions.append(context.display_path(path.parent))
            except OSError:
                pass

            if info.st_size == 0:
                continue
            try:
                data, truncated, _ = read_regular_file(path, max_key_bytes)
            except OSError as exc:
                result.errors.append(f"Cannot read {display}: {type(exc).__name__}: {exc}")
                continue
            if truncated:
                result.errors.append(f"{display}: truncated at ssh.max_key_file_bytes; later keys not inspected.")
            keys, unparsed = parse_authorized_keys(data.decode("utf-8", errors="replace"))
            if unparsed:
                result.errors.append(f"{display}: {unparsed} non-empty line(s) not recognized as public keys.")
            fingerprints.extend({"path": display, "user": user, **key} for key in keys)

        if denied:
            result.errors.append(
                f"{len(denied)} authorized_keys location(s) not inspectable (permission denied), e.g. "
                + ", ".join(denied[:5])
            )
            details.append("Not inspectable (permission denied): " + ", ".join(denied))

        details.append("Public key fingerprints:")
        details.extend(
            f"{item['path']} ({item['user']}): {item['type']} {item['fingerprint']}"
            + (f" options={item['options']}" if item["options"] else "")
            + (f" comment={item['comment']}" if item["comment"] else "")
            for item in fingerprints
        )
        evidence_id = context.evidence.add_text(
            self.name, "effective SSH settings and authorized-key metadata", "\n".join(details),
            method="sshd -T; lstat; bounded read of authorized_keys with SHA256 fingerprints computed in-process",
        )

        self._settings_findings(settings, evidence_id, result)
        self._key_findings(context, fingerprints, evidence_id, result)
        if weak_permissions or symlinks:
            result.findings.append(Finding(
                module=self.name,
                category="ssh",
                title="authorized_keys files or directories with unsafe ownership, permissions, or symlinks",
                description=(
                    "Writable by group/others or unexpected owner: "
                    f"{', '.join(sorted(set(weak_permissions))) or 'none'}. "
                    f"Symlinked: {', '.join(symlinks) or 'none'}. "
                    "Such conditions can allow unauthorized key insertion; this is a configuration weakness, "
                    "not proof of misuse."
                ),
                severity="MEDIUM",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Review ownership and permissions (sshd StrictModes may reject such files).",
            ))
        if changed_in_range:
            result.findings.append(Finding(
                module=self.name,
                category="ssh",
                title="authorized_keys files modified during the investigation period",
                description=(
                    f"Modification time within the investigation range: {', '.join(changed_in_range)}. "
                    "Key changes may be legitimate administration; timestamps can also be manipulated."
                ),
                severity="MEDIUM",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation="Confirm with the account owner which keys were added and when.",
            ))
        return result

    def _settings_findings(self, settings: dict[str, str], evidence_id: str, result: ModuleResult) -> None:
        checks = (
            ("permitemptypasswords", "yes", "HIGH", "SSH permits empty passwords"),
            ("permitrootlogin", "yes", "MEDIUM", "SSH permits root login with password"),
            ("passwordauthentication", "yes", "LOW", "SSH password authentication is enabled"),
        )
        for key, value, severity, title in checks:
            if settings.get(key) == value:
                result.findings.append(Finding(
                    module=self.name,
                    category="ssh-configuration",
                    title=title,
                    description=(
                        f"Effective sshd setting '{key} {value}'. This is a configuration weakness, "
                        "not evidence of intrusion."
                    ),
                    severity=severity,
                    confidence="CONFIRMED",
                    evidence_ids=[evidence_id],
                    recommendation="Review whether this setting is required; prefer key-based authentication.",
                ))
        command = settings.get("authorizedkeyscommand", "none")
        if command.lower() != "none":
            result.findings.append(Finding(
                module=self.name,
                category="ssh-configuration",
                title="AuthorizedKeysCommand is configured",
                description=(
                    f"Keys may also be supplied by '{command}'. Keys provided this way are not covered by this check."
                ),
                severity="INFO",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Verify the command is expected and review the keys it returns.",
            ))

    def _key_findings(
        self, context: AuditContext, fingerprints: list[dict[str, str]], evidence_id: str, result: ModuleResult
    ) -> None:
        configured = {_normalize_fingerprint(v) for v in context.config.get("authorized_ssh_fingerprints", [])}
        observed = {item["fingerprint"] for item in fingerprints}
        unknown = sorted(observed - configured) if configured else []
        if unknown:
            locations = sorted({f"{i['path']}" for i in fingerprints if i["fingerprint"] in unknown})
            result.findings.append(Finding(
                module=self.name,
                category="ssh",
                title="SSH public-key fingerprints are not in the configured allowlist",
                description=(
                    f"Observed {len(unknown)} fingerprint(s) not present in authorized_ssh_fingerprints "
                    f"({', '.join(unknown)}) in: {', '.join(locations)}. An incomplete allowlist can "
                    "produce expected results; this is not proof of unauthorized access."
                ),
                severity="MEDIUM",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation=(
                    "Have the system owner validate each fingerprint against the "
                    "authorized administrator/key inventory before classifying it."
                ),
            ))
            return
        allowlist_note = (
            "All observed fingerprints are in the configured allowlist."
            if configured
            else "No fingerprint allowlist is configured; fingerprints were not compared."
        )
        result.findings.append(Finding(
            module=self.name,
            category="ssh",
            title="SSH configuration and public-key inventory collected",
            description=(
                f"Collected {len(observed)} distinct public-key fingerprint(s). {allowlist_note} "
                "This does not establish that all keys are authorized or that no other access path exists."
            ),
            severity="INFO",
            confidence="CONFIRMED",
            evidence_ids=[evidence_id],
            recommendation="Compare fingerprints with a verified out-of-band key inventory.",
        ))

