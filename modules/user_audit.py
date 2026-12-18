from __future__ import annotations

import grp
import pwd

from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

ACCOUNT_FILES = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers")


class UserAudit(BaseAuditModule):
    name = "users"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        known = set(context.config.get("known_administrators", []))
        admin_groups = set(context.config.get("administrative_groups", []))
        entries = pwd.getpwall()
        accounts = [
            {"username": e.pw_name, "uid": e.pw_uid, "gid": e.pw_gid, "home": e.pw_dir, "shell": e.pw_shell}
            for e in entries
        ]
        uid_zero = sorted(e.pw_name for e in entries if e.pw_uid == 0 and e.pw_name != "root")

        memberships: dict[str, list[str]] = {}
        for group_name in sorted(admin_groups):
            try:
                group = grp.getgrnam(group_name)
            except KeyError:
                memberships[group_name] = []
                continue
            # Include accounts whose primary group is the administrative group.
            primary = {e.pw_name for e in entries if e.pw_gid == group.gr_gid}
            memberships[group_name] = sorted(set(group.gr_mem) | primary)

        # Only metadata (never content) of shadow/gshadow is collected.
        recently_changed = []
        file_lines = []
        for path in ACCOUNT_FILES:
            try:
                info = context.host_path(path).stat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                result.errors.append(f"Cannot stat {path}: {exc}")
                continue
            file_lines.append(f"{path}: mtime_epoch={int(info.st_mtime)} ctime_epoch={int(info.st_ctime)}")
            if context.time_range.contains_epoch(info.st_mtime) or context.time_range.contains_epoch(info.st_ctime):
                recently_changed.append(path)

        evidence_text = (
            "Local account inventory (no password hashes collected):\n"
            + "\n".join(str(account) for account in accounts)
            + "\nAdministrative group memberships (supplementary and primary):\n"
            + "\n".join(f"{name}: {members}" for name, members in memberships.items())
            + "\nAccount database file timestamps (metadata only):\n"
            + "\n".join(file_lines)
        )
        evidence_id = context.evidence.add_text(
            self.name, "local passwd/group account metadata", evidence_text,
            method="getpwall/getgrnam; stat of account files",
        )

        if uid_zero:
            result.findings.append(Finding(
                module=self.name,
                category="accounts",
                title="Additional UID 0 account(s) found",
                description=f"Accounts other than root have UID 0: {', '.join(uid_zero)}.",
                severity="HIGH",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Validate account purpose and authorization immediately.",
            ))

        for group_name, members in memberships.items():
            unexpected = [name for name in members if name not in known]
            if unexpected:
                result.findings.append(Finding(
                    module=self.name,
                    category="privileges",
                    title=f"Administrative group membership requires validation: {group_name}",
                    description=(
                        f"Members not listed in known_administrators: {', '.join(unexpected)}. "
                        "Group membership may be legitimate and is not proof of compromise."
                    ),
                    severity="MEDIUM",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    recommendation="Validate each account with the system owner and access inventory.",
                ))

        if recently_changed:
            result.findings.append(Finding(
                module=self.name,
                category="accounts",
                title="Account database files changed during the investigation period",
                description=(
                    f"Modification/change time within the investigation range: {', '.join(recently_changed)}. "
                    "Routine administration (e.g. Plesk subscription changes, password changes) also "
                    "updates these files; this is an indicator requiring correlation."
                ),
                severity="LOW",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation="Correlate the change times with approved administrative activity.",
            ))

        if not result.findings:
            result.findings.append(Finding(
                module=self.name,
                category="accounts",
                title="Local account inventory collected",
                description=(
                    "No additional UID 0 account and no unallowlisted administrative group member "
                    "was observed by these checks. This does not prove that all accounts or "
                    "privileges are appropriate."
                ),
                severity="INFO",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Compare the inventory with the approved account register.",
            ))
        return result
