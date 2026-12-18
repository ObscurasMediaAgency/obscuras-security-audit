"""Registry of available audit modules (name -> "module.path:ClassName")."""

from __future__ import annotations

MODULES: dict[str, str] = {
    "system": "modules.system_audit:SystemAudit",
    "ssh": "modules.ssh_audit:SSHAudit",
    "users": "modules.user_audit:UserAudit",
    "login": "modules.login_audit:LoginAudit",
    "persistence": "modules.persistence_audit:PersistenceAudit",
    "network": "modules.network_audit:NetworkAudit",
    "processes": "modules.process_audit:ProcessAudit",
}
