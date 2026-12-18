from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

from core.registry import MODULES

DEFAULT_CONFIG: dict[str, Any] = {
    "audit": {
        "investigation_since": "2026-12-04 00:00:00",
        "investigation_until": "2026-12-18 00:00:00",
        "command_timeout_seconds": 15,
        "max_command_output_bytes": 200000,
        "max_log_lines": 5000,
    },
    "paths": {
        "evidence_dir": "./evidence",
        "reports_dir": "./reports",
        "secure_log_glob": "/var/log/secure*",
    },
    "known_administrators": ["root"],
    "administrative_groups": ["wheel", "sudo"],
    "authorized_ssh_fingerprints": [],
    "excluded_paths": [],
    "login": {
        "failed_attempts_threshold": 5,
        "max_files": 50,
        "max_read_bytes": 1073741824,
        "max_line_bytes": 8192,
        "max_tracked_entries": 10000,
    },
    "ssh": {
        "max_key_file_bytes": 262144,
    },
    "persistence": {
        "max_files": 2000,
        "max_file_bytes": 65536,
    },
    "network": {
        "expected_listening_ports": [],
    },
    "processes": {
        "max_processes": 10000,
    },
    "modules": {name: True for name in MODULES},
}

_POSITIVE_INTS = (
    ("audit", "command_timeout_seconds"),
    ("audit", "max_command_output_bytes"),
    ("audit", "max_log_lines"),
    ("login", "failed_attempts_threshold"),
    ("login", "max_files"),
    ("login", "max_read_bytes"),
    ("login", "max_line_bytes"),
    ("login", "max_tracked_entries"),
    ("ssh", "max_key_file_bytes"),
    ("persistence", "max_files"),
    ("persistence", "max_file_bytes"),
    ("processes", "max_processes"),
)
_STRING_LISTS = (
    "known_administrators",
    "administrative_groups",
    "authorized_ssh_fingerprints",
    "excluded_paths",
)


class ConfigError(ValueError):
    """Raised when the configuration is invalid."""


def load_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    if not isinstance(loaded, dict):
        raise ConfigError("Configuration root must be a YAML mapping.")
    config = deep_merge(DEFAULT_CONFIG, loaded)
    validate_config(config)
    return config


def deep_merge(base: dict, override: dict) -> dict:
    result = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_config(config: dict[str, Any]) -> None:
    """Validate types and values; raises ConfigError listing all problems."""
    problems: list[str] = []

    for section, key in _POSITIVE_INTS:
        value = config.get(section, {}).get(key) if isinstance(config.get(section), dict) else None
        if not _is_int(value) or value <= 0:
            problems.append(f"{section}.{key} must be a positive integer (got {value!r}).")

    for key in _STRING_LISTS:
        value = config.get(key)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            problems.append(f"{key} must be a list of strings.")

    paths = config.get("paths")
    if not isinstance(paths, dict) or not all(isinstance(v, str) and v for v in paths.values()):
        problems.append("paths must map names to non-empty strings.")

    ports = config.get("network", {}).get("expected_listening_ports")
    if not isinstance(ports, list) or not all(_is_int(p) and 0 < p < 65536 for p in ports):
        problems.append("network.expected_listening_ports must be a list of port numbers.")

    modules = config.get("modules")
    if not isinstance(modules, dict):
        problems.append("modules must be a mapping of module name to true/false.")
    else:
        for name, enabled in modules.items():
            if name not in MODULES:
                problems.append(f"modules.{name} is not a known module ({', '.join(MODULES)}).")
            elif not isinstance(enabled, bool):
                problems.append(f"modules.{name} must be true or false.")

    if problems:
        raise ConfigError("Invalid configuration:\n  - " + "\n  - ".join(problems))
