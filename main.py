from __future__ import annotations

import argparse
import os
import re
import socket
from datetime import UTC, datetime
from pathlib import Path

from core import __version__
from core.auditor import Auditor
from core.config import load_config
from core.evidence import EvidenceStore
from core.logger import configure_logging
from core.registry import MODULES
from core.timerange import resolve_time_range

AUDITS = ("all", *MODULES)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Obscuras Security Audit — read-only Linux security assessment"
    )
    parser.add_argument("--audit", choices=AUDITS, default="all")
    parser.add_argument("--config", default="config/audit.yaml")
    parser.add_argument("--output", default=None, help="Output root (default: configured evidence directory)")
    time_help = "(ISO date/time, host-local unless an offset is given)"
    parser.add_argument("--since", default=None, help=f"Investigation start {time_help}")
    parser.add_argument("--until", default=None, help=f"Investigation end {time_help}")
    parser.add_argument("--report", default="json", choices=("json",))
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=f"Obscuras Security Audit {__version__}")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    logger = configure_logging(args.verbose)
    try:
        config = load_config(args.config)
        time_range = resolve_time_range(args.since, args.until, config)
    except (OSError, ValueError) as exc:
        logger.error("%s", exc)
        return 2

    if os.geteuid() != 0:
        logger.warning("Not running as root: collection will be incomplete for several checks.")

    try:
        output_root = Path(args.output or config["paths"]["evidence_dir"])
        hostname = re.sub(r"[^A-Za-z0-9_.-]", "_", socket.gethostname())
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "_" + hostname
        evidence = EvidenceStore(output_root, run_id)

        report = Auditor(config, evidence, logger, time_range).run(args.audit)
        report_path = evidence.write_artifact("report.json", report)
        manifest_path, manifest_sha256 = evidence.write_manifest()

        summary = report["summary"]
        logger.info("Audit completed. Report: %s", report_path)
        logger.info("Evidence manifest: %s (SHA-256 %s)", manifest_path, manifest_sha256)
        logger.info("Record the manifest SHA-256 out of band and export the run directory.")
        logger.info("Findings: %s %s", summary["finding_count"], summary["severity_counts"])
        if summary["modules_failed"]:
            return 2
        if not summary["coverage_complete"]:
            return 1
        return 0
    except Exception as exc:
        logger.exception("Audit could not be completed: %s", exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
