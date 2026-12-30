"""Pure standard-library security & export helpers for the SOC dashboard."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SAMPLE_PATH = BASE_DIR / "reports" / "sample_detection_report.json"

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_FIELDNAMES = [
    "alert_id",
    "timestamp",
    "severity",
    "mitre_id",
    "ocsf_class_uid",
    "category",
    "title",
    "target",
    "confidence",
    "lineage_chain",
    "remediation",
]


def verify_report_integrity(data: dict[str, Any]) -> tuple[str, str, str]:
    """Recompute canonical SHA-256 seal matching monitor_agent.compute_report_integrity_seal."""
    stored = str(data.get("report_integrity_sha256") or "").strip().lower()
    if not stored:
        return "UNSEALED", "", ""

    payload = dict(data)
    payload["report_integrity_sha256"] = ""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    computed = hashlib.sha256(canonical).hexdigest()
    status = "VERIFIED" if hmac.compare_digest(stored, computed) else "TAMPER_DETECTED"
    return status, stored, computed


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CSV/DDE injection) before export."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip(" \t\r\n")
    if text.startswith(FORMULA_PREFIXES) or stripped.startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


def validate_report_payload(data: Any) -> tuple[bool, str]:
    """Validate uploaded JSON structure before rendering SOC widgets."""
    if not isinstance(data, dict):
        return False, "Report root must be a JSON object."
    if not isinstance(data.get("host_info"), dict):
        return False, "Missing or invalid `host_info` object."
    if not isinstance(data.get("alerts", []), list):
        return False, "Invalid `alerts` field (expected a JSON array)."
    return True, ""


def build_filtered_csv(alerts: list[dict[str, Any]]) -> str:
    """Serialize filtered alerts to a formula-safe, OCSF-enriched CSV string."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDNAMES)
    writer.writeheader()
    for alert in alerts:
        details = alert.get("details") if isinstance(alert.get("details"), dict) else {}
        row = {
            "alert_id": sanitize_csv_cell(alert.get("alert_id", "")),
            "timestamp": sanitize_csv_cell(alert.get("timestamp", "")),
            "severity": sanitize_csv_cell(alert.get("severity", "")),
            "mitre_id": sanitize_csv_cell(alert.get("mitre_id", "")),
            "ocsf_class_uid": sanitize_csv_cell(alert.get("ocsf_class_uid", 2004)),
            "category": sanitize_csv_cell(alert.get("category", "")),
            "title": sanitize_csv_cell(alert.get("title", "")),
            "target": sanitize_csv_cell(alert.get("target", "")),
            "confidence": sanitize_csv_cell(alert.get("confidence", "")),
            "lineage_chain": sanitize_csv_cell(details.get("lineage_chain", "")),
            "remediation": sanitize_csv_cell(alert.get("remediation", "")),
        }
        writer.writerow(row)
    return buf.getvalue()
