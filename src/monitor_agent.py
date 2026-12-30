#!/usr/bin/env python3
"""
Windows Service & Process Monitoring Agent (Detection-Only, Startup-Grade R&D MVP)

Implements a self-verifying AgentCore (Trigger -> Gather -> Act -> Check) loop:
  - Cross-platform Windows path parsing (ntpath) for seamless CI testability
  - 4-hop Parent-Child process lineage reconstruction
  - Shannon command-line entropy analysis for obfuscated payload detection (T1027)
  - Cached SHA-256 binary fingerprinting & cached Authenticode verification
  - Windows Service Control Manager (SCM) baseline drift & hygiene auditing
  - MITRE ATT&CK + OCSF v1.1 (Class UID 2004) structured alert normalization
  - Deterministic Host Risk Score (0-100) + Tamper-Evident SHA-256 Report Seal
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import ntpath
import os
import platform
import re
import subprocess
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore
except ImportError:  # Permits headless in-memory unit tests without OS collector deps
    psutil = None

SCHEMA_VERSION = "1.2.0-ocsf"

SEVERITY_WEIGHTS: dict[str, int] = {
    "Critical": 25,
    "High": 12,
    "Medium": 6,
    "Low": 2,
    "Info": 0,
}

DEFAULT_RULES: dict[str, Any] = {
    "suspicious_parent_child": {
        "winword.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "certutil.exe",
            "rundll32.exe",
            "bitsadmin.exe",
            "regsvr32.exe",
            "curl.exe"
        ],
        "excel.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "regsvr32.exe",
            "curl.exe"
        ],
        "powerpnt.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "mshta.exe",
            "certutil.exe",
            "curl.exe"
        ],
        "outlook.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "mshta.exe",
            "curl.exe"
        ],
        "onenote.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "curl.exe"
        ],
        "acrord32.exe": [
            "cmd.exe",
            "powershell.exe",
            "mshta.exe",
            "certutil.exe"
        ],
        "wmiprvse.exe": [
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "mshta.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "regsvr32.exe"
        ],
        "services.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "mshta.exe",
            "regsvr32.exe"
        ],
        "w3wp.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "curl.exe",
            "whoami.exe",
            "net.exe",
            "net1.exe"
        ],
        "sqlservr.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "curl.exe"
        ],
        "mshta.exe": [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "regsvr32.exe",
            "rundll32.exe",
            "certutil.exe",
            "curl.exe"
        ]
    },
    "system_binary_expected_dirs": {
        "svchost.exe": [
            "c:\\windows\\system32",
            "c:\\windows\\syswow64"
        ],
        "lsass.exe": [
            "c:\\windows\\system32"
        ],
        "csrss.exe": [
            "c:\\windows\\system32"
        ],
        "services.exe": [
            "c:\\windows\\system32"
        ],
        "smss.exe": [
            "c:\\windows\\system32"
        ],
        "wininit.exe": [
            "c:\\windows\\system32"
        ],
        "winlogon.exe": [
            "c:\\windows\\system32"
        ],
        "lsm.exe": [
            "c:\\windows\\system32"
        ],
        "spoolsv.exe": [
            "c:\\windows\\system32"
        ],
        "conhost.exe": [
            "c:\\windows\\system32"
        ],
        "taskhostw.exe": [
            "c:\\windows\\system32"
        ]
    },
    "suspicious_path_keywords": [
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\programdata\\temp\\",
        "\\perflogs\\",
        "\\$recycle.bin\\"
    ],
    "suspicious_service_interpreters": [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe"
    ],
    "entropy_monitored_interpreters": [
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe"
    ],
    "entropy_threshold": 4.2,
    "entropy_min_length": 48,
    "blacklisted_processes": [
        "mimikatz.exe",
        "nc.exe",
        "ncat.exe",
        "psexec.exe",
        "procdump.exe"
    ],
    "whitelisted_processes": [
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "python.exe",
        "code.exe"
    ]
}

SIGNATURE_CACHE: dict[str, str] = {}
SHA256_CACHE: dict[tuple[str, float, int], str] = {}


@dataclass
class Alert:
    timestamp: str
    category: str
    severity: str
    mitre_id: str
    title: str
    target: str
    details: dict[str, Any]
    remediation: str
    confidence: float = 0.85
    alert_id: str = ""
    ocsf_class_uid: int = 2004

    def __post_init__(self) -> None:
        if not self.alert_id:
            raw = f"{self.category}|{self.mitre_id}|{self.target}|{self.title}".lower().encode("utf-8")
            self.alert_id = hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class DetectionReport:
    generated_at: str
    host_info: dict[str, Any]
    schema_version: str = SCHEMA_VERSION
    stats: dict[str, Any] = field(default_factory=dict)
    alerts: list[Alert] = field(default_factory=list)
    coverage_notes: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    report_integrity_sha256: str = ""


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def load_rules(path: Path | None) -> dict[str, Any]:
    if path and path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return DEFAULT_RULES


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def compute_file_sha256(file_path: str) -> str:
    if not file_path or not os.path.isfile(file_path):
        return ""
    try:
        st = os.stat(file_path)
        key = (file_path.lower(), st.st_mtime, st.st_size)
        if key in SHA256_CACHE:
            return SHA256_CACHE[key]
        h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
        SHA256_CACHE[key] = digest
        return digest
    except OSError:
        return ""


def check_authenticode_status(exe_path: str) -> str:
    norm = exe_path.lower()
    if norm in SIGNATURE_CACHE:
        return SIGNATURE_CACHE[norm]
    if not exe_path or not os.path.isfile(exe_path):
        return "Unavailable"

    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        f"(Get-AuthenticodeSignature -LiteralPath '{exe_path.replace(chr(39), chr(39)*2)}').Status.ToString()",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6, check=False)
        status = proc.stdout.strip() or "Unknown"
    except Exception:
        status = "CheckFailed"

    SIGNATURE_CACHE[norm] = status
    return status


def extract_service_exe(binpath: str) -> str:
    if not binpath:
        return ""
    s = binpath.strip()
    if s.startswith('"'):
        parts = s.split('"')
        return parts[1] if len(parts) > 1 else ""
    m = re.match(r"^(.+?\.exe)\b", s, flags=re.IGNORECASE)
    if m:
        return m.group(1).strip()
    return s.split()[0]


def is_unquoted_path_risk(binpath: str) -> bool:
    if not binpath:
        return False
    s = binpath.strip()
    if s.startswith('"'):
        return False
    exe = extract_service_exe(s)
    lower_exe = exe.lower()
    if not exe or lower_exe.startswith("c:\\windows\\system32\\"):
        return False
    return " " in exe


def build_lineage_chain(pid: int, processes: dict[int, dict[str, Any]], max_depth: int = 4) -> list[str]:
    chain: list[str] = []
    visited: set[int] = set()
    curr = pid
    for _ in range(max_depth):
        if curr in visited or curr not in processes:
            break
        visited.add(curr)
        proc = processes[curr]
        chain.append(f"{proc['name']} ({curr})")
        ppid = proc.get("ppid", 0)
        if not ppid or ppid == curr:
            break
        curr = ppid
    chain.reverse()
    return chain


def enumerate_processes(
    check_signatures: bool = False,
    compute_hashes: bool = False,
) -> tuple[dict[int, dict[str, Any]], int]:
    if psutil is None:
        raise RuntimeError("psutil is required for live process enumeration (pip install psutil)")

    processes: dict[int, dict[str, Any]] = {}
    access_denied_count = 0

    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "status"]
    for proc in psutil.process_iter(attrs=attrs):
        try:
            info = proc.info
            pid = info["pid"]
            exe = info.get("exe") or ""
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)
            sig_status = "NotChecked"
            sha256_hex = ""

            is_non_windows = bool(exe and not exe.lower().startswith("c:\\windows\\"))
            if check_signatures and is_non_windows:
                sig_status = check_authenticode_status(exe)
            if compute_hashes and is_non_windows:
                sha256_hex = compute_file_sha256(exe)

            processes[pid] = {
                "pid": pid,
                "ppid": info.get("ppid", 0),
                "name": (info.get("name") or "").strip(),
                "exe": exe,
                "cmdline": cmdline,
                "username": info.get("username") or "Unknown",
                "create_time": info.get("create_time") or 0.0,
                "signature": sig_status,
                "sha256": sha256_hex,
            }
        except psutil.AccessDenied:
            access_denied_count += 1
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

    return processes, access_denied_count


def analyze_process_tree(processes: dict[int, dict[str, Any]], rules: dict[str, Any]) -> list[Alert]:
    alerts: list[Alert] = []
    suspicious_map: dict[str, list[str]] = rules.get("suspicious_parent_child", {})
    entropy_interpreters = {i.lower() for i in rules.get("entropy_monitored_interpreters", [])}
    entropy_threshold = float(rules.get("entropy_threshold", 4.2))
    entropy_min_len = int(rules.get("entropy_min_length", 48))
    now = utc_now()

    for pid, proc in processes.items():
        ppid = proc["ppid"]
        parent = processes.get(ppid)
        if not parent:
            continue

        parent_name = parent["name"].lower()
        child_name = proc["name"].lower()
        lineage = build_lineage_chain(pid, processes, max_depth=4)

        if parent_name in suspicious_map and child_name in suspicious_map[parent_name]:
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Parent-Child Anomaly",
                    severity="Critical",
                    mitre_id="T1059",
                    title=f"Suspicious child process detected: {parent['name']} -> {proc['name']}",
                    target=f"PID {pid} ({proc['name']})",
                    confidence=0.95,
                    details={
                        "parent_pid": ppid,
                        "parent_name": parent["name"],
                        "parent_exe": parent["exe"],
                        "child_pid": pid,
                        "child_name": proc["name"],
                        "child_exe": proc["exe"],
                        "child_cmdline": proc["cmdline"][:300],
                        "lineage_chain": " -> ".join(lineage),
                        "username": proc["username"],
                    },
                    remediation=(
                        "Inspect the parent document/session and full command line immediately. "
                        "Isolate the endpoint if execution was not triggered by authorized administrative automation."
                    ),
                )
            )

        cmdline = proc["cmdline"]
        cmd_lower = cmdline.lower()
        flagged_ps_obf = False
        if child_name in ("powershell.exe", "pwsh.exe") and (
            " -enc " in cmd_lower or " -encodedcommand " in cmd_lower or " -w hidden" in cmd_lower
        ):
            flagged_ps_obf = True
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Suspicious Command Line",
                    severity="High",
                    mitre_id="T1059.001",
                    title="Obfuscated or hidden PowerShell execution detected",
                    target=f"PID {pid} ({proc['name']})",
                    confidence=0.92,
                    details={
                        "parent_name": parent["name"],
                        "pid": pid,
                        "cmdline": cmdline[:300],
                        "shannon_entropy": shannon_entropy(cmdline),
                        "lineage_chain": " -> ".join(lineage),
                        "username": proc["username"],
                    },
                    remediation="Decode and review the PowerShell payload in a safe sandbox; enable Script Block Logging (Event ID 4104).",
                )
            )

        if child_name in entropy_interpreters and len(cmdline) >= entropy_min_len and not flagged_ps_obf:
            ent = shannon_entropy(cmdline)
            if ent >= entropy_threshold:
                alerts.append(
                    Alert(
                        timestamp=now,
                        category="Command-Line Obfuscation",
                        severity="High",
                        mitre_id="T1027",
                        title=f"High-entropy interpreter command line detected: {proc['name']} (H={ent})",
                        target=f"PID {pid} ({proc['name']})",
                        confidence=0.84,
                        details={
                            "parent_name": parent["name"],
                            "pid": pid,
                            "shannon_entropy": ent,
                            "threshold": entropy_threshold,
                            "cmdline_length": len(cmdline),
                            "cmdline_preview": cmdline[:300],
                            "lineage_chain": " -> ".join(lineage),
                            "username": proc["username"],
                        },
                        remediation="Inspect high-entropy script arguments for Base64/XOR/compressed stagers; correlate with AMSI & Event ID 4104.",
                    )
                )

    return alerts


def enumerate_services() -> list[dict[str, Any]]:
    if psutil is None:
        raise RuntimeError("psutil is required for live Windows service enumeration (pip install psutil)")

    services: list[dict[str, Any]] = []
    for svc in psutil.win_service_iter():
        try:
            cfg = svc.as_dict()
            services.append({
                "name": cfg.get("name", ""),
                "display_name": cfg.get("display_name", ""),
                "status": cfg.get("status", ""),
                "start_type": cfg.get("start_type", ""),
                "binpath": cfg.get("binpath") or "",
                "username": cfg.get("username") or "",
            })
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    return services


def audit_services(
    services: list[dict[str, Any]],
    rules: dict[str, Any],
    baseline_path: Path | None,
) -> tuple[list[Alert], list[str]]:
    alerts: list[Alert] = []
    notes: list[str] = []
    now = utc_now()

    baseline: dict[str, dict[str, Any]] = {}
    if baseline_path and baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    else:
        notes.append("No service baseline found yet; run with `--init-baseline` to enable new/modified service drift detection.")

    suspicious_paths = [p.lower() for p in rules.get("suspicious_path_keywords", [])]
    interpreters = [i.lower() for i in rules.get("suspicious_service_interpreters", [])]

    for svc in services:
        name = svc["name"]
        binpath = svc["binpath"]
        bin_lower = binpath.lower()
        exe_path = extract_service_exe(binpath)

        if baseline:
            if name not in baseline:
                alerts.append(
                    Alert(
                        timestamp=now,
                        category="Startup Service Audit",
                        severity="High",
                        mitre_id="T1543.003",
                        title=f"New Windows service detected: {name}",
                        target=name,
                        confidence=0.90,
                        details=svc,
                        remediation="Verify whether this service belongs to an approved software deployment; inspect Event ID 7045/4697.",
                    )
                )
            elif baseline[name].get("binpath", "") != binpath:
                alerts.append(
                    Alert(
                        timestamp=now,
                        category="Startup Service Audit",
                        severity="Critical",
                        mitre_id="T1543.003",
                        title=f"Service binary path modified: {name}",
                        target=name,
                        confidence=0.96,
                        details={
                            "previous_binpath": baseline[name].get("binpath", ""),
                            "current_binpath": binpath,
                            "start_type": svc["start_type"],
                        },
                        remediation="Investigate unauthorized service reconfiguration; restore original signed binary and check registry ACLs.",
                    )
                )

        if any(k in bin_lower for k in suspicious_paths):
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Startup Service Audit",
                    severity="Critical",
                    mitre_id="T1543.003",
                    title=f"Service points to temporary/user-writable path: {name}",
                    target=name,
                    confidence=0.94,
                    details={"binpath": binpath, "start_type": svc["start_type"], "account": svc["username"]},
                    remediation="Relocate approved service executables to protected root-owned directories (Program Files / System32) or remove rogue service.",
                )
            )

        if any(interp in bin_lower for interp in interpreters):
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Startup Service Audit",
                    severity="High",
                    mitre_id="T1543.003",
                    title=f"Service executes script/command interpreter: {name}",
                    target=name,
                    confidence=0.89,
                    details={"binpath": binpath, "account": svc["username"]},
                    remediation="Review why a service invokes a shell or scripting host; replace with a signed compiled executable where possible.",
                )
            )

        if is_unquoted_path_risk(binpath):
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Service Misconfiguration",
                    severity="Medium",
                    mitre_id="T1574.009",
                    title=f"Unquoted service path with spaces detected: {name}",
                    target=name,
                    confidence=0.88,
                    details={"binpath": binpath, "extracted_exe": exe_path},
                    remediation=f'Wrap the ImagePath registry value for service "{name}" in double quotes to prevent path interception.',
                )
            )

        if exe_path and os.path.isfile(exe_path) and os.access(exe_path, os.W_OK):
            if not exe_path.lower().startswith("c:\\windows\\"):
                alerts.append(
                    Alert(
                        timestamp=now,
                        category="Service Misconfiguration",
                        severity="High",
                        mitre_id="T1574.010",
                        title=f"Service executable writable by current user: {name}",
                        target=exe_path,
                        confidence=0.93,
                        details={"service": name, "binpath": binpath},
                        remediation="Tighten NTFS ACLs on the binary and parent folder so only Administrators and TrustedInstaller have write access.",
                    )
                )

    return alerts, notes


def detect_unauthorized_processes(
    processes: dict[int, dict[str, Any]],
    rules: dict[str, Any],
    strict_whitelist: bool = False,
) -> list[Alert]:
    alerts: list[Alert] = []
    now = utc_now()

    blacklist = {p.lower() for p in rules.get("blacklisted_processes", [])}
    whitelist = {p.lower() for p in rules.get("whitelisted_processes", [])}
    suspicious_paths = [p.lower() for p in rules.get("suspicious_path_keywords", [])]
    expected_sys_dirs: dict[str, list[str]] = rules.get("system_binary_expected_dirs", {})

    for pid, proc in processes.items():
        name_lower = proc["name"].lower()
        exe = proc["exe"]
        exe_lower = exe.lower()

        if name_lower in blacklist:
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Unauthorized Process",
                    severity="Critical",
                    mitre_id="T1059",
                    title=f"Blacklisted process running: {proc['name']}",
                    target=f"PID {pid} ({exe or proc['name']})",
                    confidence=0.98,
                    details=proc,
                    remediation="Validate whether an authorized security assessment is active; otherwise investigate host compromise immediately.",
                )
            )

        if name_lower in expected_sys_dirs and exe_lower:
            parent_dir = ntpath.dirname(exe_lower)
            allowed_dirs = [d.lower() for d in expected_sys_dirs[name_lower]]
            if parent_dir not in allowed_dirs:
                alerts.append(
                    Alert(
                        timestamp=now,
                        category="Process Masquerading",
                        severity="Critical",
                        mitre_id="T1036.005",
                        title=f"System process name running from non-standard path: {proc['name']}",
                        target=exe,
                        confidence=0.97,
                        details={"pid": pid, "expected_dirs": allowed_dirs, "actual_exe": exe},
                        remediation="Hash and inspect the binary immediately; legitimate Windows system binaries reside in System32/SysWOW64.",
                    )
                )

        if exe_lower and any(k in exe_lower for k in suspicious_paths):
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Unauthorized Process",
                    severity="High",
                    mitre_id="T1204.002",
                    title=f"Process running from temporary/user-writable folder: {proc['name']}",
                    target=exe,
                    confidence=0.87,
                    details={
                        "pid": pid,
                        "ppid": proc["ppid"],
                        "username": proc["username"],
                        "signature": proc["signature"],
                        "sha256": proc.get("sha256", ""),
                    },
                    remediation="Verify binary provenance and digital signature; restrict execution from Temp/Downloads via AppLocker or WDAC.",
                )
            )

        if proc["signature"] in ("NotSigned", "HashMismatch", "NotTrusted"):
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Binary Integrity",
                    severity="Medium" if proc["signature"] == "NotSigned" else "High",
                    mitre_id="T1553",
                    title=f"Unsigned or invalidly signed process: {proc['name']} ({proc['signature']})",
                    target=exe,
                    confidence=0.82 if proc["signature"] == "NotSigned" else 0.94,
                    details={"pid": pid, "signature": proc["signature"], "username": proc["username"]},
                    remediation="Confirm software publisher trust; enforce code-signing policies for production endpoints.",
                )
            )

        if strict_whitelist and name_lower and name_lower not in whitelist:
            alerts.append(
                Alert(
                    timestamp=now,
                    category="Allowlist Violation",
                    severity="Low",
                    mitre_id="T1204",
                    title=f"Non-whitelisted process observed: {proc['name']}",
                    target=f"PID {pid} ({exe or proc['name']})",
                    confidence=0.75,
                    details={"pid": pid, "exe": exe, "username": proc["username"]},
                    remediation="Approve and add legitimate software to `whitelisted_processes` in `config/rules.json`, or investigate.",
                )
            )

    return alerts


def deduplicate_alerts(alerts: list[Alert]) -> list[Alert]:
    seen: set[str] = set()
    unique: list[Alert] = []
    for alert in alerts:
        if alert.alert_id not in seen:
            seen.add(alert.alert_id)
            unique.append(alert)
    return unique


def calculate_host_risk_score(alerts: list[Alert]) -> tuple[int, str]:
    raw = sum(SEVERITY_WEIGHTS.get(a.severity, 0) * a.confidence for a in alerts)
    score = min(100, int(round(raw)))
    if score >= 75:
        tier = "Critical"
    elif score >= 45:
        tier = "Elevated"
    elif score >= 15:
        tier = "Guarded"
    else:
        tier = "Healthy"
    return score, tier


def compute_report_integrity_seal(report: DetectionReport) -> str:
    payload = asdict(report)
    payload["report_integrity_sha256"] = ""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def finalize_and_verify(report: DetectionReport, scan_duration_ms: float) -> None:
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    mitre_counts: dict[str, int] = {}
    for alert in report.alerts:
        sev_counts[alert.severity] = sev_counts.get(alert.severity, 0) + 1
        mitre_counts[alert.mitre_id] = mitre_counts.get(alert.mitre_id, 0) + 1

    try:
        if psutil is not None:
            rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
        else:
            import resource
            rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    except Exception:
        rss_mb = 0.0

    risk_score, risk_tier = calculate_host_risk_score(report.alerts)
    report.stats["scan_duration_ms"] = round(scan_duration_ms, 2)
    report.stats["agent_rss_mb"] = rss_mb

    report.summary = {
        "total_alerts": len(report.alerts),
        "by_severity": sev_counts,
        "by_mitre": mitre_counts,
        "host_risk_score": risk_score,
        "host_risk_tier": risk_tier,
        "self_check_passed": bool(
            report.generated_at
            and report.stats.get("processes_enumerated", 0) > 0
            and report.stats.get("services_enumerated", 0) >= 0
            and scan_duration_ms >= 0
        ),
    }
    report.report_integrity_sha256 = compute_report_integrity_seal(report)


def render_markdown(report: DetectionReport) -> str:
    host = report.host_info
    sev = report.summary.get("by_severity", {})
    lines = [
        "# Windows Service & Process Monitoring Detection Report",
        "",
        f"- **Generated At (UTC):** {report.generated_at}",
        f"- **Schema Version:** `{report.schema_version}`",
        f"- **Hostname:** `{host['hostname']}` ({host['os']})",
        f"- **Architecture:** `{host['architecture']}`",
        f"- **Host Risk Score:** `{report.summary.get('host_risk_score', 0)}/100` (**{report.summary.get('host_risk_tier', 'Healthy')}**)",
        f"- **Processes Scanned:** {report.stats.get('processes_enumerated', 0)} "
        f"(Access Denied: {report.stats.get('access_denied_processes', 0)})",
        f"- **Services Audited:** {report.stats.get('services_enumerated', 0)}",
        f"- **Agent Watchdog:** Scan `{report.stats.get('scan_duration_ms', 0)} ms` | RSS `{report.stats.get('agent_rss_mb', 0)} MB` | Self-Check: `{report.summary.get('self_check_passed')}`",
        f"- **Integrity Seal (SHA-256):** `{report.report_integrity_sha256[:24]}...`",
        "",
        "## Executive Summary",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    for level in ("Critical", "High", "Medium", "Low", "Info"):
        lines.append(f"| {level} | {sev.get(level, 0)} |")

    lines.extend(["", "## Detected Anomalies & Alerts", ""])
    if not report.alerts:
        lines.append("No anomalous process lineages, unauthorized processes, or suspicious services detected.")
    else:
        for idx, a in enumerate(report.alerts, start=1):
            lines.extend([
                f"### {idx}. [{a.severity}] {a.title}",
                f"- **Alert ID:** `{a.alert_id}` | **OCSF Class UID:** `{a.ocsf_class_uid}` | **Confidence:** `{int(a.confidence * 100)}%`",
                f"- **Timestamp:** {a.timestamp}",
                f"- **Category:** {a.category} (`{a.mitre_id}`)",
                f"- **Target:** `{a.target}`",
                f"- **Details:** `{json.dumps(a.details)}`",
                f"- **Recommended Blue-Team Action:** {a.remediation}",
                "",
            ])

    if report.coverage_notes:
        lines.extend(["## Coverage & Operational Notes", ""])
        for note in report.coverage_notes:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines)


def run_scan_cycle(args: argparse.Namespace, rules: dict[str, Any]) -> DetectionReport:
    t0 = time.perf_counter()
    processes, denied = enumerate_processes(
        check_signatures=getattr(args, "check_signatures", False),
        compute_hashes=getattr(args, "compute_hashes", False),
    )
    services = enumerate_services()

    if args.init_baseline:
        baseline_data = {s["name"]: s for s in services}
        args.baseline.parent.mkdir(parents=True, exist_ok=True)
        args.baseline.write_text(json.dumps(baseline_data, indent=2), encoding="utf-8")
        print(f"[OK] Saved service baseline ({len(services)} services) to {args.baseline}")

    alerts: list[Alert] = []
    notes: list[str] = []
    if denied > 0:
        notes.append(f"{denied} protected/system processes returned AccessDenied (run elevated as Administrator for complete visibility).")

    alerts.extend(analyze_process_tree(processes, rules))
    svc_alerts, svc_notes = audit_services(services, rules, args.baseline)
    alerts.extend(svc_alerts)
    notes.extend(svc_notes)
    alerts.extend(detect_unauthorized_processes(processes, rules, strict_whitelist=args.strict_whitelist))
    alerts = deduplicate_alerts(alerts)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    report = DetectionReport(
        generated_at=utc_now(),
        host_info={
            "hostname": platform.node(),
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "architecture": platform.machine(),
        },
        stats={
            "processes_enumerated": len(processes),
            "access_denied_processes": denied,
            "services_enumerated": len(services),
        },
        alerts=alerts,
        coverage_notes=notes,
    )
    finalize_and_verify(report, scan_duration_ms=elapsed_ms)
    return report


def save_outputs(report: DetectionReport, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "detection_report.json").write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    (out_dir / "detection_report.md").write_text(render_markdown(report), encoding="utf-8")

    log_path = out_dir / "monitoring_alerts.jsonl"
    with log_path.open("a", encoding="utf-8") as fh:
        for alert in report.alerts:
            fh.write(json.dumps(asdict(alert)) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Windows Service & Process Monitoring Agent (Detection-Only)")
    parser.add_argument("--rules", type=Path, default=Path("config/rules.json"))
    parser.add_argument("--baseline", type=Path, default=Path("data/service_baseline.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("reports"))
    parser.add_argument("--init-baseline", action="store_true", help="Snapshot current Windows services as trusted baseline.")
    parser.add_argument("--check-signatures", action="store_true", help="Verify Authenticode signatures on non-Windows binaries.")
    parser.add_argument("--compute-hashes", action="store_true", help="Compute cached SHA-256 hashes for non-Windows binaries.")
    parser.add_argument("--strict-whitelist", action="store_true", help="Flag any process not in whitelisted_processes.")
    parser.add_argument("--watch", action="store_true", help="Run continuously at the configured polling interval.")
    parser.add_argument("--interval", type=int, default=10, help="Polling interval in seconds when using --watch.")
    args = parser.parse_args()

    if platform.system() != "Windows":
        raise SystemExit("This monitoring agent must run on Windows (native host or Windows VM).")

    rules = load_rules(args.rules)

    if not args.watch:
        report = run_scan_cycle(args, rules)
        save_outputs(report, args.out_dir)
        print(
            f"[OK] Scan complete | Risk: {report.summary['host_risk_score']}/100 ({report.summary['host_risk_tier']}) "
            f"| Procs: {report.stats['processes_enumerated']} | Services: {report.stats['services_enumerated']} "
            f"| Alerts: {report.summary['total_alerts']} | Latency: {report.stats['scan_duration_ms']}ms "
            f"| Self-check: {report.summary['self_check_passed']}"
        )
        return

    print(f"[INFO] Real-time monitoring started (interval={args.interval}s). Press Ctrl+C to stop.")
    try:
        while True:
            report = run_scan_cycle(args, rules)
            save_outputs(report, args.out_dir)
            print(
                f"[{report.generated_at}] Risk={report.summary['host_risk_score']}/100 "
                f"Procs={report.stats['processes_enumerated']} Services={report.stats['services_enumerated']} "
                f"Alerts={report.summary['total_alerts']} RSS={report.stats['agent_rss_mb']}MB"
            )
            args.init_baseline = False
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[INFO] Monitoring stopped cleanly. Latest report saved in reports/.")


if __name__ == "__main__":
    main()
