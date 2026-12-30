# Windows Service & Process Monitoring Agent

A lightweight, **detection-only** Windows Endpoint Security, Behavioral Telemetry & Persistence Auditing Agent built on a self-verifying **AgentCore (`Trigger → Gather → Act → Check`)** architecture. Engineered for blue-team SOC operations, Windows internals research, and commercial EDR startup prototyping.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](https://www.python.org/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-EF4444.svg)](https://attack.mitre.org/)
[![OCSF v1.1](https://img.shields.io/badge/Telemetry-OCSF%20v1.1-10B981.svg)](https://schema.ocsf.io/)
[![Tests: 18 Passing](https://img.shields.io/badge/Tests-18%20Passing-22C55E.svg)](tests/test_monitor_agent.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B.svg)](LICENSE)

---

## Why This Architecture Matters (Startup & Blue-Team Angle)

Commercial EDR agents are often opaque black boxes with heavy kernel footprints, while ad-hoc scripts miss multi-hop process trees, obfuscated command lines, and Service Control Manager (SCM) drift. This project solves that middle ground with **transparent, version-controlled detection engineering**:

- **4-Hop Parent–Child Process Lineage (`T1059`):** Reconstructs ancestor chains (`svchost.exe → explorer.exe → WINWORD.EXE → powershell.exe`) to catch macro/LOLBin breakouts immediately.
- **Shannon Entropy Command-Line Analysis (`T1027`):** Computes character-level Shannon entropy (`H >= 4.2` bits/char for `>= 48`-char script arguments) to surface Base64/XOR-obfuscated stagers even when adversaries evade static `-enc` or `-w hidden` flags.
- **Windows SCM Startup Drift & Misconfiguration Auditing (`T1543.003`, `T1574.009/.010`):** Diffs active Windows services against a trusted `service_baseline.json`, flagging rogue services, hijacked `binpath` entries, interpreter-backed services, unquoted `Program Files` paths with spaces, and user-writable executables.
- **Process Masquerading & Cached Integrity Verification (`T1036.005`, `T1204.002`, `T1553`):** Detects impersonated system binaries (`svchost.exe`, `lsass.exe` outside `System32`/`SysWOW64`), `%TEMP%`/`Users\Public` staging executions, cached SHA-256 fingerprinting `(path, mtime, size)`, and cached PowerShell Authenticode validation.
- **AgentCore Watchdog, Risk Scoring & Chain-of-Custody Seal:** Calculates a bounded **Host Risk Score (0–100)**, tags every alert with **OCSF Class UID 2004** and deterministic 16-char dedup IDs, logs `scan_duration_ms`, `agent_rss_mb`, and `AccessDenied` blind spots, and seals every JSON report with a canonical **SHA-256 integrity hash**.
- **Decoupled Cloud SOC Console (`src/dashboard.py`):** Interactive Streamlit dashboard with Risk Score KPIs, MITRE ATT&CK distribution charts, multi-axis filters, drag-and-drop JSON upload, live **SHA-256 tamper-detection verification**, CWD-safe artifact loading, and **CSV formula-injection sanitized** SIEM export—with **zero remote shell exposure**.

---

## System Architecture

![Windows Service & Process Monitoring Agent Architecture](docs/architecture_flowchart.png)

*(Editable Draw.io source diagram: [`docs/architecture_flowchart.drawio`](docs/architecture_flowchart.drawio))*

---

## Detection Rules & MITRE ATT&CK Coverage

| Detection Engine | Heuristic / Trigger | Severity | MITRE ATT&CK | OCSF UID |
| :--- | :--- | :--- | :--- | :---: |
| **Parent–Child Lineage** | Office / WMI / Services parent spawns `cmd.exe`, `powershell.exe`, `mshta.exe`, `certutil.exe` | Critical | `T1059` | `2004` |
| **Obfuscated PowerShell** | `-enc`, `-encodedcommand`, or `-w hidden` arguments | High | `T1059.001` | `2004` |
| **Shannon Entropy CLI** | Interpreter command line `>= 48` chars with entropy `H >= 4.2` | High | `T1027` | `2004` |
| **SCM Baseline Drift** | Newly installed service or modified `binpath` vs. `service_baseline.json` | High / Critical | `T1543.003` | `2004` |
| **Service Path / Shell Abuse** | Service runs from `%TEMP%`/`Users\Public` or invokes `cmd.exe`/`powershell.exe` | High / Critical | `T1543.003` | `2004` |
| **Unquoted Service Path** | Unquoted `binpath` with spaces outside `C:\Windows\System32` | Medium | `T1574.009` | `2004` |
| **Writable Service Binary** | Non-OS service executable writable by current non-admin user | High | `T1574.010` | `2004` |
| **Process Masquerading** | `svchost.exe`, `lsass.exe`, `csrss.exe` executing outside `System32`/`SysWOW64` | Critical | `T1036.005` | `2004` |
| **Staging Directory Run** | Executable running from `AppData\Local\Temp`, `Users\Public`, `Downloads` | High | `T1204.002` | `2004` |
| **Binary Integrity** | Authenticode signature is `NotSigned`, `HashMismatch`, or `NotTrusted` | Medium / High | `T1553` | `2004` |

---

## Repository Structure

```text
windows-service-process-monitor/
├── .github/workflows/ci.yml                # Ruff lint, seal check & Ubuntu/Windows CI matrix
├── .streamlit/config.toml                  # Custom dark SOC theme for Streamlit Cloud
├── config/rules.json                       # Declarative MITRE ATT&CK & entropy policy
├── data/service_baseline.json              # Trusted Windows SCM baseline snapshot
├── docs/
│   ├── architecture_flowchart.png          # High-resolution 300-DPI architecture diagram
│   ├── architecture_flowchart.drawio       # Editable Draw.io XML diagram
│   ├── Windows_Service_Process_Monitoring_Agent_Report.docx
│   ├── Windows_Service_Process_Monitoring_Agent_Report.pdf
│   └── Final_Presentation.pptx
├── reports/
│   ├── sample_detection_report.json        # Sanitized Windows lab run (powers Streamlit)
│   └── sample_detection_report.md          # Human-readable blue-team Markdown report
├── src/
│   ├── monitor_agent.py                    # Core detection-only Windows monitoring agent
│   ├── dashboard.py                        # Hardened Streamlit SOC console (live SHA-256 verify)
│   └── dashboard_utils.py                  # Pure-stdlib seal verification & CSV injection sanitizer
├── tests/test_monitor_agent.py             # 18-case automated unit & integration suite
├── pyproject.toml                          # Ruff lint & pytest configuration
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Quick Start (Windows Host / VM)

```powershell
git clone https://github.com/DARSHAN13302/windows-service-process-monitor.git
cd windows-service-process-monitor
pip install -r requirements.txt

# 1. Capture trusted Windows Service baseline (recommended first run)
python src/monitor_agent.py --init-baseline

# 2. Run a single host audit with Authenticode & SHA-256 enrichment
python src/monitor_agent.py --check-signatures --compute-hashes

# 3. Start continuous real-time polling (every 10 seconds)
python src/monitor_agent.py --watch --interval 10 --check-signatures
```

### CLI Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--rules <path>` | `config/rules.json` | Custom declarative detection rules file |
| `--baseline <path>` | `data/service_baseline.json` | Trusted Windows SCM baseline snapshot |
| `--out-dir <path>` | `reports` | Output directory for `.json`, `.md`, and `.jsonl` artifacts |
| `--init-baseline` | `False` | Snapshot current Windows services as the trusted baseline |
| `--check-signatures` | `False` | Verify Authenticode signatures on non-Windows binaries (cached) |
| `--compute-hashes` | `False` | Compute cached SHA-256 digests on non-Windows binaries |
| `--strict-whitelist` | `False` | Emit Low alerts for processes absent from `whitelisted_processes` |
| `--watch` | `False` | Continuously monitor at `--interval` seconds until `Ctrl+C` |

---

## Automated Verification & CI

The 18-test suite uses cross-platform `ntpath` semantics and mocked OS collectors so every rule, entropy threshold, lineage graph, risk score, and SHA-256 integrity seal executes identically on Windows and Linux CI:

```bash
pytest -v tests/test_monitor_agent.py
# Or zero-dependency standard library runner:
python3 -m unittest discover -s tests -v
```

---

## Deploy the Streamlit SOC Dashboard

```bash
streamlit run src/dashboard.py
```

**Streamlit Community Cloud (1-minute deployment):**
1. Push this repository to GitHub.
2. Open [share.streamlit.io](https://share.streamlit.io) → **New app**.
3. Select your repository, branch `main`, and main file path `src/dashboard.py`.
4. Click **Deploy** — the console auto-loads `reports/sample_detection_report.json` and accepts drag-and-drop uploads of any local `detection_report.json`.

---

## Startup R&D Roadmap (MVP → Enterprise EDR)

1. **Phase 1 (Current MVP):** Python/`psutil` user-mode agent, declarative JSON rules, Shannon entropy, OCSF v1.1 JSON + SHA-256 report seal, Streamlit SOC console (`~25 MB` RAM, `<50 ms` scan).
2. **Phase 2 (Real-Time Kernel-Event Sensor):** Rust Windows Service subscribing to ETW (`Microsoft-Windows-Kernel-Process`) and `RegNotifyChangeKeyValue` under `LocalSystem` / Protected Process Light (PPL) to eliminate polling blind spots and `AccessDenied` gaps (`<1.5%` CPU, `<20 MB` RAM).
3. **Phase 3 (Fleet-Scale Telemetry Platform):** Local encrypted SQLite WAL spooling, mTLS gRPC streaming to ClickHouse / OpenSearch, Sysmon Event ID correlation (`1`, `7045`, `4697`, `4104`), and Human-in-the-Loop (HITL) containment playbooks.

---

## Ethical & Safety Posture

Strictly **defensive and read-only**. This agent enumerates host state and emits structured alerts—it never terminates OS processes, modifies Windows Registry keys, or executes offensive payloads.
