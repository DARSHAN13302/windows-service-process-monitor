# Windows Service & Process Monitoring Detection Report

- **Generated At (UTC):** 2026-12-30T09:15:42.184210+00:00
- **Schema Version:** `1.2.0-ocsf`
- **Hostname:** `LAB-WIN11-SEC01` (Windows 11 (10.0.22631))
- **Architecture:** `AMD64`
- **Host Risk Score:** `100/100` (**Critical**)
- **Processes Scanned:** 148 (Access Denied: 12)
- **Services Audited:** 264
- **Agent Watchdog:** Scan `42.8 ms` | RSS `24.6 MB` | Self-Check: `True`
- **Integrity Seal (SHA-256):** `a8e10748e212f596ea142c67...`

## Executive Summary

| Severity | Count |
| :--- | ---: |
| Critical | 3 |
| High | 6 |
| Medium | 3 |
| Low | 0 |
| Info | 0 |

## Detected Anomalies & Alerts

### 1. [Critical] Suspicious child process detected: WINWORD.EXE -> powershell.exe
- **Alert ID:** `15de20eec856fd8b` | **OCSF Class UID:** `2004` | **Confidence:** `95%`
- **Timestamp:** 2026-12-30T11:06:24.226393+00:00
- **Category:** Parent-Child Anomaly (`T1059`)
- **Target:** `PID 5120 (powershell.exe)`
- **Details:** `{"parent_pid": 5100, "parent_name": "WINWORD.EXE", "parent_exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "child_pid": 5120, "child_name": "powershell.exe", "child_exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "child_cmdline": "powershell.exe -NoProfile -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=", "lineage_chain": "svchost.exe (840) -> explorer.exe (4100) -> WINWORD.EXE (5100) -> powershell.exe (5120)", "username": "LAB-WIN11-SEC01\\sec_analyst"}`
- **Recommended Blue-Team Action:** Inspect the parent document/session and full command line immediately. Isolate the endpoint if execution was not triggered by authorized administrative automation.

### 2. [High] Obfuscated or hidden PowerShell execution detected
- **Alert ID:** `72b427cc5594d171` | **OCSF Class UID:** `2004` | **Confidence:** `92%`
- **Timestamp:** 2026-12-30T11:06:24.226393+00:00
- **Category:** Suspicious Command Line (`T1059.001`)
- **Target:** `PID 5120 (powershell.exe)`
- **Details:** `{"parent_name": "WINWORD.EXE", "pid": 5120, "cmdline": "powershell.exe -NoProfile -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=", "shannon_entropy": 4.743, "lineage_chain": "svchost.exe (840) -> explorer.exe (4100) -> WINWORD.EXE (5100) -> powershell.exe (5120)", "username": "LAB-WIN11-SEC01\\sec_analyst"}`
- **Recommended Blue-Team Action:** Decode and review the PowerShell payload in a safe sandbox; enable Script Block Logging (Event ID 4104).

### 3. [High] High-entropy interpreter command line detected: powershell.exe (H=5.77)
- **Alert ID:** `2ba322ba0db5d86b` | **OCSF Class UID:** `2004` | **Confidence:** `84%`
- **Timestamp:** 2026-12-30T11:06:24.226393+00:00
- **Category:** Command-Line Obfuscation (`T1027`)
- **Target:** `PID 5610 (powershell.exe)`
- **Details:** `{"parent_name": "explorer.exe", "pid": 5610, "shannon_entropy": 5.77, "threshold": 4.2, "cmdline_length": 100, "cmdline_preview": "powershell.exe -NoProfile -Command $p='aZ9kL2mQ8vP4xR7wN1cB5tY0uJ3hG6fD9sK2pW8zM4qX7vE1rT5yU0iO3nA';", "lineage_chain": "services.exe (620) -> svchost.exe (840) -> explorer.exe (4100) -> powershell.exe (5610)", "username": "LAB-WIN11-SEC01\\sec_analyst"}`
- **Recommended Blue-Team Action:** Inspect high-entropy script arguments for Base64/XOR/compressed stagers; correlate with AMSI & Event ID 4104.

### 4. [Medium] Unquoted service path with spaces detected: LegacyPrinterHelper
- **Alert ID:** `82cc4fdd9ed38a86` | **OCSF Class UID:** `2004` | **Confidence:** `88%`
- **Timestamp:** 2026-12-30T11:06:24.227403+00:00
- **Category:** Service Misconfiguration (`T1574.009`)
- **Target:** `LegacyPrinterHelper`
- **Details:** `{"binpath": "C:\\Program Files\\Legacy Printer\\helper.exe --daemon", "extracted_exe": "C:\\Program Files\\Legacy Printer\\helper.exe"}`
- **Recommended Blue-Team Action:** Wrap the ImagePath registry value for service "LegacyPrinterHelper" in double quotes to prevent path interception.

### 5. [High] New Windows service detected: UnknownServiceXYZ
- **Alert ID:** `1ca4cf680da7b7ae` | **OCSF Class UID:** `2004` | **Confidence:** `90%`
- **Timestamp:** 2026-12-30T11:06:24.227403+00:00
- **Category:** Startup Service Audit (`T1543.003`)
- **Target:** `UnknownServiceXYZ`
- **Details:** `{"name": "UnknownServiceXYZ", "display_name": "Windows System Health Helper", "status": "running", "start_type": "automatic", "binpath": "cmd.exe /c C:\\Windows\\Temp\\svc_health.exe", "username": "LocalSystem"}`
- **Recommended Blue-Team Action:** Verify whether this service belongs to an approved software deployment; inspect Event ID 7045/4697.

### 6. [Critical] Service points to temporary/user-writable path: UnknownServiceXYZ
- **Alert ID:** `2b8ddcf5e331e0d6` | **OCSF Class UID:** `2004` | **Confidence:** `94%`
- **Timestamp:** 2026-12-30T11:06:24.227403+00:00
- **Category:** Startup Service Audit (`T1543.003`)
- **Target:** `UnknownServiceXYZ`
- **Details:** `{"binpath": "cmd.exe /c C:\\Windows\\Temp\\svc_health.exe", "start_type": "automatic", "account": "LocalSystem"}`
- **Recommended Blue-Team Action:** Relocate approved service executables to protected root-owned directories (Program Files / System32) or remove rogue service.

### 7. [High] Service executes script/command interpreter: UnknownServiceXYZ
- **Alert ID:** `f3aeba285fd49306` | **OCSF Class UID:** `2004` | **Confidence:** `89%`
- **Timestamp:** 2026-12-30T11:06:24.227403+00:00
- **Category:** Startup Service Audit (`T1543.003`)
- **Target:** `UnknownServiceXYZ`
- **Details:** `{"binpath": "cmd.exe /c C:\\Windows\\Temp\\svc_health.exe", "account": "LocalSystem"}`
- **Recommended Blue-Team Action:** Review why a service invokes a shell or scripting host; replace with a signed compiled executable where possible.

### 8. [High] Process running from temporary/user-writable folder: diag_util.exe
- **Alert ID:** `e209160b36760309` | **OCSF Class UID:** `2004` | **Confidence:** `87%`
- **Timestamp:** 2026-12-30T11:06:24.228470+00:00
- **Category:** Unauthorized Process (`T1204.002`)
- **Target:** `C:\Users\sec_analyst\AppData\Local\Temp\diag_util.exe`
- **Details:** `{"pid": 6312, "ppid": 4100, "username": "LAB-WIN11-SEC01\\sec_analyst", "signature": "NotSigned", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`
- **Recommended Blue-Team Action:** Verify binary provenance and digital signature; restrict execution from Temp/Downloads via AppLocker or WDAC.

### 9. [Medium] Unsigned or invalidly signed process: diag_util.exe (NotSigned)
- **Alert ID:** `400f9e3e1d5fafc4` | **OCSF Class UID:** `2004` | **Confidence:** `82%`
- **Timestamp:** 2026-12-30T11:06:24.228470+00:00
- **Category:** Binary Integrity (`T1553`)
- **Target:** `C:\Users\sec_analyst\AppData\Local\Temp\diag_util.exe`
- **Details:** `{"pid": 6312, "signature": "NotSigned", "username": "LAB-WIN11-SEC01\\sec_analyst"}`
- **Recommended Blue-Team Action:** Confirm software publisher trust; enforce code-signing policies for production endpoints.

### 10. [Critical] System process name running from non-standard path: svchost.exe
- **Alert ID:** `55c31cdbb34fd6a2` | **OCSF Class UID:** `2004` | **Confidence:** `97%`
- **Timestamp:** 2026-12-30T11:06:24.228470+00:00
- **Category:** Process Masquerading (`T1036.005`)
- **Target:** `C:\Users\Public\svchost.exe`
- **Details:** `{"pid": 7044, "expected_dirs": ["c:\\windows\\system32", "c:\\windows\\syswow64"], "actual_exe": "C:\\Users\\Public\\svchost.exe"}`
- **Recommended Blue-Team Action:** Hash and inspect the binary immediately; legitimate Windows system binaries reside in System32/SysWOW64.

### 11. [High] Process running from temporary/user-writable folder: svchost.exe
- **Alert ID:** `cf0bec26226176e0` | **OCSF Class UID:** `2004` | **Confidence:** `87%`
- **Timestamp:** 2026-12-30T11:06:24.228470+00:00
- **Category:** Unauthorized Process (`T1204.002`)
- **Target:** `C:\Users\Public\svchost.exe`
- **Details:** `{"pid": 7044, "ppid": 4100, "username": "LAB-WIN11-SEC01\\sec_analyst", "signature": "NotSigned", "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"}`
- **Recommended Blue-Team Action:** Verify binary provenance and digital signature; restrict execution from Temp/Downloads via AppLocker or WDAC.

### 12. [Medium] Unsigned or invalidly signed process: svchost.exe (NotSigned)
- **Alert ID:** `79d694848651fc18` | **OCSF Class UID:** `2004` | **Confidence:** `82%`
- **Timestamp:** 2026-12-30T11:06:24.228470+00:00
- **Category:** Binary Integrity (`T1553`)
- **Target:** `C:\Users\Public\svchost.exe`
- **Details:** `{"pid": 7044, "signature": "NotSigned", "username": "LAB-WIN11-SEC01\\sec_analyst"}`
- **Recommended Blue-Team Action:** Confirm software publisher trust; enforce code-signing policies for production endpoints.

## Coverage & Operational Notes

- 12 protected/system processes returned AccessDenied (run elevated as Administrator for complete visibility).
- All alerts above represent sanitized lab simulations validated safely against the monitoring agent.
