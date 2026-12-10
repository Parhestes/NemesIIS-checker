# NemesIIS Checker (CVE-2026-142748)

A PowerShell script that checks Windows hosts for **CVE-2026-142748 ("NemesIIS")**, a critical remote code execution vulnerability in ASP.NET on .NET Framework. It can also look for signs that the vulnerability was already exploited.

> **Safe to run:** All checks are read-only. The script does **not** send exploit payloads and does **not** change the system configuration. It writes files only when you use `-OutputPath` or `-MergeResults`.

## About the vulnerability

| | |
|---|---|
| **CVE** | [CVE-2026-142748](https://www.cve.org/CVERecord?id=CVE-2026-142748) |
| **Name** | NemesIIS |
| **Type** | CWE-94: Code Injection |
| **CVSS 3.1** | **9.8 Critical** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) |
| **Affected** | .NET Framework 3.5 and 4.6.2 – 4.8.1 on Windows 10, Windows 11 and Windows Server 2016 – 2025 |
| **Disclosed** | 2026-12-08 |

Specially crafted characters in a URL path can inject attacker-controlled code into the source that ASP.NET generates and compiles. Examples are encoded Unicode quotation marks and line separators such as `%E2%80%A8`. An unauthenticated attacker can use this to run code on the server.

The exploit chain uses `.aspx` files that exist on every standard Windows install. **A server does not need to run a custom ASP.NET site to be affected:** if IIS with the ASP.NET feature is enabled and .NET Framework is unpatched, that is enough. According to CERT-EU, a public proof of concept exists and in-the-wild exploitation has been observed.

### What is affected and what is not

The vulnerable code is in **ASP.NET** (`System.Web.dll`), and ASP.NET ships as part of **.NET Framework**. That is why the CVE lists ".NET Framework" as the product and the fix comes with the .NET Framework security update.

| Component | Affected? |
|---|---|
| **.NET Framework** 3.5 and 4.6.2 – 4.8.1, which includes classic ASP.NET 2.0 – 4.x (Web Forms, MVC 5, Web API 2, `.aspx`/`.ashx`/`.asmx`) | ✅ Yes |
| **.NET** 5 / 6 / 8 / 9 / 10 (formerly .NET Core) | ❌ No |
| **ASP.NET Core** (including the Hosting Bundle) | ❌ No |
| Classic **ASP** (`.asp`, VBScript) | ❌ No |

A host that runs only ASP.NET Core apps **can still be affected** if .NET Framework on it is unpatched and the classic ASP.NET feature is enabled in IIS. In that case the attack targets the built-in `.aspx` files, not the ASP.NET Core app.

Two questions decide the risk:

1. **Is the host vulnerable?** Compare the `System.Web.dll` file version with the fixed version. This answer alone is enough to decide whether to patch.
2. **Is it exposed?** Check whether IIS with ASP.NET is enabled and reachable over the network. This decides how urgently to patch.

> Do **not** rely on the .NET Framework `Release` registry value or on the ".NET Framework 4.8.1" entry in installed programs alone. They show the major version only and do **not** change when monthly security updates are installed. A patched host and an unpatched host look the same.

## What the script checks

1. **Installed .NET Framework versions:** reads the 4.x release key and the 3.5 install flag from the registry. These values only select which fixed version to compare against.
2. **`System.Web.dll` file version:** compares it with the patched versions from the CVE record. This is the actual vulnerability check. The 32-bit (`Framework`) and 64-bit (`Framework64`) copies are checked separately, so each .NET family appears **twice** in the output. They are the same component, not separate findings.
3. **Attack surface:** checks whether IIS (`W3SVC`) is installed and ASP.NET is enabled.
4. **Pending reboot:** the patch has no effect until the server restarts.
5. **IoC hunt (optional, `-Hunt`):**
   - Searches IIS and `HTTPERR` logs for these patterns: `%E2%80%A8`/`%E2%80%A9`, encoded Unicode quotes, cookieless tokens like `(X(...))`, and `/.../` or `\..\` sequences
   - Finds suspicious child processes of `w3wp.exe`, the IIS worker process (`cmd`, `powershell`, `certutil`, and similar)
   - Lists `.aspx`/`.ashx`/`.asmx`/`.config` files that were recently created or changed under `inetpub\wwwroot`
   - Searches recently generated `.cs`/`.vb` files in `Temporary ASP.NET Files` for suspicious code

### Patched versions (`System.Web.dll`)

Source: MSRC Security Update Guide (fixed build per KB).

| .NET Framework | Fixed in |
|---|---|
| 4.8.1 | `4.8.9366.0` (Windows 11 26H2: `4.8.10011.0`) |
| 4.8 | `4.8.4813.0` |
| 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | `4.7.4152.0` |
| 3.5 on Windows 10 1607 / Server 2016 | `2.0.50727.8990` |
| 3.5 on Windows 10 1809 / Server 2019 | `2.0.50727.9077` |
| 3.5 on all newer versions (Windows 10 21H2/22H2, Windows 11, Server 2022/2025) | `2.0.50727.9192` |
| 4.5.x – 4.6.1 (out of support) | No fix available. Shown as `UNSUPPORTED` and counted as vulnerable. Upgrade to 4.8 or 4.8.1. |

If both 3.5 and 4.x are installed, both must be patched. One unpatched family is enough for the host to be vulnerable.

### Fix KBs (December 8, 2026)

KBs are **OS-specific**. A KB for one Windows version cannot be installed on another (for example, the Server 2019 KBs do not apply to Server 2022). Each OS has an umbrella KB that Windows Update/WSUS offers. That umbrella KB then installs the version-specific KB that matches the .NET version on the host.

| OS | Umbrella KB (offered) | Installed .NET | Version-specific KB (installed) |
|---|---|---|---|
| Windows Server 2016 / Windows 10 1607 | – | 3.5 + 4.6.2 – 4.7.2 | KB5134786 |
| Windows Server 2016 / Windows 10 1607 | – | 4.8 | KB5137295 |
| Windows Server 2019 / Windows 10 1809 | KB5139772 | 3.5 + 4.7.2 | KB5137290 |
| Windows Server 2019 / Windows 10 1809 | KB5139772 | 3.5 + 4.8 | KB5137289 |
| Windows Server 2022 | KB5139776 | 3.5 + 4.8 | KB5137287 |
| Windows Server 2022 | KB5139776 | 3.5 + 4.8.1 | KB5137284 |
| Windows Server 2025, Windows 11 24H2 / 25H2 | – | 3.5 + 4.8.1 | KB5137282 |
| Windows 10 22H2 | KB5139773 | 3.5 + 4.8 | KB5137288 |
| Windows 10 22H2 | KB5139773 | 3.5 + 4.8.1 | KB5137285 |
| Windows 10 21H2 | KB5139806 | 3.5 + 4.8 | KB5137288 |
| Windows 10 21H2 | KB5139806 | 3.5 + 4.8.1 | KB5137285 |
| Windows 11 26H1 | – | 3.5 / 4.8.1 | KB5138063 / KB5137297 |
| Windows 11 26H2 | – | 3.5 + 4.8.1 | KB5137299 |

The umbrella KB is usually **not** listed as an installed update. Check for the version-specific KB or, better, the `System.Web.dll` file version. Any later .NET Framework cumulative update also contains the fix.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- Administrator rights
- WinRM access to the target hosts (only needed for `-ComputerName`)
- For agent-based mass scans: a file share where `Domain Computers` can write (only needed for `-OutputPath` on a UNC path)

Everything is in a single file: `Check-NemesIIS-CVE-2026-142748.ps1`. The same script scans hosts and, with `-MergeResults`, combines the results into one report.

## Usage

```powershell
# Version check on the local host
.\Check-NemesIIS-CVE-2026-142748.ps1

# Version check plus IoC hunt over the last 14 days of logs
.\Check-NemesIIS-CVE-2026-142748.ps1 -Hunt -LogDays 14

# Remote hosts over WinRM, JSON output
.\Check-NemesIIS-CVE-2026-142748.ps1 -ComputerName web01,web02 -Json
```

If PowerShell blocks the script because of the execution policy:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Check-NemesIIS-CVE-2026-142748.ps1
```

### Parameters

| Parameter | Description |
|---|---|
| `-ComputerName <string[]>` | Remote hosts to check through `Invoke-Command` (WinRM). Accepts an array or a comma-, semicolon- or space-separated list. If not set, the local host is checked. |
| `-ThrottleLimit <int>` | How many remote hosts are scanned in parallel (default `32`). |
| `-Hunt` | Also search logs, processes and files for signs of compromise. |
| `-LogDays <int>` | How many days back the hunt looks (default `7`). |
| `-Json` | Print the full results as JSON for SIEM or automation. |
| `-Summary` | Print one line per host. Useful for deployment tools that capture script output. |
| `-DetailedExitCodes` | Return a different exit code for each status (see [Exit codes](#exit-codes)). |
| `-OutputPath <path>` | Write one CSV per host (`<HOST>.csv`) to this folder or UNC share. |
| `-MergeResults <path>` | Merge mode: does not scan. Combines all per-host CSV files in this folder into one report and prints a summary. |
| `-ReportPath <path>` | Output file for `-MergeResults` (default `.\NemesIIS-Report_<yyyyMMdd_HHmm>.csv`). |

## Mass scanning

There are two ways to scan many hosts. Both write one CSV per host into a common folder. When the scan is finished, run the same script once with `-MergeResults` to combine those files into a single report.

### Option A: Push over WinRM from one admin workstation

Use this when WinRM is enabled on the targets and you have admin rights on them.

```powershell
# hosts.txt contains one hostname per line
.\Check-NemesIIS-CVE-2026-142748.ps1 -ComputerName (Get-Content .\hosts.txt) `
    -Summary -DetailedExitCodes -OutputPath .\results -ThrottleLimit 50

# Same, with the IoC hunt
.\Check-NemesIIS-CVE-2026-142748.ps1 -ComputerName (Get-Content .\hosts.txt) `
    -Hunt -Summary -DetailedExitCodes -OutputPath .\results
```

If a host cannot be reached, it is reported as `UNREACHABLE` and the connection error is written to `Reason`. It does not silently drop out of the report.

You can also build the host list from Active Directory:

```powershell
$hosts = Get-ADComputer -Filter 'OperatingSystem -like "*Server*" -and Enabled -eq $true' | Select-Object -ExpandProperty DNSHostName
.\Check-NemesIIS-CVE-2026-142748.ps1 -ComputerName $hosts -Summary -DetailedExitCodes -OutputPath .\results
```

### Option B: Run locally on each host with a deployment tool

Use this with any endpoint management, RMM, EDR or software deployment tool that can run a PowerShell script on many hosts. Group Policy startup scripts and scheduled tasks also work. Configure the tool to run this command on the targets:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Check-NemesIIS-CVE-2026-142748.ps1 -Summary -DetailedExitCodes -OutputPath \\fileserver\NemesIIS$
```

- **Exit code:** most deployment tools show the exit code per host, so `-DetailedExitCodes` lets you filter the hosts by status in the tool's console. Many tools mark any non-zero exit code as "failed". In this context, "failed" means the host needs action. If you only want vulnerable hosts flagged, configure `0,12` as success codes.
- **Script output:** `-Summary` prints one line per host, so the result can be read in the tool's output or log view without opening any files:
  ```text
  CVE-2026-142748 | WEB01 | VULNERABLE | 4.x (4.8.1)=4.8.9300.0/fixed 4.8.9366.0/VULNERABLE | IIS=True ASPNET=True RebootPending=False | IoC=0
  ```
- **Central share:** `-OutputPath` writes `<HOST>.csv` to the share. Deployment tools usually run scripts as `SYSTEM`, which uses the **computer account** on the network. Give the `Domain Computers` group write permission on the share; read permission is not needed. One file per host avoids write conflicts.
- **32-bit agents:** some agents start 32-bit PowerShell on 64-bit Windows. In that case, Windows hides part of the 64-bit registry from the script. The script detects this and restarts itself in 64-bit PowerShell automatically.

### Combining the results

```powershell
.\Check-NemesIIS-CVE-2026-142748.ps1 -MergeResults \\fileserver\NemesIIS$ -ReportPath .\NemesIIS-Report.csv
```

In merge mode the script does not scan anything. It:
- writes a single CSV report, sorted by priority: IoC first, then `VULNERABLE`, `VULNERABLE (NOT EXPOSED)`, and so on
- prints the number of hosts per status
- lists the hosts that have IoC findings and the hosts that are exposed and vulnerable

The CSV can be opened in Excel or imported into a SIEM or CMDB.

CSV columns: `ScanTime, Host, Status, OS, OSBuild, NetFx4, NetFx35, IIS, ASPNET, PendingReboot, Components, IoCCount, IoC, Reason`

## Results

| Status | Meaning | Action |
|---|---|---|
| `VULNERABLE` | Unpatched `System.Web.dll` and IIS/ASP.NET is enabled. The host can be exploited remotely. | **Patch and reboot right away.** Run with `-Hunt`. |
| `VULNERABLE (NOT EXPOSED)` | Unpatched `System.Web.dll`, but IIS/ASP.NET is not enabled. | Patch in the normal cycle. First confirm that no other web app on the host serves ASP.NET outside IIS (see below). |
| `PATCHED (REBOOT PENDING)` | The files are patched, but the server has not restarted. `w3wp.exe` may still be running the old DLL. | Reboot the server. |
| `PATCHED` | All `System.Web.dll` versions are at or above the fixed version. | None |
| `NOT AFFECTED` | No .NET Framework 3.5/4.x `System.Web.dll` was found. | None |
| `UNREACHABLE` | The remote host could not be scanned (WinRM, credentials or firewall). Only with `-ComputerName`. | Fix the connection, or scan the host with a deployment tool. |

**`VULNERABLE` with `Reboot pend. : True`:** Windows replaces some files only during a restart. If the update was installed but the host was not restarted, `System.Web.dll` can still show the old version. Restart and run the check again before you start patching.

### About `VULNERABLE (NOT EXPOSED)`

The script only checks IIS for exposure. It does **not** detect ASP.NET that runs outside IIS, for example:

- IIS Express
- Applications that host ASP.NET themselves (`ApplicationHost.CreateApplicationHost`)
- Web servers built into third-party products

To check for other listeners on the host:

```powershell
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 80,443,8080,8443
netsh http show servicestate
```

If you find a .NET web application there, treat the host as `VULNERABLE`.

### Exit codes

| Default | `-DetailedExitCodes` | Meaning |
|---|---|---|
| `0` | `0` | `PATCHED` or `NOT AFFECTED` |
| `1` | `10` | `VULNERABLE` |
| `1` | `11` | `VULNERABLE (NOT EXPOSED)` |
| `0` | `12` | `PATCHED (REBOOT PENDING)` |
| `2` | `13` | `UNKNOWN` |
| `2` | `14` | `UNREACHABLE` |
| `3` | `20` | IoC found (only with `-Hunt`, overrides the others) |

If several hosts are scanned in one run, the script returns the most severe code. Use `-DetailedExitCodes` for bulk scans. With the default codes, `VULNERABLE` and `VULNERABLE (NOT EXPOSED)` both return `1` and cannot be told apart.

### Example output

```text
=== CVE-2026-142748 (NemesIIS) ===
Host         : WEB01
OS           : Windows Server 2022 21H2 (build 20348)
NET 4.x      : 4.8.1 (Release 533325)
NET 3.5      : False
IIS / ASP.NET: True / True
Reboot pend. : False

Family      Version    FixedIn    State      File
------      -------    -------    -----      ----
4.x (4.8.1) 4.8.9300.0 4.8.9366.0 VULNERABLE C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll
4.x (4.8.1) 4.8.9300.0 4.8.9366.0 VULNERABLE C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll

RESULT       : VULNERABLE
  - Unpatched System.Web.dll + IIS/ASP.NET enabled (remotely exploitable).
```

## Remediation

1. Install the latest .NET Framework security update. Microsoft says this is the main way to fully fix the vulnerability.
2. Update third-party ASP.NET applications to vendor versions that include the fix.
3. **Restart** the server, then run the script again and confirm `PATCHED`.
4. As extra protection, apply Microsoft's Azure WAF custom rules (Front Door and Application Gateway) or equivalent WAF rules. They complement the patch; they do not replace it.
5. If `-Hunt` reports findings, or if the host was exposed before patching, look for compromise before you rotate keys or secrets:
   - web shells
   - new or modified `.aspx` files
   - unexpected child processes of `w3wp.exe`

## Limitations

- The check is based on file versions. A backported or custom build could be reported wrongly.
- Exposure is detected for IIS only (`W3SVC` present and the ASP.NET feature enabled). An IIS service that is installed but stopped still counts as exposed, because it can be started at any time.
- The `w3wp.exe` child process check only shows processes running at the moment of the scan. For history, use EDR or Sysmon telemetry.
- The IoC patterns are leads for investigation, not confirmed indicators. Expect some false positives and new exploit variants that they miss.

## References

- [CVE-2026-142748 – CVE.org](https://www.cve.org/CVERecord?id=CVE-2026-142748)
- [MSRC Security Update Guide – CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft Tech Community – Upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [CERT-EU Security Advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/)

## Disclaimer

Use this tool only on systems you own or are authorized to assess. It is provided as-is, without any warranty.
