<#
.SYNOPSIS
    Merges per-host CSV results produced by Check-NemesIIS-CVE-2026-142748.ps1 -OutputPath
    into a single report and prints a status summary.

.EXAMPLE
    .\Merge-NemesIISResults.ps1 -InputPath \\fileserver\NemesIIS$ -ReportPath .\NemesIIS-Report.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [string]$ReportPath = ".\NemesIIS-Report_$(Get-Date -Format 'yyyyMMdd_HHmm').csv"
)

$files = Get-ChildItem -Path $InputPath -Filter *.csv -File -ErrorAction Stop
if (-not $files) { Write-Warning "No CSV files found in $InputPath"; exit 1 }

$order = @{ 'VULNERABLE' = 0; 'VULNERABLE (NOT EXPOSED)' = 1; 'UNKNOWN' = 2; 'UNREACHABLE' = 3; 'PATCHED (REBOOT PENDING)' = 4; 'PATCHED' = 5; 'NOT AFFECTED' = 6 }

$rows = $files | ForEach-Object { Import-Csv $_.FullName } |
    Sort-Object @{ Expression = { -[int]$_.IoCCount } }, @{ Expression = { $o = $order[$_.Status]; if ($null -eq $o) { 9 } else { $o } } }, Host

$csv = @{ Path = $ReportPath; Encoding = 'UTF8' }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }
$rows | Export-Csv @csv

Write-Host "`n=== CVE-2026-142748 (NemesIIS) - Fleet summary ===" -ForegroundColor Cyan
Write-Host ("Hosts reported : {0}" -f @($rows).Count)
$rows | Group-Object Status | Sort-Object Count -Descending | Format-Table @{ n = 'Status'; e = { $_.Name } }, Count -AutoSize | Out-String | Write-Host

$ioc = @($rows | Where-Object { [int]$_.IoCCount -gt 0 })
if ($ioc.Count) {
    Write-Host ("Hosts with IoC : {0}" -f $ioc.Count) -ForegroundColor Red
    $ioc | Format-Table Host, Status, IoCCount, IoC -AutoSize -Wrap | Out-String -Width 300 | Write-Host
}

$vuln = @($rows | Where-Object Status -eq 'VULNERABLE')
if ($vuln.Count) {
    Write-Host ("Exposed and vulnerable hosts : {0}" -f $vuln.Count) -ForegroundColor Red
    $vuln | Format-Table Host, OS, Components, ScanTime -AutoSize -Wrap | Out-String -Width 300 | Write-Host
}

Write-Host "Full report: $((Resolve-Path $ReportPath).Path)" -ForegroundColor Green
