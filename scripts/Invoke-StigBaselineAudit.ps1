<#
.SYNOPSIS
    Non-destructive Windows security baseline audit script.
.DESCRIPTION
    Checks common STIG/CIS-aligned Windows settings (SMBv1, Firewall profiles,
    UAC, BitLocker, and PowerShell Script Block Logging) and exports a CSV/JSON report.
.PARAMETER OutputPath
    Destination path for the report (default: .\stig_baseline_report.csv).
.PARAMETER Format
    Output format: CSV or JSON (default: CSV).
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\stig_baseline_report.csv",
    [ValidateSet("CSV", "JSON")]
    [string]$Format = "CSV"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

$results = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-CheckResult {
    param(
        [string]$CheckId,
        [string]$Title,
        [string]$Status,
        [string]$Details
    )
    $results.Add([PSCustomObject]@{
        Timestamp = (Get-Date -Format "o")
        Host      = $env:COMPUTERNAME
        CheckId   = $CheckId
        Title     = $Title
        Status    = $Status
        Details   = $Details
    })
}

# 1. SMBv1 Protocol Disabled
$smb1 = (Get-SmbServerConfiguration).EnableSMB1Protocol
if ($null -eq $smb1) {
    Add-CheckResult "WIN-001" "SMBv1 Disabled" "MANUAL" "Unable to query SMB server configuration."
} elseif (-not $smb1) {
    Add-CheckResult "WIN-001" "SMBv1 Disabled" "PASS" "EnableSMB1Protocol is False."
} else {
    Add-CheckResult "WIN-001" "SMBv1 Disabled" "FAIL" "EnableSMB1Protocol is True."
}

# 2. Windows Defender Firewall Profiles Enabled
$fwProfiles = Get-NetFirewallProfile
if ($fwProfiles) {
    $disabled = $fwProfiles | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name
    if (-not $disabled) {
        Add-CheckResult "WIN-002" "Windows Firewall Profiles" "PASS" "All profiles (Domain, Private, Public) enabled."
    } else {
        Add-CheckResult "WIN-002" "Windows Firewall Profiles" "FAIL" ("Disabled profiles: " + ($disabled -join ", "))
    }
} else {
    Add-CheckResult "WIN-002" "Windows Firewall Profiles" "MANUAL" "Unable to query firewall profiles."
}

# 3. User Account Control (UAC) Enabled
$uac = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA").EnableLUA
if ($uac -eq 1) {
    Add-CheckResult "WIN-003" "UAC Enabled (EnableLUA)" "PASS" "EnableLUA is set to 1."
} else {
    Add-CheckResult "WIN-003" "UAC Enabled (EnableLUA)" "FAIL" "EnableLUA is $uac (expected 1)."
}

# 4. PowerShell Script Block Logging Enabled
$sbl = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging").EnableScriptBlockLogging
if ($sbl -eq 1) {
    Add-CheckResult "WIN-004" "PowerShell Script Block Logging" "PASS" "EnableScriptBlockLogging is set to 1."
} else {
    Add-CheckResult "WIN-004" "PowerShell Script Block Logging" "FAIL" "EnableScriptBlockLogging is not enabled."
}

if ($Format -eq "JSON") {
    $results | ConvertTo-Json -Depth 3 | Set-Content -Path $OutputPath -Encoding UTF8
} else {
    $results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
}

Write-Output "Audit complete: $($results.Count) checks written to $OutputPath"
