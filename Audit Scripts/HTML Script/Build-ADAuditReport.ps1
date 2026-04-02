# ============================================================
# Active Directory Audit - Enhanced Report Builder with
# Section-Based Risk Scoring (Option C)
# ============================================================

$OutputFile = "C:\Audit\AD_Audit_Report.html"
$AuditRoot  = "C:\Audit"

# ------------------------------------------------------------
# Friendly section names
# ------------------------------------------------------------
$SectionMap = @{
    ""                    = "General Audit Output"
    "AdditionalChecks"    = "Additional Security Checks"
    "DNS"                 = "DNS Infrastructure"
    "GPO"                 = "Group Policy Configuration"
    "OU"                  = "OU Structure & Delegation"
    "ServiceAccounts"     = "Service Account Analysis"
    "PrivilegedGroups"    = "Privileged Group Membership"
    "Replication"         = "Replication Health & SYSVOL"
    "Domain"              = "Domain Configuration"
    "Forest"              = "Forest & Schema"
}

# ------------------------------------------------------------
# Safe HTML encoding
# ------------------------------------------------------------
function Encode-Html {
    param([string]$Text)
    if (-not $Text) { return "" }
    $Text = $Text -replace '&', '&amp;'
    $Text = $Text -replace '<', '&lt;'
    $Text = $Text -replace '>', '&gt;'
    $Text = $Text -replace '"', '&quot;'
    $Text = $Text -replace "'", '&#39;'
    return $Text
}

# ------------------------------------------------------------
# Summary metric loader
# ------------------------------------------------------------
function Get-MetricValue {
    param([string]$FileName)
    $file = Join-Path $AuditRoot $FileName
    if (Test-Path $file) { return (Get-Content $file -Raw).Trim() }
    return "0"
}

# Load common metrics
$UserTotal     = Get-MetricValue "ADUserCount.txt"
$UserEnabled   = Get-MetricValue "ADUserCountEnable.txt"
$UserDisabled  = Get-MetricValue "ADUserCountDisabled.txt"
$GroupTotal    = Get-MetricValue "ADGroupCount.txt"
$ComputerTotal = Get-MetricValue "ADComputerCount.txt"

# ------------------------------------------------------------
# SECTION-BASED RISK SCORING ENGINE (Option C)
# ------------------------------------------------------------

$Scores = @{
    "User Accounts"            = 0
    "Privileged Groups"        = 0
    "Password & Kerberos"      = 0
    "Computer Hygiene"         = 0
    "DNS Health"               = 0
    "GPO Health"               = 0
    "Replication & SYSVOL"     = 0
}

# --- User Accounts ---
$score = 0
if ($UserDisabled -gt 0) { $score += 20 }
if ($UserTotal -gt 0 -and ($UserDisabled / $UserTotal) -gt 0.1) { $score += 20 }
$weak = Join-Path $AuditRoot "AdditionalChecks\WeakEncryptionAccounts.txt"
if (Test-Path $weak) {
    $WeakCount = (Get-Content $weak | Where-Object {$_ -match "distinguishedName"}).Count
    if ($WeakCount -gt 0) { $score += 30 }
}
$Scores["User Accounts"] = 100 - $score

# --- Privileged Groups ---
$PrivilegedFiles = @(
    "GroupMembers_DomainAdmins.txt",
    "GroupMembers_EnterpriseAdmins.txt",
    "GroupMembers_SchemaAdmins.txt",
    "GroupMembers_Administrators.txt"
)
$PrivRisk = 0
foreach ($file in $PrivilegedFiles) {
    $path = Join-Path "$AuditRoot\AdditionalChecks" $file
    if (Test-Path $path) {
        $count = (Get-Content $path | Where-Object {$_ -match "distinguishedName"}).Count
        if ($count -gt 5) { $PrivRisk += 30 }
        elseif ($count -gt 0) { $PrivRisk += 15 }
    }
}
$Scores["Privileged Groups"] = 100 - $PrivRisk

# --- Password & Kerberos Policy ---
$KerbFile = "$AuditRoot\AdditionalChecks\KerberosPolicy.txt"
$KerbRisk = 0
if (Test-Path $KerbFile) {
    $kerbText = Get-Content $KerbFile -Raw
    if ($kerbText -match "MinPasswordLength\s*:\s*([0-9]+)") {
        $len = [int]$Matches[1]
        if ($len -lt 8) { $KerbRisk += 30 }
        elseif ($len -lt 12) { $KerbRisk += 10 }
    }
}
$Scores["Password & Kerberos"] = 100 - $KerbRisk

# --- Computer Hygiene ---
$Stale = "$AuditRoot\AdditionalChecks\StaleComputers_90Days.txt"
if (Test-Path $Stale) {
    $count = (Get-Content $Stale).Count
    if ($count -gt 0) { $Scores["Computer Hygiene"] = 70 }
    else { $Scores["Computer Hygiene"] = 100 }
}

# --- DNS Health ---
$DNSFile = "$AuditRoot\AdditionalChecks\DNS_StaleRecords.txt"
if (Test-Path $DNSFile) {
    $stale = (Get-Content $DNSFile).Count
    if ($stale -gt 50) { $Scores["DNS Health"] = 60 }
    elseif ($stale -gt 0) { $Scores["DNS Health"] = 80 }
    else { $Scores["DNS Health"] = 100 }
}

# --- GPO Health ---
$GPOFile = "$AuditRoot\AdditionalChecks\AllGPOReports.xml"
if (Test-Path $GPOFile) {
    $xml = Get-Content $GPOFile -Raw
    $gpoCount = (Select-String -InputObject $xml -Pattern "<GPO ").Count
    if ($gpoCount -gt 40) { $Scores["GPO Health"] = 70 }
    else { $Scores["GPO Health"] = 100 }
}

# --- Replication ---
$DCDiagFile = "$AuditRoot\DCdiag.txt"
if (Test-Path $DCDiagFile) {
    $warn = (Select-String $DCDiagFile -Pattern "fail|error|warning").Count
    if ($warn -gt 0) { $Scores["Replication & SYSVOL"] = 60 }
    else { $Scores["Replication & SYSVOL"] = 100 }
}

# --- Final Score ---
$FinalScore = [Math]::Round(($Scores.Values | Measure-Object -Average).Average)

if ($FinalScore -ge 85) { $Badge = "<span class='good'>Low Risk</span>" }
elseif ($FinalScore -ge 70) { $Badge = "<span class='highlight'>Moderate Risk</span>" }
else { $Badge = "<span style='color:red;font-weight:bold'>High Risk</span>" }

# ------------------------------------------------------------
# CSS
# ------------------------------------------------------------
$style = @"
<style>
body { font-family: Arial, sans-serif; margin: 25px; }
h1 { background: #002b5c; color: white; padding: 18px; border-radius: 6px; }
h2 { background: #004276; color: white; padding: 10px; margin-top: 40px; border-radius: 6px; }
h3 { margin-top: 25px; color: #003366; }
summary { cursor: pointer; padding: 10px; font-weight: bold; background: #e8e8e8; border-radius: 6px; }
details { margin-bottom: 15px; border: 1px solid #ccc; border-radius: 6px; }
pre { background: #f8f8f8; padding: 15px; white-space: pre-wrap; border-left: 4px solid #004276; }
#toc { background: #eef4ff; padding: 15px; border-left: 5px solid #003366; }
#searchBox { padding: 10px; width: 60%; font-size: 16px; margin-bottom:20px; border:1px solid #aaa; border-radius:5px; }
.good { color: green; font-weight: bold; }
.highlight { color: orange; font-weight: bold; }
.bad { color: red; font-weight: bold; }
</style>
"@

# ------------------------------------------------------------
# Start HTML Document
# ------------------------------------------------------------
$html = @"
<html>
<head>
$style
<title>Active Directory Audit Report</title>
</head>
<body>

<h1>Active Directory Audit Report</h1>
<p><b>Generated:</b> $(Get-Date)</p>

<input type='text' id='searchBox' placeholder='Search the report...' />

<script>
document.getElementById('searchBox').addEventListener('keyup', function() {
    let text = this.value.toLowerCase();
    document.querySelectorAll('details').forEach(d => {
        d.style.display = d.innerText.toLowerCase().includes(text) ? '' : 'none';
    });
});
</script>

<h2>Executive Summary</h2>
<h3>Overall Domain Risk Score: ${FinalScore} / 100 — $Badge</h3>
<ul>
 <li>Total Users: <b>${UserTotal}</b></li>
 <li>Enabled Users: <span class='good'>${UserEnabled}</span></li>
 <li>Disabled Users: <span class='highlight'>${UserDisabled}</span></li>
 <li>Total Groups: <b>${GroupTotal}</b></li>
 <li>Total Computers: <b>${ComputerTotal}</b></li>
</ul>

<h2>Category Scores</h2>
<ul>
"@

foreach ($k in $Scores.Keys) {
    $v = $Scores[$k]
    if ($v -ge 85) { $col = "good" }
    elseif ($v -ge 70) { $col = "highlight" }
    else { $col = "bad" }

    $html += "<li><b>${k}:</b> <span class='${col}'>${v} / 100</span></li>"
}

$html += "</ul><h2>Table of Contents</h2><div id='toc'><ul>"

$TocSections = @()

# ------------------------------------------------------------
# File Sections
# ------------------------------------------------------------
$lastSection = ""

Get-ChildItem -Path $AuditRoot -Recurse -File | Sort-Object FullName | ForEach-Object {

    $sectionPath = Split-Path $_.FullName -Parent
    $rawSection  = $sectionPath.Replace($AuditRoot,"").Trim("\")
    $filename    = $_.Name
    $content     = Get-Content $_.FullName -Raw
    $encoded     = Encode-Html $content

    $friendly = $SectionMap[$rawSection]
    if (-not $friendly) { $friendly = $rawSection -replace "-", " " }
    if ($friendly -eq "") { $friendly = "General Audit Output" }

    if ($friendly -ne $lastSection) {
        $anchor = $friendly.Replace(" ","_")
        $html += "<h2 id='${anchor}'>${friendly}</h2>"
        $TocSections += "<li><a href='#${anchor}'>${friendly}</a></li>"
        $lastSection = $friendly
    }

    $html += "<details><summary>${filename}</summary><pre>${encoded}</pre></details>"
}

$html = $html.Replace("</ul>", ($TocSections -join "`n") + "</ul>")

# ------------------------------------------------------------
# Close HTML
# ------------------------------------------------------------
$html += "</div></body></html>"

$html | Out-File $OutputFile -Encoding UTF8

Write-Host "`nHTML report generated successfully:" -ForegroundColor Green
Write-Host $OutputFile -ForegroundColor Cyan