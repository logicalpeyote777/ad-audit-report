#!/usr/bin/env python3
r"""
Active Directory Audit Report Parser
Reads the standard C:\Audit directory structure produced by Malik's PowerShell scripts
and generates a professional standalone HTML report.

Usage:
    python3 ad_audit_parser.py <audit_root_dir> [output.html]
"""

import os
import sys
import re
import html
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Section friendly names (mirrors the PowerShell SectionMap)
# ---------------------------------------------------------------------------
SECTION_MAP = {
    "":                      "General Audit Output",
    "AdditionalChecks":      "Additional Security Checks",
    "DNS":                   "DNS Infrastructure",
    "GPO":                   "Group Policy Configuration",
    "OU":                    "OU Structure & Delegation",
    "ServiceAccounts":       "Service Account Analysis",
    "PrivilegedGroups":      "Privileged Group Membership",
    "Replication":           "Replication Health & SYSVOL",
    "Domain":                "Domain Configuration",
    "Forest":                "Forest & Schema",
}

SECTION_ICONS = {
    "General Audit Output":        "🗂️",
    "Additional Security Checks":  "🔒",
    "DNS Infrastructure":          "🌐",
    "Group Policy Configuration":  "📋",
    "OU Structure & Delegation":   "🏢",
    "Service Account Analysis":    "⚙️",
    "Privileged Group Membership": "👑",
    "Replication Health & SYSVOL": "🔄",
    "Domain Configuration":        "🏠",
    "Forest & Schema":             "🌲",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def read_file(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        try:
            return path.read_text(encoding="latin-1", errors="replace").strip()
        except Exception:
            return default


def count_pattern(text: str, pattern: str) -> int:
    return len(re.findall(pattern, text, re.IGNORECASE))


def get_metric(root: Path, filename: str) -> str:
    p = root / filename
    if p.exists():
        return read_file(p) or "0"
    return "0"


def safe_int(val) -> int:
    try:
        return int(str(val).strip())
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# Risk Scoring Engine
# ---------------------------------------------------------------------------

def compute_risk_scores(root: Path) -> tuple[dict, list]:
    """Returns (scores_dict, findings_list)"""
    scores = {
        "User Accounts":        100,
        "Privileged Groups":    100,
        "Password & Kerberos":  100,
        "Computer Hygiene":     100,
        "DNS Health":           100,
        "GPO Health":           100,
        "Replication & SYSVOL": 100,
    }
    findings = []

    user_total    = safe_int(get_metric(root, "ADUserCount.txt"))
    user_disabled = safe_int(get_metric(root, "ADUserCountDisabled.txt"))

    # ---- User Accounts ----
    score = 0
    if user_disabled > 0:
        score += 20
        findings.append(("User Accounts", "warning", f"{user_disabled} disabled user account(s) present"))
    if user_total > 0 and (user_disabled / user_total) > 0.1:
        score += 20
        pct = round((user_disabled / user_total) * 100)
        findings.append(("User Accounts", "high", f"Disabled accounts exceed 10% of total ({pct}%)"))

    weak = root / "AdditionalChecks" / "WeakEncryptionAccounts.txt"
    if weak.exists():
        weak_txt = read_file(weak)
        weak_count = count_pattern(weak_txt, r"distinguishedName")
        if weak_count > 0:
            score += 30
            findings.append(("User Accounts", "critical", f"{weak_count} account(s) using weak encryption (DES/RC4)"))
    scores["User Accounts"] = max(0, 100 - score)

    # ---- Privileged Groups ----
    priv_risk = 0
    priv_files = [
        ("GroupMembers_DomainAdmins.txt",    "Domain Admins"),
        ("GroupMembers_EnterpriseAdmins.txt","Enterprise Admins"),
        ("GroupMembers_SchemaAdmins.txt",    "Schema Admins"),
        ("GroupMembers_Administrators.txt",  "Administrators"),
    ]
    for fname, gname in priv_files:
        p = root / "AdditionalChecks" / fname
        if p.exists():
            txt = read_file(p)
            count = count_pattern(txt, r"distinguishedName")
            if count > 5:
                priv_risk += 30
                findings.append(("Privileged Groups", "high", f"{gname} has {count} members (>5 — review recommended)"))
            elif count > 0:
                priv_risk += 15
                findings.append(("Privileged Groups", "info", f"{gname} has {count} member(s)"))
    scores["Privileged Groups"] = max(0, 100 - priv_risk)

    # ---- Password & Kerberos ----
    kerb_file = root / "AdditionalChecks" / "KerberosPolicy.txt"
    kerb_risk = 0
    if kerb_file.exists():
        kerb_text = read_file(kerb_file)
        m = re.search(r"MinPasswordLength\s*[:\=]\s*(\d+)", kerb_text, re.IGNORECASE)
        if m:
            length = int(m.group(1))
            if length < 8:
                kerb_risk += 30
                findings.append(("Password & Kerberos", "critical", f"Minimum password length is {length} (should be ≥12)"))
            elif length < 12:
                kerb_risk += 10
                findings.append(("Password & Kerberos", "warning", f"Minimum password length is {length} (recommend ≥12)"))
        # Check max password age
        m2 = re.search(r"MaxPasswordAge\s*[:\=]\s*(.+)", kerb_text, re.IGNORECASE)
        if m2:
            age_str = m2.group(1).strip()
            findings.append(("Password & Kerberos", "info", f"Max password age: {age_str}"))
        # Check lockout threshold
        m3 = re.search(r"LockoutThreshold\s*[:\=]\s*(\d+)", kerb_text, re.IGNORECASE)
        if m3:
            threshold = int(m3.group(1))
            if threshold == 0:
                kerb_risk += 20
                findings.append(("Password & Kerberos", "high", "Account lockout threshold is 0 (disabled — brute force risk)"))
    scores["Password & Kerberos"] = max(0, 100 - kerb_risk)

    # ---- Computer Hygiene ----
    stale = root / "AdditionalChecks" / "StaleComputers_90Days.txt"
    if stale.exists():
        lines = [l for l in read_file(stale).splitlines() if l.strip()]
        count = len(lines)
        if count > 0:
            scores["Computer Hygiene"] = 70
            findings.append(("Computer Hygiene", "warning", f"{count} stale computer account(s) inactive >90 days"))
        else:
            scores["Computer Hygiene"] = 100
    else:
        scores["Computer Hygiene"] = 85  # unknown

    # ---- DNS Health ----
    dns_file = root / "AdditionalChecks" / "DNS_StaleRecords.txt"
    if dns_file.exists():
        stale_count = len([l for l in read_file(dns_file).splitlines() if l.strip()])
        if stale_count > 50:
            scores["DNS Health"] = 60
            findings.append(("DNS Health", "high", f"{stale_count} stale DNS record(s) found"))
        elif stale_count > 0:
            scores["DNS Health"] = 80
            findings.append(("DNS Health", "warning", f"{stale_count} stale DNS record(s) found"))
        else:
            scores["DNS Health"] = 100

    # ---- GPO Health ----
    gpo_file = root / "AdditionalChecks" / "AllGPOReports.xml"
    if gpo_file.exists():
        try:
            xml_content = read_file(gpo_file)
            gpo_count = len(re.findall(r"<GPO[ >]", xml_content, re.IGNORECASE))
            if gpo_count > 40:
                scores["GPO Health"] = 70
                findings.append(("GPO Health", "warning", f"{gpo_count} GPO(s) defined — large number increases attack surface"))
            else:
                scores["GPO Health"] = 100
                findings.append(("GPO Health", "info", f"{gpo_count} GPO(s) configured"))
        except Exception:
            pass

    # ---- Replication & SYSVOL ----
    dcdiag = root / "DCdiag.txt"
    if dcdiag.exists():
        dcdiag_text = read_file(dcdiag)
        warn_count = count_pattern(dcdiag_text, r"\b(fail|error|warning)\b")
        if warn_count > 0:
            scores["Replication & SYSVOL"] = 60
            findings.append(("Replication & SYSVOL", "high", f"DCdiag reports {warn_count} failure/error/warning(s)"))
        else:
            scores["Replication & SYSVOL"] = 100
            findings.append(("Replication & SYSVOL", "info", "DCdiag shows no errors"))

    return scores, findings


# ---------------------------------------------------------------------------
# File Content Sections
# ---------------------------------------------------------------------------

def collect_sections(root: Path) -> list[dict]:
    """Walk the audit directory and group files by subfolder."""
    sections = {}

    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file():
            continue
        # Skip the output file itself
        if fpath.name.endswith(".html"):
            continue

        rel = fpath.relative_to(root)
        parts = rel.parts
        if len(parts) == 1:
            section_key = ""
        else:
            section_key = parts[0]

        friendly = SECTION_MAP.get(section_key, section_key.replace("-", " "))
        if not friendly:
            friendly = "General Audit Output"

        if friendly not in sections:
            sections[friendly] = []

        content = read_file(fpath)
        sections[friendly].append({
            "filename": fpath.name,
            "path":     str(rel),
            "content":  content,
            "size":     fpath.stat().st_size,
            "ext":      fpath.suffix.lower(),
        })

    # Convert to ordered list
    order = list(SECTION_MAP.values())
    result = []
    for s in order:
        if s in sections:
            result.append({"name": s, "files": sections[s]})
    # Any extra sections not in the map
    for s, files in sections.items():
        if s not in order:
            result.append({"name": s, "files": files})
    return result


# ---------------------------------------------------------------------------
# HTML Generation
# ---------------------------------------------------------------------------

def score_class(score: int) -> str:
    if score >= 85:
        return "good"
    elif score >= 70:
        return "warn"
    else:
        return "bad"


def score_label(score: int) -> str:
    if score >= 85:
        return "Low Risk"
    elif score >= 70:
        return "Moderate Risk"
    else:
        return "High Risk"


def severity_badge(sev: str) -> str:
    colors = {
        "critical": ("#dc2626", "CRITICAL"),
        "high":     ("#ea580c", "HIGH"),
        "warning":  ("#d97706", "MEDIUM"),
        "info":     ("#2563eb", "INFO"),
    }
    bg, label = colors.get(sev, ("#6b7280", sev.upper()))
    return f'<span class="badge" style="background:{bg}">{label}</span>'


def render_content(content: str, ext: str) -> str:
    """Render file content — XML gets pretty-printed, others are escaped."""
    if not content:
        return "<em>Empty file</em>"
    if ext == ".xml":
        try:
            import xml.dom.minidom
            pretty = xml.dom.minidom.parseString(content.encode()).toprettyxml(indent="  ")
            return f"<pre>{html.escape(pretty)}</pre>"
        except Exception:
            pass
    return f"<pre>{html.escape(content)}</pre>"


def generate_html(root: Path, output_path: Path) -> None:
    # Gather data
    user_total    = get_metric(root, "ADUserCount.txt")
    user_enabled  = get_metric(root, "ADUserCountEnable.txt")
    user_disabled = get_metric(root, "ADUserCountDisabled.txt")
    group_total   = get_metric(root, "ADGroupCount.txt")
    comp_total    = get_metric(root, "ADComputerCount.txt")

    scores, findings = compute_risk_scores(root)
    final_score = round(sum(scores.values()) / len(scores))
    sections = collect_sections(root)

    domain_name = "Unknown Domain"
    domain_file = root / "Domain" / "DomainInfo.txt"
    if not domain_file.exists():
        # Try to find any domain-related file
        for f in (root / "Domain").glob("*.txt") if (root / "Domain").exists() else []:
            m = re.search(r"DNSRoot\s*[:\=]\s*(\S+)", read_file(f), re.IGNORECASE)
            if m:
                domain_name = m.group(1)
                break
    else:
        m = re.search(r"DNSRoot\s*[:\=]\s*(\S+)", read_file(domain_file), re.IGNORECASE)
        if m:
            domain_name = m.group(1)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build TOC
    toc_items = ""
    for s in sections:
        anchor = re.sub(r"[^a-zA-Z0-9]", "_", s["name"])
        icon = SECTION_ICONS.get(s["name"], "📄")
        toc_items += f'<li><a href="#{anchor}">{icon} {html.escape(s["name"])}</a></li>\n'

    # Build scores table
    scores_html = ""
    for cat, val in scores.items():
        cls = score_class(val)
        lbl = score_label(val)
        bar_color = {"good": "#22c55e", "warn": "#f59e0b", "bad": "#ef4444"}[cls]
        scores_html += f"""
        <div class="score-row">
          <div class="score-label">{html.escape(cat)}</div>
          <div class="score-bar-wrap">
            <div class="score-bar" style="width:{val}%;background:{bar_color}"></div>
          </div>
          <div class="score-val score-{cls}">{val}/100 <small>({lbl})</small></div>
        </div>"""

    # Build findings
    findings_html = ""
    if findings:
        for category, sev, msg in findings:
            findings_html += f"""
            <div class="finding finding-{sev}">
              {severity_badge(sev)}
              <span class="finding-cat">{html.escape(category)}</span>
              <span class="finding-msg">{html.escape(msg)}</span>
            </div>"""
    else:
        findings_html = "<p>No findings detected.</p>"

    # Build sections
    sections_html = ""
    for section in sections:
        anchor = re.sub(r"[^a-zA-Z0-9]", "_", section["name"])
        icon = SECTION_ICONS.get(section["name"], "📄")
        files_html = ""
        for f in section["files"]:
            file_id = re.sub(r"[^a-zA-Z0-9]", "_", f["path"])
            size_kb = round(f["size"] / 1024, 1) if f["size"] > 1024 else f"{f['size']}B"
            size_str = f"{size_kb}KB" if isinstance(size_kb, float) else size_kb
            content_html = render_content(f["content"], f["ext"])
            files_html += f"""
            <details class="file-block">
              <summary>
                <span class="file-name">{html.escape(f['filename'])}</span>
                <span class="file-size">{size_str}</span>
              </summary>
              <div class="file-content">{content_html}</div>
            </details>"""

        sections_html += f"""
        <section id="{anchor}" class="audit-section">
          <h2>{icon} {html.escape(section["name"])}</h2>
          {files_html}
        </section>"""

    # Final score badge
    fsc = score_class(final_score)
    fsl = score_label(final_score)
    badge_color = {"good": "#22c55e", "warn": "#f59e0b", "bad": "#ef4444"}[fsc]

    html_output = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AD Audit Report — {html.escape(domain_name)}</title>
<style>
  :root {{
    --primary: #1e3a5f;
    --primary-light: #2563eb;
    --bg: #f1f5f9;
    --surface: #ffffff;
    --border: #e2e8f0;
    --text: #1e293b;
    --text-muted: #64748b;
    --good: #16a34a;
    --warn: #d97706;
    --bad:  #dc2626;
    --radius: 8px;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    line-height: 1.6;
  }}

  /* ── Layout ── */
  .layout {{ display: flex; min-height: 100vh; }}
  .sidebar {{
    width: 260px; min-width: 260px;
    background: var(--primary);
    color: #e2e8f0;
    padding: 0;
    position: sticky; top: 0;
    height: 100vh;
    overflow-y: auto;
    flex-shrink: 0;
  }}
  .sidebar-header {{
    padding: 24px 20px 16px;
    border-bottom: 1px solid rgba(255,255,255,0.1);
  }}
  .sidebar-header .logo {{ font-size: 20px; font-weight: 700; color: #fff; }}
  .sidebar-header .domain {{ font-size: 11px; color: #94a3b8; margin-top: 4px; }}
  .sidebar nav {{ padding: 12px 0; }}
  .sidebar nav a {{
    display: block; padding: 9px 20px;
    color: #cbd5e1; text-decoration: none;
    font-size: 13px; transition: background 0.15s;
  }}
  .sidebar nav a:hover {{ background: rgba(255,255,255,0.08); color: #fff; }}
  .sidebar nav .nav-section {{
    padding: 14px 20px 4px;
    font-size: 10px; text-transform: uppercase;
    letter-spacing: 0.1em; color: #64748b; font-weight: 600;
  }}
  .main {{ flex: 1; padding: 32px; overflow-x: hidden; }}

  /* ── Cards ── */
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 24px; margin-bottom: 24px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
  }}
  .card-title {{
    font-size: 16px; font-weight: 600;
    color: var(--primary); margin-bottom: 16px;
    border-bottom: 2px solid var(--border); padding-bottom: 10px;
  }}

  /* ── Header ── */
  .report-header {{
    background: linear-gradient(135deg, #1e3a5f 0%, #2563eb 100%);
    color: white; padding: 32px;
    border-radius: var(--radius); margin-bottom: 24px;
  }}
  .report-header h1 {{ font-size: 26px; font-weight: 700; }}
  .report-header .meta {{ color: rgba(255,255,255,0.75); font-size: 13px; margin-top: 6px; }}
  .report-header .overall-badge {{
    display: inline-block;
    padding: 8px 20px; border-radius: 999px;
    font-size: 22px; font-weight: 700;
    background: {badge_color}; color: white;
    margin-top: 16px;
  }}

  /* ── KPI Grid ── */
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    gap: 16px; margin-bottom: 24px;
  }}
  .kpi {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px 16px; text-align: center;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
  }}
  .kpi-value {{ font-size: 28px; font-weight: 700; color: var(--primary); }}
  .kpi-label {{ font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 4px; }}

  /* ── Score bars ── */
  .score-row {{
    display: flex; align-items: center;
    gap: 12px; margin-bottom: 12px;
  }}
  .score-label {{ width: 180px; font-size: 13px; font-weight: 500; flex-shrink: 0; }}
  .score-bar-wrap {{
    flex: 1; height: 10px;
    background: #e2e8f0; border-radius: 999px; overflow: hidden;
  }}
  .score-bar {{ height: 100%; border-radius: 999px; transition: width 0.3s; }}
  .score-val {{ width: 160px; font-size: 12px; font-weight: 600; flex-shrink: 0; }}
  .score-good {{ color: var(--good); }}
  .score-warn {{ color: var(--warn); }}
  .score-bad  {{ color: var(--bad);  }}

  /* ── Findings ── */
  .finding {{
    display: flex; align-items: center; gap: 10px;
    padding: 10px 14px; border-radius: 6px;
    margin-bottom: 8px; border-left: 4px solid transparent;
  }}
  .finding-critical {{ background: #fef2f2; border-color: #dc2626; }}
  .finding-high     {{ background: #fff7ed; border-color: #ea580c; }}
  .finding-warning  {{ background: #fffbeb; border-color: #d97706; }}
  .finding-info     {{ background: #eff6ff; border-color: #2563eb; }}
  .badge {{
    display: inline-block; padding: 2px 8px;
    border-radius: 4px; font-size: 10px;
    font-weight: 700; color: white; flex-shrink: 0;
  }}
  .finding-cat {{ font-weight: 600; font-size: 12px; color: var(--text-muted); flex-shrink: 0; }}
  .finding-msg {{ font-size: 13px; }}

  /* ── Search ── */
  .search-wrap {{ margin-bottom: 24px; }}
  .search-wrap input {{
    width: 100%; padding: 12px 16px;
    border: 1px solid var(--border); border-radius: var(--radius);
    font-size: 14px; outline: none; background: var(--surface);
  }}
  .search-wrap input:focus {{ border-color: var(--primary-light); box-shadow: 0 0 0 3px rgba(37,99,235,0.1); }}

  /* ── Sections ── */
  .audit-section {{ margin-bottom: 32px; }}
  .audit-section h2 {{
    font-size: 18px; font-weight: 700;
    color: white; background: var(--primary);
    padding: 12px 20px; border-radius: var(--radius);
    margin-bottom: 12px;
  }}
  .file-block {{
    border: 1px solid var(--border); border-radius: var(--radius);
    margin-bottom: 8px; overflow: hidden;
  }}
  .file-block summary {{
    display: flex; justify-content: space-between; align-items: center;
    padding: 12px 16px; cursor: pointer;
    background: #f8fafc; font-weight: 500;
    list-style: none;
    transition: background 0.15s;
  }}
  .file-block summary::-webkit-details-marker {{ display: none; }}
  .file-block summary::before {{
    content: "▶"; margin-right: 8px;
    font-size: 10px; color: var(--text-muted);
    transition: transform 0.2s;
  }}
  .file-block[open] summary::before {{ transform: rotate(90deg); }}
  .file-block summary:hover {{ background: #e2e8f0; }}
  .file-name {{ font-size: 13px; color: var(--primary); }}
  .file-size {{ font-size: 11px; color: var(--text-muted); }}
  .file-content {{ padding: 0 16px 16px; }}
  pre {{
    background: #0f172a; color: #e2e8f0;
    padding: 16px; border-radius: 6px;
    overflow-x: auto; font-size: 12px;
    line-height: 1.7; margin-top: 12px;
    white-space: pre-wrap; word-break: break-word;
  }}

  /* ── Print ── */
  @media print {{
    .sidebar {{ display: none; }}
    .main {{ padding: 16px; }}
    details {{ display: block; }}
    .file-content {{ display: block; }}
  }}
</style>
</head>
<body>

<div class="layout">

  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="sidebar-header">
      <div class="logo">🛡️ AD Audit</div>
      <div class="domain">{html.escape(domain_name)}</div>
    </div>
    <nav>
      <div class="nav-section">Overview</div>
      <a href="#summary">📊 Executive Summary</a>
      <a href="#findings">⚠️ Findings</a>
      <a href="#scores">📈 Risk Scores</a>
      <div class="nav-section">Sections</div>
      {toc_items}
    </nav>
  </aside>

  <!-- Main Content -->
  <main class="main">

    <!-- Header -->
    <div class="report-header">
      <h1>Active Directory Audit Report</h1>
      <div class="meta">Generated: {now} &nbsp;|&nbsp; Domain: {html.escape(domain_name)}</div>
      <div class="overall-badge">{final_score}/100 — {html.escape(fsl)}</div>
    </div>

    <!-- KPI row -->
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-value">{html.escape(user_total)}</div><div class="kpi-label">Total Users</div></div>
      <div class="kpi"><div class="kpi-value" style="color:var(--good)">{html.escape(user_enabled)}</div><div class="kpi-label">Enabled Users</div></div>
      <div class="kpi"><div class="kpi-value" style="color:var(--warn)">{html.escape(user_disabled)}</div><div class="kpi-label">Disabled Users</div></div>
      <div class="kpi"><div class="kpi-value">{html.escape(group_total)}</div><div class="kpi-label">Groups</div></div>
      <div class="kpi"><div class="kpi-value">{html.escape(comp_total)}</div><div class="kpi-label">Computers</div></div>
    </div>

    <!-- Summary -->
    <div id="summary" class="card">
      <div class="card-title">📊 Executive Summary</div>
      <p>This report provides a comprehensive analysis of the Active Directory environment.
      The overall security posture has been assessed across {len(scores)} categories with an
      aggregate risk score of <strong>{final_score}/100</strong> ({html.escape(fsl)}).</p>
    </div>

    <!-- Findings -->
    <div id="findings" class="card">
      <div class="card-title">⚠️ Security Findings</div>
      {findings_html}
    </div>

    <!-- Scores -->
    <div id="scores" class="card">
      <div class="card-title">📈 Category Risk Scores</div>
      {scores_html}
    </div>

    <!-- Search -->
    <div class="search-wrap">
      <input type="text" id="searchBox" placeholder="🔍 Search across all audit data..." />
    </div>

    <!-- Audit Sections -->
    {sections_html}

  </main>
</div>

<script>
  const box = document.getElementById('searchBox');
  box.addEventListener('input', function() {{
    const q = this.value.toLowerCase().trim();
    document.querySelectorAll('.file-block').forEach(d => {{
      if (!q) {{ d.style.display = ''; return; }}
      const matches = d.innerText.toLowerCase().includes(q);
      d.style.display = matches ? '' : 'none';
      if (matches) d.open = true;
    }});
    document.querySelectorAll('.audit-section').forEach(s => {{
      if (!q) {{ s.style.display = ''; return; }}
      const visible = Array.from(s.querySelectorAll('.file-block')).some(d => d.style.display !== 'none');
      s.style.display = visible ? '' : 'none';
    }});
  }});
</script>

</body>
</html>"""

    output_path.write_text(html_output, encoding="utf-8")
    print(f"✅ Report generated: {output_path}")
    print(f"   Overall Score: {final_score}/100 ({fsl})")
    print(f"   Findings: {len(findings)}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 ad_audit_parser.py <audit_root_dir> [output.html]")
        sys.exit(1)

    audit_root = Path(sys.argv[1]).resolve()
    if not audit_root.is_dir():
        print(f"Error: {audit_root} is not a directory")
        sys.exit(1)

    output_file = Path(sys.argv[2]) if len(sys.argv) > 2 else audit_root / "AD_Audit_Report.html"
    generate_html(audit_root, output_file)
