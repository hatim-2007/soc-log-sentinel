"""Report generators (JSON, Markdown, Interactive HTML) for SOC-Log-Sentinel."""

from __future__ import annotations

import html
import json

from .models import AnalysisReport


def format_json(report: AnalysisReport) -> str:
    """Render AnalysisReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(report: AnalysisReport) -> str:
    """Render AnalysisReport as a structured Blue Team Markdown report."""
    sev = report.severity_counts()
    mitre_rows = report.mitre_summary()
    lines: list[str] = [
        "# SOC-Log-Sentinel Defensive Triage Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Files Analyzed:** `{len(report.analyzed_files)}`",
        f"- **Total Events Parsed:** `{report.total_events}`",
        f"- **Risk Score:** `{report.risk_score}/100` (**{report.risk_level}**)",
        "",
        "## Alert Severity Summary",
        "",
        "| Severity | Alerts |",
        "| --- | ---: |",
        f"| CRITICAL | {sev['CRITICAL']} |",
        f"| HIGH | {sev['HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} |",
        f"| LOW | {sev['LOW']} |",
        f"| INFO | {sev['INFO']} |",
        "",
    ]

    if mitre_rows:
        lines.extend(
            [
                "## MITRE ATT&CK Coverage",
                "",
                "| Technique ID | Technique Name | Tactic | Alerts |",
                "| --- | --- | --- | ---: |",
            ]
        )
        for row in mitre_rows:
            lines.append(
                f"| [{row['technique_id']}]({row['reference_url']}) | {row['technique_name']} | {row['tactic']} | {row['alert_count']} |"
            )
        lines.append("")

    if not report.alerts:
        lines.extend(["## Alerts", "", "No suspicious patterns were detected in the analyzed logs.", ""])
        return "\n".join(lines)

    lines.extend(["## Detailed Alerts & Defensive Containment", ""])
    for idx, alert in enumerate(report.alerts, start=1):
        lines.extend(
            [
                f"### {idx}. [{alert.severity.value}] {alert.title} (`{alert.alert_id}`)",
                "",
                f"- **MITRE ATT&CK:** [{alert.mitre.technique_id} — {alert.mitre.technique_name}]({alert.mitre.reference_url}) ({alert.mitre.tactic})",
                f"- **Source:** `{alert.source_file}` (lines: `{', '.join(map(str, alert.line_numbers[:10]))}`)",
                f"- **Matched Events:** `{alert.event_count}`",
                f"- **Summary:** {alert.summary}",
                "- **Evidence:**",
            ]
        )
        for ev in alert.evidence:
            lines.append(f"  - `{ev.replace('`', chr(39))}`")
        lines.append("- **Defensive Containment Recommendations:**")
        for step in alert.containment_steps:
            lines.append(f"  - {step}")
        lines.append("")

    return "\n".join(lines)


def format_html(report: AnalysisReport) -> str:
    """Render a standalone interactive HTML SOC triage dashboard with safe escaping."""
    sev = report.severity_counts()
    mitre_rows = report.mitre_summary()
    risk_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
        "CLEAN": "#22c55e",
    }
    badge_color = risk_colors.get(report.risk_level, "#64748b")

    mitre_badges = "\n".join(
        f'<a class="mitre-chip" href="{html.escape(r["reference_url"])}" target="_blank" rel="noopener noreferrer">'
        f'<strong>{html.escape(r["technique_id"])}</strong> {html.escape(r["technique_name"])} '
        f'<span class="tactic">({html.escape(r["tactic"])}) &times;{r["alert_count"]}</span></a>'
        for r in mitre_rows
    ) or '<span class="muted">No MITRE ATT&amp;CK techniques triggered.</span>'

    tactics = sorted({a.mitre.tactic for a in report.alerts})
    tactic_options = "\n".join(
        f'<option value="{html.escape(t)}">{html.escape(t)}</option>' for t in tactics
    )

    alert_rows: list[str] = []
    for alert in report.alerts:
        sev_val = html.escape(alert.severity.value)
        ev_items = "".join(f"<li><code>{html.escape(e)}</code></li>" for e in alert.evidence)
        rec_items = "".join(f"<li>{html.escape(s)}</li>" for s in alert.containment_steps)
        alert_rows.append(
            f"""
            <tr data-severity="{sev_val}" data-tactic="{html.escape(alert.mitre.tactic)}">
              <td><span class="badge sev-{sev_val.lower()}">{sev_val}</span></td>
              <td>
                <a class="mitre-link" href="{html.escape(alert.mitre.reference_url)}" target="_blank" rel="noopener noreferrer">
                  {html.escape(alert.mitre.technique_id)}
                </a>
                <div class="muted">{html.escape(alert.mitre.tactic)}</div>
              </td>
              <td>
                <strong>{html.escape(alert.title)}</strong> <code>{html.escape(alert.alert_id)}</code>
                <div class="muted">{html.escape(alert.summary)}</div>
              </td>
              <td><code>{html.escape(alert.source_file)}</code><div class="muted">{alert.event_count} event(s)</div></td>
              <td><ul class="compact">{ev_items}</ul></td>
              <td><ul class="compact">{rec_items}</ul></td>
            </tr>
            """
        )

    table_body = (
        "\n".join(alert_rows)
        if alert_rows
        else '<tr><td colspan="6" class="empty">No alerts detected across analyzed log files.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOC-Log-Sentinel Report — {html.escape(report.target)}</title>
  <style>
    :root {{ --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f3f4f6; --muted: #9ca3af; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
    .container {{ max-width: 1360px; margin: 0 auto; }}
    header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }}
    h1 {{ margin: 0; font-size: 1.6rem; }}
    h2 {{ font-size: 1.05rem; margin: 20px 0 10px; color: #cbd5e1; }}
    .muted {{ color: var(--muted); font-size: 0.82rem; margin-top: 4px; }}
    .risk-pill {{ padding: 10px 18px; border-radius: 10px; font-weight: 700; background: {badge_color}22; border: 1px solid {badge_color}; color: {badge_color}; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 20px 0; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
    .card .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
    .card .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    .mitre-bar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }}
    .mitre-chip {{ background: #1e293b; border: 1px solid #334155; color: #e2e8f0; text-decoration: none; padding: 6px 10px; border-radius: 8px; font-size: 0.82rem; }}
    .mitre-chip .tactic {{ color: #93c5fd; }}
    .mitre-link {{ color: #60a5fa; font-weight: 700; text-decoration: none; }}
    .controls {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }}
    select, input {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; font-size: 0.86rem; }}
    th {{ background: #0f172a; color: var(--muted); text-transform: uppercase; font-size: 0.74rem; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; word-break: break-all; }}
    ul.compact {{ margin: 0; padding-left: 16px; }}
    ul.compact li {{ margin-bottom: 4px; }}
    .badge {{ padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 0.74rem; display: inline-block; }}
    .sev-critical {{ background: #ef444433; color: #fca5a5; }}
    .sev-high {{ background: #f9731633; color: #fdba74; }}
    .sev-medium {{ background: #eab30833; color: #fde047; }}
    .sev-low {{ background: #3b82f633; color: #93c5fd; }}
    .sev-info {{ background: #64748b33; color: #cbd5e1; }}
    .empty {{ text-align: center; color: #86efac; padding: 24px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SOC-Log-Sentinel Defensive Triage Report</h1>
        <div class="muted">Target: <code>{html.escape(report.target)}</code> &bull; Files: {len(report.analyzed_files)} &bull; Events: {report.total_events} &bull; Generated: {html.escape(report.generated_at)}</div>
      </div>
      <div class="risk-pill">Risk Score: {report.risk_score}/100 ({html.escape(report.risk_level)})</div>
    </header>

    <section class="cards">
      <div class="card"><div class="label">Events Parsed</div><div class="value">{report.total_events}</div></div>
      <div class="card"><div class="label">Total Alerts</div><div class="value">{len(report.alerts)}</div></div>
      <div class="card"><div class="label">Critical</div><div class="value" style="color:#f87171">{sev['CRITICAL']}</div></div>
      <div class="card"><div class="label">High</div><div class="value" style="color:#fb923c">{sev['HIGH']}</div></div>
      <div class="card"><div class="label">Medium</div><div class="value" style="color:#facc15">{sev['MEDIUM']}</div></div>
    </section>

    <h2>MITRE ATT&amp;CK Techniques Detected</h2>
    <section class="mitre-bar">{mitre_badges}</section>

    <section class="controls">
      <select id="sevFilter" onchange="filterAlerts()">
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
      <select id="tacticFilter" onchange="filterAlerts()">
        <option value="">All MITRE Tactics</option>
        {tactic_options}
      </select>
      <input id="searchInput" type="text" placeholder="Filter alerts, IPs, users, MITRE IDs..." oninput="filterAlerts()" />
    </section>

    <table id="alertsTable">
      <thead>
        <tr>
          <th>Severity</th>
          <th>MITRE ATT&amp;CK</th>
          <th>Alert</th>
          <th>Source</th>
          <th>Evidence</th>
          <th>Defensive Containment</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>
  </div>

  <script>
    function filterAlerts() {{
      const sev = document.getElementById('sevFilter').value;
      const tactic = document.getElementById('tacticFilter').value;
      const q = document.getElementById('searchInput').value.toLowerCase();
      document.querySelectorAll('#alertsTable tbody tr').forEach(row => {{
        const rSev = row.getAttribute('data-severity') || '';
        const rTactic = row.getAttribute('data-tactic') || '';
        const visible = (!sev || rSev === sev) && (!tactic || rTactic === tactic) && (!q || row.textContent.toLowerCase().includes(q));
        row.style.display = visible ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
