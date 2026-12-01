import html
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
FONT_DIR_SANS = os.path.join(WORKSPACE_ROOT, "frontend", "node_modules", "@fontsource", "geist-sans", "files")
FONT_DIR_MONO = os.path.join(WORKSPACE_ROOT, "frontend", "node_modules", "@fontsource", "geist-mono", "files")


def _font_file_uri(directory: str, filename: str) -> str:
    path = os.path.join(directory, filename)
    if os.path.exists(path):
        return "file:///" + path.replace("\\", "/")
    return ""


def _esc(val: Any) -> str:
    if val is None:
        return "—"
    return html.escape(str(val))


def _render_retry_svg(dist: Dict[str, int]) -> str:
    bars = [
        ("ATTEMPT 1", dist.get("attempt_1", 0), "#5CB98A", True),
        ("ATTEMPT 2", dist.get("attempt_2", 0), "#6F9CF0", True),
        ("ATTEMPT 3", dist.get("attempt_3", 0), "#6F9CF0", True),
        ("ESCALATED", dist.get("escalated", 0), "#A3A3A3", False),
    ]
    if dist.get("not_recorded", 0) > 0:
        bars.append(("NOT RECORDED", dist.get("not_recorded", 0), "#A3A3A3", False))

    max_val = max([b[1] for b in bars] + [1])
    width = 640
    height = 150
    bar_w = 72
    gap = 40
    start_x = 30
    chart_h = 90
    base_y = 115

    parts = [f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg">']
    parts.append(f'<line x1="20" y1="{base_y}" x2="{width - 20}" y2="{base_y}" stroke="#1F1F1F" stroke-width="1"/>')

    for idx, (label, count, color, filled) in enumerate(bars):
        x = start_x + idx * (bar_w + gap)
        h = int((count / max_val) * chart_h) if count > 0 else 2
        y = base_y - h
        if filled:
            parts.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{h}" fill="{color}"/>')
        else:
            parts.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{h}" fill="none" stroke="{color}" stroke-width="1.5"/>')
        parts.append(
            f'<text x="{x + bar_w / 2}" y="{y - 6}" text-anchor="middle" font-family="Geist Mono, monospace" font-size="11" font-weight="700" fill="#050505">{count}</text>'
        )
        parts.append(
            f'<text x="{x + bar_w / 2}" y="{base_y + 18}" text-anchor="middle" font-family="Geist Mono, monospace" font-size="9" fill="#404040">{label}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def build_report_html(report: Dict[str, Any]) -> str:
    sans_400 = _font_file_uri(FONT_DIR_SANS, "geist-sans-latin-400-normal.woff2")
    sans_500 = _font_file_uri(FONT_DIR_SANS, "geist-sans-latin-500-normal.woff2")
    sans_700 = _font_file_uri(FONT_DIR_SANS, "geist-sans-latin-700-normal.woff2")
    mono_400 = _font_file_uri(FONT_DIR_MONO, "geist-mono-latin-400-normal.woff2")
    mono_500 = _font_file_uri(FONT_DIR_MONO, "geist-mono-latin-500-normal.woff2")
    mono_700 = _font_file_uri(FONT_DIR_MONO, "geist-mono-latin-700-normal.woff2")

    ev_id = _esc(report.get("evaluation_id"))
    scope_label = _esc(report.get("scope_label"))
    scope_kind = _esc(report.get("scope_kind"))
    total_count = report.get("total_scenarios", 0)
    eligible_count = report.get("eligible_scenarios", 0)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    metrics_html = ""
    for m in report.get("metrics", []):
        metrics_html += f"""
        <div class="metric-cell">
          <div class="mono-label">{_esc(m.get('label'))}</div>
          <div class="metric-num">{_esc(m.get('value_display'))}</div>
          <div class="mono-sub">{_esc(m.get('sample_display'))}</div>
        </div>
        """

    methodology = report.get("methodology", {})
    not_reported_html = ""
    for nr in report.get("not_reported_metrics", []):
        not_reported_html += f"<li><strong>{_esc(nr.get('label'))}</strong>: {_esc(nr.get('reason'))}</li>"

    def _breakdown_rows(b: Dict[str, Any], title: str) -> str:
        if not b or b.get("scenarios", 0) == 0:
            return f"<h3>{title}</h3><p class='muted'>No {title.lower()} scenarios in this evaluation.</p>"
        return f"""
        <h3>{title} (n = {b.get('eligible', 0)} eligible of {b.get('scenarios', 0)})</h3>
        <table>
          <thead><tr><th>Metric</th><th>Count / Rate</th></tr></thead>
          <tbody>
            <tr><td>Autonomous success</td><td class="mono">{b.get('autonomous_success_display', '—')}</td></tr>
            <tr><td>First-attempt success</td><td class="mono">{b.get('first_attempt_display', '—')}</td></tr>
            <tr><td>Retry recovery</td><td class="mono">{b.get('retry_recovery_display', '—')}</td></tr>
            <tr><td>Escalated</td><td class="mono">{b.get('escalated_display', '—')}</td></tr>
            <tr><td>Validation failures</td><td class="mono">{b.get('validation_failures', 0)}</td></tr>
          </tbody>
        </table>
        """

    func_html = _breakdown_rows(report.get("breakdown", {}).get("functional", {}), "Functional Evaluation")
    sec_html = _breakdown_rows(report.get("breakdown", {}).get("security", {}), "Security Evaluation")

    retry = report.get("retry_analysis", {})
    retry_svg = _render_retry_svg(retry.get("distribution", {}))

    esc = report.get("escalation_analysis", {})
    esc_reasons_html = "".join(
        f"<tr><td>{_esc(r.get('reason'))}</td><td class='mono'>{r.get('count', 0)}</td></tr>"
        for r in esc.get("reasons", [])
    )

    baseline = report.get("baseline_comparison", {})
    if baseline.get("available"):
        baseline_html = "<p>Comparable baseline and debate evaluation records included.</p>"
    else:
        baseline_html = f"<p class='muted'>{_esc(baseline.get('reason'))}</p>"

    incidents_rows = ""
    for inc in report.get("incidents", []):
        incidents_rows += f"""
        <tr>
          <td class="mono">{_esc(inc.get('id'))}</td>
          <td>{_esc(inc.get('name'))}</td>
          <td class="mono">{_esc(inc.get('suite'))}</td>
          <td class="mono">{_esc(inc.get('attempts_executed'))}</td>
          <td class="mono">{_esc(inc.get('outcome_label'))}</td>
          <td class="mono">{_esc(inc.get('validation_outcome'))}</td>
          <td class="mono">{_esc(inc.get('escalation_status'))}</td>
          <td class="mono">{_esc(inc.get('eligibility'))}</td>
        </tr>
        """

    rep_evidence_html = ""
    for ev in report.get("representative_evidence", [])[:3]:
        rep_evidence_html += f"""
        <div class="evidence-box">
          <div class="mono-label">{_esc(ev.get('suite'))} · {_esc(ev.get('id'))}</div>
          <div class="ev-title">{_esc(ev.get('name'))} — {_esc(ev.get('outcome_label'))}</div>
          <p>{_esc(ev.get('summary'))}</p>
        </div>
        """

    limitations_html = "".join(f"<li>{_esc(lim)}</li>" for lim in report.get("limitations", []))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  @font-face {{ font-family: 'Geist Sans'; src: url('{sans_400}') format('woff2'); font-weight: 400; font-style: normal; }}
  @font-face {{ font-family: 'Geist Sans'; src: url('{sans_500}') format('woff2'); font-weight: 500; font-style: normal; }}
  @font-face {{ font-family: 'Geist Sans'; src: url('{sans_700}') format('woff2'); font-weight: 700; font-style: normal; }}
  @font-face {{ font-family: 'Geist Mono'; src: url('{mono_400}') format('woff2'); font-weight: 400; font-style: normal; }}
  @font-face {{ font-family: 'Geist Mono'; src: url('{mono_500}') format('woff2'); font-weight: 500; font-style: normal; }}
  @font-face {{ font-family: 'Geist Mono'; src: url('{mono_700}') format('woff2'); font-weight: 700; font-style: normal; }}

  * {{ box-sizing: border-box; }}
  body {{
    background: #FFFFFF;
    color: #050505;
    font-family: 'Geist Sans', sans-serif;
    font-size: 11px;
    line-height: 1.5;
    margin: 0;
    padding: 0;
  }}
  h1 {{ font-size: 26px; font-weight: 700; letter-spacing: -0.03em; margin: 4px 0 8px 0; }}
  h2 {{ font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; border-bottom: 1px solid #404040; padding-bottom: 4px; margin: 22px 0 10px 0; }}
  h3 {{ font-size: 12px; font-weight: 600; margin: 12px 0 6px 0; }}
  p {{ margin: 4px 0 8px 0; color: #050505; }}
  .muted {{ color: #404040; }}
  .mono {{ font-family: 'Geist Mono', monospace; font-size: 10px; }}
  .mono-label {{ font-family: 'Geist Mono', monospace; font-size: 9px; font-weight: 500; text-transform: uppercase; letter-spacing: 0.1em; color: #404040; }}
  .mono-sub {{ font-family: 'Geist Mono', monospace; font-size: 10px; color: #404040; margin-top: 2px; }}
  .header-meta {{ display: flex; justify-content: space-between; border-bottom: 1px solid #1F1F1F; padding-bottom: 10px; margin-bottom: 14px; }}
  .metrics-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); border-top: 1px solid #1F1F1F; border-left: 1px solid #1F1F1F; margin-bottom: 14px; }}
  .metric-cell {{ border-right: 1px solid #1F1F1F; border-bottom: 1px solid #1F1F1F; padding: 10px; page-break-inside: avoid; }}
  .metric-num {{ font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 12px; font-size: 10px; }}
  th, td {{ border-bottom: 1px solid #1F1F1F; padding: 5px 6px; text-align: left; vertical-align: top; }}
  th {{ font-family: 'Geist Mono', monospace; font-size: 9px; text-transform: uppercase; letter-spacing: 0.08em; color: #404040; border-bottom: 1px solid #404040; }}
  .evidence-box {{ border: 1px solid #1F1F1F; padding: 8px 10px; margin-bottom: 8px; page-break-inside: avoid; }}
  .ev-title {{ font-weight: 600; margin: 3px 0; }}
  ul {{ margin: 4px 0 10px 18px; padding: 0; }}
  li {{ margin-bottom: 3px; }}
  .section {{ page-break-inside: avoid; }}
</style>
</head>
<body>
  <div class="header-meta">
    <div>
      <div class="mono-label">AEGISCI EVALUATION REPORT</div>
      <h1>{scope_label}</h1>
      <div class="mono">Evaluation ID: {ev_id} · Scope: {scope_kind} · {eligible_count} eligible of {total_count} scenarios</div>
    </div>
    <div style="text-align:right">
      <div class="mono-label">GENERATED</div>
      <div class="mono">{generated_at}</div>
    </div>
  </div>

  <h2>Executive Summary & Metric Summary</h2>
  <p>{_esc(report.get('executive_summary'))}</p>
  <div class="metrics-grid">{metrics_html}</div>

  <div class="section">
    <h2>Evaluation Methodology</h2>
    <table>
      <tbody>
        <tr><th style="width:160px">Eligibility Rules</th><td>{_esc(methodology.get('eligibility_rules'))}</td></tr>
        <tr><th>Success Definition</th><td>{_esc(methodology.get('success_definition'))}</td></tr>
        <tr><th>Validation Criteria</th><td>{_esc(methodology.get('validation_criteria'))}</td></tr>
        <tr><th>Retry Limits</th><td>{_esc(methodology.get('retry_limits'))}</td></tr>
      </tbody>
    </table>
    {f"<h3>Not Reported Metrics</h3><ul>{not_reported_html}</ul>" if not_reported_html else ""}
  </div>

  <div class="section">
    <h2>Functional & Security Breakdown</h2>
    {func_html}
    {sec_html}
  </div>

  <div class="section">
    <h2>Retry & Convergence Analysis</h2>
    {retry_svg}
    <p class="mono">Scenarios by convergence attempt, n = {eligible_count}. Retry recovery: {_esc(retry.get('recovery_display'))}</p>
  </div>

  <div class="section">
    <h2>Escalation Analysis</h2>
    <p>Escalated: {esc.get('escalated_count', 0)} ({_esc(esc.get('escalation_rate_display'))}) · Manually resolved: {esc.get('manually_resolved_count', 0)} · Unresolved: {esc.get('unresolved_count', 0)}</p>
    <p class="muted">Autonomous outcome and engineering outcome are separate. Manual resolution is not counted as autonomous remediation.</p>
    {f"<table><thead><tr><th>Recorded Escalation Reason</th><th>Count</th></tr></thead><tbody>{esc_reasons_html}</tbody></table>" if esc_reasons_html else ""}
  </div>

  <div class="section">
    <h2>Baseline Comparison</h2>
    {baseline_html}
  </div>

  <h2>Per-Incident Results</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Scenario</th><th>Type</th><th>Attempts</th><th>Outcome</th><th>Validation</th><th>Escalation</th><th>Eligibility</th>
      </tr>
    </thead>
    <tbody>{incidents_rows}</tbody>
  </table>

  {f"<h2>Representative Evidence</h2>{rep_evidence_html}" if rep_evidence_html else ""}

  <div class="section">
    <h2>Limitations</h2>
    <ul>{limitations_html}</ul>
  </div>
</body>
</html>"""


def generate_pdf_bytes(report: Dict[str, Any]) -> bytes:
    """
    Renders the evaluation report to an A4 PDF using headless Chromium via Playwright
    with bundled Geist Sans and Geist Mono font files (zero network calls).
    """
    html_content = build_report_html(report)
    with tempfile.TemporaryDirectory() as tmpdir:
        html_path = os.path.join(tmpdir, "report.html")
        pdf_path = os.path.join(tmpdir, "report.pdf")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        script = (
            "const { chromium } = require('playwright');\n"
            "(async () => {\n"
            "  const browser = await chromium.launch();\n"
            "  const page = await browser.newPage();\n"
            f"  await page.goto('file:///' + {json.dumps(html_path.replace(chr(92), '/'))}, {{ waitUntil: 'load' }});\n"
            "  await page.pdf({\n"
            f"    path: {json.dumps(pdf_path)},\n"
            "    format: 'A4',\n"
            "    printBackground: true,\n"
            "    margin: { top: '18mm', right: '15mm', bottom: '18mm', left: '15mm' },\n"
            "    displayHeaderFooter: true,\n"
            "    headerTemplate: '<div></div>',\n"
            "    footerTemplate: '<div style=\"width:100%;font-size:8px;font-family:monospace;color:#404040;padding:0 15mm;display:flex;justify-content:space-between;\"><span>AegisCI Evaluation Report</span><span>Page <span class=\"pageNumber\"></span> of <span class=\"totalPages\"></span></span></div>',\n"
            "  });\n"
            "  await browser.close();\n"
            "})().catch(err => { console.error(err); process.exit(1); });\n"
        )
        proc = subprocess.run(
            ["node", "-e", script],
            cwd=os.path.join(WORKSPACE_ROOT, "frontend"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"PDF generation failed: {proc.stderr}")

        with open(pdf_path, "rb") as f:
            return f.read()

