"""
OSPF Fault Engine — Report Generator
CET361 Routing and Switching — Project 2

Generates two report formats:
  1. Plain-text operator report  (downloadable .txt)
  2. HTML fault report           (downloadable .html)
"""

from datetime import datetime
from typing import List, Dict


SEVERITY_EMOJI = {
    'CRITICAL': '🔴',
    'HIGH':     '🟠',
    'MEDIUM':   '🟡',
    'LOW':      '🟢',
}

SEVERITY_COLOR_HTML = {
    'CRITICAL': '#dc3545',
    'HIGH':     '#fd7e14',
    'MEDIUM':   '#ffc107',
    'LOW':      '#28a745',
}


class ReportGenerator:
    """Generate operator-facing fault reports."""

    # ──────────────────────────────────────────────────────────────────
    # Plain-text report
    # ──────────────────────────────────────────────────────────────────

    def generate_text_report(
        self,
        analysis_result: Dict,
        device_name: str = 'Unknown Device',
        ascii_timeline: str = '',
    ) -> str:
        findings = analysis_result.get('findings', [])
        summary  = analysis_result.get('summary', {})
        lines    = []

        W = 72
        def sep(ch='='):   lines.append(ch * W)
        def hdr(title):    sep(); lines.append(f'  {title}'); sep()
        def sub(title):    sep('-'); lines.append(f'  {title}'); sep('-')

        hdr('OSPF FAULT ENGINE — OPERATOR FAULT REPORT')
        lines += [
            f'  Device    : {device_name}',
            f'  Generated : {datetime.now().strftime("%Y-%m-%d  %H:%M:%S")}',
            f'  Course    : CET361 Routing and Switching — Project 2',
            '',
        ]

        # ── Executive Summary ──────────────────────────────────────
        sub('EXECUTIVE SUMMARY')
        lines += [
            f'  Primary Root Cause   : '
            f'{summary.get("top_cause", "N/A")}',
            f'  Categories Affected  : '
            f'{", ".join(summary.get("categories_affected", []))}',
            f'  Total Faults Detected: {summary.get("total_faults", 0)}',
            f'  Critical             : {summary.get("critical_count", 0)}',
            f'  High                 : {summary.get("high_count", 0)}',
            f'  Primary Triggers     : {summary.get("primary_triggers", 0)}',
            f'  Secondary Effects    : '
            f'{summary.get("side_effects_count", 0)}',
            '',
        ]

        # ── Primary Triggers ──────────────────────────────────────
        triggers = [f for f in findings if f.is_likely_trigger]
        if triggers:
            hdr('PRIMARY ROOT CAUSES  (Fix These First)')
            for i, fault in enumerate(triggers, 1):
                lines += [
                    f'  {i}. [{fault.severity}] {fault.name}  '
                    f'(ID: {fault.fault_id})',
                    f'     Confidence : {fault.confidence_score:.1f}%',
                    f'     Root Cause : {fault.root_cause}',
                    '',
                    '     Evidence Found:',
                ]
                for ev in fault.evidence[:4]:
                    lines.append(
                        f'       [{ev.source}] {ev.raw_text[:75]}'
                    )
                lines += [
                    '',
                    '     Verification Commands:',
                ]
                for cmd in fault.verification_commands:
                    lines.append(f'       $ {cmd}')
                lines += [
                    '',
                    '     Fix Commands:',
                ]
                for cmd in fault.fix_commands:
                    lines.append(f'       # {cmd}')
                lines.append('')

        # ── Secondary Effects ──────────────────────────────────────
        side_effects = [f for f in findings if not f.is_likely_trigger]
        if side_effects:
            hdr('SECONDARY EFFECTS  (Will Resolve After Root-Cause Fix)')
            for fault in side_effects:
                triggered_by = ', '.join(fault.triggered_by) or 'Unknown'
                lines += [
                    f'  [{fault.severity}] {fault.name}  ({fault.fault_id})',
                    f'     Triggered by : {triggered_by}',
                    f'     Confidence   : {fault.confidence_score:.1f}%',
                    f'     {fault.root_cause}',
                    '',
                ]

        # ── Fix priority queue ────────────────────────────────────
        sep()
        lines.append('  RECOMMENDED FIX ORDER')
        sep()
        queue = triggers + side_effects
        for i, fault in enumerate(queue, 1):
            tag = 'PRIMARY  ' if fault.is_likely_trigger else 'secondary'
            lines.append(
                f'  {i:2d}. [{tag}] [{fault.severity:8}] {fault.name}'
            )

        # ── ASCII Timeline ─────────────────────────────────────────
        if ascii_timeline:
            lines += ['', ascii_timeline]

        sep()
        lines.append('  END OF REPORT')
        sep()
        return '\n'.join(lines)

    # ──────────────────────────────────────────────────────────────────
    # HTML report
    # ──────────────────────────────────────────────────────────────────

    def generate_html_report(
        self,
        analysis_result: Dict,
        device_name: str = 'Unknown Device',
    ) -> str:
        findings = analysis_result.get('findings', [])
        summary  = analysis_result.get('summary', {})
        now      = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        def badge(severity: str) -> str:
            c = SEVERITY_COLOR_HTML.get(severity, '#888')
            return (f'<span style="background:{c};color:#fff;'
                    f'padding:2px 8px;border-radius:4px;'
                    f'font-size:11px;font-weight:bold;">'
                    f'{severity}</span>')

        def conf_bar(score: float) -> str:
            color = ('#dc3545' if score >= 80
                     else '#ffc107' if score >= 50
                     else '#28a745')
            return (f'<div style="background:#333;height:6px;'
                    f'border-radius:3px;margin:4px 0;">'
                    f'<div style="width:{score:.0f}%;height:100%;'
                    f'border-radius:3px;background:{color};">'
                    f'</div></div>')

        def cmds(cmd_list: List[str], bg: str = '#0d1117') -> str:
            out = []
            for c in cmd_list:
                safe = c.replace('<', '&lt;').replace('>', '&gt;')
                out.append(
                    f'<div style="background:{bg};color:#00ff41;'
                    f'padding:5px 10px;border-radius:3px;'
                    f'font-family:monospace;font-size:12px;">'
                    f'{safe}</div>'
                )
            return '\n'.join(out)

        triggers     = [f for f in findings if f.is_likely_trigger]
        side_effects = [f for f in findings if not f.is_likely_trigger]

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>OSPF Fault Report — {device_name}</title>
  <style>
    body{{font-family:Segoe UI,Arial,sans-serif;background:#1a1a2e;
         color:#e0e0e0;max-width:960px;margin:40px auto;padding:20px;}}
    h1{{color:#00d4ff;border-bottom:2px solid #00d4ff;padding-bottom:8px;}}
    h2{{color:#00b8d9;margin-top:30px;}}
    h3{{color:#ccc;}}
    .summary{{background:#16213e;border-radius:8px;padding:16px;
              margin:16px 0;display:flex;flex-wrap:wrap;gap:16px;}}
    .metric{{background:#0f3460;border-radius:6px;padding:12px 20px;
             text-align:center;min-width:100px;}}
    .metric .val{{font-size:28px;font-weight:bold;color:#00d4ff;}}
    .metric .lbl{{font-size:11px;color:#aaa;}}
    .card{{border:1px solid #333;border-radius:8px;padding:16px;
           margin:12px 0;background:#16213e;}}
    .trigger{{border-left:4px solid #dc3545;}}
    .sideeffect{{border-left:4px solid #6c757d;opacity:.9;}}
    .ev{{background:#0d1117;padding:6px 10px;border-radius:4px;
         font-size:11px;margin:3px 0;color:#adb5bd;}}
    table{{width:100%;border-collapse:collapse;}}
    th{{background:#0f3460;color:#00d4ff;padding:8px;text-align:left;}}
    td{{border-bottom:1px solid #333;padding:8px;}}
  </style>
</head>
<body>
<h1>OSPF Fault Engine — Fault Report</h1>
<p style="color:#aaa;">
  Device: <strong style="color:#fff;">{device_name}</strong>
  &nbsp;|&nbsp; Generated: {now}
  &nbsp;|&nbsp; CET361 Routing and Switching
</p>

<h2>Executive Summary</h2>
<div class="summary">
  <div class="metric">
    <div class="val">{summary.get('total_faults',0)}</div>
    <div class="lbl">Total Faults</div>
  </div>
  <div class="metric">
    <div class="val" style="color:#dc3545;">
      {summary.get('critical_count',0)}</div>
    <div class="lbl">Critical</div>
  </div>
  <div class="metric">
    <div class="val" style="color:#fd7e14;">
      {summary.get('high_count',0)}</div>
    <div class="lbl">High</div>
  </div>
  <div class="metric">
    <div class="val" style="color:#28a745;">
      {summary.get('primary_triggers',0)}</div>
    <div class="lbl">Root Causes</div>
  </div>
  <div class="metric">
    <div class="val" style="color:#6c757d;">
      {summary.get('side_effects_count',0)}</div>
    <div class="lbl">Side Effects</div>
  </div>
</div>
<p>
  <strong>Top Root Cause:</strong>
  <span style="color:#ffc107;">
    {summary.get('top_cause','N/A')}</span><br>
  <strong>Categories Affected:</strong>
  {', '.join(summary.get('categories_affected',[]))}
</p>
"""

        # Primary triggers
        if triggers:
            html += '<h2>&#128308; Primary Root Causes</h2>\n'
            for fault in triggers:
                ev_html = ''.join(
                    f'<div class="ev">[{e.source}] {e.raw_text[:110]}</div>'
                    for e in fault.evidence[:4]
                )
                html += f"""
<div class="card trigger">
  <h3>{badge(fault.severity)} {fault.name}
    <small style="color:#aaa;font-weight:normal;">
      &nbsp; {fault.fault_id}</small>
  </h3>
  <p>Confidence: <strong>{fault.confidence_score:.1f}%</strong>
  {conf_bar(fault.confidence_score)}</p>
  <p><strong>Root Cause:</strong> {fault.root_cause}</p>
  <p><strong>Evidence:</strong></p>{ev_html}
  <p><strong>Verification Commands:</strong></p>
  {cmds(fault.verification_commands, '#0a0a0a')}
  <p><strong>Fix Commands:</strong></p>
  {cmds(fault.fix_commands)}
</div>
"""

        # Side effects
        if side_effects:
            html += '<h2>&#128997; Secondary Effects</h2>\n'
            for fault in side_effects:
                html += f"""
<div class="card sideeffect">
  <h3>{badge(fault.severity)} {fault.name}
    <small style="color:#aaa;font-weight:normal;">
      &nbsp; {fault.fault_id} — side effect of
      {', '.join(fault.triggered_by)}</small>
  </h3>
  <p>Confidence: {fault.confidence_score:.1f}%
  {conf_bar(fault.confidence_score)}</p>
  <p>{fault.root_cause}</p>
</div>
"""

        # Fix priority table
        html += '<h2>Recommended Fix Order</h2>\n<table>\n'
        html += ('<tr><th>#</th><th>Fault</th><th>ID</th>'
                 '<th>Severity</th><th>Type</th></tr>\n')
        for i, f in enumerate(triggers + side_effects, 1):
            t_type = 'Root Cause' if f.is_likely_trigger else 'Side Effect'
            html += (f'<tr><td>{i}</td><td>{f.name}</td>'
                     f'<td>{f.fault_id}</td>'
                     f'<td>{badge(f.severity)}</td>'
                     f'<td>{t_type}</td></tr>\n')
        html += '</table>\n</body>\n</html>'
        return html
