"""
OSPF Fault Engine — Main Streamlit Application
CET361 Routing and Switching — Project 2

Run:
    streamlit run app.py

Tabs
----
  1. Analyze     — paste show-command outputs, run analysis, view results
  2. Timeline    — chronological fault timeline (Plotly + Graphviz DOT)
  3. Knowledge Base — browse all fault patterns in the SQLite database
  4. Benchmark   — run all 6 demo scenarios, measure accuracy
  5. History     — previous analysis sessions stored in SQLite
"""

import sys
import os
import re
import json
import hashlib
from pathlib import Path

import streamlit as st
import plotly.graph_objects as go

# ── Ensure source modules are importable ──────────────────────────────
SRC = Path(__file__).parent
sys.path.insert(0, str(SRC))

import streamlit.components.v1 as components  # kept for any legacy usage
from knowledge_base import KnowledgeBase
from reasoning_engine import ReasoningEngine
from timeline_generator import TimelineGenerator
from report_generator import ReportGenerator
from fault_parser import FaultParser
from scenarios import SCENARIOS

# ──────────────────────────────────────────────────────────────────────
# Singleton helpers (cached so they are not re-created on every rerun)
# ──────────────────────────────────────────────────────────────────────

DB_PATH = str(SRC / "fault_engine.db")

@st.cache_resource
def get_kb():
    return KnowledgeBase(db_path=DB_PATH)

@st.cache_resource
def get_engine():
    return ReasoningEngine(kb=get_kb())

@st.cache_resource
def get_timeline_gen():
    return TimelineGenerator()

@st.cache_resource
def get_report_gen():
    return ReportGenerator()

# ──────────────────────────────────────────────────────────────────────
# Severity colours
# ──────────────────────────────────────────────────────────────────────

SEV_COLOR = {
    "CRITICAL": "#dc3545",
    "HIGH":     "#fd7e14",
    "MEDIUM":   "#ffc107",
    "LOW":      "#28a745",
}

# ──────────────────────────────────────────────────────────────────────
# Page configuration
# ──────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="OSPF Fault Engine — CET361",
    page_icon="🔧",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ──────────────────────────────────────────────────────────────────────
# Custom CSS
# ──────────────────────────────────────────────────────────────────────

st.markdown("""
<style>
  /* Dark-mode card containers */
  .fault-card {
      border: 1px solid #444;
      border-radius: 10px;
      padding: 14px 18px;
      margin-bottom: 12px;
      background: #1e2a3a;
      color: #e8edf2;
  }
  .fault-card strong, .fault-card p {
      color: #e8edf2;
  }
  .trigger-card  { border-left: 5px solid #dc3545; }
  .sideeff-card  { border-left: 5px solid #6c757d; }

  /* Severity badge */
  .badge {
      display: inline-block;
      padding: 2px 10px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: bold;
      color: white;
  }
  .cmd-block {
      background: #0d1117;
      color: #00ff41;
      padding: 8px 12px;
      border-radius: 6px;
      font-family: monospace;
      font-size: 12px;
      margin: 3px 0;
  }
</style>
""", unsafe_allow_html=True)

# ──────────────────────────────────────────────────────────────────────
# Sidebar
# ──────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.image("https://img.shields.io/badge/CET361-OSPF_Fault_Engine-00d4ff"
             "?style=for-the-badge", width='stretch')
    st.markdown("---")
    st.markdown("**Navigation**")
    page = st.radio(
        "Navigation",
        ["🔍 Analyze", "🕒 Timeline", "📚 Knowledge Base",
         "🏁 Benchmark", "📋 History"],
        label_visibility="collapsed",
    )
    st.markdown("---")
    st.markdown("**About**")
    st.caption(
        "OSPF Fault Engine identifies root causes in OSPF "
        "adjacency and routing failures from Cisco IOS show-command "
        "outputs and syslog evidence."
    )

# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────

def severity_badge(severity: str) -> str:
    c = SEV_COLOR.get(severity, "#888")
    return (f'<span class="badge" style="background:{c};">'
            f'{severity}</span>')


def confidence_bar(score: float) -> str:
    c = ("#dc3545" if score >= 80 else
         "#ffc107" if score >= 50 else "#28a745")
    return (
        f'<div style="background:#333;height:6px;border-radius:3px;">'
        f'<div style="width:{score:.0f}%;height:100%;border-radius:3px;'
        f'background:{c};"></div></div>'
    )


def render_finding(fault, index: int) -> None:
    card_cls = "trigger-card" if fault.is_likely_trigger else "sideeff-card"
    role = "★ PRIMARY TRIGGER" if fault.is_likely_trigger else "↳ Side Effect"
    color = SEV_COLOR.get(fault.severity, "#888")

    with st.expander(
        f"{index}. {'🔴' if fault.is_likely_trigger else '⚪'} "
        f"[{fault.severity}] {fault.name}  —  "
        f"{fault.confidence_score:.1f}% confidence",
        expanded=fault.is_likely_trigger,
    ):
        st.markdown(
            f'<div class="fault-card {card_cls}">'
            f'{severity_badge(fault.severity)} '
            f'<strong>{fault.name}</strong> '
            f'<span style="color:#c8d0d8;font-size:12px;">'
            f'ID: {fault.fault_id} &nbsp;|&nbsp; {role}</span><br>'
            f'{confidence_bar(fault.confidence_score)}'
            f'<p style="margin-top:8px;">'
            f'<strong>Root Cause:</strong> {fault.root_cause}</p>'
            f'</div>',
            unsafe_allow_html=True,
        )

        col_ev, col_fix = st.columns(2)

        with col_ev:
            st.markdown("**Evidence Found**")
            for ev in fault.evidence[:5]:
                st.markdown(
                    f'<div class="cmd-block" style="color:#00e676;">'
                    f'[{ev.source}] {ev.raw_text[:100]}</div>',
                    unsafe_allow_html=True,
                )

            if not fault.is_likely_trigger and fault.triggered_by:
                st.info(
                    "Triggered by: " + ", ".join(fault.triggered_by)
                )

        with col_fix:
            import html as _html
            st.markdown("**Verification Commands**")
            for cmd in fault.verification_commands:
                st.markdown(
                    f'<div class="cmd-block">{_html.escape(cmd)}</div>',
                    unsafe_allow_html=True,
                )
            st.markdown("**Fix Commands**")

            # Detect which device the commands target from comment headers
            device_hint = ""
            for cmd in fault.fix_commands:
                m = re.search(r'Router\s+(R\d[\w-]*)', cmd, re.IGNORECASE)
                if m:
                    device_hint = m.group(1)
                    break

            if device_hint:
                st.caption(f"🖥️ Target device: **{device_hint}**")

            for cmd in fault.fix_commands:
                stripped = cmd.strip()
                # Skip comment/decorator lines and template placeholder lines
                if stripped.startswith("!"):
                    continue
                if re.search(r'<[^>]+>', stripped):
                    continue
                # Strip router-prompt prefix so display matches copy output
                clean_display = re.sub(r'^\s*\w[\w-]*(?:\(config[^)]*\))?#\s*', '', stripped)
                clean_display = re.sub(r'\s+!.*$', '', clean_display).strip()
                if not clean_display:
                    continue
                safe_cmd = _html.escape(clean_display)
                st.markdown(
                    f'<div class="cmd-block">{safe_cmd}</div>',
                    unsafe_allow_html=True,
                )

            # ── Copy-all fix commands button ─────────────────────────
            # Build a clean paste-ready block — real commands only.
            # Exclude: template lines with <placeholders>, all ! comments,
            # and router-prompt prefixes like R4(config-router)#
            paste_lines = ["enable", "configure terminal"]
            for cmd in fault.fix_commands:
                stripped = cmd.strip()
                # Skip all comment / decorative lines
                if stripped.startswith("!"):
                    continue
                # Skip template lines containing angle-bracket placeholders
                if re.search(r'<[^>]+>', stripped):
                    continue
                # Strip router-prompt prefix: R4(config-router)# …
                clean = re.sub(r'^\s*\w[\w-]*(?:\(config[^)]*\))?#\s*', '', stripped)
                # Strip trailing inline comments:  show ip ospf neighbor   ! …
                clean = re.sub(r'\s+!.*$', '', clean).strip()
                if clean:
                    paste_lines.append(clean)

            paste_text = "\n".join(paste_lines)
            ta_id      = f"ta_{fault.fault_id}"
            copy_id    = f"copy_fix_{fault.fault_id}"

            # Only show copy block when there are real commands beyond enable+conf t
            if len(paste_lines) <= 2:
                st.caption("ℹ️ No device-specific fix commands — resolve the root cause fault above first, then verify with `show ip route` and `show ip ospf neighbor`.")
            else:
                components.html(f"""
<textarea id="{ta_id}" style="position:absolute;left:-9999px;top:-9999px;opacity:0;"
  readonly>{paste_text}</textarea>
<button id="{copy_id}" onclick="
  var ta = document.getElementById('{ta_id}');
  ta.style.position='static';
  ta.select();
  try {{
    document.execCommand('copy');
    document.getElementById('{copy_id}').innerText='Copied to clipboard!';
  }} catch(e) {{
    navigator.clipboard.writeText(ta.value);
    document.getElementById('{copy_id}').innerText='Copied to clipboard!';
  }}
  ta.style.position='absolute';
  setTimeout(function(){{
    document.getElementById('{copy_id}').innerText='Copy All Fix Commands';
  }}, 2500);
" style="
  margin-top:6px;
  background:#1e3a5f;
  color:#e8edf2;
  border:1px solid #3a6ea8;
  border-radius:6px;
  padding:6px 14px;
  font-size:13px;
  cursor:pointer;
  width:100%;
">Copy All Fix Commands</button>
<div style="font-size:11px;color:#888;margin-top:3px;">
  Includes <code>enable</code> &amp; <code>configure terminal</code> -- paste directly into router CLI
</div>
""", height=62)


def build_plotly_timeline(events_data: list) -> go.Figure:
    """Build an interactive Plotly scatter-timeline."""
    cats  = sorted(set(e["category"] for e in events_data))
    cat_y = {c: i for i, c in enumerate(cats)}

    sev_colors = {
        "CRITICAL": "#dc3545", "ERROR": "#fd7e14",
        "WARNING":  "#ffc107", "INFO":  "#28a745",
        "DEBUG":    "#6c757d",
    }

    traces = {}
    for ev in events_data:
        sev   = ev["severity"]
        color = sev_colors.get(sev, "#aaa")
        if sev not in traces:
            traces[sev] = {"x": [], "y": [], "text": [], "color": color}
        traces[sev]["x"].append(ev["index"])
        traces[sev]["y"].append(cat_y[ev["category"]])
        traces[sev]["text"].append(
            f"<b>{ev['ts_label']}</b><br>"
            f"Type: {ev['event_type']}<br>"
            f"{ev['description'][:80]}"
        )

    fig = go.Figure()
    for sev, data in traces.items():
        fig.add_trace(go.Scatter(
            x=data["x"], y=data["y"],
            mode="markers",
            marker=dict(size=14, color=data["color"], symbol="circle"),
            name=sev,
            text=data["text"],
            hovertemplate="%{text}<extra></extra>",
        ))
        # Horizontal connector lines per severity
        for i in range(len(data["x"]) - 1):
            if data["y"][i] == data["y"][i + 1]:
                fig.add_shape(
                    type="line",
                    x0=data["x"][i], y0=data["y"][i],
                    x1=data["x"][i + 1], y1=data["y"][i + 1],
                    line=dict(color=data["color"], width=1, dash="dot"),
                )

    fig.update_layout(
        title="Fault Timeline",
        xaxis=dict(title="Event Index (earliest → latest)",
                   showgrid=False, zeroline=False),
        yaxis=dict(
            tickvals=list(cat_y.values()),
            ticktext=list(cat_y.keys()),
            showgrid=True, gridcolor="#cccccc",
        ),
        plot_bgcolor="#ffffff",
        paper_bgcolor="#ffffff",
        font=dict(color="#111111"),
        legend=dict(title="Severity"),
        height=350,
    )
    return fig


# ──────────────────────────────────────────────────────────────────────
# PAGE 1 — Analyze
# ──────────────────────────────────────────────────────────────────────

if page == "🔍 Analyze":
    st.title("🔍 OSPF Fault Engine — Analysis")

    # ── Demo scenario loader ─────────────────────────────────────────
    with st.expander("📂 Load a Demo Scenario", expanded=False):
        scenario_name = st.selectbox(
            "Choose scenario",
            sorted(SCENARIOS.keys()),
            key="scenario_select",
        )
        # Prevent users from typing in the selectbox.
        st.html("""
<script>
(function makeSelectReadonly() {
    function patch() {
        document
            .querySelectorAll('div[data-baseweb="select"] input')
            .forEach(function(el) {
                el.setAttribute('readonly', 'readonly');
                el.style.caretColor = 'transparent';
            });
    }
    patch();
    var obs = new MutationObserver(patch);
    obs.observe(document.body, {childList: true, subtree: true});
})();
</script>
""")
        sc = SCENARIOS[scenario_name]
        st.info(sc["description"])
        st.caption(
            "Expected faults: "
            + ", ".join(sc["hidden_faults"])
            + f"  |  Expected triggers: "
            + ", ".join(sc["expected_triggers"])
        )
        if st.button("Load this scenario"):
            st.session_state.update(sc["inputs"])
            st.session_state["device_name_input"] = scenario_name
            st.success("Scenario loaded — scroll down and click **Run Analysis**.")

    st.markdown("---")

    # ── Device name ──────────────────────────────────────────────────
    if "device_name_input" not in st.session_state:
        st.session_state["device_name_input"] = ""
    device_name = st.text_input(
        "Device / Topology Name",
        placeholder="e.g.  R1  or  Lab-Topology-01",
        key="device_name_input",
    )

    # ── Input section ─────────────────────────────────────────────────
    st.subheader("📥 Paste Show-Command Outputs")
    st.caption("Fill in as many fields as available — the engine works with any subset.")

    # Initialise session state keys so scenario loader can set them
    for _k in ("ospf_neighbor", "ip_route", "ospf_detail", "interface_status",
               "syslog", "running_config"):
        if _k not in st.session_state:
            st.session_state[_k] = ""

    # Row 1 — Neighbor & Route
    st.markdown("**OSPF Neighbor & Routing Table**")
    c1, c2 = st.columns(2)
    with c1:
        ospf_nbr = st.text_area(
            "🔗 show ip ospf neighbor",
            height=150, key="ospf_neighbor",
            placeholder="Paste: show ip ospf neighbor",
        )
    with c2:
        ip_route = st.text_area(
            "🗺️ show ip route",
            height=150, key="ip_route",
            placeholder="Paste: show ip route",
        )

    st.markdown("---")

    # Row 2 — OSPF Detail & Interface Status
    st.markdown("**OSPF Interface Detail & Interface Status**")
    c3, c4 = st.columns(2)
    with c3:
        ospf_det = st.text_area(
            "📡 show ip ospf interface",
            height=150, key="ospf_detail",
            placeholder="Paste: show ip ospf interface  OR  show ip protocols",
        )
    with c4:
        iface_brief = st.text_area(
            "🖧 show ip interface brief",
            height=150, key="interface_status",
            placeholder="Paste: show ip interface brief",
        )

    st.markdown("---")

    # Row 3 — Syslog & Running Config
    st.markdown("**Syslog Messages & Running Configuration**")
    c5, c6 = st.columns(2)
    with c5:
        syslog = st.text_area(
            "📋 show logging",
            height=150, key="syslog",
            placeholder="Paste: show logging  (or live %OSPF-5-ADJCHG / %OSPF-4-BADAUTH messages)",
        )
    with c6:
        running_cfg = st.text_area(
            "⚙️ show running-config (ospf/interface section)",
            height=150, key="running_config",
            placeholder="Paste: show running-config | section ospf",
        )

    st.markdown("---")
    run_col, _ = st.columns([1, 4])
    run_btn = run_col.button("🚀 Run Analysis", type="primary",
                              use_container_width=True)  # button param, not deprecated

    if run_btn:
        inputs = {
            "ospf_neighbor":    ospf_nbr,
            "ip_route":         ip_route,
            "syslog":           syslog,
            "interface_status": iface_brief,
            "ospf_detail":      ospf_det,
            "running_config":   running_cfg,
            # legacy keys kept (empty) so reasoning_engine signature stays stable
            "interfaces_trunk": "",
            "acl_counters":     "",
            "dhcp_relay":       "",
        }

        if not any(v.strip() for v in inputs.values()):
            st.warning(
                "No input provided. Please paste at least one "
                "show-command output or load a demo scenario."
            )
        else:
            # ── Field/content sanity check ───────────────────────────
            # Warn if a pasted output clearly belongs in a different
            # field (e.g. running-config pasted into the neighbor box).
            def _classify(text: str) -> str:
                t = text or ""
                if not t.strip():
                    return ""
                # running-config signature
                if re.search(r'^\s*(version\s+\d|hostname\s+\S+|Building\s+configuration|'
                             r'Current\s+configuration\s*:|!\s*$)', t, re.MULTILINE):
                    return "running_config"
                if re.search(r'router\s+ospf\s+\d+\s*$', t, re.MULTILINE) and \
                   re.search(r'^\s*network\s+\d', t, re.MULTILINE):
                    return "running_config"
                # syslog signature
                if re.search(r'%[A-Z]+-\d-[A-Z_]+:|Syslog\s+logging:|Log\s+Buffer', t):
                    return "syslog"
                # ospf neighbor table
                if re.search(r'Neighbor\s+ID\s+Pri\s+State\s+Dead\s+Time', t, re.IGNORECASE):
                    return "ospf_neighbor"
                # ospf interface detail
                if re.search(r'Internet\s+address\s+is\s+\S+,\s*Area', t, re.IGNORECASE) or \
                   re.search(r'Process\s+ID\s+\d+,\s*Router\s+ID', t, re.IGNORECASE):
                    return "ospf_detail"
                # interface brief
                if re.search(r'Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol',
                             t, re.IGNORECASE):
                    return "interface_status"
                # ip route table
                if re.search(r'Codes:.*L\s*-\s*local.*C\s*-\s*connected', t, re.IGNORECASE) or \
                   re.search(r'Gateway\s+of\s+last\s+resort', t, re.IGNORECASE):
                    return "ip_route"
                return ""  # unknown — don't warn

            field_labels = {
                "ospf_neighbor":    "show ip ospf neighbor",
                "ip_route":         "show ip route",
                "ospf_detail":      "show ip ospf interface",
                "interface_status": "show ip interface brief",
                "syslog":           "show logging",
                "running_config":   "show running-config",
            }
            mismatches = []
            for fk in field_labels:
                detected = _classify(inputs.get(fk, ""))
                if detected and detected != fk:
                    mismatches.append(
                        f"• **{field_labels[fk]}** field appears to contain "
                        f"`{field_labels[detected]}` output"
                    )
            if mismatches:
                st.error(
                    "❌ Field/content mismatch — analysis blocked.\n\n"
                    "Please move the pasted output to the correct field "
                    "and click **Run Analysis** again:\n\n"
                    + "\n\n".join(mismatches)
                )
                st.stop()

            with st.spinner("Analysing…"):
                result   = get_engine().analyze(inputs)
                findings = result["findings"]
                summary  = result["summary"]

            st.session_state["last_result"]  = result
            st.session_state["last_inputs"]  = inputs
            st.session_state["last_device"]  = device_name or "Unknown"

            # ── Summary metrics ──────────────────────────────────────
            st.subheader("Summary")
            m1, m2, m3, m4, m5 = st.columns(5)
            m1.metric("Total Faults",     summary["total_faults"])
            m2.metric("🔴 Critical",       summary["critical_count"])
            m3.metric("🟠 High",           summary["high_count"])
            m4.metric("★ Root Causes",     summary["primary_triggers"])
            m5.metric("↳ Side Effects",   summary["side_effects_count"])

            st.success(
                f"**Top Root Cause:** {summary['top_cause']}  |  "
                f"**Categories:** "
                f"{', '.join(summary['categories_affected'])}"
            )

            if not findings:
                st.info(
                    "No known fault patterns were matched. "
                    "Try adding more show-command outputs."
                )
            else:
                # ── Ranked findings ──────────────────────────────────
                st.subheader("Ranked Root Causes")
                triggers    = [f for f in findings if f.is_likely_trigger]
                side_effects= [f for f in findings if not f.is_likely_trigger]

                if triggers:
                    st.markdown("#### Primary Triggers (fix these first)")
                    for i, fault in enumerate(triggers, 1):
                        render_finding(fault, i)

                if side_effects:
                    st.markdown(
                        "#### Secondary Effects (resolve after root causes)"
                    )
                    for i, fault in enumerate(side_effects,
                                              len(triggers) + 1):
                        render_finding(fault, i)

                # ── Report downloads ─────────────────────────────────
                st.markdown("---")
                st.subheader("Download Report")

                tl_gen  = get_timeline_gen()
                rpt_gen = get_report_gen()

                # Build timeline for report
                syslog_parsed = result["parsed_data"].get("syslog", [])
                tl_events     = tl_gen.build_timeline(syslog_parsed, findings)
                ascii_tl      = tl_gen.generate_ascii_timeline(tl_events)

                txt_report  = rpt_gen.generate_text_report(
                    result, device_name or "Unknown", ascii_tl
                )
                html_report = rpt_gen.generate_html_report(
                    result, device_name or "Unknown"
                )

                dl1, dl2 = st.columns(2)
                dl1.download_button(
                    "📄 Download Text Report",
                    data=txt_report,
                    file_name="fault_report.txt",
                    mime="text/plain",
                )
                dl2.download_button(
                    "🌐 Download HTML Report",
                    data=html_report,
                    file_name="fault_report.html",
                    mime="text/html",
                )

                # ── Save session ─────────────────────────────────────
                finding_dicts = [
                    {
                        "fault_id":         f.fault_id,
                        "name":             f.name,
                        "severity":         f.severity,
                        "confidence_score": f.confidence_score,
                        "is_trigger":       f.is_likely_trigger,
                    }
                    for f in findings
                ]
                input_hash = hashlib.md5(
                    "".join(inputs.values()).encode()
                ).hexdigest()[:12]
                get_kb().save_session(
                    device_name=device_name or "Unknown",
                    input_hash=input_hash,
                    findings=finding_dicts,
                    report=txt_report,
                )

# ──────────────────────────────────────────────────────────────────────
# PAGE 2 — Timeline
# ──────────────────────────────────────────────────────────────────────

elif page == "🕒 Timeline":
    st.title("🕒 Fault Timeline")

    result = st.session_state.get("last_result")
    if not result:
        st.info(
            "No analysis results yet. Go to **Analyze**, load a demo "
            "scenario, and run the analysis first."
        )
    else:
        tl_gen   = get_timeline_gen()
        findings = result["findings"]
        syslog_p = result["parsed_data"].get("syslog", [])
        events   = tl_gen.build_timeline(syslog_p, findings)

        if events:
            st.subheader("Interactive Timeline")
            ev_data = tl_gen.get_plotly_data(events)
            st.plotly_chart(
                build_plotly_timeline(ev_data),
                use_container_width=True,  # plotly_chart param, not deprecated
            )

            st.subheader("Raw Event Log")
            with st.expander("Show all events"):
                for ev in events:
                    icon = {"CRITICAL":"🔴","ERROR":"🟠",
                            "WARNING":"🟡","INFO":"🟢"}.get(ev.severity,"⚪")
                    st.text(
                        f"{icon} [{ev.raw_timestamp or 'N/A':20}] "
                        f"[{ev.category:10}] {ev.description[:80]}"
                    )
        else:
            st.warning(
                "No syslog events were found in the last analysis. "
                "Paste syslog data in the Analyze tab."
            )

        # Causal-chain Graphviz diagram
        if findings:
            st.subheader("Fault Causal Chain (Graphviz)")
            dot_src = tl_gen.generate_graphviz_dot(findings)
            st.graphviz_chart(dot_src, use_container_width=True)  # graphviz_chart param
            with st.expander("Show DOT source"):
                st.code(dot_src, language="dot")

# ──────────────────────────────────────────────────────────────────────
# PAGE 3 — Knowledge Base
# ──────────────────────────────────────────────────────────────────────

elif page == "📚 Knowledge Base":
    st.title("📚 Fault Knowledge Base")
    kb = get_kb()

    categories = ["All"] + sorted(
        set(f["category"] for f in kb.get_all_faults())
    )
    cat_filter = st.selectbox("Filter by Category", categories)

    faults = sorted(
        kb.get_all_faults()
        if cat_filter == "All"
        else kb.get_faults_by_category(cat_filter),
        key=lambda f: f["fault_id"]
    )

    st.caption(f"Showing {len(faults)} fault pattern(s).")

    for fault in faults:
        color  = SEV_COLOR.get(fault["severity"], "#888")
        header = (
            f"{severity_badge(fault['severity'])} "
            f"**{fault['name']}**  "
            f"<span style='color:#aaa;font-size:12px;'>"
            f"ID: {fault['fault_id']} | "
            f"Weight: {fault['causal_weight']}/10</span>"
        )
        with st.expander(
            f"[{fault['fault_id']}] {fault['name']} "
            f"({fault['severity']})"
        ):
            st.markdown(header, unsafe_allow_html=True)
            st.markdown(f"**Root Cause:** {fault['root_cause']}")

            col_s, col_i = st.columns(2)
            with col_s:
                st.markdown("**Symptoms**")
                for s in fault["symptoms"]:
                    st.markdown(f"- {s}")
            with col_i:
                st.markdown("**Indicators (matched patterns)**")
                for ind in fault["indicators"]:
                    st.markdown(f'<div class="cmd-block" '
                                f'style="color:#adb5bd;">{ind}</div>',
                                unsafe_allow_html=True)

            col_v, col_f = st.columns(2)
            with col_v:
                st.markdown("**Verification Commands**")
                for cmd in fault["verification_commands"]:
                    st.markdown(
                        f'<div class="cmd-block">{cmd}</div>',
                        unsafe_allow_html=True,
                    )
            with col_f:
                st.markdown("**Fix Commands**")
                for cmd in fault["fix_commands"]:
                    st.markdown(
                        f'<div class="cmd-block">{cmd}</div>',
                        unsafe_allow_html=True,
                    )

            if fault["triggers"]:
                st.info("Triggered by: " + ", ".join(fault["triggers"]))
            if fault["side_effects"]:
                st.warning(
                    "Causes (side effects): "
                    + ", ".join(fault["side_effects"])
                )

# ──────────────────────────────────────────────────────────────────────
# PAGE 4 — Benchmark
# ──────────────────────────────────────────────────────────────────────

elif page == "🏁 Benchmark":
    st.title("🏁 Benchmark — Accuracy Measurement")
    st.markdown(
        "Run all 6 demo scenarios through the engine, compare detected "
        "faults against the known ground truth, and measure accuracy."
    )

    if st.button("▶ Run All Scenarios", type="primary"):
        engine = get_engine()
        kb     = get_kb()
        rows   = []

        progress = st.progress(0)
        for idx, (name, sc) in enumerate(SCENARIOS.items()):
            result   = engine.analyze(sc["inputs"])
            detected = [f.fault_id for f in result["findings"]]
            expected = sc["hidden_faults"]
            triggers_exp = sc["expected_triggers"]
            detected_triggers = [
                f.fault_id for f in result["findings"]
                if f.is_likely_trigger
            ]

            tp  = len(set(expected) & set(detected))
            fp  = len(set(detected) - set(expected))
            fn  = len(set(expected) - set(detected))
            pre = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1  = (2 * pre * rec / (pre + rec)
                   if (pre + rec) > 0 else 0.0)

            # Trigger accuracy
            t_tp = len(set(triggers_exp) & set(detected_triggers))
            t_fn = len(set(triggers_exp) - set(detected_triggers))
            trigger_recall = t_tp / (t_tp + t_fn) if (t_tp + t_fn) > 0 else 0.0

            rows.append({
                "Scenario":        name[:45] + "…" if len(name) > 45 else name,
                "Expected":        ", ".join(expected),
                "Detected":        ", ".join(detected) or "—",
                "TP": tp, "FP": fp, "FN": fn,
                "Precision":       f"{pre*100:.1f}%",
                "Recall":          f"{rec*100:.1f}%",
                "F1":              f"{f1*100:.1f}%",
                "Trigger Recall":  f"{trigger_recall*100:.1f}%",
            })

            kb.save_benchmark(name, expected, detected)
            progress.progress((idx + 1) / len(SCENARIOS))

        progress.empty()
        st.success("Benchmark complete!")
        st.dataframe(rows, use_container_width=True)  # dataframe param

        # Aggregate stats
        import statistics
        f1_vals = [
            float(r["F1"].rstrip("%")) for r in rows
        ]
        tr_vals = [
            float(r["Trigger Recall"].rstrip("%")) for r in rows
        ]
        col1, col2, col3 = st.columns(3)
        col1.metric("Avg Fault F1",           f"{statistics.mean(f1_vals):.1f}%")
        col2.metric("Avg Trigger Recall",      f"{statistics.mean(tr_vals):.1f}%")
        col3.metric("Scenarios Passed (F1≥70)",
                    sum(1 for v in f1_vals if v >= 70))

    st.markdown("---")
    st.subheader("Previous Benchmark Runs")
    hist = get_kb().get_benchmark_results()
    if hist:
        table = [
            {
                "Timestamp":  h["timestamp"][:19],
                "Scenario":   h["scenario_name"][:40],
                "Precision":  f"{h['precision']*100:.1f}%",
                "Recall":     f"{h['recall']*100:.1f}%",
                "F1":         f"{h['f1_score']*100:.1f}%",
            }
            for h in hist
        ]
        st.dataframe(table, use_container_width=True)  # dataframe param
    else:
        st.info("No benchmark runs stored yet.")

# ──────────────────────────────────────────────────────────────────────
# PAGE 5 — History
# ──────────────────────────────────────────────────────────────────────

elif page == "📋 History":
    st.title("📋 Analysis History")
    sessions = get_kb().get_sessions()
    if not sessions:
        st.info(
            "No analysis sessions recorded yet. "
            "Run an analysis in the Analyze tab."
        )
    else:
        st.caption(f"{len(sessions)} session(s) in database.")
        for s in sessions:
            st.markdown(
                f"**{s['timestamp'][:19]}** — "
                f"Device: `{s['device_name'] or 'Unknown'}`  "
                f"_(session #{s['session_id']})_"
            )
        st.info(
            "Full session reports are stored in the SQLite database "
            f"at `{DB_PATH}`."
        )
