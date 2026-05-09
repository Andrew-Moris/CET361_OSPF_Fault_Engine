"""
OSPF Fault Engine — Timeline Generator
CET361 Routing and Switching — Project 2

Builds a chronological fault timeline from syslog entries and
fault findings. Produces:
  - A list of TimelineEvent objects (for Plotly rendering in app.py)
  - A Graphviz DOT string (causal-chain diagram)
  - A plain-text ASCII timeline (for the downloadable report)
"""

import re
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass


# ──────────────────────────────────────────────────────────────────────
# Syslog → Event mapping table
# (pattern, event_type, display_category, display_severity)
# ──────────────────────────────────────────────────────────────────────

SYSLOG_MAPPINGS: List[Tuple[str, str, str, str]] = [
    (r'OSPF.*ADJCHG.*(?:to FULL)',               'OSPF_ADJ_UP',           'OSPF',      'INFO'),
    (r'OSPF.*ADJCHG.*(?:DOWN|INIT|Dead)',         'OSPF_ADJ_DOWN',         'OSPF',      'ERROR'),
    (r'OSPF.*ADJCHG.*(?:ExStart|EXSTART)',        'OSPF_EXSTART',          'OSPF',      'WARNING'),
    (r'OSPF.*BADAUTH',                            'OSPF_AUTH_FAIL',        'OSPF',      'ERROR'),
    (r'OSPF.*area.*mismatch',                     'OSPF_AREA_MISMATCH',    'OSPF',      'ERROR'),
    (r'dead\s+interval\s+mismatch',               'OSPF_TIMER_MISMATCH',   'OSPF',      'WARNING'),
    (r'CDP.*NATIVE_VLAN|native\s+vlan\s+mismatch','NATIVE_VLAN_MISMATCH',  'STP',       'WARNING'),
    (r'MACFLAP|MAC_MOVE',                         'MAC_FLAP',              'STP',       'WARNING'),
    (r'STP.*TOPO|TOPOCHNG|topology\s+change',     'STP_TOPO_CHANGE',       'STP',       'WARNING'),
    (r'DHCP.*DISCOVER|DHCPDISCOVER',              'DHCP_DISCOVER',         'DHCP',      'INFO'),
    (r'DHCP.*(?:no\s+relay|not\s+forwarded)',     'DHCP_RELAY_FAIL',       'DHCP',      'ERROR'),
    (r'LINEPROTO.*(?:up|down)|LINK.*(?:UP|DOWN)', 'LINK_CHANGE',           'Interface', 'INFO'),
    (r'(?:ACL|ACCESS).*(?:DENY|denied)',          'ACL_DENY',              'ACL',       'WARNING'),
    (r'DNS.*fail|could\s+not\s+resolve',          'DNS_FAIL',              'DNS',       'ERROR'),
    (r'CONFIG_I',                                 'CONFIG_CHANGE',         'System',    'INFO'),
    (r'RELOAD|RESTART|SYS-5-RELOAD',             'DEVICE_RESTART',        'System',    'CRITICAL'),
]

SEVERITY_ORDER = {
    'CRITICAL': 5, 'ERROR': 4, 'WARNING': 3, 'INFO': 2, 'DEBUG': 1,
}

COLOR_MAP = {
    'CRITICAL': '#dc3545',
    'ERROR':    '#fd7e14',
    'WARNING':  '#ffc107',
    'INFO':     '#28a745',
    'DEBUG':    '#6c757d',
}

FAULT_SEVERITY_COLOR = {
    'CRITICAL': '#dc3545',
    'HIGH':     '#fd7e14',
    'MEDIUM':   '#ffc107',
    'LOW':      '#28a745',
}


@dataclass
class TimelineEvent:
    timestamp:     Optional[datetime]
    raw_timestamp: str
    event_type:    str
    category:      str
    severity:      str
    description:   str
    source:        str
    color:         str = '#6c757d'


# ──────────────────────────────────────────────────────────────────────

class TimelineGenerator:
    """Build and render fault timelines."""

    # ------------------------------------------------------------------
    def build_timeline(
        self,
        syslog_entries: List,   # List[SyslogEntry] from fault_parser
        findings: List,         # List[FaultFinding] from reasoning_engine
    ) -> List[TimelineEvent]:
        events: List[TimelineEvent] = []

        for entry in syslog_entries:
            evt_type, category, severity = self._classify(entry)
            color = COLOR_MAP.get(severity, '#6c757d')
            events.append(TimelineEvent(
                timestamp=entry.timestamp,
                raw_timestamp=entry.raw_timestamp or '',
                event_type=evt_type,
                category=category,
                severity=severity,
                description=(
                    f'{entry.facility}-{entry.mnemonic}: '
                    f'{entry.message[:120]}'
                ),
                source='syslog',
                color=color,
            ))

        # Sort: events with timestamps first (chronologically),
        # then events without timestamps
        events.sort(key=lambda e: (
            e.timestamp is None,
            e.timestamp or datetime.min,
        ))
        return events

    # ------------------------------------------------------------------
    def _classify(self, entry) -> Tuple[str, str, str]:
        full = f'{entry.facility}-{entry.mnemonic}: {entry.message}'
        for pattern, evt_type, category, severity in SYSLOG_MAPPINGS:
            if re.search(pattern, full, re.IGNORECASE):
                return evt_type, category, severity
        return 'UNKNOWN_EVENT', entry.facility or 'System', entry.severity or 'INFO'

    # ------------------------------------------------------------------
    # Plotly timeline data (consumed by app.py)
    # ------------------------------------------------------------------

    def get_plotly_data(
        self, events: List[TimelineEvent]
    ) -> List[Dict]:
        """
        Return a list of dicts suitable for a Plotly scatter chart.
        Each dict: x (index), y (category), text, color, severity.
        """
        data = []
        for i, ev in enumerate(events):
            ts_label = ev.raw_timestamp[:16] if ev.raw_timestamp else f'Event {i+1}'
            data.append({
                'index':       i,
                'ts_label':    ts_label,
                'category':    ev.category,
                'event_type':  ev.event_type,
                'severity':    ev.severity,
                'description': ev.description,
                'color':       ev.color,
            })
        return data

    # ------------------------------------------------------------------
    # Graphviz DOT — causal chain
    # ------------------------------------------------------------------

    def generate_graphviz_dot(self, findings: List) -> str:
        """
        Generate a Graphviz DOT string representing the causal chain
        between detected faults.
        """
        lines = [
            'digraph fault_chain {',
            '    rankdir=LR;',
            '    graph [label="Fault Causal Chain", fontsize=14, '
            'labelloc=t, bgcolor="#1a1a2e", fontcolor=white];',
            '    node [shape=box, style="filled,rounded", '
            'fontname=Helvetica, fontsize=11];',
            '    edge [color=white, fontcolor=white, fontsize=10];',
            '',
        ]

        found_ids = {f.fault_id for f in findings}

        for f in findings:
            color = FAULT_SEVERITY_COLOR.get(f.severity, '#888888')
            trigger_tag = (
                '\\n★ PRIMARY TRIGGER'
                if f.is_likely_trigger
                else '\\n↳ side effect'
            )
            conf_tag = f'\\n{f.confidence_score:.0f}% confidence'
            label = (f.name + trigger_tag + conf_tag).replace('"', '\\"')
            lines.append(
                f'    "{f.fault_id}" [label="{label}", '
                f'fillcolor="{color}", fontcolor=white];'
            )

        for f in findings:
            for side_effect_id in f.causes:
                if side_effect_id in found_ids:
                    lines.append(
                        f'    "{f.fault_id}" -> "{side_effect_id}" '
                        f'[label="causes"];'
                    )

        lines.append('}')
        return '\n'.join(lines)

    # ------------------------------------------------------------------
    # ASCII timeline (for text report)
    # ------------------------------------------------------------------

    def generate_ascii_timeline(self, events: List[TimelineEvent]) -> str:
        if not events:
            return 'No syslog events available for timeline.'

        SEP = '─' * 72
        SYM = {
            'CRITICAL': '[!!!]', 'ERROR': '[ERR]',
            'WARNING':  '[WRN]', 'INFO':  '[INF]', 'DEBUG': '[DBG]',
        }

        lines = [SEP, 'FAULT TIMELINE  (chronological)', SEP]
        for ev in events:
            sym = SYM.get(ev.severity, '[---]')
            ts  = (ev.raw_timestamp[:18] if ev.raw_timestamp
                   else 'Unknown time      ')
            cat = ev.category[:10].ljust(10)
            desc = ev.description[:52]
            lines.append(f'{sym} {ts:<18} | {cat} | {desc}')
        lines.append(SEP)
        return '\n'.join(lines)
