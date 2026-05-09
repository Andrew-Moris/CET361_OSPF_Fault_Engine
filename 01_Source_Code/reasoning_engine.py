"""
OSPF Fault Engine — Reasoning Engine
CET361 Routing and Switching — Project 2

Core analysis pipeline:
  1. Parse all available show-command / syslog inputs.
  2. Extract evidence indicators from parsed objects AND raw text.
  3. Match evidence against the knowledge-base fault patterns.
  4. Build a causal chain (trigger vs. side-effect classification).
  5. Rank findings: primary triggers first, then by confidence score.
  6. Return a structured result dict consumed by app.py.
"""

import re
import ipaddress
from dataclasses import dataclass, field
from typing import List, Dict, Optional

from fault_parser import FaultParser
from knowledge_base import KnowledgeBase


# ──────────────────────────────────────────────
# Data-classes
# ──────────────────────────────────────────────

@dataclass
class Evidence:
    source:     str
    indicator:  str
    raw_text:   str
    confidence: float = 1.0


@dataclass
class FaultFinding:
    fault_id:               str
    name:                   str
    category:               str
    severity:               str
    confidence_score:       float
    evidence:               List[Evidence]
    root_cause:             str
    verification_commands:  List[str]
    fix_commands:           List[str]
    is_likely_trigger:      bool = False
    triggered_by:           List[str] = field(default_factory=list)
    causes:                 List[str] = field(default_factory=list)


# ──────────────────────────────────────────────
# ReasoningEngine
# ──────────────────────────────────────────────

class ReasoningEngine:
    """Analyses parsed device evidence and returns ranked FaultFindings."""

    def __init__(self, kb: KnowledgeBase):
        self.kb     = kb
        self.parser = FaultParser()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, inputs: Dict[str, str]) -> Dict:
        """
        Parameters
        ----------
        inputs : dict
            Keys: 'ospf_neighbor', 'ospf_detail', 'ip_route',
                  'interfaces_trunk', 'acl_counters', 'dhcp_relay',
                  'syslog', 'interface_status'
            Values: raw text strings (empty string if not available)

        Returns
        -------
        dict with keys: findings, parsed_data, evidence, summary
        """
        parsed        = self._parse_all_inputs(inputs)
        all_evidence  = self._extract_evidence(parsed, inputs)
        findings      = self._match_patterns(all_evidence)
        findings      = self._build_causal_chain(findings)
        findings      = self._rank_findings(findings)
        return {
            'findings':    findings,
            'parsed_data': parsed,
            'evidence':    all_evidence,
            'summary':     self._build_summary(findings),
        }

    # ------------------------------------------------------------------
    # Step 1 — Parse
    # ------------------------------------------------------------------

    def _parse_all_inputs(self, inputs: Dict[str, str]) -> Dict:
        parsed: Dict = {}
        p = self.parser

        def _safe(key, fn):
            txt = inputs.get(key, '')
            if txt and txt.strip():
                try:
                    parsed[key] = fn(txt)
                except Exception:
                    pass

        _safe('ospf_neighbor',    p.parse_ospf_neighbors)
        _safe('ospf_detail',      p.parse_ospf_detail)
        _safe('ip_route',         p.parse_ip_route)
        _safe('interfaces_trunk', p.parse_interfaces_trunk)
        _safe('acl_counters',     p.parse_acl_counters)
        _safe('dhcp_relay',       p.parse_dhcp_relay)
        _safe('syslog',           p.parse_syslog)
        _safe('interface_status', p.parse_interface_status)
        return parsed

    # ------------------------------------------------------------------
    # Step 2 — Extract evidence indicators
    # ------------------------------------------------------------------

    def _extract_evidence(
        self, parsed: Dict, raw_inputs: Dict[str, str]
    ) -> List[Evidence]:
        ev: List[Evidence] = []

        # ── OSPF Neighbor table ──────────────────────────────────────
        if 'ospf_neighbor' in parsed:
            nbrs = parsed['ospf_neighbor']
            if not nbrs:
                ev.append(Evidence('ospf_neighbor', 'no OSPF neighbors',
                    'show ip ospf neighbor returned no entries', 1.0))
            else:
                for nbr in nbrs:
                    s = nbr.state.lower()
                    if 'full' not in s:
                        ev.append(Evidence('ospf_neighbor',
                            f'neighbor state {nbr.state}',
                            f'Neighbor {nbr.neighbor_id} on {nbr.interface} '
                            f'is in state {nbr.state}', 1.0))
                    if 'init' in s:
                        ev.append(Evidence('ospf_neighbor',
                            'neighbor state INIT',
                            f'Neighbor {nbr.neighbor_id} stuck in INIT '
                            '(one-way hello — ACL or area mismatch likely)',
                            0.95))
                    if 'exstart' in s or 'exchange' in s:
                        ev.append(Evidence('ospf_neighbor',
                            'state EXSTART',
                            f'Neighbor {nbr.neighbor_id} stuck in {nbr.state} '
                            '— MTU mismatch most likely', 0.9))
                    if 'attempt' in s:
                        ev.append(Evidence('ospf_neighbor',
                            'neighbor state ATTEMPT',
                            f'Neighbor {nbr.neighbor_id} in ATTEMPT state', 0.85))

        # ── OSPF Area mismatch detection from ospf_detail ───────────
        ospf_detail_txt = raw_inputs.get('ospf_detail', '')
        if ospf_detail_txt:
            # Collect (network, area) pairs from "Internet address is X.X.X.X/Y, Area Z"
            # Normalize IP/prefix to network address so 10.0.24.1/30 == 10.0.24.2/30
            area_by_net: Dict[str, set] = {}
            for m in re.finditer(
                r'Internet\s+address\s+is\s+(\d+\.\d+\.\d+\.\d+/\d+),\s*Area\s+(\d+)',
                ospf_detail_txt, re.IGNORECASE
            ):
                try:
                    net_addr = str(ipaddress.ip_interface(m.group(1)).network)
                except ValueError:
                    net_addr = m.group(1)
                area_by_net.setdefault(net_addr, set()).add(m.group(2))
            for net, areas in area_by_net.items():
                if len(areas) > 1:
                    ev.append(Evidence('ospf_detail', 'area mismatch',
                        f'Network {net} has conflicting area IDs: '
                        f'{sorted(areas)} — area mismatch confirmed', 1.0))
                    break

        # ── OSPF Area mismatch detection from running_config ─────────
        # Parse all "network X.X.X.X Y.Y.Y.Y area Z" statements from all
        # routers pasted in the running_config field. If the same subnet
        # appears under two different areas, that is a confirmed mismatch.
        # OSPF uses wildcard (inverse) masks, so convert: subnet = ~wildcard.
        cfg_txt = raw_inputs.get('running_config', '')
        if cfg_txt:
            area_by_net_cfg: Dict[str, set] = {}
            for m in re.finditer(
                r'network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\d+)',
                cfg_txt, re.IGNORECASE
            ):
                net_ip, wildcard, area = m.group(1), m.group(2), m.group(3)
                # Skip exact host statements (wildcard 0.0.0.0 = loopback/host)
                if wildcard == '0.0.0.0':
                    continue
                try:
                    # Convert wildcard mask to prefix length for ip_network
                    wc_int = int(ipaddress.IPv4Address(wildcard))
                    prefix_len = bin(~wc_int & 0xFFFFFFFF).count('1')
                    net_addr = str(ipaddress.ip_network(
                        f'{net_ip}/{prefix_len}', strict=False))
                except (ValueError, Exception):
                    net_addr = net_ip
                area_by_net_cfg.setdefault(net_addr, set()).add(area)
            for net, areas in area_by_net_cfg.items():
                if len(areas) > 1:
                    ev.append(Evidence('running_config', 'area mismatch',
                        f'Network {net} declared in areas {sorted(areas)} '
                        f'across routers — area mismatch confirmed', 1.0))
                    break

        # ── IP Route table ───────────────────────────────────────────
        if 'ip_route' in parsed:
            ospf_routes = [r for r in parsed['ip_route']
                           if 'O' in r.protocol.upper()]
            if not ospf_routes:
                ev.append(Evidence('ip_route', 'no OSPF routes',
                    'No OSPF (O) routes found in routing table', 1.0))

        # ── Default route check (NET-003) ────────────────────────────
        ip_route_txt = raw_inputs.get('ip_route', '')
        if ip_route_txt.strip():
            if re.search(r'Gateway\s+of\s+last\s+resort\s+is\s+not\s+set',
                         ip_route_txt, re.IGNORECASE):
                # Only flag as a fault if there are also no OSPF routes.
                # A healthy internal OSPF router has no default route but
                # learns all prefixes via OSPF — that is not a fault.
                has_ospf_routes = bool(re.search(r'^\s*O\s', ip_route_txt,
                                                  re.MULTILINE))
                if not has_ospf_routes:
                    ev.append(Evidence('ip_route',
                        'gateway of last resort not set',
                        'Routing table shows "Gateway of last resort is not set" '
                        '— no default route present', 1.0))
            elif not re.search(r'0\.0\.0\.0\s*/\s*0|S\*\s+0\.0\.0\.0',
                                ip_route_txt, re.IGNORECASE):
                # ip route present but no 0.0.0.0/0 entry — soft signal
                pass  # RAW_PATTERNS will catch explicit text

        # ── Interface status evidence (NET-001, NET-002) ─────────────
        if 'interface_status' in parsed:
            for iface_obj in parsed['interface_status']:
                name = getattr(iface_obj, 'name', '') or ''
                status = getattr(iface_obj, 'status', '') or ''
                protocol = getattr(iface_obj, 'protocol', '') or ''
                ip_addr = getattr(iface_obj, 'ip_address', '') or ''

                # NET-001: flag only if interface has an IP but is down
                # (avoids false positives from unused unconnected ports)
                has_ip = ip_addr not in ('unassigned', '', '-', 'n/a')
                if has_ip and (
                        'down' in status.lower() or 'down' in protocol.lower()
                ):
                    ev.append(Evidence('interface_status',
                        'interface down down',
                        f'{name} ({ip_addr}): status={status} '
                        f'protocol={protocol} — configured interface is down',
                        1.0))
                    ev.append(Evidence('interface_status',
                        'line protocol is down',
                        f'{name} line protocol is down', 1.0))

                # NET-002: no IP address configured (but interface is up)
                if not has_ip and 'down' not in status.lower():
                    ev.append(Evidence('interface_status',
                        'ip address unassigned',
                        f'{name}: interface is up but has no IP address',
                        0.9))


        if 'interfaces_trunk' in parsed:
            trunks = parsed['interfaces_trunk']
            raw_trunk = raw_inputs.get('interfaces_trunk', '')

            # Check for native VLAN mismatches in raw text
            native_vlans = re.findall(
                r'(?:Gig|Gi|Fa|Te|Et|Po)\S+\s+\S+\s+\S+\s+trunking\s+(\d+)',
                raw_trunk, re.IGNORECASE
            )
            if len(set(native_vlans)) > 1:
                ev.append(Evidence('interfaces_trunk',
                    'native VLAN different on trunk',
                    f'Trunk ports have different native VLANs: '
                    f'{set(native_vlans)}', 0.9))

            for trunk in trunks:
                if trunk.allowed_vlans and trunk.active_vlans:
                    ev.append(Evidence('interfaces_trunk',
                        f'native vlan {trunk.native_vlan} on trunk',
                        f'{trunk.interface}: mode={trunk.mode}, '
                        f'native={trunk.native_vlan}', 0.7))

            # Detect VLAN gaps in the allowed-VLAN range
            # A non-contiguous range like "1-9,11-1005" means VLAN 10 is excluded.
            # Only scan lines inside "Vlans allowed on trunk" sections so that
            # the "active in management domain" rows (e.g. "Gig0/1  1,10") do
            # not produce false gap alarms.
            allowed_lines: List[str] = []
            for am in re.finditer(
                r'VLANs?\s+allowed\s+on\s+trunk(.*?)'
                r'(?=Port\s+Vlans?|\Z)',
                raw_trunk, re.DOTALL | re.IGNORECASE
            ):
                allowed_lines.extend(am.group(1).splitlines())
            for line in allowed_lines:
                m = re.match(
                    r'\s*((?:Gig|Gi|Fa|Te|Et|Po)\S+)\s+([\d,\-]+)\s*$',
                    line, re.IGNORECASE
                )
                if not m:
                    continue
                vlan_str = m.group(2)
                port     = m.group(1)
                # Expand range and look for gaps
                vlans = set()
                for seg in vlan_str.split(','):
                    seg = seg.strip()
                    if '-' in seg:
                        parts = seg.split('-')
                        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                            vlans.update(range(int(parts[0]),
                                               int(parts[1]) + 1))
                    elif seg.isdigit():
                        vlans.add(int(seg))
                if vlans:
                    mn, mx = min(vlans), max(vlans)
                    full = set(range(mn, mx + 1))
                    gaps = sorted(full - vlans)
                    # Ignore trivial single-VLAN gaps near the boundary
                    significant_gaps = [g for g in gaps
                                        if 2 <= g <= 4093]
                    if significant_gaps:
                        ev.append(Evidence('interfaces_trunk',
                            'vlan not allowed on trunk',
                            f'Trunk {port}: VLANs {significant_gaps} '
                            f'are excluded from allowed list '
                            f'(range has gap: {vlan_str})',
                            0.85))
                        break  # one detection is sufficient

            # Compare active VLAN counts across trunks
            active_sets: List[tuple] = []
            for trunk in trunks:
                if trunk.active_vlans:
                    vset: set = set()
                    for seg in trunk.active_vlans.split(','):
                        seg = seg.strip()
                        if '-' in seg:
                            a, b = seg.split('-')
                            if a.isdigit() and b.isdigit():
                                vset.update(range(int(a), int(b) + 1))
                        elif seg.isdigit():
                            vset.add(int(seg))
                    active_sets.append((trunk.interface, vset))
            if len(active_sets) >= 2:
                max_cnt = max(len(s) for _, s in active_sets)
                for iface, vset in active_sets:
                    if len(vset) < max_cnt:
                        ev.append(Evidence('interfaces_trunk',
                            'VLAN not active on trunk',
                            f'Trunk {iface} has only {len(vset)} active VLANs '
                            f'({sorted(vset)}) — less than other trunks '
                            f'({max_cnt} VLANs) — possible VLAN filtering',
                            0.8))
                        break

        # ── ACL entries ──────────────────────────────────────────────
        if 'acl_counters' in parsed:
            for entry in parsed['acl_counters']:
                dst_lower = entry.destination.lower()
                if entry.action == 'deny':
                    if '224.0.0.5' in dst_lower or '224.0.0.6' in dst_lower:
                        ev.append(Evidence('acl_counters',
                            'deny.*224.0.0.5',
                            f'ACL {entry.acl_name} seq {entry.sequence}: '
                            f'deny {entry.protocol} … {entry.destination} '
                            f'({entry.matches} matches)', 1.0))
                    if entry.protocol in ('ospf', '89'):
                        ev.append(Evidence('acl_counters',
                            'deny.*ospf',
                            f'ACL {entry.acl_name} seq {entry.sequence}: '
                            f'deny ospf — {entry.matches} matches', 1.0))
                    if entry.matches == 0:
                        ev.append(Evidence('acl_counters',
                            'no matches on expected traffic',
                            f'ACL {entry.acl_name} deny rule has 0 matches — '
                            'possible wrong direction', 0.55))
                    # deny ip any any with hits → likely blocking OSPF too
                    if (entry.protocol == 'ip'
                            and entry.source in ('any', '0.0.0.0')
                            and entry.matches > 100):
                        ev.append(Evidence('acl_counters',
                            'deny.*224.0.0.5',
                            f'ACL {entry.acl_name} seq {entry.sequence}: '
                            f'deny ip any any ({entry.matches} matches) — '
                            'implicitly blocking OSPF multicast hellos', 0.85))

        # ── DHCP relay ───────────────────────────────────────────────
        raw_dhcp = raw_inputs.get('dhcp_relay', '')
        if raw_dhcp.strip():
            # Split into per-interface sections
            sections = re.split(
                r'(?=^interface\s)', raw_dhcp,
                flags=re.MULTILINE | re.IGNORECASE
            )
            for section in sections:
                if not section.strip():
                    continue
                iface_m = re.match(
                    r'interface\s+(\S+)', section.strip(), re.IGNORECASE
                )
                if not iface_m:
                    continue
                iface = iface_m.group(1)
                has_ip = bool(re.search(
                    r'^\s*ip address\s', section, re.MULTILINE
                ))
                has_helper = bool(re.search(r'helper-address', section))
                if has_ip and not has_helper:
                    ev.append(Evidence('dhcp_relay',
                        'no ip helper-address',
                        f'Interface {iface} has ip address configured but is '
                        'missing ip helper-address — DHCP broadcasts will not '
                        'be relayed to the server', 0.9))

        # ── Syslog ───────────────────────────────────────────────────
        if 'syslog' in parsed:
            for entry in parsed['syslog']:
                full = f'{entry.facility}-{entry.mnemonic}: {entry.message}'
                msg_lower = entry.message.lower()

                if entry.mnemonic in ('ADJCHG', 'OSPF_ADJ', 'NEIGHBOR'):
                    ev.append(Evidence('syslog', 'OSPF-5-ADJCHG', full, 1.0))
                    if 'dead' in msg_lower:
                        ev.append(Evidence('syslog',
                            'OSPF-5-ADJCHG.*Dead', full, 0.95))
                    if 'exstart' in msg_lower:
                        ev.append(Evidence('syslog',
                            'OSPF-5-ADJCHG.*ExStart', full, 0.95))
                    if 'init' in msg_lower:
                        ev.append(Evidence('syslog',
                            'neighbor state INIT', full, 0.8))

                if entry.mnemonic == 'BADAUTH':
                    ev.append(Evidence('syslog',
                        'OSPF-4-BADAUTH', full, 1.0))

                if 'native_vlan_mismatch' in entry.mnemonic.lower() \
                        or 'native vlan' in msg_lower:
                    ev.append(Evidence('syslog',
                        'CDP-4-NATIVE_VLAN_MISMATCH', full, 1.0))

                if entry.mnemonic in ('MACFLAP_NOTIF', 'MACFLAP', 'MAC_MOVE'):
                    ev.append(Evidence('syslog',
                        'SW_MATM-4-MACFLAP_NOTIF', full, 0.9))

                if 'dead interval' in msg_lower:
                    ev.append(Evidence('syslog',
                        'dead interval mismatch', full, 1.0))

                if 'hello interval' in msg_lower and 'mismatch' in msg_lower:
                    ev.append(Evidence('syslog',
                        'hello interval mismatch', full, 1.0))

                if 'mtu' in msg_lower and 'mismatch' in msg_lower:
                    ev.append(Evidence('syslog',
                        'MTU mismatch', full, 0.9))

                if 'area' in msg_lower and 'mismatch' in msg_lower:
                    ev.append(Evidence('syslog',
                        'area mismatch', full, 0.95))

                if 'authentication' in msg_lower and (
                        'mismatch' in msg_lower or 'fail' in msg_lower):
                    ev.append(Evidence('syslog',
                        'authentication mismatch', full, 0.95))

                if 'topo' in msg_lower or 'topology change' in msg_lower:
                    ev.append(Evidence('syslog',
                        'STP-5-TOPOTRAP', full, 0.9))

        # ── Passive interface detection ──────────────────────────────
        # Check ospf_detail / ospf_neighbor / raw router-ospf config.
        # Suppress if at least one interface already has an active adjacency
        # (passive on a LAN-stub interface is intentional, not a fault).
        for src_key in ('ospf_detail', 'ospf_neighbor', 'syslog',
                        'interface_status'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'passive\s+interface|No\s+Hellos.*passive|'
                         r'passive-interface\s+default|PASSIVE', txt,
                         re.IGNORECASE):
                # Check whether any interface in this output has real neighbors
                has_active_adj = bool(re.search(
                    r'Adjacent\s+neighbor\s+count\s+is\s+[1-9]|'
                    r'Neighbor\s+Count\s+is\s+[1-9]',
                    txt, re.IGNORECASE))
                if not has_active_adj:
                    ev.append(Evidence(src_key, 'passive interface',
                        f'Passive interface indicator found in [{src_key}]',
                        0.95))
                break

        # ── Network statement / interface not in OSPF ───────────────
        for src_key in ('ospf_detail', 'interface_status', 'ospf_neighbor'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'interface\s+not\s+in\s+ospf|'
                         r'ospf\s+not\s+enabled|'
                         r'network\s+statement\s+missing|'
                         r'not\s+participating.*ospf',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'interface not in OSPF',
                    f'Interface-not-in-OSPF indicator in [{src_key}]',
                    0.9))
                break

        # ── Stub / NSSA area type mismatch ───────────────────────────
        for src_key in ('syslog', 'ospf_detail', 'ospf_neighbor'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'area\s+option.*mismatch|'
                         r'hello.*options\s+mismatch|'
                         r'stub.*mismatch|'
                         r'NSSA.*mismatch|'
                         r'area\s+type\s+mismatch|'
                         r'OSPF-4-AREAOPT',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'area option mismatch',
                    f'Stub/NSSA type mismatch indicator in [{src_key}]',
                    0.95))
                break
        # PT-specific: "show ip ospf" reports "It is a stub area" or
        # "0 normal N stub" — reliable proof that stub is active on one side.
        detail_txt = raw_inputs.get('ospf_detail', '')
        if re.search(r'it\s+is\s+a\s+stub\s+area|'
                     r'\d+\s+normal\s+\d+\s+stub\s+\d+\s+nssa',
                     detail_txt, re.IGNORECASE):
            ev.append(Evidence('ospf_detail', 'stub area type mismatch',
                'show ip ospf confirms stub area active on this router',
                0.85))

        # ── Duplicate router-ID ──────────────────────────────────────
        for src_key in ('syslog', 'ospf_detail', 'ospf_neighbor'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'duplicate\s+router.?id|'
                         r'OSPF-4-DUP_RTRID|'
                         r'same\s+router.?id|'
                         r'router.?id.*conflict|'
                         r'router.?id.*already\s+in\s+use',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'duplicate router-id',
                    f'Duplicate Router-ID indicator in [{src_key}]',
                    1.0))
                break

        # ── Redistribution / missing O E routes ─────────────────────
        for src_key in ('ip_route', 'ospf_detail', 'syslog'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'O\s+E[12]\s+.*not\s+present|'
                         r'external\s+route.*missing|'
                         r'subnets\s+keyword\s+missing|'
                         r'redistribute.*missing|'
                         r'route-map.*deny.*redistribute',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'external route missing',
                    f'Missing-redistribution indicator in [{src_key}]',
                    0.9))
                break
        # Also flag if ip_route has no O E routes but redistribute text exists
        ip_route_raw = raw_inputs.get('ip_route', '')
        if ip_route_raw and not re.search(r'\bO\s+E[12]\b', ip_route_raw):
            for src_key in ('ospf_detail', 'syslog'):
                if re.search(r'redistribute', raw_inputs.get(src_key, ''),
                             re.IGNORECASE):
                    ev.append(Evidence('ip_route', 'O E2 not present',
                        'ip route table has no O E1/E2 entries despite '
                        'redistribute command present', 0.8))
                    break

        # ── 2WAY / DROTHER on P2P / GRE link ────────────────────────
        # Only fire if the neighbour is in 2WAY state (not FULL/DROTHER which is healthy)
        for src_key in ('ospf_neighbor', 'ospf_detail'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'2WAY/DROTHER|DROTHER/2WAY', txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'neighbor 2WAY',
                    f'Neighbor in 2WAY/DROTHER state in [{src_key}]',
                    0.95))
                break
        for src_key in ('ospf_detail', 'interface_status'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'network\s+type\s+BROADCAST.*(serial|tunnel|GRE)|'
                         r'(serial|tunnel|GRE).*network\s+type\s+BROADCAST',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key,
                    'network type BROADCAST serial',
                    'P2P/GRE link running OSPF broadcast network type',
                    0.9))
                break

        # ── Null0 / summary discard ──────────────────────────────────
        for src_key in ('ip_route', 'syslog', 'ospf_detail'):
            txt = raw_inputs.get(src_key, '')
            if re.search(r'Null0.*summar|summar.*Null0|discard\s+route',
                         txt, re.IGNORECASE):
                ev.append(Evidence(src_key, 'Null0 summary',
                    f'Summary discard (Null0) route found in [{src_key}]',
                    0.85))
                break

        # ── Raw-text pattern sweep over ALL inputs ──────────────────
        RAW_PATTERNS = {
            r'area\s+(?:id\s+)?mismatch':             ('area mismatch',             0.9),
            r'dead\s+interval\s+mismatch':            ('dead interval mismatch',    1.0),
            r'hello\s+interval\s+mismatch':           ('hello interval mismatch',   1.0),
            r'authentication\s+mismatch':             ('authentication mismatch',   0.95),
            r'MD5\s+key\s+mismatch':                  ('MD5 key mismatch',          0.95),
            # PT ospf interface detail — one-sided auth is active on this router
            r'[Mm]essage\s+digest\s+authentication\s+enabled|Youngest\s+key\s+id\s+is':
                                                      ('authentication mismatch',   0.85),
            r'CDP-4-NATIVE_VLAN_MISMATCH':            ('CDP-4-NATIVE_VLAN_MISMATCH',1.0),
            r'OSPF-4-BADAUTH':                        ('OSPF-4-BADAUTH',            1.0),
            r'ip\s+ospf\s+mtu-ignore':                ('ip ospf mtu-ignore',        0.6),
            r'no\s+ip\s+helper-address':              ('no ip helper-address',      0.9),
            r'helper\s+address\s+unreachable':        ('helper address unreachable',0.9),
            r'DNS\s+lookup\s+failed':                 ('DNS lookup failed',         0.9),
            # no ip domain-lookup is a normal hardening command — removed to avoid false positives
            r'VLAN\s+not\s+allowed\s+on\s+trunk':     ('vlan not allowed on trunk', 0.9),
            r'implicit\s+deny\s+all':                 ('implicit deny all',         0.9),
            # passive interface patterns handled in evidence collection (with adjacency guard)
            # r'passive\s+interface|passive-interface\s+default': ('passive interface', 0.95),
            # r'No\s+Hellos.*passive|OSPF\s+interface.*passive':  ('No Hellos passive', 0.95),
            r'interface\s+not\s+in\s+ospf|ospf\s+not\s+enabled':
                                                      ('interface not in OSPF',     0.9),
            r'area\s+option.*mismatch|OSPF-4-AREAOPT':
                                                      ('area option mismatch',      0.95),
            r'duplicate\s+router.?id|OSPF-4-DUP_RTRID':
                                                      ('duplicate router-id',       1.0),
            r'2WAY.*DROTHER|DROTHER.*2WAY':           ('neighbor 2WAY',            0.95),
            r'Null0.*summar|discard\s+route':         ('Null0 summary',            0.85),

            # OSPF running-config patterns moved to CONFIG_PATTERNS below

            # ── Non-OSPF / general network patterns ──────────────────
            # Interface down (only when an IP is visible on the same line)
            r'(?:GigabitEthernet|FastEthernet|Serial|Ethernet)\S*\s+\d+\.\d+\.\d+\.\d+\s+\S+\s+down':
                                                      ('interface down down',       1.0),
            r'LINEPROTO-5-UPDOWN.*down':              ('line protocol is down',     1.0),
            r'LINK-3-UPDOWN.*down':                   ('line protocol is down',     1.0),
            r'line\s+protocol\s+is\s+down':           ('line protocol is down',     1.0),
            # IP address issues — match show output text only, not config commands
            r'Internet\s+address\s+is\s+unassigned':  ('ip address unassigned',     1.0),
            # 'no ip address' removed — config command; false-positives on running-config paste
            # 'ip address.*unassigned' removed — brief header 'IP-Address' causes false match
            # Default route — handled with OSPF-routes guard in evidence collection above
            # r'Gateway\s+of\s+last\s+resort\s+is\s+not\s+set':
            #                                           ('gateway of last resort not set', 1.0),
            r'no\s+default.route|default.route.*missing':
                                                      ('no default route',          0.9),
            # ACL hits
            r'deny\s+\S+.*\(\d+\s+match':            ('deny hits',                 0.95),
            r'access-list.*deny.*\d+\s+match':        ('access-list deny matches',  0.9),
            # Duplex / errors
            r'duplex\s+mismatch':                     ('duplex mismatch',           1.0),
            r'\bhalf.duplex\b':                       ('half duplex',               0.9),
            r'CRC\s+errors|\bCRC\b.*\d{3,}':         ('CRC errors',                0.9),
            r'late\s+collision':                      ('late collision',            0.9),
            # DHCP
            r'169\.254\.\d+\.\d+':                    ('169.254',                   1.0),
            r'DHCP.*no\s+response|DHCP.*timeout':     ('DHCP no response',          0.9),
            r'DHCP-6-ADDRESS_ASSIGN.*failed':         ('DHCP no response',          0.95),
            # DNS
            r'Translating.*\.\.\.|%\s+Unrecognized\s+host':
                                                      ('Translating Unknown',       0.9),
            # VLAN trunk
            r'CDP-4-NATIVE_VLAN_MISMATCH':            ('native VLAN mismatch',      1.0),
            r'VLAN.*not\s+active|not\s+active.*VLAN': ('VLAN not active',           0.9),
        }
        already: set = {(e.source, e.indicator) for e in ev}
        for src, txt in raw_inputs.items():
            if not txt:
                continue
            # Skip running_config — raw patterns match config syntax that is
            # normal/intentional (e.g. 'no ip address' on shutdown interfaces,
            # 'no ip domain-lookup' as hardening). Config is parsed by dedicated
            # sections above.
            if src == 'running_config':
                continue
            for pat, (indicator, conf) in RAW_PATTERNS.items():
                if re.search(pat, txt, re.IGNORECASE):
                    key = (src, indicator)
                    if key not in already:
                        ev.append(Evidence(src, indicator,
                            f'Pattern "{pat}" found in [{src}]', conf))
                        already.add(key)

        # ── Running-config specific patterns (OSPF config analysis) ─
        CONFIG_PATTERNS = {
            r'passive-interface\s+default':           ('passive-interface.*default', 1.0),
            r'ip\s+ospf\s+authentication(\s+message-digest)?':
                                                      ('authentication mismatch', 0.50),
            r'ip\s+ospf\s+message-digest-key':        ('MD5 key mismatch',         0.50),
            r'\barea\s+\d+\s+(stub|nssa)\b':          ('area option mismatch',     0.50),
            r'ip\s+ospf\s+network\s+(point-to-point|point-to-multipoint|non-broadcast|broadcast)':
                                                      ('network type BROADCAST serial', 0.55),
            r'ip\s+ospf\s+hello-interval\s+(?!10\b)\d+':
                                                      ('hello interval mismatch',  0.55),
            r'ip\s+ospf\s+dead-interval\s+(?!40\b)\d+':
                                                      ('dead interval mismatch',   0.55),
            r'\bredistribute\s+(static|connected|bgp|eigrp|rip)':
                                                      ('external route missing',   0.45),
        }
        cfg_txt = raw_inputs.get('running_config', '')
        if cfg_txt:
            for pat, (indicator, conf) in CONFIG_PATTERNS.items():
                if re.search(pat, cfg_txt, re.IGNORECASE):
                    key = ('running_config', indicator)
                    if key not in already:
                        ev.append(Evidence('running_config', indicator,
                            f'Pattern "{pat}" found in [running_config]', conf))
                        already.add(key)
        return ev

    # ------------------------------------------------------------------
    # Step 3 — Match evidence against KB
    # ------------------------------------------------------------------

    def _match_patterns(self, evidence: List[Evidence]) -> List[FaultFinding]:
        findings: List[FaultFinding] = []

        for fault in self.kb.get_all_faults():
            matched_ev: List[Evidence] = []
            score = 0.0

            for kb_indicator in fault['indicators']:
                best_ev: Optional[Evidence] = None
                best_score = 0.0
                for ev in evidence:
                    if self._indicator_matches(kb_indicator, ev):
                        s = ev.confidence * fault['causal_weight']
                        if s > best_score:
                            best_score = s
                            best_ev    = ev
                if best_ev:
                    matched_ev.append(best_ev)
                    score += best_score

            if not matched_ev:
                continue

            max_possible  = len(fault['indicators']) * fault['causal_weight']
            norm_score    = min(100.0, (score / max(max_possible, 1)) * 100)

            # Require at least 20% confidence. A single high-confidence
            # indicator (e.g. confirmed area mismatch via conflicting Area
            # IDs on the same subnet) is enough to flag a CRITICAL fault.
            # Weak/single low-confidence matches still fail the score gate.
            if norm_score < 20.0:
                continue
            # Defensive: also require at least 2 indicators when ALL matched
            # evidence is below 0.9 confidence (avoids weak false positives).
            if len(matched_ev) < 2 and max(e.confidence for e in matched_ev) < 0.9:
                continue

            findings.append(FaultFinding(
                fault_id=fault['fault_id'],
                name=fault['name'],
                category=fault['category'],
                severity=fault['severity'],
                confidence_score=round(norm_score, 1),
                evidence=matched_ev,
                root_cause=fault['root_cause'],
                verification_commands=fault['verification_commands'],
                fix_commands=fault['fix_commands'],
                triggered_by=fault.get('triggers', []),
                causes=fault.get('side_effects', []),
            ))

        return findings

    def _indicator_matches(self, kb_indicator: str, ev: Evidence) -> bool:
        """Return True if a KB indicator pattern matches an evidence item."""
        targets = [ev.indicator, ev.raw_text]
        for txt in targets:
            try:
                if re.search(kb_indicator, txt, re.IGNORECASE):
                    return True
            except re.error:
                if kb_indicator.lower() in txt.lower():
                    return True
        return False

    # ------------------------------------------------------------------
    # Step 4 — Build causal chain
    # ------------------------------------------------------------------

    def _build_causal_chain(self, findings: List[FaultFinding]) -> List[FaultFinding]:
        """
        Mark findings as is_likely_trigger=True when none of their known
        triggers appear in the current finding set (i.e. nothing explains
        them — they are primary causes).
        Penalise secondary effects by reducing their confidence score.
        """
        found_ids = {f.fault_id for f in findings}
        for finding in findings:
            active_triggers = [t for t in finding.triggered_by
                               if t in found_ids]
            if active_triggers:
                finding.is_likely_trigger = False
                # Reduce score for side effects so they rank lower
                finding.confidence_score = round(
                    finding.confidence_score * 0.55, 1
                )
            else:
                finding.is_likely_trigger = True
        return findings

    # ------------------------------------------------------------------
    # Step 5 — Rank
    # ------------------------------------------------------------------

    def _rank_findings(self, findings: List[FaultFinding]) -> List[FaultFinding]:
        findings.sort(key=lambda f: (
            -int(f.is_likely_trigger),
            -f.confidence_score,
            f.fault_id,
        ))
        return findings

    # ------------------------------------------------------------------
    # Step 6 — Summary
    # ------------------------------------------------------------------

    def _build_summary(self, findings: List[FaultFinding]) -> Dict:
        triggers     = [f for f in findings if f.is_likely_trigger]
        side_effects = [f for f in findings if not f.is_likely_trigger]
        critical     = [f for f in findings if f.severity == 'CRITICAL']
        high         = [f for f in findings if f.severity == 'HIGH']
        return {
            'total_faults':      len(findings),
            'primary_triggers':  len(triggers),
            'side_effects_count':len(side_effects),
            'critical_count':    len(critical),
            'high_count':        len(high),
            'top_cause': (triggers[0].name if triggers
                          else (findings[0].name if findings
                                else 'No faults detected')),
            'categories_affected': sorted(
                set(f.category for f in findings)
            ),
        }
