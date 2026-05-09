"""
OSPF Fault Engine — Fault Parser Module
CET361 Routing and Switching — Project 2

Parses Cisco IOS show-command outputs and syslog text into structured
Python dataclass objects that the reasoning engine can analyse.

Supported inputs
----------------
  - show ip ospf neighbor
  - show ip ospf  /  show ip ospf interface
  - show ip route
  - show interfaces trunk
  - show ip access-lists
  - interface config snippets (ip helper-address)
  - Cisco syslog messages
  - show ip interface brief / show interfaces
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Optional, Tuple


# ──────────────────────────────────────────────
# Data-classes
# ──────────────────────────────────────────────

@dataclass
class OSPFNeighbor:
    neighbor_id: str
    priority:    int
    state:       str
    dead_time:   str
    address:     str
    interface:   str


@dataclass
class OSPFInterfaceDetail:
    name:          str
    ip:            str
    area:          str
    cost:          int
    state:         str
    hello:         int
    dead:          int
    auth_type:     str = "None"
    network_type:  str = "BROADCAST"
    mtu:           int = 1500


@dataclass
class RouteEntry:
    protocol:       str
    network:        str
    mask:           str
    admin_distance: int
    metric:         int
    next_hop:       str
    interface:      str
    age:            str = ""


@dataclass
class TrunkInterface:
    interface:     str
    mode:          str
    encapsulation: str
    status:        str
    native_vlan:   str
    allowed_vlans: str
    active_vlans:  str


@dataclass
class ACLEntry:
    acl_name:    str
    sequence:    int
    action:      str
    protocol:    str
    source:      str
    destination: str
    matches:     int = 0


@dataclass
class DHCPRelay:
    interface:        str
    helper_addresses: List[str] = field(default_factory=list)


@dataclass
class SyslogEntry:
    timestamp:     Optional[datetime]
    raw_timestamp: str
    facility:      str
    severity:      str
    mnemonic:      str
    message:       str


@dataclass
class InterfaceStatus:
    name:        str
    ip_address:  str
    status:      str
    protocol:    str
    line_errors: int = 0


# ──────────────────────────────────────────────
# Parser
# ──────────────────────────────────────────────

class FaultParser:
    """Parse Cisco IOS show-command and syslog text into structured objects."""

    # ------------------------------------------------------------------
    # OSPF neighbor table  (show ip ospf neighbor)
    # ------------------------------------------------------------------
    def parse_ospf_neighbors(self, text: str) -> List[OSPFNeighbor]:
        neighbors: List[OSPFNeighbor] = []
        # Lines look like:
        # 10.0.0.2   1   FULL/DR   00:00:38   192.168.1.2   Gi0/0
        pattern = re.compile(
            r'(\d+\.\d+\.\d+\.\d+)\s+'   # neighbor-id
            r'(\d+)\s+'                   # priority
            r'(\S+(?:/\S+)?)\s+'          # state  (e.g. FULL/DR)
            r'(\S+)\s+'                   # dead-timer
            r'(\d+\.\d+\.\d+\.\d+)\s+'   # address
            r'(\S+)',                      # interface
            re.MULTILINE
        )
        for m in pattern.finditer(text):
            neighbors.append(OSPFNeighbor(
                neighbor_id=m.group(1),
                priority=int(m.group(2)),
                state=m.group(3),
                dead_time=m.group(4),
                address=m.group(5),
                interface=m.group(6),
            ))
        return neighbors

    # ------------------------------------------------------------------
    # OSPF process / interface detail  (show ip ospf interface)
    # ------------------------------------------------------------------
    def parse_ospf_detail(self, text: str) -> Dict:
        info: Dict = {
            'process_id': None,
            'router_id':  None,
            'interfaces': [],
            'authentication': 'None',
        }

        rid = re.search(
            r'Routing Process "ospf (\d+)".*?Router ID (\d+\.\d+\.\d+\.\d+)',
            text, re.DOTALL | re.IGNORECASE
        )
        if rid:
            info['process_id'] = rid.group(1)
            info['router_id']  = rid.group(2)

        # Per-interface blocks
        for block in re.split(r'\n(?=\S)', text):
            iface_m = re.match(r'^(\S+)\s+is\s+(up|down)', block, re.IGNORECASE)
            if not iface_m:
                continue
            iface: Dict = {
                'name':   iface_m.group(1),
                'state':  iface_m.group(2),
                'ip':     '',
                'area':   '',
                'cost':   1,
                'hello':  10,
                'dead':   40,
                'auth':   'None',
                'net_type': 'BROADCAST',
                'mtu':    1500,
            }
            m = re.search(r'Internet Address (\S+)', block)
            if m: iface['ip'] = m.group(1)

            m = re.search(r'Area (\S+)', block)
            if m: iface['area'] = m.group(1)

            m = re.search(r'Cost:\s*(\d+)', block)
            if m: iface['cost'] = int(m.group(1))

            m = re.search(r'Hello\s+(\d+),\s*Dead\s+(\d+)', block, re.IGNORECASE)
            if m:
                iface['hello'] = int(m.group(1))
                iface['dead']  = int(m.group(2))

            m = re.search(r'Network Type\s+(\S+)', block, re.IGNORECASE)
            if m: iface['net_type'] = m.group(1)

            m = re.search(r'MTU\s+(\d+)', block, re.IGNORECASE)
            if m: iface['mtu'] = int(m.group(1))

            if re.search(r'Message digest', block, re.IGNORECASE):
                iface['auth'] = 'MD5'
            elif re.search(r'Simple password', block, re.IGNORECASE):
                iface['auth'] = 'Simple'

            info['interfaces'].append(iface)

        # Global auth
        if re.search(r'Message digest', text, re.IGNORECASE):
            info['authentication'] = 'MD5'
        elif re.search(r'Simple password', text, re.IGNORECASE):
            info['authentication'] = 'Simple'

        return info

    # ------------------------------------------------------------------
    # IP routing table  (show ip route)
    # ------------------------------------------------------------------
    def parse_ip_route(self, text: str) -> List[RouteEntry]:
        routes: List[RouteEntry] = []
        # Examples:
        #   O    10.1.0.0/24 [110/2] via 192.168.1.1, 00:01:23, Gi0/0
        #   C    192.168.1.0/24 is directly connected, Gi0/0
        pattern = re.compile(
            r'^([A-Z\*\s]{1,6})\s+'
            r'(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?\s+'
            r'(?:\[(\d+)/(\d+)\]\s+)?'
            r'(?:via\s+(\d+\.\d+\.\d+\.\d+),?\s*)?'
            r'(?:[\d:]+,?\s*)?'
            r'(?:is directly connected,\s*)?'
            r'(\S+)?',
            re.MULTILINE
        )
        for m in pattern.finditer(text):
            proto = m.group(1).strip()
            if not proto or proto in ('Codes', 'Gateway'):
                continue
            routes.append(RouteEntry(
                protocol=proto,
                network=m.group(2),
                mask=m.group(3) or '32',
                admin_distance=int(m.group(4)) if m.group(4) else 0,
                metric=int(m.group(5)) if m.group(5) else 0,
                next_hop=m.group(6) or 'connected',
                interface=m.group(7) or '',
            ))
        return routes

    # ------------------------------------------------------------------
    # Trunk interfaces  (show interfaces trunk)
    # ------------------------------------------------------------------
    def parse_interfaces_trunk(self, text: str) -> List[TrunkInterface]:
        trunks: Dict[str, Dict] = {}

        # ---- Section 1: Port / Mode / Encap / Status / Native VLAN ----
        hdr1 = re.search(r'Port\s+Mode\s+Encapsulation\s+Status\s+Native\s+vlan', text, re.IGNORECASE)
        if hdr1:
            section = text[hdr1.end():]
            # stop at next section header
            next_hdr = re.search(r'\n\s*Port\s+', section)
            if next_hdr:
                section = section[:next_hdr.start()]
            for line in section.splitlines():
                m = re.match(
                    r'\s*((?:Gig|Gi|Fa|Et|Te|Po|Vl)\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)',
                    line, re.IGNORECASE
                )
                if m:
                    port = m.group(1)
                    trunks[port] = {
                        'interface':     port,
                        'mode':          m.group(2),
                        'encapsulation': m.group(3),
                        'status':        m.group(4),
                        'native_vlan':   m.group(5),
                        'allowed_vlans': '',
                        'active_vlans':  '',
                    }

        def _extract_vlan_section(label: str) -> str:
            m = re.search(label + r'(.*?)(?:\n\n|\Z)', text, re.DOTALL | re.IGNORECASE)
            return m.group(1) if m else ''

        for port_m in re.finditer(
            r'((?:Gig|Gi|Fa|Et|Te|Po|Vl)\S+)\s+([\d,\-]+)',
            _extract_vlan_section(r'VLANs\s+allowed\s+on\s+trunk'),
            re.IGNORECASE
        ):
            p = port_m.group(1)
            if p in trunks:
                trunks[p]['allowed_vlans'] = port_m.group(2)

        for port_m in re.finditer(
            r'((?:Gig|Gi|Fa|Et|Te|Po|Vl)\S+)\s+([\d,\-]+)',
            _extract_vlan_section(r'VLANs\s+in\s+spanning\s+tree\s+forwarding'),
            re.IGNORECASE
        ):
            p = port_m.group(1)
            if p in trunks:
                trunks[p]['active_vlans'] = port_m.group(2)

        return [TrunkInterface(**d) for d in trunks.values()]

    # ------------------------------------------------------------------
    # ACL counters  (show ip access-lists)
    # ------------------------------------------------------------------
    def parse_acl_counters(self, text: str) -> List[ACLEntry]:
        entries: List[ACLEntry] = []
        current_acl = ''

        for line in text.splitlines():
            hdr = re.match(
                r'^(?:Extended|Standard)\s+IP\s+access\s+list\s+(\S+)',
                line, re.IGNORECASE
            )
            if hdr:
                current_acl = hdr.group(1)
                continue

            if not current_acl:
                continue

            # e.g.  10 deny ospf any any (47 matches)
            em = re.match(
                r'\s*(\d+)\s+(permit|deny)\s+(\S+)'
                r'(?:\s+(?:host\s+)?(\S+))?'
                r'(?:\s+(?:host\s+)?(\S+))?'
                r'(?:.*?\((\d+)\s+match)',
                line, re.IGNORECASE
            )
            if em:
                entries.append(ACLEntry(
                    acl_name=current_acl,
                    sequence=int(em.group(1)),
                    action=em.group(2).lower(),
                    protocol=em.group(3).lower(),
                    source=em.group(4) or 'any',
                    destination=em.group(5) or 'any',
                    matches=int(em.group(6)) if em.group(6) else 0,
                ))

        return entries

    # ------------------------------------------------------------------
    # DHCP relay  (interface config with ip helper-address)
    # ------------------------------------------------------------------
    def parse_dhcp_relay(self, text: str) -> List[DHCPRelay]:
        relays: List[DHCPRelay] = []
        current_iface = ''
        helpers: List[str] = []

        for line in text.splitlines():
            im = re.match(r'^interface\s+(\S+)', line, re.IGNORECASE)
            if im:
                if current_iface:
                    relays.append(DHCPRelay(interface=current_iface,
                                            helper_addresses=helpers[:]))
                current_iface = im.group(1)
                helpers = []
                continue

            hm = re.match(r'\s+ip\s+helper-address\s+(\d+\.\d+\.\d+\.\d+)', line)
            if hm and current_iface:
                helpers.append(hm.group(1))

        if current_iface:
            relays.append(DHCPRelay(interface=current_iface,
                                    helper_addresses=helpers[:]))
        return relays

    # ------------------------------------------------------------------
    # Syslog messages
    # ------------------------------------------------------------------
    def parse_syslog(self, text: str) -> List[SyslogEntry]:
        entries: List[SyslogEntry] = []
        SEVERITY = {
            '0': 'EMERGENCY', '1': 'ALERT',    '2': 'CRITICAL',
            '3': 'ERROR',     '4': 'WARNING',   '5': 'NOTICE',
            '6': 'INFO',      '7': 'DEBUG',
        }
        # Cisco syslog: *Jan  1 00:00:01.123: %FACILITY-SEV-MNEMONIC: message
        #            OR: 00:47:10: %FACILITY-SEV-MNEMONIC: message  (PT uptime)
        pattern = re.compile(
            r'(?:\*|\.)?'
            r'((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)'
            r'[\s\d:\.]+|\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)?:?\s*'
            r'%([A-Z0-9_]+)-([0-9])-([A-Z0-9_]+):\s*(.*)',
            re.IGNORECASE
        )
        for m in pattern.finditer(text):
            raw_ts = (m.group(1) or '').strip().rstrip(':')
            entries.append(SyslogEntry(
                timestamp=self._parse_ts(raw_ts),
                raw_timestamp=raw_ts,
                facility=m.group(2),
                severity=SEVERITY.get(m.group(3), m.group(3)),
                mnemonic=m.group(4),
                message=m.group(5).strip(),
            ))
        return entries

    # ------------------------------------------------------------------
    # Interface brief  (show ip interface brief)
    # ------------------------------------------------------------------
    def parse_interface_status(self, text: str) -> List[InterfaceStatus]:
        ifaces: List[InterfaceStatus] = []
        pattern = re.compile(
            r'^(\S+)\s+'
            r'(\d+\.\d+\.\d+\.\d+|unassigned)\s+'
            r'\S+\s+\S+\s+'
            r'(up|down|administratively down)\s+'
            r'(up|down)',
            re.MULTILINE | re.IGNORECASE
        )
        for m in pattern.finditer(text):
            ifaces.append(InterfaceStatus(
                name=m.group(1),
                ip_address=m.group(2) if m.group(2) != 'unassigned' else '',
                status=m.group(3),
                protocol=m.group(4),
            ))
        return ifaces

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _parse_ts(self, ts: str) -> Optional[datetime]:
        for fmt in ('%b %d %H:%M:%S', '%b %d %Y %H:%M:%S',
                    '%b  %d %H:%M:%S', '%H:%M:%S.%f', '%H:%M:%S'):
            try:
                return datetime.strptime(ts.strip(), fmt)
            except (ValueError, TypeError):
                continue
        return None
