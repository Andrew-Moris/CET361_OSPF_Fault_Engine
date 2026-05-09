"""
OSPF Fault Engine — Knowledge Base Module
CET361 Routing and Switching — Project 2

Provides a SQLite-backed database of common CET361 fault patterns.
Each fault record contains:
  - indicators  : regex-friendly strings the reasoning engine matches
  - root_cause  : plain-English explanation
  - verification_commands : commands an operator runs to confirm
  - fix_commands          : safe configuration commands to apply
  - causal_weight         : importance score (1-10) for ranking
  - triggers              : fault IDs that typically cause this fault
  - side_effects          : fault IDs this fault typically produces
"""

import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Optional


# ──────────────────────────────────────────────────────────────────────
# Default fault-pattern catalogue (13 OSPF fault patterns)
# ──────────────────────────────────────────────────────────────────────

DEFAULT_FAULTS: List[Dict] = [

    # ── OSPF ──────────────────────────────────────────────────────────
    {
        "fault_id": "OSPF-001",
        "name": "OSPF Area Mismatch",
        "category": "OSPF",
        "severity": "CRITICAL",
        "symptoms": [
            "OSPF neighbor stuck in INIT state",
            "No adjacency formed",
            "Missing OSPF routes",
        ],
        "indicators": [
            "area mismatch",
            "neighbor state INIT",
            "OSPF area id mismatch",
            "area.*does not match",
        ],
        "root_cause": (
            "OSPF area IDs do not match on both ends of a link. "
            "Routers must share the same area number on a common subnet."
        ),
        "verification_commands": [
            "show ip ospf interface <interface>",
            "show ip ospf neighbor detail",
            "show run | section router ospf",
        ],
        "fix_commands": [
            "! ── CET361 Topology Fix — Router R4 ────────────────────",
            "R4(config)# router ospf 1",
            "R4(config-router)# no network 10.0.24.0 0.0.0.3 area 2",
            "R4(config-router)# network 10.0.24.0 0.0.0.3 area 1",
            "R4(config-router)# end",
            "R4# show ip ospf neighbor",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-002",
        "name": "OSPF Hello/Dead Timer Mismatch",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "OSPF neighbors drop and re-form repeatedly",
            "Dead timer mismatch in debug output",
        ],
        "indicators": [
            "dead interval mismatch",
            "hello interval mismatch",
            "OSPF-5-ADJCHG.*Dead",
            "neighbor flapping",
            "timer mismatch",
        ],
        "root_cause": (
            "Hello or Dead interval timers are configured differently on "
            "each side of the link. Both values must match for adjacency to form."
        ),
        "verification_commands": [
            "show ip ospf interface <interface>",
            "show ip ospf neighbor detail",
            "debug ip ospf hello",
        ],
        "fix_commands": [
            "interface <interface>",
            "  ip ospf hello-interval <value>",
            "  ip ospf dead-interval <value>",
            "! Default: hello=10s, dead=40s on broadcast links",
            "! ── CET361 Topology Fix — Router R3 Gi0/0 ──────────────",
            "R3(config)# interface GigabitEthernet0/0",
            "R3(config-if)# no ip ospf hello-interval",
            "R3(config-if)# no ip ospf dead-interval",
            "R3(config-if)# end",
            "R3# show ip ospf neighbor   ! R2-ABR (2.2.2.2) should appear FULL",
        ],
        "causal_weight": 8,
        "triggers": ["OSPF-007", "OSPF-003"],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-003",
        "name": "OSPF Authentication Mismatch",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "OSPF neighbors not forming",
            "BADAUTH messages in syslog",
        ],
        "indicators": [
            "OSPF-4-BADAUTH",
            "authentication mismatch",
            "MD5 key mismatch",
            "auth type mismatch",
            "neighbor state EXSTART",
        ],
        "root_cause": (
            "OSPF authentication type or MD5 key does not match between "
            "neighbors. Both sides must use the same auth method and key."
        ),
        "verification_commands": [
            "show ip ospf interface <interface>",
            "show run interface <interface>",
            "debug ip ospf adj",
        ],
        "fix_commands": [
            "! ── CET361 Topology Fix — Router R1-CORE Gi0/0 ─────────",
            "R1(config)# interface GigabitEthernet0/0",
            "R1(config-if)# no ip ospf authentication message-digest",
            "R1(config-if)# no ip ospf message-digest-key 1 md5 cisco",
            "R1(config-if)# end",
            "R1# show ip ospf neighbor",
        ],
        "causal_weight": 9,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-004",
        "name": "OSPF Blocked by ACL",
        "category": "OSPF",
        "severity": "CRITICAL",
        "symptoms": [
            "OSPF hellos not received",
            "ACL deny counters rising for OSPF-related traffic",
            "No OSPF neighbor formed despite correct config",
        ],
        "indicators": [
            "deny.*224.0.0.5",
            "deny.*224.0.0.6",
            "deny.*ospf",
            "deny.*protocol 89",
            "ACL blocking multicast",
            "access-list.*deny.*hits",
        ],
        "root_cause": (
            "An ACL is blocking OSPF hello multicast packets "
            "(224.0.0.5 / 224.0.0.6) or IP protocol 89. "
            "OSPF hellos must be explicitly permitted."
        ),
        "verification_commands": [
            "show ip access-lists",
            "show ip ospf interface <interface>",
            "show run interface <interface>",
            "debug ip ospf hello",
        ],
        "fix_commands": [
            "ip access-list extended <acl-name>",
            "  permit ospf any any",
            "! OR permit the multicast addresses explicitly:",
            "  permit ip any host 224.0.0.5",
            "  permit ip any host 224.0.0.6",
            "! Ensure permit is BEFORE any deny statements",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-005",
        "name": "Missing OSPF Routes in Routing Table",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "Destination networks unreachable across OSPF domain",
            "No 'O' prefix routes in routing table",
        ],
        "indicators": [
            "no OSPF routes",
            "no route to host",
            "routing table missing networks",
            "O.*not present",
        ],
        "root_cause": (
            "OSPF adjacency has not reached FULL state so no LSAs are "
            "exchanged. This is a secondary symptom — fix the underlying "
            "adjacency fault first."
        ),
        "verification_commands": [
            "show ip route ospf",
            "show ip ospf neighbor",
            "show ip ospf database",
        ],
        "fix_commands": [
            "! ── Secondary effect — no CLI fix needed ────────────────",
            "! Fix the root-cause adjacency fault listed above first.",
            "! OSPF routes will repopulate automatically once the",
            "! adjacency reaches FULL state.",
        ],
        "causal_weight": 3,
        "triggers": ["OSPF-001", "OSPF-002", "OSPF-003", "OSPF-004"],
        "side_effects": [],
    },
    {
        "fault_id": "OSPF-006",
        "name": "OSPF MTU Mismatch",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "Neighbors stuck in EXSTART or EXCHANGE",
            "DBD packets not acknowledged",
        ],
        "indicators": [
            "state EXSTART",
            "state EXCHANGE",
            "MTU mismatch",
            "OSPF-5-ADJCHG.*ExStart",
            "ip ospf mtu-ignore",
        ],
        "root_cause": (
            "MTU sizes differ between OSPF neighbors. The DBD exchange "
            "fails because large packets are dropped. Match the MTU or "
            "use ip ospf mtu-ignore as a workaround."
        ),
        "verification_commands": [
            "show ip ospf neighbor detail",
            "show interfaces <interface>",
            "show ip ospf interface <interface>",
        ],
        "fix_commands": [
            "interface <interface>",
            "  ip mtu <matching-value>",
            "! Temporary workaround (not recommended long-term):",
            "  ip ospf mtu-ignore",
        ],
        "causal_weight": 7,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },

    # ──────────────────────────────────────────────────────────────────
    # ADVANCED OSPF FAULT PATTERNS
    # ──────────────────────────────────────────────────────────────────

    {
        "fault_id": "OSPF-007",
        "name": "OSPF Passive Interface Blocking Adjacency",
        "category": "OSPF",
        "severity": "CRITICAL",
        "symptoms": [
            "Interface is in OSPF but no neighbour forms on it",
            "Network is advertised but adjacency never comes up",
            "show ip ospf interface shows interface as PASSIVE",
        ],
        "indicators": [
            "passive interface",
            "No Hellos.*passive",
            "OSPF interface.*passive",
            "passive-interface.*default",
            "passive.*no hellos",
        ],
        "root_cause": (
            "The interface facing the neighbour is marked passive under "
            "'router ospf'. A passive interface suppresses OSPF hello "
            "transmission AND reception, so adjacency is impossible. "
            "This is the most common real-world misconfiguration when "
            "an engineer uses 'passive-interface default' to protect "
            "loopbacks but forgets to un-passivate the transit links."
        ),
        "verification_commands": [
            "show ip ospf interface <interface>",
            "show run | section router ospf",
            "show ip ospf neighbor",
        ],
        "fix_commands": [
            "! ── CET361 Topology Fix — Router R2-ABR ────────────────────",
            "R2-ABR(config)# router ospf 1",
            "R2-ABR(config-router)# no passive-interface default",
            "R2-ABR(config-router)# end",
            "R2-ABR# show ip ospf neighbor",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-008",
        "name": "OSPF Network Statement Missing or Wrong Wildcard",
        "category": "OSPF",
        "severity": "CRITICAL",
        "symptoms": [
            "Interface not participating in OSPF at all",
            "show ip ospf interface does not list the interface",
            "Neighbour on that segment never appears",
        ],
        "indicators": [
            "network statement missing",
            "interface not in OSPF",
            "no ospf on interface",
            "ospf not enabled.*interface",
            "network.*wildcard.*mismatch",
        ],
        "root_cause": (
            "No 'network' statement covers the interface IP, or the "
            "wildcard mask is wrong (e.g. 0.0.0.0 used instead of the "
            "correct subnet wildcard). The interface therefore does not "
            "send or receive OSPF hellos. This is extremely common in "
            "labs and production when subnet masks change but OSPF "
            "config is not updated."
        ),
        "verification_commands": [
            "show ip ospf interface brief",
            "show run | section router ospf",
            "show ip protocols",
            "show ip interface brief",
        ],
        "fix_commands": [
            "router ospf <process-id>",
            "  network <interface-network> <wildcard-mask> area <area-id>",
            "! Example: network 10.1.1.0 0.0.0.255 area 0",
            "! OR use interface-mode OSPF (IOS 12.4+ recommended):",
            "interface <interface>",
            "  ip ospf <process-id> area <area-id>",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-009",
        "name": "OSPF Stub Area Type Mismatch (Stub vs NSSA)",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "Neighbour relationship fails on ABR link",
            "show ip ospf neighbour shows EXSTART or stuck 2-WAY",
            "Type 7 LSAs seen on one side but not the other",
        ],
        "indicators": [
            "stub area.*mismatch",
            "area.*stub.*no-summary",
            "OSPF.*NSSA.*mismatch",
            "area type mismatch",
            "area option mismatch",
            "hello.*options mismatch",
        ],
        "root_cause": (
            "One router has the area defined as 'stub' while its neighbour "
            "has it as 'nssa' or as a regular area. OSPF encodes the area "
            "type in the hello options field — a mismatch prevents "
            "adjacency formation. Common when one ABR is reconfigured "
            "but the other is not."
        ),
        "verification_commands": [
            "show ip ospf",
            "show ip ospf neighbor detail",
            "show run | section router ospf",
            "debug ip ospf hello",
        ],
        "fix_commands": [
            "! ── CET361 Topology Fix — Router R4 ────────────────────",
            "R4(config)# router ospf 1",
            "R4(config-router)# no area 1 stub",
            "R4(config-router)# end",
            "R4# show ip ospf neighbor",
        ],
        "causal_weight": 8,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-010",
        "name": "OSPF Duplicate Router-ID",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "Intermittent adjacency drops",
            "Duplicate router-ID warning in syslog",
            "Database inconsistency — routes appear and disappear",
        ],
        "indicators": [
            "duplicate router.?id",
            "router.?id.*conflict",
            "OSPF.*same router.?id",
            "OSPF-4-DUP_RTRID",
            "OSPF-4-RTRID_CHG",
            "router id.*already in use",
        ],
        "root_cause": (
            "Two routers in the OSPF domain have been assigned the same "
            "Router-ID (manually or both inherited the same IP address). "
            "OSPF uses the Router-ID to uniquely identify LSA originators — "
            "duplicates cause unpredictable SPF results and flapping. "
            "This happens when router configs are copy-pasted without "
            "changing the 'router-id' statement."
        ),
        "verification_commands": [
            "show ip ospf | include Router ID",
            "show ip ospf database | include Router ID",
            "show run | include router-id",
        ],
        "fix_commands": [
            "router ospf <process-id>",
            "  router-id <unique-loopback-ip>",
            "! Then reset the OSPF process to apply the new ID:",
            "clear ip ospf process",
            "! Verify no duplicate with: show ip ospf database",
        ],
        "causal_weight": 8,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-011",
        "name": "OSPF Redistribution Missing or Route-Map Filtering",
        "category": "OSPF",
        "severity": "HIGH",
        "symptoms": [
            "External routes not appearing as O E1/E2 in routing table",
            "redistribute command present but no external LSAs in database",
            "Route-map deny blocking specific prefixes",
        ],
        "indicators": [
            "redistribute.*connected",
            "redistribute.*static",
            "redistribute.*eigrp",
            "redistribute.*bgp",
            "O E2.*not present",
            "O E1.*not present",
            "external route.*missing",
            "route-map.*deny.*redistribute",
            "subnets keyword missing",
        ],
        "root_cause": (
            "Redistribution is missing the 'subnets' keyword (IOS default "
            "only redistributes classful networks), or a route-map is "
            "filtering out specific prefixes, or the redistribute command "
            "itself is absent. Without correct redistribution, external "
            "prefixes never enter the OSPF domain as Type-5 LSAs."
        ),
        "verification_commands": [
            "show ip ospf database external",
            "show run | section router ospf",
            "show route-map <name>",
            "show ip bgp | include >",
            "debug ip ospf lsa-generation",
        ],
        "fix_commands": [
            "router ospf <process-id>",
            "  redistribute connected subnets",
            "  redistribute static subnets",
            "! If using route-map, verify permit entries:",
            "route-map REDIST permit 10",
            "  match ip address prefix-list ALLOWED",
        ],
        "causal_weight": 7,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-012",
        "name": "OSPF Neighbour Stuck in 2-WAY (No DR Election on Point-to-Point)",
        "category": "OSPF",
        "severity": "MEDIUM",
        "symptoms": [
            "Neighbour shows 2WAY/DROTHER on a serial or GRE link",
            "No full adjacency formed between the two routers",
            "show ip ospf interface shows network type BROADCAST on P2P link",
        ],
        "indicators": [
            "neighbor.*2WAY",
            "2-WAY.*DROTHER",
            "network type BROADCAST.*serial",
            "network type BROADCAST.*tunnel",
            "no DR elected",
            "stuck.*2way",
        ],
        "root_cause": (
            "A point-to-point link (serial or GRE tunnel) is incorrectly "
            "configured as OSPF network type BROADCAST. On broadcast "
            "networks only DR/BDR form full adjacency with DROTHER — "
            "two DROTHER routers never go beyond 2-WAY. The fix is to "
            "set both ends to 'ip ospf network point-to-point'."
        ),
        "verification_commands": [
            "show ip ospf interface <interface>",
            "show ip ospf neighbor detail",
            "show interfaces <interface>",
        ],
        "fix_commands": [
            "interface <interface>",
            "  ip ospf network point-to-point",
            "! Apply on BOTH ends of the link",
            "! This also eliminates DR/BDR election delay (no wait timer)",
        ],
        "causal_weight": 7,
        "triggers": [],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "OSPF-013",
        "name": "OSPF Summarisation Discard Route Causing Black-Hole",
        "category": "OSPF",
        "severity": "MEDIUM",
        "symptoms": [
            "Packets to summarised prefix dropped at ABR",
            "Null0 route present for the summary",
            "Traffic black-holed for specific subnets within summary",
        ],
        "indicators": [
            "Null0.*summary",
            "discard route",
            "area.*range.*installed",
            "summary.*null0",
            "black.?hole",
        ],
        "root_cause": (
            "When 'area X range' (summarisation) is configured on an ABR, "
            "IOS automatically installs a discard route to Null0 for the "
            "summary prefix. If not all component subnets exist, or if "
            "the summary is over-aggregated, some valid destinations "
            "match the Null0 route and are silently dropped."
        ),
        "verification_commands": [
            "show ip route <summary-prefix>",
            "show ip ospf border-routers",
            "show ip ospf database summary",
        ],
        "fix_commands": [
            "! Either narrow the summary range or add not-advertise:",
            "router ospf <process-id>",
            "  area <area-id> range <prefix> <mask>",
            "! To suppress the Null0 discard route is not directly possible;",
            "! ensure all component subnets are active before summarising.",
        ],
        "causal_weight": 6,
        "triggers": [],
        "side_effects": [],
    },

    # ══════════════════════════════════════════════════════════════════
    # NON-OSPF FAULT PATTERNS
    # ══════════════════════════════════════════════════════════════════

    {
        "fault_id": "NET-001",
        "name": "Physical Interface Down (Layer 1 / Layer 2 Failure)",
        "category": "Interface",
        "severity": "CRITICAL",
        "symptoms": [
            "Interface shows 'down/down' in show interfaces brief",
            "Line protocol is down",
            "No traffic passing on the link",
        ],
        "indicators": [
            "interface down down",
            "line protocol is down",
            "is administratively down",
            "LINEPROTO-5-UPDOWN.*down",
            "LINK-3-UPDOWN.*down",
        ],
        "root_cause": (
            "The physical interface (Layer 1) or its line protocol (Layer 2) "
            "is down. Common causes: cable unplugged, speed/duplex mismatch, "
            "missing 'no shutdown', remote end shutdown, or faulty hardware. "
            "OSPF and all other protocols on this link will also fail."
        ),
        "verification_commands": [
            "show interfaces <interface>",
            "show ip interface brief",
            "show interfaces status",
        ],
        "fix_commands": [
            "interface <interface>",
            "  no shutdown",
            "! Verify cable is connected and link lights are green.",
            "! Check speed and duplex match on both ends:",
            "  duplex auto",
            "  speed auto",
            "! If still down check: show interfaces <if> counters errors",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-001", "OSPF-005"],
    },
    {
        "fault_id": "NET-002",
        "name": "IP Address Missing or Wrong on Interface",
        "category": "Interface",
        "severity": "CRITICAL",
        "symptoms": [
            "Interface is up/up but pings fail",
            "No IP address configured on interface",
            "Wrong subnet — hosts cannot reach the gateway",
        ],
        "indicators": [
            "ip address.*unassigned",
            "no ip address",
            "internet address.*wrong",
            "subnet mismatch",
            "ip address.*incorrect",
        ],
        "root_cause": (
            "The interface has no IP address configured, or the configured "
            "address/mask does not match the design subnet. Hosts on the "
            "segment will be unable to reach their default gateway, and "
            "OSPF will not advertise or receive routes for this subnet."
        ),
        "verification_commands": [
            "show ip interface brief",
            "show interfaces <interface>",
            "show run interface <interface>",
        ],
        "fix_commands": [
            "interface <interface>",
            "  ip address <correct-ip> <correct-mask>",
            "  no shutdown",
            "! Verify with: show ip interface brief",
        ],
        "causal_weight": 10,
        "triggers": [],
        "side_effects": ["OSPF-005", "NET-001"],
    },
    {
        "fault_id": "NET-003",
        "name": "Default Gateway Missing on Host / Router",
        "category": "Routing",
        "severity": "HIGH",
        "symptoms": [
            "Host can ping local subnet but not remote networks",
            "No default route in routing table",
            "ip route 0.0.0.0 0.0.0.0 missing",
        ],
        "indicators": [
            "no default route",
            "ip route 0.0.0.0.*missing",
            "gateway of last resort.*not set",
            "default gateway.*not configured",
            "0.0.0.0/0.*not present",
        ],
        "root_cause": (
            "No default route (0.0.0.0/0) is configured or learned on the "
            "router, so traffic to unknown destinations is dropped. On end "
            "hosts the default gateway IP is missing or points to the wrong "
            "router interface address."
        ),
        "verification_commands": [
            "show ip route",
            "show run | include ip route",
            "show ip route 0.0.0.0",
        ],
        "fix_commands": [
            "! This is a side effect of an OSPF adjacency failure.",
            "! Fix the OSPF root cause first — routes restore on reconvergence.",
            "! If no OSPF fault: ip route 0.0.0.0 0.0.0.0 <next-hop-ip>",
        ],
        "causal_weight": 8,
        "triggers": ["OSPF-001", "OSPF-007", "OSPF-002", "OSPF-003", "OSPF-009"],
        "side_effects": ["OSPF-005"],
    },
    {
        "fault_id": "NET-004",
        "name": "ACL Blocking Traffic (General / Non-OSPF)",
        "category": "Security",
        "severity": "HIGH",
        "symptoms": [
            "Specific traffic flows dropped while others work",
            "Deny hit counters rising on an access-list",
            "Ping or TCP connections to certain hosts fail",
        ],
        "indicators": [
            "deny.*hits",
            "access-list.*deny.*matches",
            "implicit deny all",
            "acl.*blocking",
            "permit.*missing",
            "access-group.*in",
        ],
        "root_cause": (
            "An ACL is denying traffic that should be permitted. Most "
            "commonly the ACL is missing a permit entry for specific "
            "source/destination pairs, or the implicit deny-all at the end "
            "of every ACL is blocking traffic. Check deny counters to "
            "identify what is being dropped."
        ),
        "verification_commands": [
            "show ip access-lists",
            "show run interface <interface>",
            "show ip interface <interface>",
        ],
        "fix_commands": [
            "ip access-list extended <acl-name>",
            "  permit <protocol> <source> <destination>",
            "! Ensure permit entries appear BEFORE deny entries.",
            "! Reapply the ACL after editing:",
            "interface <interface>",
            "  ip access-group <acl-name> in",
        ],
        "causal_weight": 9,
        "triggers": [],
        "side_effects": [],
    },
    {
        "fault_id": "NET-005",
        "name": "Duplex or Speed Mismatch on Ethernet Link",
        "category": "Interface",
        "severity": "HIGH",
        "symptoms": [
            "High input/output errors on interface",
            "Low throughput despite link being up",
            "CRC errors or late collisions in show interfaces",
        ],
        "indicators": [
            "duplex mismatch",
            "half.*duplex",
            "CRC.*errors",
            "input errors.*CRC",
            "late collision",
            "runts",
            "giants",
        ],
        "root_cause": (
            "One end of the link is set to half-duplex while the other is "
            "full-duplex, or the speed values differ. This causes collisions, "
            "CRC errors, and severely degraded performance even though the "
            "link shows up/up."
        ),
        "verification_commands": [
            "show interfaces <interface>",
            "show interfaces <interface> status",
        ],
        "fix_commands": [
            "interface <interface>",
            "  duplex full",
            "  speed <100|1000|auto>",
            "! Set identical values on BOTH ends.",
            "! 'duplex auto' and 'speed auto' is the safest default.",
        ],
        "causal_weight": 7,
        "triggers": [],
        "side_effects": [],
    },
    {
        "fault_id": "NET-006",
        "name": "DHCP Server Unreachable / No IP Address Assigned",
        "category": "DHCP",
        "severity": "HIGH",
        "symptoms": [
            "Hosts receive 169.254.x.x APIPA address",
            "DHCP DISCOVER sent but no OFFER received",
            "ip helper-address missing on router interface",
        ],
        "indicators": [
            "169.254",
            "APIPA",
            "no ip helper-address",
            "DHCP.*no response",
            "helper address unreachable",
            "DHCP-6-ADDRESS_ASSIGN.*failed",
            "dhcp.*timeout",
        ],
        "root_cause": (
            "The DHCP server is not reachable. Either the router interface "
            "facing the client subnet is missing 'ip helper-address', the "
            "helper address points to the wrong server IP, or the DHCP "
            "server itself is down or has no available addresses in the pool."
        ),
        "verification_commands": [
            "show run interface <interface>",
            "show ip dhcp binding",
            "show ip dhcp pool",
            "debug ip dhcp server events",
        ],
        "fix_commands": [
            "interface <client-facing-interface>",
            "  ip helper-address <dhcp-server-ip>",
            "! Verify the DHCP pool exists on the server:",
            "ip dhcp pool <pool-name>",
            "  network <subnet> <mask>",
            "  default-router <gateway-ip>",
            "  dns-server <dns-ip>",
        ],
        "causal_weight": 8,
        "triggers": [],
        "side_effects": [],
    },
    {
        "fault_id": "NET-007",
        "name": "DNS Resolution Failure",
        "category": "DNS",
        "severity": "MEDIUM",
        "symptoms": [
            "Ping by hostname fails but ping by IP works",
            "DNS lookup failed in syslog",
            "no ip domain-lookup configured (disabled)",
        ],
        "indicators": [
            "DNS lookup failed",
            "no ip domain-lookup",
            "dns.*unreachable",
            "name resolution.*failed",
            "Translating.*Unknown",
            "% Unrecognized host",
        ],
        "root_cause": (
            "DNS resolution is failing because the DNS server is "
            "unreachable, the wrong server IP is configured, or DNS "
            "lookup is disabled with 'no ip domain-lookup'. On a Cisco "
            "router, 'no ip domain-lookup' prevents CLI hostname "
            "resolution from slowing down but also breaks any "
            "application relying on DNS."
        ),
        "verification_commands": [
            "show run | include ip domain",
            "show hosts",
            "ping <dns-server-ip>",
        ],
        "fix_commands": [
            "ip domain-lookup",
            "ip name-server <dns-server-ip>",
            "! Verify connectivity to DNS server with: ping <dns-server-ip>",
        ],
        "causal_weight": 5,
        "triggers": [],
        "side_effects": [],
    },
    {
        "fault_id": "NET-008",
        "name": "VLAN Not Allowed or Pruned on Trunk",
        "category": "Switching",
        "severity": "HIGH",
        "symptoms": [
            "Hosts in specific VLAN cannot reach hosts in other VLANs",
            "VLAN missing from 'VLANs allowed and active in management domain'",
            "Traffic for affected VLAN silently dropped at trunk",
        ],
        "indicators": [
            "vlan not allowed on trunk",
            "VLAN.*not active",
            "VLAN.*pruned",
            "native VLAN mismatch",
            "CDP-4-NATIVE_VLAN_MISMATCH",
            "vlan.*not.*trunk",
            "allowed.*vlan.*missing",
        ],
        "root_cause": (
            "The VLAN is not in the allowed VLAN list on one or both ends "
            "of the trunk, has been pruned, or is not created in the VLAN "
            "database. Native VLAN mismatch (CDP-4-NATIVE_VLAN_MISMATCH) "
            "can also cause tagged/untagged frame confusion and loops."
        ),
        "verification_commands": [
            "show interfaces trunk",
            "show vlan brief",
            "show spanning-tree vlan <vlan-id>",
        ],
        "fix_commands": [
            "interface <trunk-interface>",
            "  switchport trunk allowed vlan add <vlan-id>",
            "! Ensure VLAN exists in the database:",
            "vlan <vlan-id>",
            "  name <vlan-name>",
            "! Fix native VLAN mismatch (must match on both ends):",
            "  switchport trunk native vlan <correct-vlan>",
        ],
        "causal_weight": 8,
        "triggers": [],
        "side_effects": [],
    },
]


# ──────────────────────────────────────────────────────────────────────
# KnowledgeBase class
# ──────────────────────────────────────────────────────────────────────

class KnowledgeBase:
    """SQLite-backed fault-pattern knowledge base."""

    COL_ORDER = [
        'fault_id', 'name', 'category', 'severity',
        'symptoms', 'indicators', 'root_cause',
        'verification_commands', 'fix_commands',
        'causal_weight', 'triggers', 'side_effects',
    ]

    def __init__(self, db_path: str = "fault_engine.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()
        self._seed_defaults()

    # ------------------------------------------------------------------
    def _init_schema(self) -> None:
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS fault_patterns (
                fault_id            TEXT PRIMARY KEY,
                name                TEXT NOT NULL,
                category            TEXT NOT NULL,
                severity            TEXT NOT NULL,
                symptoms            TEXT NOT NULL,
                indicators          TEXT NOT NULL,
                root_cause          TEXT NOT NULL,
                verification_commands TEXT NOT NULL,
                fix_commands        TEXT NOT NULL,
                causal_weight       INTEGER DEFAULT 5,
                triggers            TEXT DEFAULT '[]',
                side_effects        TEXT DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS analysis_sessions (
                session_id   INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                device_name  TEXT,
                input_hash   TEXT,
                findings_json TEXT,
                report_text  TEXT
            );

            CREATE TABLE IF NOT EXISTS benchmark_results (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                scenario_name  TEXT NOT NULL,
                expected_faults TEXT NOT NULL,
                detected_faults TEXT NOT NULL,
                true_positives  INTEGER DEFAULT 0,
                false_positives INTEGER DEFAULT 0,
                false_negatives INTEGER DEFAULT 0,
                precision       REAL DEFAULT 0,
                recall          REAL DEFAULT 0,
                f1_score        REAL DEFAULT 0,
                timestamp       TEXT
            );
        """)
        self.conn.commit()

    # ------------------------------------------------------------------
    def _seed_defaults(self) -> None:
        cur = self.conn.cursor()
        for fault in DEFAULT_FAULTS:
            cur.execute(
                f"INSERT OR REPLACE INTO fault_patterns VALUES "
                f"({','.join(['?']*12)})",
                (
                    fault['fault_id'],
                    fault['name'],
                    fault['category'],
                    fault['severity'],
                    json.dumps(fault['symptoms']),
                    json.dumps(fault['indicators']),
                    fault['root_cause'],
                    json.dumps(fault['verification_commands']),
                    json.dumps(fault['fix_commands']),
                    fault['causal_weight'],
                    json.dumps(fault.get('triggers', [])),
                    json.dumps(fault.get('side_effects', [])),
                )
            )
        self.conn.commit()
    def get_all_faults(self) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT * FROM fault_patterns ORDER BY fault_id ASC"
        )
        return [self._row_to_dict(r) for r in cur.fetchall()]

    def get_fault_by_id(self, fault_id: str) -> Optional[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT * FROM fault_patterns WHERE fault_id=?", (fault_id,)
        )
        row = cur.fetchone()
        return self._row_to_dict(row) if row else None

    def get_faults_by_category(self, category: str) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT * FROM fault_patterns WHERE category=?", (category,)
        )
        return [self._row_to_dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save_session(
        self,
        device_name: str,
        input_hash: str,
        findings: List[Dict],
        report: str,
    ) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO analysis_sessions
               (timestamp, device_name, input_hash, findings_json, report_text)
               VALUES (?,?,?,?,?)""",
            (
                datetime.now().isoformat(),
                device_name,
                input_hash,
                json.dumps(findings),
                report,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore

    def get_sessions(self) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT session_id,timestamp,device_name FROM analysis_sessions "
            "ORDER BY timestamp DESC"
        )
        cols = ['session_id', 'timestamp', 'device_name']
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    def save_benchmark(
        self,
        scenario_name: str,
        expected: List[str],
        detected: List[str],
    ) -> None:
        tp = len(set(expected) & set(detected))
        fp = len(set(detected) - set(expected))
        fn = len(set(expected) - set(detected))
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1        = (2 * precision * recall / (precision + recall)
                     if (precision + recall) > 0 else 0.0)
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO benchmark_results
               (scenario_name, expected_faults, detected_faults,
                true_positives, false_positives, false_negatives,
                precision, recall, f1_score, timestamp)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                scenario_name,
                json.dumps(expected),
                json.dumps(detected),
                tp, fp, fn,
                round(precision, 3),
                round(recall, 3),
                round(f1, 3),
                datetime.now().isoformat(),
            ),
        )
        self.conn.commit()

    def get_benchmark_results(self) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT * FROM benchmark_results ORDER BY timestamp DESC"
        )
        cols = [
            'id', 'scenario_name', 'expected_faults', 'detected_faults',
            'true_positives', 'false_positives', 'false_negatives',
            'precision', 'recall', 'f1_score', 'timestamp',
        ]
        rows = []
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            d['expected_faults'] = json.loads(d['expected_faults'])
            d['detected_faults'] = json.loads(d['detected_faults'])
            rows.append(d)
        return rows

    # ------------------------------------------------------------------
    def _row_to_dict(self, row) -> Dict:
        d = dict(zip(self.COL_ORDER, row))
        for field in ('symptoms', 'indicators', 'verification_commands',
                      'fix_commands', 'triggers', 'side_effects'):
            d[field] = json.loads(d[field])
        return d
