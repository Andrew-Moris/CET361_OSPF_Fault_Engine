"""
OSPF Fault Engine - CET361 PT Topology Demo Scenarios
CET361 Routing and Switching - Project 2

All scenarios are populated with REAL Packet Tracer CLI output
captured from the injected CET361 - Injected.pkt topology.

Topology:
  R1-CORE (1.1.1.1) --Area 0-- R2-ABR (2.2.2.2) --Area 1-- R3 (3.3.3.3)
                                                   |
                                                   +--Area 1-- R4 (4.4.4.4)

Scenarios (real PT output captured May 2026):
  Scenario 1 : R4 area mismatch                     -> OSPF-001
  Scenario 2 : R2-ABR passive-interface default      -> OSPF-007
  Scenario 3 : R3 hello-interval 5                  -> OSPF-002
  Scenario 4 : R1-CORE MD5 auth one-side            -> OSPF-003
  Scenario 5 : R4 area 1 stub mismatch (E-bit)      -> OSPF-009
  Scenario 6 : R2-ABR passive + R4 area 2 mismatch  -> OSPF-007 + OSPF-001
"""

SCENARIOS: dict = {

    # =======================================================================
    # Scenario 2 - R2-ABR Passive-Interface Default (All Neighbors Drop)
    # Trigger    : OSPF-007
    # Inject     : R2-ABR(config-router)# passive-interface default
    # Symptom    : All 3 OSPF neighbors (R1, R3, R4) drop to DOWN instantly
    #              R2-ABR Gi0/0 shows "No Hellos (Passive interface)"
    #              R1-CORE neighbor table is empty
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 2 - R2-ABR Passive-Interface Default (All Neighbors Lost)": {
        "description": (
            "passive-interface default applied on R2-ABR (the ABR). "
            "All three OSPF adjacencies (R1-CORE, R3, R4) drop to DOWN "
            "simultaneously. R2-ABR Gi0/0 reports 'No Hellos (Passive "
            "interface)'. R1-CORE neighbor table is completely empty. "
            "The entire inter-area OSPF domain loses reachability."
        ),
        "hidden_faults":     ["OSPF-007", "OSPF-002"],
        "expected_triggers": ["OSPF-007"],

        "inputs": {
            "ospf_neighbor": """\
R2-ABR#show ip ospf neighbor

R2-ABR#
R1-CORE#show ip ospf neighbor

R1-CORE#
""",
            "ospf_detail": """\
R2-ABR#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.12.2/30, Area 0
  Process ID 1, Router ID 2.2.2.2, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State WAITING, Priority 1
  No designated router on this network
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    No Hellos (Passive interface)
  Index 2/2, flood queue length 0
  Next 0x0(0)/0x0(0)
  Last flood scan length is 1, maximum is 1
  Last flood scan time is 0 msec, maximum is 0 msec
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R2-ABR#
R1-CORE#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.12.1/30, Area 0
  Process ID 1, Router ID 1.1.1.1, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 1.1.1.1, Interface address 10.0.12.1
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:02
  Index 2/2, flood queue length 0
  Next 0x0(0)/0x0(0)
  Last flood scan length is 1, maximum is 1
  Last flood scan time is 0 msec, maximum is 0 msec
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R1-CORE#
""",
            "syslog": """\
00:26:10: %OSPF-5-ADJCHG: Process 1, Nbr 1.1.1.1 on GigabitEthernet0/0 from EXSTART to DOWN, Neighbor Down: Interface down or detached
00:26:10: %OSPF-5-ADJCHG: Process 1, Nbr 3.3.3.3 on GigabitEthernet0/1 from EXSTART to DOWN, Neighbor Down: Interface down or detached
00:26:10: %OSPF-5-ADJCHG: Process 1, Nbr 4.4.4.4 on GigabitEthernet0/2 from EXSTART to DOWN, Neighbor Down: Interface down or detached
00:26:55: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from EXSTART to DOWN, Neighbor Down: Dead timer expired
00:26:55: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from EXSTART to DOWN, Neighbor Down: Interface down or detached
""",
            "running_config": """\
R2-ABR#show running-config | section router ospf
router ospf 1
 router-id 2.2.2.2
 log-adjacency-changes
 passive-interface default
 network 10.0.12.0 0.0.0.3 area 0
 network 2.2.2.2 0.0.0.0 area 0
 network 10.0.23.0 0.0.0.3 area 1
 network 10.0.24.0 0.0.0.3 area 1
R2-ABR#
R1-CORE#show running-config | section router ospf
router ospf 1
 router-id 1.1.1.1
 log-adjacency-changes
 passive-interface GigabitEthernet0/1
 network 10.0.12.0 0.0.0.3 area 0
 network 192.168.1.0 0.0.0.255 area 0
 network 1.1.1.1 0.0.0.0 area 0
R1-CORE#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

    # =======================================================================
    # Scenario 5 - R4 Stub Area Mismatch
    # Trigger    : OSPF-009
    # Inject     : R4(config-router)# area 1 stub   (R2-ABR NOT configured stub)
    # Symptom    : Hello E-bit mismatch -> "Adjacency forced to reset"
    #              R4 neighbor table empty; R2-ABR missing 4.4.4.4
    #              'show ip ospf' on R4 shows "It is a stub area"
    # Note       : ip mtu is not simulated in Packet Tracer; stub mismatch
    #              produces an equivalent EXSTART/reset condition
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 5 - R4 OSPF Stub Area Mismatch (E-bit Hello Conflict)": {
        "description": (
            "area 1 stub applied on R4 only — R2-ABR is NOT configured as "
            "stub. Hello E-bit mismatch causes R4 adjacency to immediately "
            "reset. R4 neighbor table is empty; R2-ABR shows only R1-CORE "
            "and R3 as FULL — 4.4.4.4 is absent. 'show ip ospf' on R4 "
            "confirms '1 stub' area and '0 normal'. PC4 loses all "
            "reachability."
        ),
        "hidden_faults":     ["OSPF-009"],
        "expected_triggers": ["OSPF-009"],

        "inputs": {
            "ospf_neighbor": """\
R4#show ip ospf neighbor

R4#
R2-ABR#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
1.1.1.1           1   FULL/BDR        00:00:32    10.0.12.1       GigabitEthernet0/0
3.3.3.3           1   FULL/DR         00:00:33    10.0.23.2       GigabitEthernet0/1
R2-ABR#
""",
            "ospf_detail": """\
R4#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.24.2/30, Area 1
  Process ID 1, Router ID 4.4.4.4, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 4.4.4.4, Interface address 10.0.24.2
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:01
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R4#
R4#show ip ospf

 Routing Process "ospf 1" with ID 4.4.4.4
 Number of areas in this router is 1. 0 normal 1 stub 0 nssa
    Area 1
        Number of interfaces in this area is 3
        It is a stub area
        Area has no authentication
        SPF algorithm executed 7 times
R4#
""",
            "syslog": """\
00:25:32: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from 2WAY to DOWN, Neighbor Down: Adjacency forced to reset
00:25:32: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from 2WAY to DOWN, Neighbor Down: Interface down or detached
""",
            "running_config": """\
R4#show running-config | section router ospf
router ospf 1
 router-id 4.4.4.4
 log-adjacency-changes
 area 1 stub
 passive-interface GigabitEthernet0/1
 network 10.0.24.0 0.0.0.3 area 1
 network 172.16.4.0 0.0.0.255 area 1
 network 4.4.4.4 0.0.0.0 area 1
R4#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

    # =======================================================================
    # Scenario 4 - R1-CORE OSPF MD5 Authentication Mismatch
    # Trigger    : OSPF-003
    # Inject     : R1-CORE(config-if Gi0/0)# ip ospf authentication message-digest
    #              R1-CORE(config-if Gi0/0)# ip ospf message-digest-key 1 md5 cisco
    # Symptom    : R1-CORE sends MD5-signed hellos; R2-ABR expects no auth
    #              Dead timer expires on R1-CORE after ~40s
    #              R2-ABR shows only R3 and R4 FULL — 1.1.1.1 absent
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 4 - R1-CORE OSPF Authentication Mismatch (MD5)": {
        "description": (
            "MD5 OSPF authentication enabled on R1-CORE Gi0/0 only. "
            "R1-CORE sends MD5-signed hellos but R2-ABR has no authentication "
            "configured. R1-CORE briefly stays FULL then drops to DOWN after "
            "dead timer expires (40s). R2-ABR shows R3 and R4 FULL but "
            "1.1.1.1 is absent. R1-CORE Gi0/0 shows 'Message digest "
            "authentication enabled, Youngest key id is 1'."
        ),
        "hidden_faults":     ["OSPF-003", "OSPF-002"],
        "expected_triggers": ["OSPF-003"],

        "inputs": {
            "ospf_neighbor": """\
R2-ABR#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
3.3.3.3           1   FULL/DR         00:00:36    10.0.23.2       GigabitEthernet0/1
4.4.4.4           1   FULL/DR         00:00:36    10.0.24.2       GigabitEthernet0/2
R2-ABR#
R1-CORE#show ip ospf neighbor

R1-CORE#
""",
            "ospf_detail": """\
R1-CORE#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.12.1/30, Area 0
  Process ID 1, Router ID 1.1.1.1, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DROTHER, Priority 1
  Designated Router (ID) 2.2.2.2, Interface address 10.0.12.2
  Backup Designated Router (ID) 2.2.2.2, Interface address 10.0.12.2
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:07
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
  Message digest authentication enabled
    Youngest key id is 1
R1-CORE#
R2-ABR#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.12.2/30, Area 0
  Process ID 1, Router ID 2.2.2.2, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 2.2.2.2, Interface address 10.0.12.2
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:05
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R2-ABR#
""",
            "syslog": """\
00:26:10: %OSPF-4-BADAUTH: Bad authentication from 10.0.12.2, on interface GigabitEthernet0/0, pkt type Hello
00:26:45: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from FULL to DOWN, Neighbor Down: Dead timer expired
""",
            "running_config": """\
R1-CORE#show running-config | section interface GigabitEthernet0/0
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 cisco
 duplex auto
 speed auto
R1-CORE#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

    # =======================================================================
    # Scenario 3 - R3 Hello/Dead Timer Mismatch
    # Trigger    : OSPF-002
    # Inject     : R3(config-if Gi0/0)# ip ospf hello-interval 5
    # Symptom    : R3 Hello=5s, R2-ABR Hello=10s -> Dead timer expires on R3
    #              R2-ABR drops 3.3.3.3 after 40s dead interval
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 3 - R3 Hello/Dead Timer Mismatch on Gi0/0": {
        "description": (
            "ip ospf hello-interval 5 applied on R3 Gi0/0. R3 sends hellos "
            "every 5s but R2-ABR still expects them every 10s. R3's dead "
            "timer expires (Dead=40s, no hello from R2 within 40s from R3's "
            "perspective) and adjacency drops. R2-ABR neighbor table shows "
            "only R1-CORE and R4 FULL — 3.3.3.3 is absent. R2-ABR Gi0/1 "
            "shows Hello 10 while R3 Gi0/0 shows Hello 5."
        ),
        "hidden_faults":     ["OSPF-002"],
        "expected_triggers": ["OSPF-002"],

        "inputs": {
            "ospf_neighbor": """\
R2-ABR#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
1.1.1.1           1   FULL/BDR        00:00:35    10.0.12.1       GigabitEthernet0/0
4.4.4.4           1   FULL/DR         00:00:35    10.0.24.2       GigabitEthernet0/2
R2-ABR#
""",
            "ospf_detail": """\
R3#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.23.2/30, Area 1
  Process ID 1, Router ID 3.3.3.3, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 3.3.3.3, Interface address 10.0.23.2
  Backup Designated Router (ID) 2.2.2.2, Interface address 10.0.23.1
  Timer intervals configured, Hello 5, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:01
  Neighbor Count is 1, Adjacent neighbor count is 1
    Adjacent with neighbor 2.2.2.2  (Backup Designated Router)
  Suppress hello for 0 neighbor(s)
R3#
R2-ABR#show ip ospf interface GigabitEthernet0/1

GigabitEthernet0/1 is up, line protocol is up
  Internet address is 10.0.23.1/30, Area 1
  Process ID 1, Router ID 2.2.2.2, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 2.2.2.2, Interface address 10.0.23.1
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:04
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R2-ABR#
""",
            "syslog": """\
00:26:48: %OSPF-5-ADJCHG: Process 1, Nbr 3.3.3.3 on GigabitEthernet0/1 from FULL to DOWN, Neighbor Down: Dead timer expired
00:26:48: %OSPF-5-ADJCHG: Process 1, Nbr 3.3.3.3 on GigabitEthernet0/1 from FULL to DOWN, Neighbor Down: Interface down or detached
""",
            "running_config": """\
R3#show running-config | section interface GigabitEthernet0/0
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip ospf hello-interval 5
 duplex auto
 speed auto
R3#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

    # =======================================================================
    # Scenario 1 - R4 OSPF Area Mismatch
    # Trigger    : OSPF-001
    # Inject     : R4(config-router)# no network 10.0.24.0 0.0.0.3 area 1
    #              R4(config-router)# network 10.0.24.0 0.0.0.3 area 2
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 1 - R4 OSPF Area Mismatch (Wrong Network Area Statement)": {
        "description": (
            "R4 network statement placed in area 2 instead of area 1. "
            "R4 sends hellos with area-id 2 on Gi0/0 while R2-ABR expects "
            "area-id 1. R4 drops to DOWN immediately. R2-ABR neighbor table "
            "shows only R1-CORE and R3 — 4.4.4.4 is absent. PC4 loses all "
            "reachability to the rest of the network."
        ),
        "hidden_faults":     ["OSPF-001"],
        "expected_triggers": ["OSPF-001"],

        "inputs": {
            "ospf_neighbor": """\
R4#show ip ospf neighbor

R4#
R2-ABR#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
1.1.1.1           1   FULL/BDR        00:00:34    10.0.12.1       GigabitEthernet0/0
3.3.3.3           1   FULL/DR         00:00:34    10.0.23.2       GigabitEthernet0/1
R2-ABR#
""",
            "ospf_detail": """\
R4#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.24.2/30, Area 2
  Process ID 1, Router ID 4.4.4.4, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 4.4.4.4, Interface address 10.0.24.2
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:00
  Index 3/3, flood queue length 0
  Next 0x0(0)/0x0(0)
  Last flood scan length is 1, maximum is 1
  Last flood scan time is 0 msec, maximum is 0 msec
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R4#
R2-ABR#show ip ospf interface GigabitEthernet0/2

GigabitEthernet0/2 is up, line protocol is up
  Internet address is 10.0.24.1/30, Area 1
  Process ID 1, Router ID 2.2.2.2, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Designated Router (ID) 2.2.2.2, Interface address 10.0.24.1
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    Hello due in 00:00:05
  Index 4/4, flood queue length 0
  Next 0x0(0)/0x0(0)
  Last flood scan length is 1, maximum is 1
  Last flood scan time is 0 msec, maximum is 0 msec
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R2-ABR#
""",
            "syslog": """\
00:25:43: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from 2WAY to DOWN, Neighbor Down: Interface down or detached
""",
            "running_config": """\
R4#show running-config | section router ospf
router ospf 1
 router-id 4.4.4.4
 log-adjacency-changes
 passive-interface GigabitEthernet0/1
 network 172.16.4.0 0.0.0.255 area 1
 network 4.4.4.4 0.0.0.0 area 1
 network 10.0.24.0 0.0.0.3 area 2
R4#
R2-ABR#show running-config | section router ospf
router ospf 1
 router-id 2.2.2.2
 log-adjacency-changes
 network 10.0.12.0 0.0.0.3 area 0
 network 2.2.2.2 0.0.0.0 area 0
 network 10.0.23.0 0.0.0.3 area 1
 network 10.0.24.0 0.0.0.3 area 1
R2-ABR#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

    # =======================================================================
    # Scenario 6 - Multi-Fault: R2-ABR Passive-Default + R4 Area Mismatch
    # Triggers   : OSPF-007 (R2-ABR passive) + OSPF-001 (R4 area 2)
    # Inject     : R2-ABR(config-router)# passive-interface default
    #              R4(config-router)# network 10.0.24.0 0.0.0.3 area 2
    # Symptom    : All 3 adjacencies drop instantly on R2-ABR
    #              R4 also has no neighbor (area mismatch compound fault)
    #              Engine must rank BOTH triggers above side-effects
    # Real PT output captured from CET361.pkt - May 2026
    # =======================================================================
    "Scenario 6 - Multi-Fault Topology (R2-ABR Passive + R4 Area Mismatch)": {
        "description": (
            "Two independent OSPF faults injected simultaneously. "
            "R2-ABR has passive-interface default — all three adjacencies "
            "(R1-CORE, R3, R4) drop to DOWN at once. R4 also has its "
            "network statement in area 2 instead of area 1. R2-ABR and "
            "R1-CORE neighbor tables are completely empty. Engine must "
            "identify OSPF-007 and OSPF-001 as the two root-cause triggers."
        ),
        "hidden_faults":     ["OSPF-007", "OSPF-001"],
        "expected_triggers": ["OSPF-007", "OSPF-001"],

        "inputs": {
            "ospf_neighbor": """\
R2-ABR#show ip ospf neighbor

R2-ABR#
R1-CORE#show ip ospf neighbor

R1-CORE#
""",
            "ospf_detail": """\
R4#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.24.2/30, Area 2
  Process ID 1, Router ID 4.4.4.4, Network Type BROADCAST, Cost: 1
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
  Neighbor Count is 0, Adjacent neighbor count is 0
R4#
R2-ABR#show ip ospf interface GigabitEthernet0/0

GigabitEthernet0/0 is up, line protocol is up
  Internet address is 10.0.12.2/30, Area 0
  Process ID 1, Router ID 2.2.2.2, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State WAITING, Priority 1
  No designated router on this network
  No backup designated router on this network
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    No Hellos (Passive interface)
  Neighbor Count is 0, Adjacent neighbor count is 0
  Suppress hello for 0 neighbor(s)
R2-ABR#
""",
            "syslog": """\
00:26:07: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from EXSTART to DOWN, Neighbor Down: Interface down or detached
00:25:58: %OSPF-5-ADJCHG: Process 1, Nbr 1.1.1.1 on GigabitEthernet0/0 from 2WAY to DOWN, Neighbor Down: Interface down or detached
00:25:58: %OSPF-5-ADJCHG: Process 1, Nbr 3.3.3.3 on GigabitEthernet0/1 from 2WAY to DOWN, Neighbor Down: Interface down or detached
00:25:58: %OSPF-5-ADJCHG: Process 1, Nbr 4.4.4.4 on GigabitEthernet0/2 from 2WAY to DOWN, Neighbor Down: Interface down or detached
""",
            "running_config": """\
R2-ABR#show running-config | section router ospf
router ospf 1
 router-id 2.2.2.2
 log-adjacency-changes
 passive-interface default
 network 10.0.12.0 0.0.0.3 area 0
 network 2.2.2.2 0.0.0.0 area 0
 network 10.0.23.0 0.0.0.3 area 1
 network 10.0.24.0 0.0.0.3 area 1
R2-ABR#
R1-CORE#show running-config | section router ospf
router ospf 1
 router-id 1.1.1.1
 log-adjacency-changes
 passive-interface GigabitEthernet0/1
 network 10.0.12.0 0.0.0.3 area 0
 network 192.168.1.0 0.0.0.255 area 0
 network 1.1.1.1 0.0.0.0 area 0
R1-CORE#
R4#show running-config | section router ospf
router ospf 1
 router-id 4.4.4.4
 log-adjacency-changes
 passive-interface GigabitEthernet0/1
 network 172.16.4.0 0.0.0.255 area 1
 network 4.4.4.4 0.0.0.0 area 1
 network 10.0.24.0 0.0.0.3 area 2
R4#
""",
            "ip_route":        "",
            "interface_status":"",
            "interfaces_trunk":"",
            "acl_counters":    "",
            "dhcp_relay":      "",
        },
    },

}
