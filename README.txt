======================================================================
OSPF Fault Engine - README
CET361 Routing and Switching - Project 2
Team Submission
Last Updated: May 2026
======================================================================

PROJECT OVERVIEW
----------------
The OSPF Fault Engine is a Python-based network troubleshooting tool
that reads Cisco IOS show-command outputs and syslog evidence from a
real Packet Tracer topology, identifies the OSPF root cause of an
adjacency or routing failure, and recommends the verification and
fix commands needed to repair it.

Scope: Primary focus on OSPF (13 patterns) plus general
       network faults (8 patterns) covering interface/IP, default
       routing, ACL blocking, duplex/CRC errors, DHCP relay, DNS
       resolution, and VLAN trunk issues. Total: 21 fault patterns
       across OSPF, Interface, Routing, Security, DHCP, DNS, and
       Switching categories.

----------------------------------------------------------------------
FOLDER STRUCTURE
----------------------------------------------------------------------

  CET361_OSPF_Fault_Engine/
  +-- README.txt                              (this file)
  +-- 01_Source_Code/
  |   +-- app.py                              (Streamlit web application)
  |   +-- fault_parser.py                     (Cisco IOS output parser)
  |   +-- reasoning_engine.py                 (Core analysis / ranking)
  |   +-- knowledge_base.py                   (SQLite KB - 13 OSPF + 8 non-OSPF patterns)
  |   +-- timeline_generator.py               (Plotly timeline + Graphviz)
  |   +-- report_generator.py                 (TXT / HTML report export)
  |   +-- scenarios.py                        (6 OSPF demo scenarios with real PT output)
  |   +-- fault_engine.db                     (Auto-generated SQLite DB)
  |   +-- requirements.txt                    (Python dependencies)
  +-- 02_Configuration_and_Topology_Files/
  |   +-- topology_description.txt            (Lab topology documentation)
  |   +-- packet_tracer_topology/
  |   |   +-- CET361.pkt                      (Clean baseline - all neighbors FULL)
  |   |   +-- r1_core_config.txt              (R1-CORE IOS configuration)
  |   |   +-- r2_abr_config.txt               (R2-ABR IOS configuration)
  |   |   +-- r3_config.txt                   (R3 IOS configuration)
  |   |   +-- r4_config.txt                   (R4 IOS configuration)
  |   |   +-- sw1_config.txt                  (SW1 IOS configuration)
  |   |   +-- sw2_config.txt                  (SW2 IOS configuration)
  |   |   +-- SETUP_GUIDE.txt                 (Step-by-step PT build guide)
  |   |   +-- VERIFICATION_COMMANDS.txt       (Commands to verify each fault)
  |   +-- Scenario_01_R4_Area_Mismatch/
  |   |   +-- R4_Area_Mismatch.pkt            (PT file with fault injected)
  |   |   +-- INJECT_COMMANDS.txt             (Commands to inject the fault)
  |   |   +-- FIX_COMMANDS.txt                (Commands to repair the fault)
  |   |   +-- VERIFICATION_OUTPUT.txt         (Real PT CLI evidence - May 2026)
  |   +-- Scenario_02_R2ABR_Passive_Interface/
  |   |   +-- R2ABR_Passive_Interface.pkt     (PT file with fault injected)
  |   |   +-- INJECT_COMMANDS.txt
  |   |   +-- FIX_COMMANDS.txt
  |   |   +-- VERIFICATION_OUTPUT.txt
  |   +-- Scenario_03_R3_Timer_Mismatch/
  |   |   +-- R3_Timer_Mismatch.pkt           (PT file with fault injected)
  |   |   +-- INJECT_COMMANDS.txt
  |   |   +-- FIX_COMMANDS.txt
  |   |   +-- VERIFICATION_OUTPUT.txt
  |   +-- Scenario_04_R1_Auth_Mismatch/
  |   |   +-- R1_Auth_Mismatch.pkt            (PT file with fault injected)
  |   |   +-- INJECT_COMMANDS.txt
  |   |   +-- FIX_COMMANDS.txt
  |   |   +-- VERIFICATION_OUTPUT.txt
  |   +-- Scenario_05_R4_Stub_Mismatch/
  |   |   +-- R4_Stub_Mismatch.pkt            (PT file with fault injected)
  |   |   +-- INJECT_COMMANDS.txt
  |   |   +-- FIX_COMMANDS.txt
  |   |   +-- VERIFICATION_OUTPUT.txt
  |   +-- Scenario_06_Multi_Fault/
  |       +-- Multi_Fault.pkt                 (PT file with both faults injected)
  |       +-- INJECT_COMMANDS.txt
  |       +-- FIX_COMMANDS.txt
  |       +-- VERIFICATION_OUTPUT.txt
  +-- 03_Testing_Evidence/
  |   +-- test_scenarios.py                   (Automated unit tests)
  |   +-- topology_test.py                    (5-fault topology integration)
  |   +-- benchmark.py                        (Accuracy measurement tool)
  |   +-- benchmark_results.txt               (Latest benchmark output)
  |   +-- screenshots/                        (6 app screenshots - one per scenario)
  +-- 04_Documentation_PDF/
  +-- 05_Presentation/

----------------------------------------------------------------------
HOW TO RUN
----------------------------------------------------------------------

STEP 1 - Install Python 3.9+
  https://www.python.org/downloads/

STEP 2 - Install dependencies
    cd CET361_OSPF_Fault_Engine\01_Source_Code
    pip install -r requirements.txt

STEP 3 - Launch the web application
    streamlit run app.py
  The browser will open automatically at http://localhost:8501

STEP 4 - Use the application
  Analyze tab:
    1. Click "Load a Demo Scenario" and choose one of the 6 OSPF scenarios.
    2. Click "Run Analysis".
    3. View ranked OSPF root causes, evidence, and fix commands.
    4. Download the text or HTML fault report.

  Benchmark tab:
    Click "Run All Scenarios" to test all 6 OSPF cases and view
    precision / recall / F1 accuracy metrics.

  Knowledge Base tab:
    Browse all 21 fault patterns (13 OSPF + 8 non-OSPF) stored in SQLite.

  Timeline tab:
    View the Plotly interactive timeline and Graphviz causal-chain
    diagram for the analysed scenario.

----------------------------------------------------------------------
HOW TO RUN THE TESTS (command line)
----------------------------------------------------------------------

  From the 03_Testing_Evidence folder:

    python test_scenarios.py     (unit tests, 6/6 OSPF scenarios)
    python topology_test.py      (5-fault topology integration test)
    python benchmark.py          (precision / recall / F1 to file)

----------------------------------------------------------------------
TOPOLOGY SUMMARY
----------------------------------------------------------------------

  Real Packet Tracer 8.x topology (4 OSPF routers, no L2 switches):

    R1-CORE  (RID 1.1.1.1)  - Core router, OSPF Area 0
    R2-ABR   (RID 2.2.2.2)  - Area Border Router (Area 0 + Area 1)
    R3       (RID 3.3.3.3)  - Internal router, OSPF Area 1
    R4       (RID 4.4.4.4)  - Internal router, OSPF Area 1

  PCs:  PC1 (192.168.1.0/24 on R1-CORE)
        PC3 (172.16.3.0/24 on R3)
        PC4 (172.16.4.0/24 on R4)

  OSPF Links (direct router-to-router, /30 point-to-point):
    R1-CORE Gi0/0 ---- R2-ABR Gi0/0   10.0.12.0/30  Area 0
    R2-ABR  Gi0/1 ---- R3     Gi0/0   10.0.23.0/30  Area 1
    R2-ABR  Gi0/2 ---- R4     Gi0/0   10.0.24.0/30  Area 1

----------------------------------------------------------------------
TECHNOLOGY STACK
----------------------------------------------------------------------

  Python 3.9+     Core language
  Streamlit       Web UI framework
  SQLite3         Knowledge-base storage
  Plotly          Interactive timeline charts
  Graphviz        Causal-chain diagram (rendered inside Streamlit)
  re              Regex-based evidence extraction
  dataclasses     Typed evidence/finding objects

----------------------------------------------------------------------
KNOWLEDGE BASE - 21 FAULT PATTERNS (13 OSPF + 8 NON-OSPF)
----------------------------------------------------------------------

  OSPF Patterns:
  ID          Name                                            Severity
  ----------  ----------------------------------------------  --------
  OSPF-001    OSPF Area Mismatch                              CRITICAL
  OSPF-004    OSPF Blocked by ACL                             CRITICAL
  OSPF-007    OSPF Passive Interface Blocking Adjacency       CRITICAL
  OSPF-008    OSPF Network Statement Missing or Wrong         CRITICAL
  OSPF-002    OSPF Hello/Dead Timer Mismatch                  HIGH
  OSPF-003    OSPF Authentication Mismatch                    HIGH
  OSPF-005    Missing OSPF Routes in Routing Table            HIGH
  OSPF-006    OSPF MTU Mismatch                               HIGH
  OSPF-009    OSPF Stub Area Type Mismatch (Stub vs NSSA)     HIGH
  OSPF-010    OSPF Duplicate Router-ID                        HIGH
  OSPF-011    OSPF Redistribution Missing / Route-Map Filter  HIGH
  OSPF-012    OSPF Neighbour Stuck in 2-WAY (P2P Mismatch)    MEDIUM
  OSPF-013    OSPF Summarisation Discard Route Black-Hole     MEDIUM

  Non-OSPF Patterns:
  ID          Name                                            Severity
  ----------  ----------------------------------------------  --------
  NET-001     Physical Interface Down (L1/L2 Failure)         CRITICAL
  NET-002     IP Address Missing or Wrong on Interface        CRITICAL
  NET-003     Default Gateway / Default Route Missing         HIGH
  NET-004     ACL Blocking Traffic (General / Non-OSPF)       HIGH
  NET-005     Duplex or Speed Mismatch on Ethernet Link       HIGH
  NET-006     DHCP Server Unreachable / No IP Assigned        HIGH
  NET-007     DNS Resolution Failure                          MEDIUM
  NET-008     VLAN Not Allowed or Pruned on Trunk             HIGH

----------------------------------------------------------------------
DEMO SCENARIOS - 6 INJECTABLE OSPF SCENARIOS
----------------------------------------------------------------------

  All six scenarios are real OSPF faults that can be physically
  injected into the existing 4-router PT topology with one or two
  CLI commands. The show-command evidence in each scenario is what
  the device would print after the listed config change.

  Scenario 1: R4 OSPF Area Mismatch
              Inject : R4(config-router)# no network 10.0.24.0 0.0.0.3 area 1
                       R4(config-router)# network 10.0.24.0 0.0.0.3 area 2
              Trigger: OSPF-001

  Scenario 2: R2-ABR Passive-Interface Default (All Neighbors Lost)
              Inject : R2-ABR(config-router)# passive-interface default
              Trigger: OSPF-007

  Scenario 3: R3 Hello/Dead Timer Mismatch
              Inject : R3(config-if)# ip ospf hello-interval 5
              Trigger: OSPF-002

  Scenario 4: R1-CORE Authentication Mismatch (MD5 one side)
              Inject : R1-CORE(config-if)# ip ospf authentication message-digest
                       R1-CORE(config-if)# ip ospf message-digest-key 1 md5 cisco
              Trigger: OSPF-003

  Scenario 5: R4 Stub Area Mismatch (E-bit Hello Conflict)
              Inject : R4(config-router)# area 1 stub
                       (R2-ABR is NOT configured stub)
              Trigger: OSPF-009

  Scenario 6: Multi-Fault (R2-ABR Passive + R4 Area Mismatch)
              Inject : Scenario 2 + Scenario 1 changes together
              Triggers (2): OSPF-007, OSPF-001
              Engine must rank both real triggers and recognise the
              symptomatic look-alikes as side effects.

----------------------------------------------------------------------
ACCURACY (latest benchmark run)
----------------------------------------------------------------------

  Scenarios Passed : 6/6
  Overall Precision: 100.0%
  Overall Recall   : 100.0%
  Overall F1 Score : 100.0%
  Trigger Recall   : 100.0%   (primary-cause identification)

----------------------------------------------------------------------
NOTES
----------------------------------------------------------------------
  - The SQLite database (fault_engine.db) is created automatically
    in 01_Source_Code/ on first run.
  - No internet connection is required after pip install.
  - Graphviz diagrams render natively inside Streamlit.
  - All test/benchmark output is printed to the terminal AND saved
    to 03_Testing_Evidence/benchmark_results.txt.

======================================================================
