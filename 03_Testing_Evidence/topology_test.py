"""
topology_test.py - Validate the OSPF Fault Engine Against the PT Topology
CET361 Routing and Switching - Project 2 (OSPF only)

Topology (4 routers, OSPF process 1):
  R1-CORE (1.1.1.1) -- Area 0 -- R2-ABR (2.2.2.2) -- Area 1 -- R3 (3.3.3.3)
                                                          \\-- Area 1 -- R4 (4.4.4.4)

Each fault is one or two CLI commands injected into the real
Packet Tracer file (CET361.pkt). The test imports the canonical
SCENARIOS dict from 01_Source_Code/scenarios.py (the same data the
Streamlit UI uses) and verifies that each individual fault is
detected AND flagged as a likely trigger by the reasoning engine.

OSPF fault coverage:
  FAULT 1 (R4 area mismatch)         -> OSPF-001
  FAULT 2 (R2-ABR passive-interface)  -> OSPF-007
  FAULT 3 (R3 hello-interval 5)      -> OSPF-002
  FAULT 4 (R1-CORE md5 auth one-side)-> OSPF-003
  FAULT 5 (R4 stub area mismatch)    -> OSPF-009
"""

import sys
import os
import io

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

SRC = os.path.join(os.path.dirname(__file__), '..', '01_Source_Code')
sys.path.insert(0, os.path.abspath(SRC))

from reasoning_engine import ReasoningEngine  # noqa: E402
from knowledge_base import KnowledgeBase  # noqa: E402
from scenarios import SCENARIOS  # noqa: E402


FAULT_TESTS = [
    ('FAULT 1 (R4 area mismatch)',
     'Scenario 1 - R4 OSPF Area Mismatch (Wrong Network Area Statement)',
     'OSPF-001'),
    ('FAULT 2 (R2-ABR passive-interface)',
     'Scenario 2 - R2-ABR Passive-Interface Default (All Neighbors Lost)',
     'OSPF-007'),
    ('FAULT 3 (R3 hello-interval 5)',
     'Scenario 3 - R3 Hello/Dead Timer Mismatch on Gi0/0',
     'OSPF-002'),
    ('FAULT 4 (R1-CORE md5 auth)',
     'Scenario 4 - R1-CORE OSPF Authentication Mismatch (MD5)',
     'OSPF-003'),
    ('FAULT 5 (R4 stub area mismatch)',
     'Scenario 5 - R4 OSPF Stub Area Mismatch (E-bit Hello Conflict)',
     'OSPF-009'),
]


def run_fault_test(label, inputs, expected_id, engine):
    """Run engine on inputs, check that expected_id is detected as a trigger."""
    result = engine.analyze(inputs)
    detected_ids = {f.fault_id for f in result['findings']}
    trigger_ids = {f.fault_id for f in result['findings'] if f.is_likely_trigger}
    detected = expected_id in detected_ids
    triggered = expected_id in trigger_ids
    mark_d = 'PASS' if detected else 'FAIL'
    mark_t = 'PASS' if triggered else 'FAIL'
    print(f'  [{mark_d}] {label} - {expected_id} detected')
    print(f'  [{mark_t}] {label} - {expected_id} flagged as trigger')

    if detected:
        for f in result['findings']:
            if f.fault_id == expected_id:
                print(f'         Fix commands:')
                for cmd in f.fix_commands[:6]:
                    print(f'           {cmd}')
                break
    print()
    return detected and triggered


def main():
    print()
    print('=' * 70)
    print('  OSPF Fault Engine - 5 OSPF-Fault PT Topology Validation')
    print('=' * 70)
    print()
    print('  5 OSPF Faults (single-category):')
    print('    FAULT 1 (R4   - OSPF-001):  network in area 2 instead of area 1')
    print('    FAULT 2 (R2-ABR - OSPF-007):  passive-interface default')
    print('    FAULT 3 (R3     - OSPF-002):  ip ospf hello-interval 5 (mismatch)')
    print('    FAULT 4 (R1     - OSPF-003):  md5 authentication on one side only')
    print('    FAULT 5 (R4     - OSPF-009):  area 1 stub mismatch (E-bit conflict)')
    print()

    engine = ReasoningEngine(KnowledgeBase())
    results = []

    for label, scenario_key, expected_id in FAULT_TESTS:
        if scenario_key not in SCENARIOS:
            print(f'  [FAIL] {label} - missing scenario "{scenario_key}"')
            results.append(False)
            continue
        results.append(run_fault_test(
            label, SCENARIOS[scenario_key]['inputs'], expected_id, engine
        ))

    passed = sum(results)
    total = len(results)
    print('=' * 70)
    if all(results):
        print(f'  TOPOLOGY TEST: PASSED - {passed}/{total} OSPF faults correctly identified')
    else:
        print(f'  TOPOLOGY TEST: FAILED - {passed}/{total} faults detected (see above)')
    print('=' * 70)
    print()

    sys.exit(0 if all(results) else 1)


if __name__ == '__main__':
    main()
