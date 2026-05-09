"""
OSPF Fault Engine — Test Suite
CET361 Routing and Switching — Project 2

Run:
    python test_scenarios.py

Tests each of the 5 benchmark scenarios against the reasoning engine
and verifies that:
  1. All expected faults are detected (no false negatives on KBs).
  2. Primary triggers are correctly flagged as is_likely_trigger=True.
  3. Side-effect faults are flagged as is_likely_trigger=False.
  4. Confidence scores are > 0 for all matched faults.

Output: PASS / FAIL per scenario + aggregate accuracy metrics.
"""

import sys
import os
from pathlib import Path

# Fix Windows console encoding for Unicode characters
if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

# Make sure source modules are importable whether run from
# 03_Testing_Evidence/ or from the project root.
SRC = Path(__file__).parent.parent / "01_Source_Code"
sys.path.insert(0, str(SRC))

from knowledge_base import KnowledgeBase
from reasoning_engine import ReasoningEngine
from scenarios import SCENARIOS

# ──────────────────────────────────────────────────────────────────────

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


def print_pass(msg):  print(f"  {GREEN}✔ PASS{RESET}  {msg}")
def print_fail(msg):  print(f"  {RED}✘ FAIL{RESET}  {msg}")
def print_warn(msg):  print(f"  {YELLOW}! WARN{RESET}  {msg}")


def run_tests():
    kb     = KnowledgeBase(db_path=str(SRC / "fault_engine.db"))
    engine = ReasoningEngine(kb=kb)

    total_scenarios   = 0
    passed_scenarios  = 0
    all_tp = all_fp = all_fn = 0

    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  OSPF Fault Engine — Automated Test Suite{RESET}")
    print(f"{BOLD}{'='*65}{RESET}\n")

    for scenario_name, sc in SCENARIOS.items():
        total_scenarios += 1
        print(f"{BOLD}Scenario: {scenario_name}{RESET}")
        print(f"  Description: {sc['description'][:80]}…")

        result        = engine.analyze(sc["inputs"])
        findings      = result["findings"]
        detected_ids  = {f.fault_id for f in findings}
        expected_ids  = set(sc["hidden_faults"])
        trigger_ids   = set(sc["expected_triggers"])
        detected_trig = {f.fault_id for f in findings if f.is_likely_trigger}

        # ── Fault detection accuracy ────────────────────────────────
        tp = expected_ids & detected_ids
        fp = detected_ids - expected_ids
        fn = expected_ids - detected_ids

        all_tp += len(tp)
        all_fp += len(fp)
        all_fn += len(fn)

        scenario_pass = True

        if fn:
            print_fail(f"Missed faults: {fn}")
            scenario_pass = False
        else:
            print_pass(f"All {len(expected_ids)} expected faults detected.")

        if fp:
            print_warn(f"Extra detections (false positives): {fp}")

        # ── Trigger classification ──────────────────────────────────
        missed_triggers = trigger_ids - detected_trig
        wrong_triggers  = detected_trig - trigger_ids

        if missed_triggers:
            print_fail(
                f"Triggers not classified as primary: {missed_triggers}"
            )
            scenario_pass = False
        else:
            print_pass(
                f"All triggers correctly flagged: {trigger_ids}"
            )

        if wrong_triggers:
            print_warn(
                f"These were flagged as triggers but are side effects: "
                f"{wrong_triggers}"
            )

        # ── Confidence scores ───────────────────────────────────────
        for f in findings:
            if f.confidence_score <= 0:
                print_fail(
                    f"{f.fault_id}: confidence_score is 0 or negative"
                )
                scenario_pass = False
            else:
                print_pass(
                    f"{f.fault_id}: {f.name} — "
                    f"{f.confidence_score:.1f}% confidence"
                )

        # ── Summary ─────────────────────────────────────────────────
        status = (f"{GREEN}SCENARIO PASSED{RESET}" if scenario_pass
                  else f"{RED}SCENARIO FAILED{RESET}")
        print(f"  {BOLD}Result: {status}{RESET}")
        if scenario_pass:
            passed_scenarios += 1
        print()

    # ── Aggregate results ──────────────────────────────────────────
    precision = all_tp / (all_tp + all_fp) if (all_tp + all_fp) > 0 else 0.0
    recall    = all_tp / (all_tp + all_fn) if (all_tp + all_fn) > 0 else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0.0)

    print(f"{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  AGGREGATE RESULTS{RESET}")
    print(f"{BOLD}{'='*65}{RESET}")
    print(f"  Scenarios Passed : {passed_scenarios}/{total_scenarios}")
    print(f"  True Positives   : {all_tp}")
    print(f"  False Positives  : {all_fp}")
    print(f"  False Negatives  : {all_fn}")
    print(f"  Precision        : {precision*100:.1f}%")
    print(f"  Recall           : {recall*100:.1f}%")
    print(f"  F1 Score         : {f1*100:.1f}%")
    print(f"{BOLD}{'='*65}{RESET}\n")

    # Exit with non-zero code if any scenario failed
    sys.exit(0 if passed_scenarios == total_scenarios else 1)


if __name__ == "__main__":
    run_tests()
