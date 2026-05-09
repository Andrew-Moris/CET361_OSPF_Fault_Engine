"""
OSPF Fault Engine — Benchmark & Accuracy Measurement
CET361 Routing and Switching — Project 2

Run:
    python benchmark.py

Produces a detailed accuracy report for all 6 PT topology scenarios,
saved to:  benchmark_results.txt   (same directory)
"""

import sys
import os
from pathlib import Path
from datetime import datetime

SRC = Path(__file__).parent.parent / "01_Source_Code"
sys.path.insert(0, str(SRC))

from knowledge_base import KnowledgeBase
from reasoning_engine import ReasoningEngine
from scenarios import SCENARIOS


def run_benchmark():
    kb     = KnowledgeBase(db_path=str(SRC / "fault_engine.db"))
    engine = ReasoningEngine(kb=kb)

    report_lines = []
    W = 70

    def line(ch='='): report_lines.append(ch * W)
    def hdr(t):       line(); report_lines.append(f"  {t}"); line()

    hdr("OSPF FAULT ENGINE — BENCHMARK ACCURACY REPORT")
    report_lines += [
        f"  Generated : {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}",
        f"  Course    : CET361 Routing and Switching — Project 2",
        f"  Engine    : ReasoningEngine + KnowledgeBase (SQLite)",
        "",
    ]

    all_tp = all_fp = all_fn = 0
    trigger_tp = trigger_fp = trigger_fn = 0
    scenario_rows = []

    for name, sc in SCENARIOS.items():
        result   = engine.analyze(sc["inputs"])
        findings = result["findings"]

        detected     = {f.fault_id for f in findings}
        expected     = set(sc["hidden_faults"])
        exp_triggers = set(sc["expected_triggers"])
        det_triggers = {f.fault_id for f in findings if f.is_likely_trigger}

        tp = len(expected & detected)
        fp = len(detected - expected)
        fn = len(expected - detected)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1        = (2 * precision * recall / (precision + recall)
                     if (precision + recall) > 0 else 0.0)

        t_tp = len(exp_triggers & det_triggers)
        t_fp = len(det_triggers - exp_triggers)
        t_fn = len(exp_triggers - det_triggers)
        t_recall = t_tp / (t_tp + t_fn) if (t_tp + t_fn) > 0 else 0.0

        all_tp += tp; all_fp += fp; all_fn += fn
        trigger_tp += t_tp; trigger_fp += t_fp; trigger_fn += t_fn

        scenario_rows.append({
            "name":          name,
            "expected":      sorted(expected),
            "detected":      sorted(detected),
            "missed":        sorted(expected - detected),
            "extra":         sorted(detected - expected),
            "exp_triggers":  sorted(exp_triggers),
            "det_triggers":  sorted(det_triggers),
            "tp": tp, "fp": fp, "fn": fn,
            "precision":     precision,
            "recall":        recall,
            "f1":            f1,
            "trigger_recall":t_recall,
        })

        # Save to DB
        kb.save_benchmark(name, sorted(expected), sorted(detected))

    # ── Per-scenario detail ────────────────────────────────────────
    for i, row in enumerate(scenario_rows, 1):
        hdr(f"SCENARIO {i}: {row['name'][:50]}")
        report_lines += [
            f"  Expected Faults   : {', '.join(row['expected'])}",
            f"  Detected Faults   : {', '.join(row['detected']) or 'None'}",
            f"  Missed  (FN)      : {', '.join(row['missed']) or 'None'}",
            f"  Extra   (FP)      : {', '.join(row['extra']) or 'None'}",
            "",
            f"  Expected Triggers : {', '.join(row['exp_triggers'])}",
            f"  Detected Triggers : "
            f"{', '.join(row['det_triggers']) or 'None'}",
            "",
            f"  Precision         : {row['precision']*100:5.1f}%",
            f"  Recall            : {row['recall']*100:5.1f}%",
            f"  F1 Score          : {row['f1']*100:5.1f}%",
            f"  Trigger Recall    : {row['trigger_recall']*100:5.1f}%",
            "",
        ]

    # ── Aggregate ─────────────────────────────────────────────────
    agg_pre = all_tp / (all_tp + all_fp) if (all_tp + all_fp) > 0 else 0.0
    agg_rec = all_tp / (all_tp + all_fn) if (all_tp + all_fn) > 0 else 0.0
    agg_f1  = (2 * agg_pre * agg_rec / (agg_pre + agg_rec)
               if (agg_pre + agg_rec) > 0 else 0.0)
    tr_rec  = (trigger_tp / (trigger_tp + trigger_fn)
               if (trigger_tp + trigger_fn) > 0 else 0.0)

    hdr("AGGREGATE ACCURACY METRICS (All Scenarios)")
    report_lines += [
        f"  Total Scenarios       : {len(SCENARIOS)}",
        f"  Total Expected Faults : {all_tp + all_fn}",
        f"  True  Positives       : {all_tp}",
        f"  False Positives       : {all_fp}",
        f"  False Negatives       : {all_fn}",
        "",
        f"  Overall Precision     : {agg_pre*100:5.1f}%",
        f"  Overall Recall        : {agg_rec*100:5.1f}%",
        f"  Overall F1 Score      : {agg_f1*100:5.1f}%",
        f"  Trigger Recall        : {tr_rec*100:5.1f}%"
        f"  (primary-cause id accuracy)",
        "",
        f"  Scenarios F1 >= 70%   : "
        f"{sum(1 for r in scenario_rows if r['f1'] >= 0.70)} / {len(SCENARIOS)}",
    ]
    line()
    report_lines.append("  END OF BENCHMARK REPORT")
    line()

    report_text = "\n".join(report_lines)
    out_file    = Path(__file__).parent / "benchmark_results.txt"
    out_file.write_text(report_text, encoding="utf-8")

    print(report_text.encode('ascii', errors='replace').decode('ascii'))
    print(f"\nReport saved to: {out_file}")


if __name__ == "__main__":
    run_benchmark()
