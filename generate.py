"""
Generates a batch of sessions across all registered techniques, half TP
half FP, builds an Alert per session, and exports all three layers to
jsonl in ./output.

Usage:
    python3 generate.py --per-technique 6 --no-llm

--no-llm skips the LM Studio call and uses the templated fallback narrative,
useful for testing the pipeline without the server running.
"""

import argparse
import os
import random
from datetime import datetime, timedelta

from session import build_session, TECHNIQUE_GENERATORS
from alerts import build_alert
from export import write_jsonl


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-technique", type=int, default=6, help="sessions per technique, split evenly TP/FP")
    parser.add_argument("--no-llm", action="store_true", help="skip LM Studio, use templated narrative fallback")
    parser.add_argument("--model", default="qwen/qwen3-8b", help="model identifier exactly as LM Studio's server tab reports it")
    parser.add_argument("--out", default="output")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)

    all_sessions, all_events, all_alerts = [], [], []
    base_time = datetime(2026, 7, 20, 0, 0, 0)

    for technique_id in TECHNIQUE_GENERATORS:
        for i in range(args.per_technique):
            malicious = i % 2 == 0
            start_time = base_time + timedelta(hours=random.randint(0, 24 * 5), minutes=random.randint(0, 59))
            session, events = build_session(technique_id, malicious, start_time)
            alert = build_alert(session, events, use_llm=not args.no_llm, model=args.model)

            all_sessions.append(session)
            all_events.extend(events)
            all_alerts.append(alert)

    write_jsonl(all_events, os.path.join(args.out, "raw_logs.jsonl"))
    write_jsonl(all_sessions, os.path.join(args.out, "sessions.jsonl"))
    write_jsonl(all_alerts, os.path.join(args.out, "alerts.jsonl"))

    tp = sum(1 for a in all_alerts if a.label.value == "TP")
    fp = sum(1 for a in all_alerts if a.label.value == "FP")
    print(f"{len(all_alerts)} alerts ({tp} TP, {fp} FP) across {len(TECHNIQUE_GENERATORS)} techniques")


if __name__ == "__main__":
    main()
