"""
Quick smoke test for LM Studio narrative generation, independent of the
full pipeline. Point this at LM Studio before running generate.py at scale.

Usage:
    python3 test_llm_client.py --model qwen3-8b

If the model identifier is wrong, LM Studio's server log (or a 404/model
not found error here) will tell you. Check LM Studio's server tab for the
exact identifier it's serving under, it isn't always the friendly name.
"""

import argparse
from llm_client import generate_alert_narrative

SAMPLE_TP = {
    "technique_id": "T1059.001",
    "technique_name": "PowerShell",
    "is_malicious": True,
    "actor_type": "attacker",
    "entity": "WKS-JSMITH01.corp.local",
    "timeline": [
        {"timestamp": "2026-07-14T02:13:47",
         "procedure_description": "Encoded PowerShell launched from Explorer, decodes to a download/execute cradle targeting a hosting-provider IP."},
        {"timestamp": "2026-07-14T02:13:52",
         "procedure_description": "The PowerShell process connects out to 45.153.160.7:8080 within seconds of execution."},
    ],
}

SAMPLE_FP = {
    "technique_id": "T1059.001",
    "technique_name": "PowerShell",
    "is_malicious": False,
    "actor_type": "legit_admin",
    "entity": "WKS-LGARCIA02.corp.local",
    "timeline": [
        {"timestamp": "2026-07-24T11:52:00",
         "procedure_description": "Scheduled-task-launched encoded PowerShell, decodes to routine log cleanup automation."},
        {"timestamp": "2026-07-24T11:52:02",
         "procedure_description": "The same process writes a routine report file, no network egress, no persistence artifact."},
    ],
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen/qwen3-8b")
    args = parser.parse_args()

    for label, facts in [("TP", SAMPLE_TP), ("FP", SAMPLE_FP)]:
        print(f"--- {label} ---")
        narrative = generate_alert_narrative(facts, model=args.model)
        print(narrative)
        print()


if __name__ == "__main__":
    main()
