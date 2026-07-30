# Synthetic Attack Data Generator + SOC Alert Triage Classifier

Built by [Cyber Rabbit Solutions, LLC](https://cyberrabbitsolutions.com) as a working pipeline and an accompanying build-log blog series, not a toy demo. Runs entirely on a Mac Mini M4 (16GB unified memory).

## What this is

Two phases:

- **Phase 1 (done):** a synthetic log/alert generator producing labeled data across Sysmon, AWS CloudTrail, Azure Activity Log, and GCP Audit Log, mapped to MITRE ATT&CK. Doubles as data to test Cribl pipelines and detection rule coverage without touching real client data.
- **Phase 2 (in progress):** a SOC alert triage classifier trained on Phase 1 output, comparing a classical model against a fine-tuned LLM (via `mlx-lm`) on precision/recall, not defaulting to whichever is trendier.

## The core design decision: false positives are built on purpose

A naive version of this dataset labels events malicious/benign and stops there, which trains a classifier that just learns "attack keywords present." Real triage difficulty comes from benign activity that legitimately trips a rule: a sysadmin's `-EncodedCommand` script, a Terraform run touching IAM, a CI/CD service principal calling `listKeys`. Every technique in this generator produces a true-positive scenario and a false-positive scenario that trip the **same detection rule**, for different underlying reasons, with structured features that genuinely discriminate between them. Full reasoning is written up in the build-log blog series on the Cyber Rabbit Solutions site.

## Architecture

Three layers:

| Layer | Purpose |
|---|---|
| `RawLogEvent` | One native-format log record (Sysmon JSON, CloudTrail, Azure Activity Log, GCP Audit Log), tagged with ground truth. This is what gets replayed into Cribl for pipeline/rule testing. |
| `Session` | Groups related events into one narrative (an attack chain or a benign burst), consistent entities throughout. |
| `Alert` | The Phase 2 training unit. Produced by simulating a detection rule against a session. Carries both a structured feature dict (classical ML input) and an LLM-generated narrative (instruction-following input) for the same underlying facts, plus the TP/FP label. |

Narrative generation is a hybrid: templates own the structured `raw_log` fields and ground truth (correct by construction), a local model (Qwen3 8B via LM Studio) only paraphrases a fixed facts dict into analyst prose, it never gets a vote on what actually happened. The build-log blog series covers the debugging path to get that working correctly, including a caught fact-invention bug worth reading before trusting any LLM-augmented layer of a synthetic dataset.

## Repository structure

```
attack-data-generator/
  schema.py                  # Pydantic models: RawLogEvent, Session, Alert, etc.
  session.py                 # Routes technique_id -> generator, assembles Session
  alerts.py                  # Detection rule simulation, structured features, Alert construction
  llm_client.py               # LM Studio client for narrative generation (templated fallback if unreachable)
  export.py                  # JSONL writers
  generate.py                 # Main CLI entry point
  test_llm_client.py          # Standalone smoke test for LM Studio narrative generation
  mitre_techniques.json       # Planning reference only, NOT read by the code (each generator hardcodes its own MitreMapping)
  generators/
    pools.py                  # Shared value pools (usernames, hosts, IPs, PowerShell payloads, etc.)
    sysmon_powershell.py               # T1059.001
    cloudtrail_valid_accounts.py       # T1078.004
    cloudtrail_account_manipulation.py # T1098
    cloudtrail_service_discovery.py    # T1526
    cloudtrail_brute_force.py          # T1110
    azure_disable_logs.py              # T1562.001
    gcp_data_transfer.py               # T1537
    sysmon_process_injection.py        # T1055
    sysmon_credential_dumping.py       # T1003
    sysmon_registry_run_keys.py       # T1547.001
    sysmon_scheduled_task.py           # T1053.005
    sysmon_rdp_lateral_movement.py    # T1021.001
  examples/
    sample_events.json         # Hand-crafted reference examples, one per log format
  output/                      # Generated, gitignored
```

Blog drafts live in a local `blog/` directory, gitignored here since the published series lives on the Cyber Rabbit Solutions portfolio site instead.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Narrative generation (optional, falls back to templated text if unreachable):

1. Load `qwen/qwen3-8b` (or another instruct model) in LM Studio.
2. Enable LM Studio's local server (default `http://localhost:1234`).
3. Confirm the exact model identifier: `curl http://localhost:1234/v1/models`.

## Usage

```bash
# Full run with LM Studio narrative generation
python3 generate.py --per-technique 6 --model qwen/qwen3-8b --out output

# Skip LM Studio, use templated fallback narratives (no server required)
python3 generate.py --per-technique 6 --no-llm --out output

# Quick isolated test of narrative generation, no full pipeline run
python3 test_llm_client.py --model qwen/qwen3-8b
```

Output: `output/raw_logs.jsonl`, `output/sessions.jsonl`, `output/alerts.jsonl`.

## MITRE ATT&CK coverage

| Technique | Name | Format | Rule ID |
|---|---|---|---|
| T1059.001 | PowerShell | Sysmon | RULE-WIN-001 |
| T1078.004 | Valid Accounts: Cloud Accounts | CloudTrail | RULE-CLOUD-001 |
| T1098 | Account Manipulation | CloudTrail | RULE-CLOUD-002 |
| T1526 | Cloud Service Discovery | CloudTrail | RULE-CLOUD-003 |
| T1110 | Brute Force | CloudTrail | RULE-CLOUD-004 |
| T1562.001 | Disable or Modify Cloud Logs | Azure Activity Log | RULE-CLOUD-005 |
| T1537 | Transfer Data to Cloud Account | GCP Audit Log | RULE-CLOUD-006 |
| T1055 | Process Injection | Sysmon | RULE-WIN-002 |
| T1003 | OS Credential Dumping | Sysmon | RULE-WIN-003 |
| T1547.001 | Registry Run Keys / Startup Folder | Sysmon | RULE-WIN-004 |
| T1053.005 | Scheduled Task | Sysmon | RULE-WIN-005 |
| T1021.001 | Remote Desktop Protocol | Sysmon | RULE-WIN-006 |

## Known scoping decisions

- **T1053.005 and T1021.001** are represented through Sysmon side effects (`schtasks.exe` process creation, an outbound port-3389 connection) rather than their native Windows Security log events (4698, 4624), which Sysmon doesn't emit. This is how a lot of real Sysmon-only environments actually catch these, but it's a fidelity tradeoff, documented in each generator's docstring. Adding Windows Security log ingestion later would let these get a native representation.
- Each session covers one MITRE technique. No multi-technique attack chains yet.
- `structured_features` on `Alert` intentionally excludes anything not independently observable (no `actor_type`, no ground-truth label), to avoid training a classifier that just reads the answer off a leaked field.

## Roadmap

- Phase 2: classical classifier vs. fine-tuned LLM (`mlx-lm`, QLoRA, 7-8B ceiling) on precision/recall, validated against Boss of the SOC as a credibility anchor.
- Possible multi-technique session chains for more realistic correlation-rule testing.
- Expand beyond one primary log format per technique (several techniques apply to multiple cloud providers).

## License

MIT, see `LICENSE`.

## Hardware

Mac Mini M4, 16GB unified memory. This is the ceiling for everything, generation runs fine on it; Phase 2 fine-tuning targets a 7-8B model with QLoRA via `mlx-lm`, starting at 3B for fast iteration before committing to a longer run.
