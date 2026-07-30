"""
LM Studio client, used only to turn a fixed facts dict into analyst prose
for Alert.narrative and Alert.fp_reason. The facts dict is built entirely
from the template/session layer before this is ever called, so the model
has no ability to change what actually happened, only how it's phrased.

Run LM Studio locally with its server enabled (default port 1234) and a
model loaded, e.g. Qwen3 8B at Q4_K_M or Q5_K_M, before calling this.
"""

import requests

LM_STUDIO_URL = "http://localhost:1234/v1/chat/completions"

SYSTEM_PROMPT = (
    "You are writing a short SOC alert narrative for a SIEM ticket. "
    "You will be given a fixed set of facts. Do not invent any facts, and do not add any "
    "threat characterization, attack stage, or conclusion about attacker objective that is not "
    "explicitly stated in the facts given to you. For example, do not add words like "
    "'exfiltration', 'compromise', or 'attempt' unless that exact conclusion is already present "
    "in the input, describe only what happened. "
    "Write 2-4 sentences in a plain, direct analyst tone, no bullet points, no headers, no "
    "hedging language like 'potentially' or 'could indicate'. "
    "If the facts describe benign activity that a rule mistakenly flagged, explicitly name the "
    "surface pattern the rule matched on (e.g. the specific command flag, login pattern, or API "
    "call) and explain why the benign activity produces that same pattern."
)


def _facts_to_prompt(facts: dict) -> str:
    lines = [
        f"Technique: {facts['technique_id']} ({facts['technique_name']})",
        f"Classification: {'malicious - true positive' if facts['is_malicious'] else 'benign - false positive'}",
        f"Actor type: {facts['actor_type']}",
        f"Entity: {facts.get('entity', 'unknown')}",
        "Timeline:",
    ]
    for e in facts["timeline"]:
        lines.append(f"  - {e['timestamp']}: {e['procedure_description']}")
    # Qwen3 reasons by default before answering, which is wasted latency for a
    # short paraphrase task and can eat the whole max_tokens budget on hidden
    # reasoning before it reaches the actual narrative. /no_think disables it.
    lines.append("\n/no_think")
    return "\n".join(lines)


def _fallback_narrative(facts: dict) -> str:
    """Used if LM Studio isn't reachable, keeps the pipeline runnable without it."""
    lead = facts["timeline"][0]["procedure_description"] if facts["timeline"] else ""
    tail = " ".join(e["procedure_description"] for e in facts["timeline"][1:])
    verdict = "This is assessed as a true positive." if facts["is_malicious"] else \
              "This is assessed as a false positive, the activity is benign despite matching the rule pattern."
    return f"{lead} {tail} {verdict}"


def generate_alert_narrative(facts: dict, model: str = "qwen/qwen3-8b", timeout: float = 90.0) -> str:
    prompt = _facts_to_prompt(facts)
    try:
        resp = requests.post(
            LM_STUDIO_URL,
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.7,
                "max_tokens": 350,
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()
    except requests.exceptions.ConnectionError as exc:
        print(f"[llm_client] Could not connect to {LM_STUDIO_URL} ({exc}). "
              f"Is the LM Studio server running? Using templated fallback.")
        return _fallback_narrative(facts)
    except requests.exceptions.HTTPError as exc:
        body = exc.response.text if exc.response is not None else "(no response body)"
        print(f"[llm_client] LM Studio returned {exc.response.status_code}: {body}\n"
              f"Using templated fallback.")
        return _fallback_narrative(facts)
    except Exception as exc:
        print(f"[llm_client] Unexpected error calling LM Studio ({exc}), using templated fallback.")
        return _fallback_narrative(facts)
