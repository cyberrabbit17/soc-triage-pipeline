"""
Routes a technique_id to its per-technique generator and assembles the
Session record alongside the list of RawLogEvents it produced.

Adding a new technique means writing a generators/<name>.py module with a
generate_session(session_id, malicious, start_time) function and registering
it here. Everything downstream (export, alert simulation) is generic.
"""

import uuid
from datetime import datetime

from generators import (
    sysmon_powershell, cloudtrail_valid_accounts,
    cloudtrail_account_manipulation, cloudtrail_service_discovery, cloudtrail_brute_force,
    azure_disable_logs, gcp_data_transfer,
    sysmon_process_injection, sysmon_credential_dumping, sysmon_registry_run_keys,
    sysmon_scheduled_task, sysmon_rdp_lateral_movement,
)
from schema import Session, ActorType

TECHNIQUE_GENERATORS = {
    "T1059.001": sysmon_powershell,
    "T1078.004": cloudtrail_valid_accounts,
    "T1098": cloudtrail_account_manipulation,
    "T1526": cloudtrail_service_discovery,
    "T1110": cloudtrail_brute_force,
    "T1562.001": azure_disable_logs,
    "T1537": gcp_data_transfer,
    "T1055": sysmon_process_injection,
    "T1003": sysmon_credential_dumping,
    "T1547.001": sysmon_registry_run_keys,
    "T1053.005": sysmon_scheduled_task,
    "T1021.001": sysmon_rdp_lateral_movement,
}


def build_session(technique_id: str, malicious: bool, start_time: datetime):
    if technique_id not in TECHNIQUE_GENERATORS:
        raise ValueError(f"No generator registered for {technique_id}")

    session_id = str(uuid.uuid4())
    module = TECHNIQUE_GENERATORS[technique_id]
    events = module.generate_session(session_id, malicious, start_time)

    actor_type = ActorType.ATTACKER if malicious else ActorType.LEGIT_ADMIN
    narrative_summary = events[0].ground_truth.procedure_description if events else ""

    session = Session(
        session_id=session_id,
        is_malicious=malicious,
        mitre_techniques=[technique_id],
        actor_type=actor_type,
        narrative_summary=narrative_summary,
    )
    return session, events
