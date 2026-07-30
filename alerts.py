"""
Simulates a SIEM rule firing against a session and produces the Alert
record, structured features and LLM narrative included.

Important: structured_features must only contain things a real analyst
or detection pipeline could actually observe (encoded command flag, MFA
used, event counts, whether discovery calls followed). It must never
contain the ground-truth label or generation-only bookkeeping like
actor_type, that would leak the answer into the training input.
"""

from datetime import datetime

from llm_client import generate_alert_narrative
from schema import Alert, DetectionRule, AlertClassification

RULES = {
    "T1059.001": DetectionRule(
        rule_id="RULE-WIN-001",
        rule_name="Encoded PowerShell Command Execution",
        rule_logic_summary="Sysmon Event 1, powershell.exe with -enc/-EncodedCommand in the command line.",
        mitre=None,
        severity="medium",
    ),
    "T1078.004": DetectionRule(
        rule_id="RULE-CLOUD-001",
        rule_name="Cloud Console Login from Anomalous Source",
        rule_logic_summary="CloudTrail ConsoleLogin success where source IP is flagged hosting/VPS or has no prior history for the principal.",
        mitre=None,
        severity="high",
    ),
    "T1098": DetectionRule(
        rule_id="RULE-CLOUD-002",
        rule_name="New Access Key Followed by Policy Attachment",
        rule_logic_summary="CreateAccessKey followed within minutes by AttachUserPolicy for the same user.",
        mitre=None,
        severity="high",
    ),
    "T1526": DetectionRule(
        rule_id="RULE-CLOUD-003",
        rule_name="Cross-Service Discovery Burst",
        rule_logic_summary="4+ distinct read-only List/Describe calls across services within a short window for one principal.",
        mitre=None,
        severity="low",
    ),
    "T1110": DetectionRule(
        rule_id="RULE-CLOUD-004",
        rule_name="Repeated Console Login Failures",
        rule_logic_summary="3+ ConsoleLogin failures against one principal from one source IP in a short window.",
        mitre=None,
        severity="medium",
    ),
    "T1562.001": DetectionRule(
        rule_id="RULE-CLOUD-005",
        rule_name="Diagnostic Logging Disabled",
        rule_logic_summary="Microsoft.Insights/diagnosticSettings/delete on a production resource group.",
        mitre=None,
        severity="high",
    ),
    "T1537": DetectionRule(
        rule_id="RULE-CLOUD-006",
        rule_name="Storage IAM Binding Change",
        rule_logic_summary="storage.setIamPermissions granting a new external principal read access on a bucket.",
        mitre=None,
        severity="high",
    ),
    "T1055": DetectionRule(
        rule_id="RULE-WIN-002",
        rule_name="Cross-Process Thread Injection",
        rule_logic_summary="Sysmon Event 8, CreateRemoteThread into an unrelated target process.",
        mitre=None,
        severity="high",
    ),
    "T1003": DetectionRule(
        rule_id="RULE-WIN-003",
        rule_name="LSASS Access with Broad Rights",
        rule_logic_summary="Sysmon Event 10, ProcessAccess on lsass.exe with a broad GrantedAccess mask.",
        mitre=None,
        severity="critical",
    ),
    "T1547.001": DetectionRule(
        rule_id="RULE-WIN-004",
        rule_name="Run Key Persistence",
        rule_logic_summary="Sysmon Event 13, SetValue on a Run/RunOnce registry key.",
        mitre=None,
        severity="medium",
    ),
    "T1053.005": DetectionRule(
        rule_id="RULE-WIN-005",
        rule_name="Scheduled Task Created",
        rule_logic_summary="Sysmon Event 1, schtasks.exe /create invocation.",
        mitre=None,
        severity="medium",
    ),
    "T1021.001": DetectionRule(
        rule_id="RULE-WIN-006",
        rule_name="Internal RDP Connection",
        rule_logic_summary="Sysmon Event 3, outbound connection to an internal host on port 3389.",
        mitre=None,
        severity="low",
    ),
}


def _structured_features_t1059_001(events):
    proc = events[0].raw_log
    followed_by_network = any(e.raw_log.get("EventID") == 3 for e in events[1:])
    followed_by_file_write = any(e.raw_log.get("EventID") == 11 for e in events[1:])
    ts = events[0].timestamp
    return {
        "has_encoded_flag": "-enc" in proc["CommandLine"],
        "parent_image": proc["ParentImage"],
        "parent_is_scheduled_task_svc": "Schedule" in proc.get("ParentCommandLine", ""),
        "followed_by_network_connection": followed_by_network,
        "followed_by_file_write": followed_by_file_write,
        "hour_of_day_utc": ts.hour,
        "event_count_in_session": len(events),
    }


def _structured_features_t1078_004(events):
    login = events[0].raw_log
    mfa_used = login.get("additionalEventData", {}).get("MFAUsed") == "Yes"
    services_called = {e.raw_log["eventSource"] for e in events}
    discovery_calls = {"iam.amazonaws.com", "ec2.amazonaws.com"} & services_called
    ts = events[0].timestamp
    time_to_next_call_s = (events[1].timestamp - events[0].timestamp).total_seconds() if len(events) > 1 else None
    return {
        "mfa_used": mfa_used,
        "distinct_services_called": len(services_called),
        "followed_by_discovery_calls": bool(discovery_calls),
        "hour_of_day_utc": ts.hour,
        "event_count_in_session": len(events),
        "seconds_to_next_call": time_to_next_call_s,
    }


def _structured_features_t1098(events):
    ua = events[0].raw_log["userAgent"]
    attached = events[-1].raw_log["requestParameters"].get("policyArn", "")
    return {
        "user_agent_is_iac_tool": "terraform" in ua.lower() or "cdk" in ua.lower(),
        "attached_policy_is_admin": "AdministratorAccess" in attached,
        "hour_of_day_utc": events[0].timestamp.hour,
        "event_count_in_session": len(events),
        "minutes_between_key_and_policy": (events[-1].timestamp - events[0].timestamp).total_seconds() / 60,
    }


def _structured_features_t1526(events):
    uas = {e.raw_log["userAgent"] for e in events}
    is_inventory = any("steampipe" in ua or "custodian" in ua for ua in uas)
    return {
        "distinct_services_called": len({e.raw_log["eventSource"] for e in events}),
        "user_agent_is_known_inventory_tool": is_inventory,
        "hour_of_day_utc": events[0].timestamp.hour,
        "event_count_in_session": len(events),
        "seconds_span": (events[-1].timestamp - events[0].timestamp).total_seconds(),
    }


def _structured_features_t1110(events):
    successes = [e for e in events if e.raw_log["responseElements"].get("ConsoleLogin") == "Success"]
    return {
        "failure_count": len(events) - len(successes),
        "eventual_success": len(successes) > 0,
        "event_count_in_session": len(events),
        "hour_of_day_utc": events[0].timestamp.hour,
    }


def _structured_features_t1562_001(events):
    identity_name = events[0].raw_log["identity"]["claims"]["name"]
    followed_by_reconfig = any(e.raw_log["operationName"].endswith("/write") for e in events[1:])
    return {
        "identity_is_known_platform_admin": identity_name == "platform-admin-svc",
        "hour_of_day_utc": events[0].timestamp.hour,
        "followed_by_reconfiguration": followed_by_reconfig,
        "event_count_in_session": len(events),
    }


def _structured_features_t1537(events):
    bindings = events[0].raw_log["protoPayload"]["request"].get("bindings", [{}])
    members = bindings[0].get("members", []) if bindings else []
    return {
        "grants_to_all_users": "allUsers" in members,
        "distinct_members_granted": len(members),
        "hour_of_day_utc": events[0].timestamp.hour,
        "event_count_in_session": len(events),
    }


def _structured_features_t1055(events):
    src = events[0].raw_log["SourceImage"]
    return {
        "source_image_is_known_security_vendor": any(v in src for v in [
            "Windows Defender", "CrowdStrike", "Elastic"]),
        "source_image_is_user_writable_path": "\\Temp\\" in src or "\\Public\\" in src,
        "target_image": events[0].raw_log["TargetImage"],
        "hour_of_day_utc": events[0].timestamp.hour,
    }


def _structured_features_t1003(events):
    src = events[0].raw_log["SourceImage"]
    return {
        "source_image_is_known_security_vendor": any(v in src for v in [
            "Windows Defender", "CrowdStrike", "Elastic"]),
        "source_image_is_user_writable_path": "\\Temp\\" in src or "\\Public\\" in src,
        "granted_access_mask": events[0].raw_log["GrantedAccess"],
        "hour_of_day_utc": events[0].timestamp.hour,
    }


def _structured_features_t1547_001(events):
    details = events[0].raw_log["Details"]
    return {
        "run_key_target_is_user_writable": "\\Temp\\" in details or "\\AppData\\" in details,
        "registry_hive": events[0].raw_log["TargetObject"].split("\\")[0],
        "image": events[0].raw_log["Image"],
        "hour_of_day_utc": events[0].timestamp.hour,
    }


def _structured_features_t1053_005(events):
    cmd = events[0].raw_log["CommandLine"]
    parent = events[0].raw_log["ParentImage"]
    return {
        "task_target_is_user_writable": "\\Downloads\\" in cmd or "\\Temp\\" in cmd,
        "parent_is_known_mgmt_agent": any(a in parent for a in ["CcmExec.exe", "GPScript.exe"]),
        "hour_of_day_utc": events[0].timestamp.hour,
    }


def _structured_features_t1021_001(events):
    host = events[0].raw_log["SourceHostname"]
    return {
        "source_host_is_helpdesk": "HELPDESK" in host,
        "destination_port": events[0].raw_log["DestinationPort"],
        "hour_of_day_utc": events[0].timestamp.hour,
    }


STRUCTURED_FEATURE_BUILDERS = {
    "T1059.001": _structured_features_t1059_001,
    "T1078.004": _structured_features_t1078_004,
    "T1098": _structured_features_t1098,
    "T1526": _structured_features_t1526,
    "T1110": _structured_features_t1110,
    "T1562.001": _structured_features_t1562_001,
    "T1537": _structured_features_t1537,
    "T1055": _structured_features_t1055,
    "T1003": _structured_features_t1003,
    "T1547.001": _structured_features_t1547_001,
    "T1053.005": _structured_features_t1053_005,
    "T1021.001": _structured_features_t1021_001,
}


def build_alert(session, events, use_llm: bool = True, model: str = "qwen/qwen3-8b") -> Alert:
    technique_id = session.mitre_techniques[0]
    rule = RULES[technique_id]
    rule = rule.model_copy(update={"mitre": events[0].ground_truth.mitre})

    fmt = events[0].source_format.value
    entity_host = entity_user = entity_cloud_principal = None

    if fmt == "sysmon":
        entity_host = events[0].raw_log.get("Computer")
        entity_user = events[0].raw_log.get("User")
        entity = entity_host
    elif fmt == "cloudtrail":
        entity_cloud_principal = events[0].raw_log.get("userIdentity", {}).get("arn")
        entity = entity_cloud_principal
    elif fmt == "azure_activity":
        entity_cloud_principal = events[0].raw_log.get("identity", {}).get("claims", {}).get("name")
        entity = entity_cloud_principal
    elif fmt == "gcp_audit":
        entity_cloud_principal = events[0].raw_log.get("protoPayload", {}).get("authenticationInfo", {}).get("principalEmail")
        entity = entity_cloud_principal
    else:
        entity = None

    facts = {
        "technique_id": technique_id,
        "technique_name": events[0].ground_truth.mitre.technique_name,
        "is_malicious": session.is_malicious,
        "actor_type": session.actor_type.value,
        "entity": entity,
        "timeline": [
            {"timestamp": e.timestamp.isoformat(), "procedure_description": e.ground_truth.procedure_description}
            for e in events
        ],
    }

    narrative = generate_alert_narrative(facts, model=model) if use_llm else facts["timeline"][0]["procedure_description"]

    fp_reason = None
    if not session.is_malicious:
        fp_reason = (
            f"Matches {rule.rule_name} on surface pattern, but the underlying activity "
            f"({session.narrative_summary}) is legitimate."
        )

    features_builder = STRUCTURED_FEATURE_BUILDERS[technique_id]

    return Alert(
        session_id=session.session_id,
        triggering_event_ids=[e.event_id for e in events],
        detection_rule=rule,
        entity_host=entity_host,
        entity_user=entity_user,
        entity_cloud_principal=entity_cloud_principal,
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        narrative=narrative,
        structured_features=features_builder(events),
        label=AlertClassification.TRUE_POSITIVE if session.is_malicious else AlertClassification.FALSE_POSITIVE,
        fp_reason=fp_reason,
    )
