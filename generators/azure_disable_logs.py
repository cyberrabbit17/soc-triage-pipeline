"""
T1562.001 - Disable or Modify Cloud Logs (Azure Activity Log).

TP: an unfamiliar identity deletes a diagnostic setting off-hours, then runs
    an arbitrary command on a VM while logging is reduced.
FP: the known platform-admin service principal deletes and immediately
    recreates the same diagnostic setting during business hours, a routine
    reconfiguration, not a permanent disablement.
"""

import uuid
from datetime import datetime, timedelta

from generators.pools import AZURE_SUBSCRIPTIONS, AZURE_KNOWN_PLATFORM_ADMIN, AZURE_UNFAMILIAR_IDENTITIES, IP_POOLS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1562.001", technique_name="Disable or Modify Cloud Logs", tactic="Defense Evasion")


def _event(session_id, ts, operation_name, resource_id, caller_ip, identity_name, principal_type,
           source_ip, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.AZURE_ACTIVITY,
        raw_log={
            "time": ts.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
            "resourceId": resource_id,
            "operationName": operation_name,
            "category": "Administrative",
            "resultType": "Success",
            "resultSignature": "OK",
            "durationMs": 210,
            "callerIpAddress": caller_ip,
            "correlationId": str(uuid.uuid4()),
            "identity": {
                "authorization": {"scope": resource_id, "action": operation_name},
                "claims": {"name": identity_name},
            },
            "level": "Informational",
            "location": "eastus",
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    subscription = pick(AZURE_SUBSCRIPTIONS)
    resource_id = f"/subscriptions/{subscription}/resourcegroups/rg-prod/providers/microsoft.insights/diagnosticSettings/prod-diag"
    events = []

    if malicious:
        identity_name = pick(AZURE_UNFAMILIAR_IDENTITIES)
        ip = pick(IP_POOLS["hosting_anomalous"])
        del_ts = start_time
        events.append(_event(
            session_id, del_ts, "Microsoft.Insights/diagnosticSettings/delete", resource_id, ip,
            identity_name, "ServicePrincipal", ip,
            f"Diagnostic setting deleted by {identity_name}, an identity with no prior history managing "
            f"this resource's logging configuration, outside business hours.",
            True,
        ))
        cmd_ts = del_ts + timedelta(minutes=3)
        vm_resource = resource_id.replace("microsoft.insights/diagnosticSettings/prod-diag",
                                           "microsoft.compute/virtualmachines/prod-vm-01")
        events.append(_event(
            session_id, cmd_ts, "Microsoft.Compute/virtualMachines/runCommand/action", vm_resource, ip,
            identity_name, "ServicePrincipal", ip,
            f"Same identity runs an arbitrary command on a production VM minutes after disabling log "
            f"forwarding for that resource group.",
            True,
        ))
    else:
        ip = pick(IP_POOLS["corp_egress"])
        del_ts = start_time.replace(hour=14, minute=0, second=0)
        events.append(_event(
            session_id, del_ts, "Microsoft.Insights/diagnosticSettings/delete", resource_id, ip,
            AZURE_KNOWN_PLATFORM_ADMIN, "ServicePrincipal", ip,
            f"Diagnostic setting deleted by {AZURE_KNOWN_PLATFORM_ADMIN}, the known platform team service "
            f"principal, during business hours.",
            False,
        ))
        recreate_ts = del_ts + timedelta(minutes=4)
        events.append(_event(
            session_id, recreate_ts, "Microsoft.Insights/diagnosticSettings/write", resource_id, ip,
            AZURE_KNOWN_PLATFORM_ADMIN, "ServicePrincipal", ip,
            f"Same principal recreates the diagnostic setting with an updated configuration minutes later, "
            f"a routine reconfiguration rather than a permanent disablement.",
            False,
        ))

    return events
