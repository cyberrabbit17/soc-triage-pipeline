"""
T1537 - Transfer Data to Cloud Account (GCP Audit Log).

TP: a service account not normally touching IAM bindings on this bucket
    grants public read (allUsers), followed by a mass object listing.
FP: the normal Terraform runner grants read to one specific external
    partner service account, part of a documented integration, followed by
    ordinary single-object access from that partner.
"""

import uuid
from datetime import datetime, timedelta

from generators.pools import GCP_PROJECTS, GCP_SERVICE_ACCOUNTS, GCP_PARTNER_SERVICE_ACCOUNT, IP_POOLS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1537", technique_name="Transfer Data to Cloud Account", tactic="Exfiltration")


def _event(session_id, ts, project, method_name, principal_email, caller_ip, request, category, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.GCP_AUDIT,
        raw_log={
            "logName": f"projects/{project}/logs/cloudaudit.googleapis.com%2F{category}",
            "resource": {"type": "gcs_bucket", "labels": {"bucket_name": "prod-project-backups"}},
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {"principalEmail": principal_email},
                "requestMetadata": {"callerIp": caller_ip, "callerSuppliedUserAgent": "google-api-go-client/0.5"},
                "serviceName": "storage.googleapis.com",
                "methodName": method_name,
                "resourceName": "projects/_/buckets/prod-project-backups",
                "request": request,
            },
            "severity": "NOTICE",
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "insertId": uuid.uuid4().hex[:12],
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    project = pick(GCP_PROJECTS)
    events = []

    if malicious:
        actor = GCP_SERVICE_ACCOUNTS[1].format(proj=project)  # backup-agent, not normally touching IAM
        ip = pick(IP_POOLS["hosting_anomalous"])
        grant_ts = start_time
        events.append(_event(
            session_id, grant_ts, project, "storage.setIamPermissions", actor, ip,
            {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
            "activity",
            f"IAM binding change grants public read (allUsers) on the backups bucket, performed by {actor}, "
            f"a service account whose normal role never touches bucket IAM.",
            True,
        ))
        list_ts = grant_ts + timedelta(minutes=2)
        events.append(_event(
            session_id, list_ts, project, "storage.objects.list", actor, ip,
            {"bucket": "prod-project-backups", "maxResults": 5000},
            "data_access",
            f"Same session lists the full bucket contents within minutes of the public grant, "
            f"consistent with mass access rather than a single-file need.",
            True,
        ))
    else:
        actor = GCP_SERVICE_ACCOUNTS[0].format(proj=project)  # terraform-runner
        ip = pick(IP_POOLS["cloud_provider_normal"])
        grant_ts = start_time
        events.append(_event(
            session_id, grant_ts, project, "storage.setIamPermissions", actor, ip,
            {"bindings": [{"role": "roles/storage.objectViewer", "members": [f"serviceAccount:{GCP_PARTNER_SERVICE_ACCOUNT}"]}]},
            "activity",
            f"IAM binding change grants read access to one named external partner service account, "
            f"run by {actor} as part of a documented partner data-share integration.",
            False,
        ))
        access_ts = grant_ts + timedelta(hours=1)
        events.append(_event(
            session_id, access_ts, project, "storage.objects.get", GCP_PARTNER_SERVICE_ACCOUNT, ip,
            {"bucket": "prod-project-backups", "object": "shared/weekly_export.csv"},
            "data_access",
            "The partner service account later fetches one agreed file, ordinary single-object access "
            "consistent with the integration's scope.",
            False,
        ))

    return events
