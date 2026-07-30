"""
T1098 - Account Manipulation (CloudTrail).

TP: new access key issued from a hosting-provider IP, followed by attaching
    AdministratorAccess to that same user, privilege escalation via a fresh
    unauthorized credential.
FP: same two-call shape (CreateAccessKey then AttachUserPolicy) run by an
    IaC pipeline on a scoped policy, indistinguishable at the API-call level,
    the differentiator is who's calling and what they attach.
"""

import random
import uuid
from datetime import datetime, timedelta

from generators.pools import AWS_ACCOUNT_IDS, AWS_SERVICE_PRINCIPALS, IP_POOLS, IAC_USER_AGENTS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1098", technique_name="Account Manipulation", tactic="Persistence")


def _identity(user_name, account_id):
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{uuid.uuid4().hex.upper()[:16]}",
        "arn": f"arn:aws:iam::{account_id}:user/{user_name}",
        "accountId": account_id,
        "userName": user_name,
    }


def _event(session_id, ts, event_name, source_ip, user_agent, identity, request_params, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.CLOUDTRAIL,
        raw_log={
            "eventVersion": "1.09",
            "userIdentity": identity,
            "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "iam.amazonaws.com",
            "eventName": event_name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": source_ip,
            "userAgent": user_agent,
            "requestParameters": request_params,
            "responseElements": {},
            "requestID": str(uuid.uuid4()),
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": identity["accountId"],
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(AWS_SERVICE_PRINCIPALS)
    account_id = pick(AWS_ACCOUNT_IDS)
    identity = _identity(user, account_id)
    events = []

    if malicious:
        ip = pick(IP_POOLS["hosting_anomalous"])
        key_ts = start_time
        events.append(_event(
            session_id, key_ts, "CreateAccessKey", ip, "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
            identity, {"userName": user},
            f"New access key issued for {user} from a hosting-provider IP with no prior history for this principal.",
            True,
        ))
        policy_ts = key_ts + timedelta(minutes=random.randint(1, 5))
        events.append(_event(
            session_id, policy_ts, "AttachUserPolicy", ip, "aws-cli/2.15.0 Python/3.11.6 Linux/6.1.0",
            identity, {"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            f"Same session attaches AdministratorAccess to {user} within minutes of the new key, escalating a low-privilege account to full admin.",
            True,
        ))
    else:
        ip = pick(IP_POOLS["cloud_provider_normal"])
        ua = pick(IAC_USER_AGENTS)
        key_ts = start_time
        events.append(_event(
            session_id, key_ts, "CreateAccessKey", ip, ua, identity, {"userName": user},
            f"Scheduled key rotation for {user} run by the IaC pipeline, consistent with its normal maintenance window.",
            False,
        ))
        policy_ts = key_ts + timedelta(minutes=random.randint(1, 5))
        events.append(_event(
            session_id, policy_ts, "AttachUserPolicy", ip, ua, identity,
            {"userName": user, "policyArn": "arn:aws:iam::123456789012:policy/ReadOnlyReportingPolicy"},
            f"Same pipeline run attaches a scoped read-only reporting policy to {user}, part of routine onboarding automation.",
            False,
        ))

    return events
