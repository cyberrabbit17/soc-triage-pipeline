"""
T1526 - Cloud Service Discovery (CloudTrail).

TP: burst of List/Describe calls across several services from an anomalous
    IP with no discovery baseline for the principal.
FP: same call shape run by a known inventory tool on a schedule from normal
    automation infrastructure.
"""

import uuid
from datetime import datetime, timedelta

from generators.pools import (
    AWS_ACCOUNT_IDS, AWS_SERVICE_PRINCIPALS, IP_POOLS, USER_AGENTS,
    INVENTORY_TOOL_USER_AGENTS, pick,
)
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1526", technique_name="Cloud Service Discovery", tactic="Discovery")

DISCOVERY_CALLS = [
    ("iam.amazonaws.com", "ListUsers", {"maxItems": 100}, {"users": []}),
    ("ec2.amazonaws.com", "DescribeInstances", {}, {"reservationSet": []}),
    ("s3.amazonaws.com", "ListBuckets", {}, {"buckets": []}),
    ("rds.amazonaws.com", "DescribeDBInstances", {}, {"dbInstances": []}),
]


def _identity(user_name, account_id):
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{uuid.uuid4().hex.upper()[:16]}",
        "arn": f"arn:aws:iam::{account_id}:user/{user_name}",
        "accountId": account_id,
        "userName": user_name,
    }


def _event(session_id, ts, source, name, params, response, source_ip, user_agent, identity, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.CLOUDTRAIL,
        raw_log={
            "eventVersion": "1.09",
            "userIdentity": identity,
            "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": source_ip,
            "userAgent": user_agent,
            "requestParameters": params,
            "responseElements": response,
            "requestID": str(uuid.uuid4()),
            "eventID": str(uuid.uuid4()),
            "readOnly": True,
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
        ua = pick(USER_AGENTS["aws_cli"])
        ts = start_time
        for i, (source, name, params, response) in enumerate(DISCOVERY_CALLS):
            desc = (f"Discovery burst call {i+1}/4 ({name}) from an anomalous IP with no prior discovery "
                    f"baseline for {user}.")
            events.append(_event(session_id, ts, source, name, params, response, ip, ua, identity, desc, True))
            ts += timedelta(seconds=8)
    else:
        ip = pick(IP_POOLS["cloud_provider_normal"])
        ua = pick(INVENTORY_TOOL_USER_AGENTS)
        ts = start_time.replace(hour=2, minute=0, second=0)  # scheduled inventory run
        for i, (source, name, params, response) in enumerate(DISCOVERY_CALLS):
            desc = (f"Scheduled inventory tool call {i+1}/4 ({name}), consistent with the nightly asset "
                    f"inventory job for {user}.")
            events.append(_event(session_id, ts, source, name, params, response, ip, ua, identity, desc, False))
            ts += timedelta(seconds=8)

    return events
