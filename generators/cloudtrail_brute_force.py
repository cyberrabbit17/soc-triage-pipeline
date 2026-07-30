"""
T1110 - Brute Force (CloudTrail ConsoleLogin).

TP: repeated failed console logins against one principal from a single
    hosting-provider IP, eventually succeeding.
FP: repeated failed console logins from ordinary infrastructure, a
    misconfigured service retrying a stale credential, never succeeds,
    no follow-on activity.
"""

import uuid
from datetime import datetime, timedelta

from generators.pools import AWS_ACCOUNT_IDS, AWS_SERVICE_PRINCIPALS, IP_POOLS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1110", technique_name="Brute Force", tactic="Credential Access")


def _identity(user_name, account_id):
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{uuid.uuid4().hex.upper()[:16]}",
        "arn": f"arn:aws:iam::{account_id}:user/{user_name}",
        "accountId": account_id,
        "userName": user_name,
    }


def _login_event(session_id, ts, success, source_ip, identity, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.CLOUDTRAIL,
        raw_log={
            "eventVersion": "1.09",
            "userIdentity": identity,
            "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "awsRegion": "us-east-1",
            "sourceIPAddress": source_ip,
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "requestParameters": {},
            "responseElements": {"ConsoleLogin": "Success" if success else "Failure"},
            "additionalEventData": {} if success else {"errorMessage": "Failed authentication"},
            "requestID": str(uuid.uuid4()),
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsConsoleSignIn",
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
    ts = start_time

    if malicious:
        ip = pick(IP_POOLS["hosting_anomalous"])
        for i in range(4):
            events.append(_login_event(
                session_id, ts, False, ip, identity,
                f"Failed console login attempt {i+1}/4 against {user} from a hosting-provider IP.", True,
            ))
            ts += timedelta(seconds=15)
        events.append(_login_event(
            session_id, ts, True, ip, identity,
            f"Console login succeeds for {user} from the same IP after 4 failures, credential guessed or stuffed.",
            True,
        ))
    else:
        ip = pick(IP_POOLS["corp_egress"])
        for i in range(4):
            events.append(_login_event(
                session_id, ts, False, ip, identity,
                f"Failed console login attempt {i+1}/4 for {user} from ordinary corp infrastructure, "
                f"consistent with a service retrying a stale rotated credential.", False,
            ))
            ts += timedelta(seconds=20)
        # no eventual success, no follow-on activity, this is the key discriminator

    return events
