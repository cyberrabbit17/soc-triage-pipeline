"""
T1078.004 - Valid Accounts: Cloud Accounts (CloudTrail).

TP: console login from a hosting-provider IP with no prior history for that
    principal and MFA not used, followed within minutes by discovery calls.
FP: console login from a new IP consistent with employee travel, MFA used,
    followed only by the account's normal day-to-day API activity.
"""

import random
import uuid
from datetime import datetime, timedelta

from generators.pools import AWS_ACCOUNT_IDS, AWS_SERVICE_PRINCIPALS, IP_POOLS, USER_AGENTS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1078.004", technique_name="Valid Accounts: Cloud Accounts",
                      tactic="Initial Access / Persistence / Defense Evasion")


def _identity(user_name, account_id):
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{uuid.uuid4().hex.upper()[:16]}",
        "arn": f"arn:aws:iam::{account_id}:user/{user_name}",
        "accountId": account_id,
        "userName": user_name,
    }


def _event(session_id, ts, event_name, event_source, source_ip, user_agent,
           identity, request_params, response_elements, mitre, is_malicious,
           description, extra=None):
    payload = {
        "eventVersion": "1.09",
        "userIdentity": identity,
        "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "requestParameters": request_params,
        "responseElements": response_elements,
        "requestID": str(uuid.uuid4()),
        "eventID": str(uuid.uuid4()),
        "readOnly": event_name != "ConsoleLogin",
        "eventType": "AwsConsoleSignIn" if event_name == "ConsoleLogin" else "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": identity["accountId"],
    }
    if extra:
        payload.update(extra)
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.CLOUDTRAIL,
        raw_log=payload,
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=mitre, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(AWS_SERVICE_PRINCIPALS)
    account_id = pick(AWS_ACCOUNT_IDS)
    identity = _identity(user, account_id)
    events = []

    if malicious:
        login_ip = pick(IP_POOLS["hosting_anomalous"])
        login_ts = start_time
        events.append(_event(
            session_id, login_ts, "ConsoleLogin", "signin.amazonaws.com", login_ip,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            identity, {}, {"ConsoleLogin": "Success"}, MITRE, True,
            f"Console login for {user} from a hosting-provider IP with MFA not used, no prior history at this IP for this principal.",
            extra={"additionalEventData": {"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com/console/home"}},
        ))

        recon_ts = login_ts + timedelta(minutes=random.randint(1, 4))
        events.append(_event(
            session_id, recon_ts, "ListUsers", "iam.amazonaws.com", login_ip,
            pick(USER_AGENTS["aws_cli"]), identity, {"maxItems": 100}, {"users": []}, MITRE, True,
            "Same session enumerates IAM users within minutes of an anomalous login, no business reason on record for this principal to run IAM discovery.",
        ))

        recon_ts2 = recon_ts + timedelta(seconds=random.randint(10, 40))
        events.append(_event(
            session_id, recon_ts2, "DescribeInstances", "ec2.amazonaws.com", login_ip,
            pick(USER_AGENTS["aws_cli"]), identity, {}, {"reservationSet": []}, MITRE, True,
            "Follow-on EC2 discovery call from the same anomalous session, consistent with post-compromise recon rather than routine account usage.",
        ))

    else:
        login_ip = pick(IP_POOLS["residential_travel"])
        login_ts = start_time
        events.append(_event(
            session_id, login_ts, "ConsoleLogin", "signin.amazonaws.com", login_ip,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15",
            identity, {}, {"ConsoleLogin": "Success"}, MITRE, False,
            f"Console login for {user} from a new IP consistent with travel, MFA used, matches this principal's normal login cadence otherwise.",
            extra={"additionalEventData": {"MFAUsed": "Yes", "LoginTo": "https://console.aws.amazon.com/console/home"}},
        ))

        normal_ts = login_ts + timedelta(minutes=random.randint(2, 6))
        events.append(_event(
            session_id, normal_ts, "GetObject", "s3.amazonaws.com", login_ip,
            pick(USER_AGENTS["aws_cli"]), identity,
            {"bucketName": "prod-project-reports", "key": "weekly/summary.csv"},
            {}, MITRE, False,
            "Same session performs a routine S3 read consistent with this principal's normal job function, no discovery or privilege-related calls.",
        ))

    return events
