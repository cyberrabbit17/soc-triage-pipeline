"""
T1003 - OS Credential Dumping (Sysmon Event 10, ProcessAccess on lsass.exe).

TP: an unsigned tool from a user-writable path opens lsass.exe with a broad
    access mask, off-hours.
FP: a known EDR/monitoring agent opens lsass.exe with a broad access mask
    as part of routine credential-theft protection, business hours.
"""

import random
import uuid
from datetime import datetime

from generators.pools import WINDOWS_USERS, WINDOWS_HOSTS, KNOWN_SECURITY_VENDOR_IMAGES, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1003", technique_name="OS Credential Dumping", tactic="Credential Access")


def _event(session_id, ts, source_image, granted_access, user, host, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.SYSMON,
        raw_log={
            "EventID": 10,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "SourceProcessGUID": "{%s}" % uuid.uuid4(),
            "SourceProcessId": random.randint(2000, 9000),
            "SourceThreadId": random.randint(1000, 9999),
            "SourceImage": source_image,
            "TargetProcessGUID": "{%s}" % uuid.uuid4(),
            "TargetProcessId": 668,
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": granted_access,
            "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d9b4|C:\\Windows\\System32\\KERNELBASE.dll+3a5b1",
            "SourceUser": f"CORP\\{user}",
            "TargetUser": "NT AUTHORITY\\SYSTEM",
            "Computer": host,
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    host = pick(WINDOWS_HOSTS)

    if malicious:
        source_image = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\svc_update.exe"
        granted_access = "0x1410"
        description = (
            f"Unsigned process from a user-writable temp path opens lsass.exe with a broad access mask "
            f"({granted_access}) on {host}, outside business hours, no known legitimate reason on record."
        )
    else:
        source_image = pick(KNOWN_SECURITY_VENDOR_IMAGES)
        granted_access = "0x1000"
        description = (
            f"Known security agent ({source_image.split(chr(92))[-1]}) opens lsass.exe with a narrower "
            f"access mask ({granted_access}) as part of routine credential-theft monitoring, business hours."
        )

    return [_event(session_id, start_time, source_image, granted_access, user, host, description, malicious)]
