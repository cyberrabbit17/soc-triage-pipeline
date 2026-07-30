"""
T1055 - Process Injection (Sysmon Event 8, CreateRemoteThread).

TP: an unknown process in a user-writable path injects into explorer.exe,
    off-hours.
FP: a known security vendor process injects into a browser as part of
    legitimate inline scanning, business hours.
"""

import random
import uuid
from datetime import datetime

from generators.pools import WINDOWS_USERS, WINDOWS_HOSTS, KNOWN_SECURITY_VENDOR_IMAGES, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1055", technique_name="Process Injection", tactic="Defense Evasion")


def _event(session_id, ts, source_image, target_image, user, host, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.SYSMON,
        raw_log={
            "EventID": 8,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "SourceProcessGuid": "{%s}" % uuid.uuid4(),
            "SourceProcessId": random.randint(2000, 9000),
            "SourceImage": source_image,
            "TargetProcessGuid": "{%s}" % uuid.uuid4(),
            "TargetProcessId": random.randint(2000, 9000),
            "TargetImage": target_image,
            "NewThreadId": random.randint(1000, 9999),
            "StartAddress": f"0x{random.randint(0x10000000, 0x7FFFFFFF):X}",
            "StartModule": "",
            "StartFunction": "",
            "SourceUser": f"CORP\\{user}",
            "TargetUser": f"CORP\\{user}",
            "Computer": host,
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    host = pick(WINDOWS_HOSTS)

    if malicious:
        source_image = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\svc_update.exe"
        target_image = "C:\\Windows\\explorer.exe"
        description = (
            f"Unknown process running from a user-writable temp path injects a remote thread into "
            f"explorer.exe on {host}, outside business hours."
        )
    else:
        source_image = pick(KNOWN_SECURITY_VENDOR_IMAGES)
        target_image = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        description = (
            f"Known security agent ({source_image.split(chr(92))[-1]}) injects into the browser process "
            f"on {host} as part of its inline content-scanning hook, during business hours."
        )

    return [_event(session_id, start_time, source_image, target_image, user, host, description, malicious)]
