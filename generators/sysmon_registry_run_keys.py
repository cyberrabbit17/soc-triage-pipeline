"""
T1547.001 - Registry Run Keys / Startup Folder (Sysmon Event 13, SetValue).

TP: a Run key is set pointing to a script in a user-writable temp path.
FP: a software installer sets a Run key pointing into Program Files,
    a normal part of legitimate install behavior.
"""

import random
import uuid
from datetime import datetime

from generators.pools import WINDOWS_USERS, WINDOWS_HOSTS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1547.001", technique_name="Registry Run Keys / Startup Folder", tactic="Persistence")


def _event(session_id, ts, image, target_object, details, user, host, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.SYSMON,
        raw_log={
            "EventID": 13,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "EventType": "SetValue",
            "ProcessGuid": "{%s}" % uuid.uuid4(),
            "ProcessId": random.randint(2000, 9000),
            "Image": image,
            "TargetObject": target_object,
            "Details": details,
            "User": f"CORP\\{user}",
            "Computer": host,
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    host = pick(WINDOWS_HOSTS)

    if malicious:
        image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        target_object = "HKU\\S-1-5-21-1111111111-2222222222-3333333333-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateHelper"
        details = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\upd.vbs"
        description = (
            f"Run key set pointing to a script in a user-writable temp path on {host}, "
            f"registered by PowerShell rather than an installer."
        )
    else:
        image = "C:\\Windows\\Installer\\MSI4A2B.tmp"
        target_object = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VendorSync"
        details = "C:\\Program Files\\VendorApp\\sync.exe"
        description = (
            f"Run key set by a running MSI installer on {host}, pointing into Program Files, "
            f"consistent with normal software installation behavior."
        )

    return [_event(session_id, start_time, image, target_object, details, user, host, description, malicious)]
