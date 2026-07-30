"""
T1053.005 - Scheduled Task (represented via Sysmon Event 1, schtasks.exe
process creation).

Scoping note: Sysmon has no native "scheduled task created" event, that's
Windows Security Event 4698. Catching this with Sysmon alone means watching
for the schtasks.exe /create invocation itself, which is how this actually
gets detected in a lot of real Sysmon-only environments. If Windows
Security log ingestion gets added to source_format later, this technique
is the first candidate to get a proper native representation.

TP: task created pointing to a script in Downloads, launched by PowerShell.
FP: task created pointing into Program Files, launched by SCCM (CcmExec.exe).
"""

import random
import uuid
from datetime import datetime

from generators.pools import WINDOWS_USERS, WINDOWS_HOSTS, KNOWN_MGMT_AGENT_IMAGES, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1053.005", technique_name="Scheduled Task", tactic="Persistence / Execution")


def _event(session_id, ts, command_line, parent_image, user, host, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.SYSMON,
        raw_log={
            "EventID": 1,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "ProcessGuid": "{%s}" % uuid.uuid4(),
            "ProcessId": random.randint(2000, 9000),
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "CommandLine": command_line,
            "CurrentDirectory": f"C:\\Users\\{user}\\",
            "User": f"CORP\\{user}",
            "ParentProcessGuid": "{%s}" % uuid.uuid4(),
            "ParentProcessId": random.randint(1000, 1999),
            "ParentImage": parent_image,
            "Computer": host,
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    host = pick(WINDOWS_HOSTS)

    if malicious:
        command_line = (
            f'schtasks /create /tn "WindowsUpdateCheck" '
            f'/tr "C:\\Users\\{user}\\Downloads\\upd.vbs" /sc minute /mo 5'
        )
        parent_image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        description = (
            f"Scheduled task created on {host} pointing to a script in the Downloads folder, "
            f"launched from PowerShell rather than a management agent, runs every 5 minutes."
        )
    else:
        command_line = (
            'schtasks /create /tn "PatchComplianceReport" '
            '/tr "C:\\Program Files\\ITTools\\patchcheck.exe" /sc daily /st 06:00'
        )
        parent_image = pick(KNOWN_MGMT_AGENT_IMAGES)
        description = (
            f"Scheduled task created on {host} by {parent_image.split(chr(92))[-1]}, pointing into "
            f"Program Files, consistent with an IT-deployed patch compliance job."
        )

    return [_event(session_id, start_time, command_line, parent_image, user, host, description, malicious)]
