"""
T1059.001 - PowerShell (Sysmon).

TP: encoded download-cradle command launched from Explorer, followed by a
    network connection to a hosting-provider IP (Sysmon Event 3).
FP: encoded but benign admin automation, same technique surface (Event 1
    with -enc), followed by a mundane file write (Event 11) instead of a
    network callout. Same rule fires on both, only the follow-on activity
    and the command content differ.
"""

import random
import uuid
from datetime import datetime, timedelta

from generators.pools import (
    WINDOWS_USERS, WINDOWS_HOSTS, IP_POOLS,
    MALICIOUS_POWERSHELL_ONELINERS, BENIGN_POWERSHELL_ONELINERS,
    encode_powershell, pick,
)
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1059.001", technique_name="PowerShell", tactic="Execution")


def _base_process_fields(user, host, command_line, parent_image="C:\\Windows\\explorer.exe",
                          parent_command_line="C:\\Windows\\Explorer.EXE"):
    return {
        "EventID": 1,
        "ProcessGuid": "{%s}" % uuid.uuid4(),
        "ProcessId": random.randint(2000, 9000),
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "FileVersion": "10.0.19041.1",
        "Description": "Windows PowerShell",
        "Company": "Microsoft Corporation",
        "OriginalFileName": "PowerShell.EXE",
        "CommandLine": command_line,
        "CurrentDirectory": f"C:\\Users\\{user}\\Downloads\\",
        "User": f"CORP\\{user}",
        "LogonGuid": "{%s}" % uuid.uuid4(),
        "LogonId": f"0x{random.randint(0x100000, 0xFFFFFF):X}",
        "TerminalSessionId": 1,
        "IntegrityLevel": "Medium",
        "Hashes": f"SHA256={uuid.uuid4().hex.upper()[:8]}...{uuid.uuid4().hex.upper()[:4]}",
        "ParentProcessGuid": "{%s}" % uuid.uuid4(),
        "ParentProcessId": random.randint(1000, 1999),
        "ParentImage": parent_image,
        "ParentCommandLine": parent_command_line,
        "Computer": host,
    }


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    host = pick(WINDOWS_HOSTS)
    events = []

    if malicious:
        raw_cmd = pick(MALICIOUS_POWERSHELL_ONELINERS)
        enc = encode_powershell(raw_cmd)
        cmdline = f"powershell.exe -nop -w hidden -enc {enc}"
        proc_fields = _base_process_fields(user, host, cmdline)
        proc_ts = start_time

        events.append(RawLogEvent(
            session_id=session_id,
            timestamp=proc_ts,
            source_format=SourceFormat.SYSMON,
            raw_log={**proc_fields, "UtcTime": proc_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]},
            ground_truth=GroundTruth(
                is_malicious=True,
                mitre=MITRE,
                procedure_description=(
                    f"Encoded PowerShell launched from Explorer on {host} by {user}, "
                    f"decodes to a download/execute cradle: {raw_cmd[:70]}..."
                ),
            ),
        ))

        # follow-on network connection to the hosting IP referenced in the payload
        net_ts = proc_ts + timedelta(seconds=random.randint(2, 8))
        dest_ip = pick(IP_POOLS["hosting_anomalous"])
        events.append(RawLogEvent(
            session_id=session_id,
            timestamp=net_ts,
            source_format=SourceFormat.SYSMON,
            raw_log={
                "EventID": 3,
                "UtcTime": net_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "ProcessGuid": proc_fields["ProcessGuid"],
                "ProcessId": proc_fields["ProcessId"],
                "Image": proc_fields["Image"],
                "User": proc_fields["User"],
                "Protocol": "tcp",
                "Initiated": True,
                "SourceIsIpv6": False,
                "SourceIp": "10.20.5.44",
                "SourceHostname": host,
                "SourcePort": random.randint(49152, 65535),
                "DestinationIsIpv6": False,
                "DestinationIp": dest_ip,
                "DestinationPort": random.choice([80, 443, 8080]),
                "Computer": host,
            },
            ground_truth=GroundTruth(
                is_malicious=True,
                mitre=MITRE,
                procedure_description=f"PowerShell process from the encoded command connects out to {dest_ip} within seconds of execution.",
            ),
        ))

    else:
        raw_cmd = pick(BENIGN_POWERSHELL_ONELINERS)
        enc = encode_powershell(raw_cmd)
        cmdline = f"powershell.exe -nop -w hidden -enc {enc}"
        # benign automation is more often launched by the task scheduler than a user session
        proc_fields = _base_process_fields(
            user, host, cmdline,
            parent_image="C:\\Windows\\System32\\svchost.exe",
            parent_command_line="C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule",
        )
        proc_ts = start_time

        events.append(RawLogEvent(
            session_id=session_id,
            timestamp=proc_ts,
            source_format=SourceFormat.SYSMON,
            raw_log={**proc_fields, "UtcTime": proc_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]},
            ground_truth=GroundTruth(
                is_malicious=False,
                mitre=MITRE,
                procedure_description=(
                    f"Scheduled-task-launched encoded PowerShell on {host}, decodes to routine admin "
                    f"automation: {raw_cmd[:70]}..."
                ),
            ),
        ))

        file_ts = proc_ts + timedelta(seconds=random.randint(2, 8))
        events.append(RawLogEvent(
            session_id=session_id,
            timestamp=file_ts,
            source_format=SourceFormat.SYSMON,
            raw_log={
                "EventID": 11,
                "UtcTime": file_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "ProcessGuid": proc_fields["ProcessGuid"],
                "ProcessId": proc_fields["ProcessId"],
                "Image": proc_fields["Image"],
                "TargetFilename": "C:\\Reports\\patch_status.csv",
                "CreationUtcTime": file_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "User": proc_fields["User"],
                "Computer": host,
            },
            ground_truth=GroundTruth(
                is_malicious=False,
                mitre=MITRE,
                procedure_description="The same process writes a routine report file, no network egress, no persistence artifact.",
            ),
        ))

    return events
