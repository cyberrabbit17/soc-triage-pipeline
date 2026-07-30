"""
T1021.001 - Remote Desktop Protocol, represented as an outbound RDP hop
(Sysmon Event 3, port 3389) from one internal host to another, the lateral
movement direction rather than the inbound logon.

TP: mstsc.exe connects to another internal host on 3389, off-hours, from an
    ordinary workstation.
FP: same connection shape, business hours, initiated from a designated
    helpdesk host.
"""

import random
import uuid
from datetime import datetime

from generators.pools import WINDOWS_USERS, WINDOWS_HOSTS, HELPDESK_HOSTS, INTERNAL_TARGET_IPS, pick
from schema import RawLogEvent, GroundTruth, MitreMapping, SourceFormat

MITRE = MitreMapping(technique_id="T1021.001", technique_name="Remote Desktop Protocol", tactic="Lateral Movement")


def _event(session_id, ts, source_host, dest_ip, user, description, is_malicious):
    return RawLogEvent(
        session_id=session_id,
        timestamp=ts,
        source_format=SourceFormat.SYSMON,
        raw_log={
            "EventID": 3,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "ProcessGuid": "{%s}" % uuid.uuid4(),
            "ProcessId": random.randint(2000, 9000),
            "Image": "C:\\Windows\\System32\\mstsc.exe",
            "User": f"CORP\\{user}",
            "Protocol": "tcp",
            "Initiated": True,
            "SourceIsIpv6": False,
            "SourceIp": "10.20.5.44",
            "SourceHostname": source_host,
            "SourcePort": random.randint(49152, 65535),
            "DestinationIsIpv6": False,
            "DestinationIp": dest_ip,
            "DestinationPort": 3389,
            "Computer": source_host,
        },
        ground_truth=GroundTruth(is_malicious=is_malicious, mitre=MITRE, procedure_description=description),
    )


def generate_session(session_id: str, malicious: bool, start_time: datetime):
    user = pick(WINDOWS_USERS)
    dest_ip = pick(INTERNAL_TARGET_IPS)

    if malicious:
        source_host = pick(WINDOWS_HOSTS)
        description = (
            f"RDP connection from {source_host} to an internal host ({dest_ip}) outside business hours, "
            f"initiated from an ordinary workstation with no helpdesk role."
        )
    else:
        source_host = pick(HELPDESK_HOSTS)
        description = (
            f"RDP connection from {source_host}, a designated helpdesk host, to an internal workstation "
            f"({dest_ip}) during business hours, consistent with routine remote support."
        )

    return [_event(session_id, start_time, source_host, dest_ip, user, description, malicious)]
