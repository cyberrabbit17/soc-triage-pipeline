"""
Core schema for the synthetic attack data generator.

Three layers:
  RawLogEvent  - one native-format log record, tagged with ground truth.
                 This is what gets replayed into Cribl / detection rules.
  Session      - groups related RawLogEvents into one coherent narrative
                 (an attack chain, or a benign activity burst).
  Alert        - the Phase 2 training unit. Produced by running a simulated
                 detection rule against a session. Carries both a structured
                 feature dict (classical ML input) and a narrative string
                 (LLM instruction-following input), plus the TP/FP label.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, Literal
from pydantic import BaseModel, Field
import uuid


class SourceFormat(str, Enum):
    SYSMON = "sysmon"
    CLOUDTRAIL = "cloudtrail"
    AZURE_ACTIVITY = "azure_activity"
    GCP_AUDIT = "gcp_audit"


class MitreMapping(BaseModel):
    technique_id: str          # e.g. "T1078.004"
    technique_name: str        # e.g. "Valid Accounts: Cloud Accounts"
    tactic: str                # e.g. "Initial Access"


class GroundTruth(BaseModel):
    is_malicious: bool
    mitre: Optional[MitreMapping] = None
    procedure_description: str   # one line: what's actually happening and why


class RawLogEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp: datetime
    source_format: SourceFormat
    raw_log: dict                 # native-format payload, shape varies by source_format
    ground_truth: GroundTruth


class ActorType(str, Enum):
    ATTACKER = "attacker"
    LEGIT_ADMIN = "legit_admin"
    AUTOMATED_SERVICE = "automated_service"
    BENIGN_USER = "benign_user"


class Session(BaseModel):
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    is_malicious: bool
    mitre_techniques: list[str] = Field(default_factory=list)   # technique IDs, empty for pure noise
    actor_type: ActorType
    narrative_summary: str


class DetectionRule(BaseModel):
    rule_id: str
    rule_name: str
    rule_logic_summary: str        # plain-English description of what the rule checks
    mitre: Optional[MitreMapping] = None
    severity: Literal["low", "medium", "high", "critical"]


class AlertClassification(str, Enum):
    TRUE_POSITIVE = "TP"
    FALSE_POSITIVE = "FP"


class Alert(BaseModel):
    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    triggering_event_ids: list[str]
    detection_rule: DetectionRule
    entity_host: Optional[str] = None
    entity_user: Optional[str] = None
    entity_cloud_principal: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    narrative: str                        # analyst-style summary, LLM classifier input
    structured_features: dict             # flattened features, classical classifier input
    label: AlertClassification            # ground truth, held out at inference time
    fp_reason: Optional[str] = None       # populated when label == FP
