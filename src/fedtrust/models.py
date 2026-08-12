"""
Core data structures used throughout FedTrust:
- Configuration: the federation configuration being analysed
- Finding: a detection result emitted by a rule
- Severity: enumeration of severity levels
- Dimension: enumeration of framework dimensions
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels for detected findings, aligned with CVSS-style ratings."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    def numeric(self) -> int:
        """Numeric value used for risk scoring."""
        return {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}[self.value]


class Dimension(str, Enum):
    """The five framework dimensions from the dissertation taxonomy."""
    CLAIM_INTEGRITY = "Claim Integrity"
    PRIVILEGE_ALIGNMENT = "Privilege Alignment"
    SESSION_LIFECYCLE = "Session Lifecycle"
    TOKEN_REPLAY = "Token Replay"
    MISCONFIGURATION = "Misconfiguration"


class ConfigType(str, Enum):
    """Supported federation configuration types."""
    GCP_WORKLOAD_IDENTITY = "gcp_workload_identity"
    AWS_IAM_TRUST_POLICY = "aws_iam_trust_policy"


@dataclass
class Finding:
    """A single detection result emitted by a rule.

    Each finding identifies one trust-gap pattern in the analysed
    configuration. Findings are emitted by rule functions and aggregated
    by the rule engine.
    """
    rule_id: str
    dimension: Dimension
    severity: Severity
    title: str
    explanation: str
    target_path: str = ""
    provenance: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "dimension": self.dimension.value,
            "severity": self.severity.value,
            "title": self.title,
            "explanation": self.explanation,
            "target_path": self.target_path,
            "provenance": self.provenance,
        }


@dataclass
class Configuration:
    """A federation configuration to be analysed.

    The configuration is described by its type (AWS or GCP), a
    dictionary representation of its native format (parsed from JSON),
    and an optional identifier used to track results across the
    evaluation dataset.
    """
    config_id: str
    config_type: ConfigType
    data: dict[str, Any]
    source_path: str = ""

    @classmethod
    def from_file(cls, path: str) -> "Configuration":
        """Load a configuration from a JSON file.

        The file is expected to contain a top-level `config_type` key
        identifying it as either an AWS IAM trust policy or a GCP
        Workload Identity provider configuration. Everything else is
        passed through as the configuration data.
        """
        import json
        from pathlib import Path

        p = Path(path)
        with p.open() as f:
            raw = json.load(f)

        ct_str = raw.pop("config_type", None)
        if ct_str is None:
            raise ValueError(
                f"Input file {path} must contain a top-level 'config_type' "
                f"key with one of: {[c.value for c in ConfigType]}"
            )
        try:
            config_type = ConfigType(ct_str)
        except ValueError:
            raise ValueError(
                f"Unknown config_type '{ct_str}' in {path}. "
                f"Valid values: {[c.value for c in ConfigType]}"
            )

        config_id = raw.pop("config_id", p.stem)
        return cls(
            config_id=config_id,
            config_type=config_type,
            data=raw,
            source_path=str(p),
        )


@dataclass
class AnalysisResult:
    """The complete output of analysing one configuration."""
    configuration_id: str
    config_type: ConfigType
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        """Count findings by severity level."""
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def composite_risk_score(self) -> int:
        """Sum of numeric severity values across all findings."""
        return sum(f.severity.numeric() for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "configuration_id": self.configuration_id,
            "config_type": self.config_type.value,
            "findings": [f.to_dict() for f in self.findings],
            "severity_counts": self.severity_counts,
            "composite_risk_score": self.composite_risk_score,
            "total_findings": len(self.findings),
        }
