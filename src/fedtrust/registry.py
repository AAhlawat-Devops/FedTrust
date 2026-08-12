"""
Rule base class and registry for FedTrust detection rules.

Each detection rule is a callable that accepts a Configuration and
returns either a Finding or None. Rules are registered at import time
via the `@rule` decorator and discovered automatically by the engine.
"""

from collections.abc import Callable
from typing import Optional

from .models import Configuration, ConfigType, Dimension, Finding, Severity


# Type alias for a rule function
RuleFn = Callable[[Configuration], Optional[Finding]]


class RuleRegistry:
    """Holds all registered detection rules.

    Rules are looked up by rule_id and filtered by ConfigType so that
    AWS rules are only evaluated against AWS configurations and GCP
    rules only against GCP configurations.
    """

    def __init__(self):
        self._rules: dict[str, dict] = {}

    def register(
        self,
        rule_id: str,
        config_type: ConfigType,
        dimension: Dimension,
        severity: Severity,
        title: str,
        provenance: str,
    ):
        """Decorator factory that registers a rule function.

        Usage:
            @registry.register(
                rule_id="CI-01",
                config_type=ConfigType.GCP_WORKLOAD_IDENTITY,
                dimension=Dimension.CLAIM_INTEGRITY,
                severity=Severity.HIGH,
                title="...",
                provenance="...",
            )
            def rule_ci_01(config: Configuration) -> Optional[Finding]:
                ...
        """
        def decorator(fn: RuleFn) -> RuleFn:
            if rule_id in self._rules:
                raise ValueError(f"Rule {rule_id} is already registered")
            self._rules[rule_id] = {
                "id": rule_id,
                "fn": fn,
                "config_type": config_type,
                "dimension": dimension,
                "severity": severity,
                "title": title,
                "provenance": provenance,
            }
            return fn
        return decorator

    def applicable_rules(self, config_type: ConfigType) -> list[dict]:
        """Return all rules that apply to a given configuration type."""
        return [r for r in self._rules.values() if r["config_type"] == config_type]

    def get(self, rule_id: str) -> dict:
        return self._rules[rule_id]

    def all_rules(self) -> list[dict]:
        return list(self._rules.values())

    def __len__(self) -> int:
        return len(self._rules)


# Module-level singleton registry
registry = RuleRegistry()


def make_finding(
    rule_meta: dict,
    explanation: str,
    target_path: str = "",
) -> Finding:
    """Helper to build a Finding from registered rule metadata.

    Rule functions emit a Finding by calling this helper, which fills
    in the static rule attributes (id, dimension, severity, title,
    provenance) from the registry, and the dynamic explanation and
    target_path supplied by the rule.
    """
    return Finding(
        rule_id=rule_meta["id"],
        dimension=rule_meta["dimension"],
        severity=rule_meta["severity"],
        title=rule_meta["title"],
        explanation=explanation,
        target_path=target_path,
        provenance=rule_meta["provenance"],
    )
