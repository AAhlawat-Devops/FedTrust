"""
The FedTrust analysis engine.

Given a Configuration, the engine identifies the applicable rules
(filtered by config type), invokes each rule function, and aggregates
the resulting Findings into an AnalysisResult.

Rule evaluation is deterministic: each rule is a pure function of the
input configuration with no external state. Errors raised by individual
rules are caught and emitted as diagnostic findings; the failure of one
rule never affects evaluation of others.
"""

import logging

from .models import AnalysisResult, Configuration, Dimension, Finding, Severity
from .registry import registry

# Importing rules registers them via the @registry.register decorator
from . import rules  # noqa: F401


log = logging.getLogger(__name__)


class AnalysisEngine:
    """Runs all applicable detection rules against a Configuration."""

    def analyse(self, config: Configuration) -> AnalysisResult:
        """Apply every rule registered for this config type to the input.

        Returns an AnalysisResult containing the (possibly empty) list of
        Findings emitted by the rules.
        """
        result = AnalysisResult(
            configuration_id=config.config_id,
            config_type=config.config_type,
        )

        applicable = registry.applicable_rules(config.config_type)
        log.debug(
            "analyse(%s): %d applicable rules",
            config.config_id,
            len(applicable),
        )

        for rule_meta in applicable:
            try:
                finding = rule_meta["fn"](config)
            except Exception as e:
                log.exception(
                    "Rule %s raised an exception on config %s",
                    rule_meta["id"],
                    config.config_id,
                )
                # Emit a diagnostic finding so the failure is visible but
                # does not prevent other rules from running
                result.findings.append(
                    Finding(
                        rule_id=rule_meta["id"],
                        dimension=rule_meta["dimension"],
                        severity=Severity.INFO,
                        title=f"Rule {rule_meta['id']} raised an exception",
                        explanation=f"Rule evaluation error: {type(e).__name__}: {e}",
                        target_path="",
                        provenance=rule_meta["provenance"],
                    )
                )
                continue

            if finding is not None:
                result.findings.append(finding)

        return result

    def analyse_batch(
        self, configs: list[Configuration]
    ) -> list[AnalysisResult]:
        """Analyse a list of configurations and return a list of results."""
        return [self.analyse(c) for c in configs]
