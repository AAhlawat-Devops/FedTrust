"""Unit tests for FedTrust detection rules.

Run with:
    python -m unittest discover tests
"""

import json
import unittest
from pathlib import Path

# Make the src/ directory importable
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from fedtrust.engine import AnalysisEngine
from fedtrust.models import Configuration, ConfigType, Severity
from fedtrust.registry import registry


class TestRuleRegistry(unittest.TestCase):
    """Verify the rule registry contains the expected rules."""

    def test_registry_has_rules(self):
        self.assertGreater(len(registry), 0, "Registry should have rules")

    def test_all_rules_have_required_fields(self):
        for rule in registry.all_rules():
            self.assertIn("id", rule)
            self.assertIn("fn", rule)
            self.assertIn("config_type", rule)
            self.assertIn("dimension", rule)
            self.assertIn("severity", rule)
            self.assertIn("title", rule)
            self.assertIn("provenance", rule)


class TestGCPRules(unittest.TestCase):
    """Test GCP-specific detection rules."""

    def setUp(self):
        self.engine = AnalysisEngine()

    def _make_config(self, **overrides) -> Configuration:
        base = {
            "config_id": "test",
            "config_type": ConfigType.GCP_WORKLOAD_IDENTITY,
            "data": {
                "issuer_uri": "https://sts.windows.net/abc/",
                "allowed_audiences": ["api://AzureADTokenExchange"],
                "attribute_condition": "assertion.sub == 'x' && assertion.iss == 'y'",
                "max_token_lifetime_seconds": 3600,
                "require_proof_of_possession": True,
                "service_account": {
                    "iam_bindings": [],
                    "project_level_bindings": [],
                    "key_files_present": False,
                },
            },
        }
        base["data"].update(overrides)
        return Configuration(**base)

    def test_no_attribute_condition_triggers_ms_01(self):
        config = self._make_config(attribute_condition=None)
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MS-01", rule_ids)

    def test_issuer_only_condition_triggers_ci_02(self):
        config = self._make_config(
            attribute_condition="assertion.iss == 'https://sts.windows.net/abc/'"
        )
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("CI-02", rule_ids)

    def test_token_creator_role_triggers_pa_01(self):
        config = self._make_config()
        config.data["service_account"]["iam_bindings"] = [
            {"role": "roles/iam.serviceAccountTokenCreator", "members": []}
        ]
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("PA-01", rule_ids)

    def test_project_level_editor_triggers_pa_02(self):
        config = self._make_config()
        config.data["service_account"]["project_level_bindings"] = [
            {"role": "roles/editor", "scope": "project"}
        ]
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("PA-02", rule_ids)

    def test_key_files_present_triggers_pa_03(self):
        config = self._make_config()
        config.data["service_account"]["key_files_present"] = True
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("PA-03", rule_ids)

    def test_hardened_config_emits_no_findings(self):
        """A fully-hardened configuration should produce zero findings."""
        config = Configuration(
            config_id="hardened",
            config_type=ConfigType.GCP_WORKLOAD_IDENTITY,
            data={
                "issuer_uri": "https://sts.windows.net/abc/",
                "allowed_audiences": ["api://AzureADTokenExchange"],
                "attribute_condition": "assertion.sub == 'x' && assertion.iss == 'y'",
                "max_token_lifetime_seconds": 3600,
                "require_proof_of_possession": True,
                "service_account": {
                    "iam_bindings": [
                        {
                            "role": "roles/iam.workloadIdentityUser",
                            "members": ["principalSet://iam.googleapis.com/projects/x/locations/global/workloadIdentityPools/p/subject/specific"],
                        }
                    ],
                    "project_level_bindings": [],
                    "key_files_present": False,
                },
            },
        )
        result = self.engine.analyse(config)
        self.assertEqual(len(result.findings), 0)


class TestAWSRules(unittest.TestCase):
    """Test AWS-specific detection rules."""

    def setUp(self):
        self.engine = AnalysisEngine()

    def test_wildcard_principal_triggers_ms_04(self):
        config = Configuration(
            config_id="test",
            config_type=ConfigType.AWS_IAM_TRUST_POLICY,
            data={
                "max_session_duration_seconds": 3600,
                "trust_policy": {
                    "Statement": [
                        {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
                    ]
                },
                "attached_policies": [],
                "permissions_boundary": "arn:aws:iam::x:policy/Boundary",
            },
        )
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MS-04", rule_ids)

    def test_administrator_access_triggers_pa_04(self):
        config = Configuration(
            config_id="test",
            config_type=ConfigType.AWS_IAM_TRUST_POLICY,
            data={
                "max_session_duration_seconds": 3600,
                "trust_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Federated": "arn:aws:iam::1:saml/X"},
                            "Action": "sts:AssumeRoleWithSAML",
                            "Condition": {"StringEquals": {"SAML:aud": "https://aws", "SAML:NameID": "x"}},
                        }
                    ]
                },
                "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                "permissions_boundary": "arn:aws:iam::x:policy/Boundary",
            },
        )
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("PA-04", rule_ids)

    def test_long_session_duration_triggers_sl_02(self):
        config = Configuration(
            config_id="test",
            config_type=ConfigType.AWS_IAM_TRUST_POLICY,
            data={
                "max_session_duration_seconds": 43200,  # 12 hours
                "trust_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Federated": "arn:aws:iam::1:saml/X"},
                            "Action": "sts:AssumeRoleWithSAML",
                            "Condition": {"StringEquals": {"SAML:aud": "https://aws", "SAML:NameID": "x"}},
                        }
                    ]
                },
                "attached_policies": ["arn:aws:iam::1:policy/Scoped"],
                "permissions_boundary": "arn:aws:iam::1:policy/Boundary",
            },
        )
        result = self.engine.analyse(config)
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("SL-02", rule_ids)


class TestEvaluation(unittest.TestCase):
    """Test the evaluation harness on the bundled test dataset."""

    def test_full_dataset_evaluation(self):
        from fedtrust.evaluation import run_evaluation

        root = Path(__file__).parent.parent
        rc = run_evaluation(
            str(root / "test_data"),
            str(root / "ground_truth" / "labels.json"),
            str(root / "results" / "test_evaluation.json"),
        )
        self.assertEqual(rc, 0)

        # Reload the report and verify metrics are reasonable
        report_path = root / "results" / "test_evaluation.json"
        report = json.loads(report_path.read_text())
        cfg_metrics = report["configuration_level"]["metrics"]
        self.assertGreater(cfg_metrics["precision"], 0.7)
        self.assertGreater(cfg_metrics["recall"], 0.7)


if __name__ == "__main__":
    unittest.main()
