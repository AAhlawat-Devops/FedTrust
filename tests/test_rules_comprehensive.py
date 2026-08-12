"""Comprehensive per-rule unit tests for the FedTrust detection engine.

This module provides, for every rule in the nineteen-rule catalogue, a
positive test asserting the rule fires on a configuration exhibiting the
target misconfiguration, and a negative test asserting the rule remains
silent on an otherwise-identical clean configuration. Testing each rule
against both a vulnerable and a clean input isolates the behaviour of the
rule under test from that of its neighbours and establishes that each
rule discriminates the specific pattern it targets rather than firing
indiscriminately.

The positive and negative fixtures are constructed directly from the
trigger conditions implemented in fedtrust.rules.gcp_rules and
fedtrust.rules.aws_rules, so a change to a rule's logic that breaks its
discrimination will surface here.

Run with:
    python -m unittest tests.test_rules_comprehensive
or under pytest:
    pytest tests/test_rules_comprehensive.py
"""

import copy
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from fedtrust.engine import AnalysisEngine
from fedtrust.models import Configuration, ConfigType


# ---------------------------------------------------------------------------
# Baseline fixtures: fully-hardened configurations that trigger no rules.
# Each positive test starts from a deep copy of the relevant baseline and
# introduces exactly one misconfiguration, so any finding beyond the one
# under test would itself be a test failure signal.
# ---------------------------------------------------------------------------

def clean_gcp() -> dict:
    """A hardened GCP Workload Identity configuration that fires no rules."""
    return {
        "issuer_uri": "https://sts.windows.net/tenant-id/",
        "allowed_audiences": ["api://AzureADTokenExchange"],
        "attribute_condition": (
            "assertion.sub == 'specific-object-id' && "
            "assertion.iss == 'https://sts.windows.net/tenant-id/'"
        ),
        "max_token_lifetime_seconds": 3600,
        "require_proof_of_possession": True,
        "service_account": {
            "email": "wif-target@project.iam.gserviceaccount.com",
            "iam_bindings": [
                {
                    "role": "roles/iam.workloadIdentityUser",
                    "members": [
                        "principalSet://iam.googleapis.com/projects/1/"
                        "locations/global/workloadIdentityPools/pool/"
                        "subject/specific-subject"
                    ],
                }
            ],
            "project_level_bindings": [],
            "key_files_present": False,
        },
    }


def clean_aws() -> dict:
    """A hardened AWS IAM SAML trust policy that fires no rules."""
    return {
        "role_name": "FederatedScopedRole",
        "max_session_duration_seconds": 3600,
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": "arn:aws:iam::111:saml-provider/IdP"},
                    "Action": "sts:AssumeRoleWithSAML",
                    "Condition": {
                        "StringEquals": {
                            "SAML:aud": "https://signin.aws.amazon.com/saml",
                            "SAML:iss": "https://idp.example.com",
                        }
                    },
                }
            ],
        },
        "attached_policies": ["arn:aws:iam::111:policy/ScopedWorkloadPolicy"],
        "permissions_boundary": "arn:aws:iam::111:policy/WorkloadBoundary",
        "saml_session_not_on_or_after_seconds": 3600,
    }


def gcp_config(mutator=None) -> Configuration:
    data = clean_gcp()
    if mutator is not None:
        mutator(data)
    return Configuration(
        config_id="unit-gcp",
        config_type=ConfigType.GCP_WORKLOAD_IDENTITY,
        data=data,
    )


def aws_config(mutator=None) -> Configuration:
    data = clean_aws()
    if mutator is not None:
        mutator(data)
    return Configuration(
        config_id="unit-aws",
        config_type=ConfigType.AWS_IAM_TRUST_POLICY,
        data=data,
    )


class _RuleTestBase(unittest.TestCase):
    def setUp(self):
        self.engine = AnalysisEngine()

    def fired(self, config: Configuration) -> set[str]:
        return {f.rule_id for f in self.engine.analyse(config).findings}

    def assertFires(self, config: Configuration, rule_id: str):
        self.assertIn(
            rule_id,
            self.fired(config),
            f"Expected rule {rule_id} to fire but it did not.",
        )

    def assertSilent(self, config: Configuration, rule_id: str):
        self.assertNotIn(
            rule_id,
            self.fired(config),
            f"Expected rule {rule_id} to stay silent but it fired.",
        )


# ---------------------------------------------------------------------------
# Sanity: the clean baselines must fire nothing at all.
# ---------------------------------------------------------------------------

class TestCleanBaselines(_RuleTestBase):
    def test_clean_gcp_fires_no_rules(self):
        self.assertEqual(self.fired(gcp_config()), set())

    def test_clean_aws_fires_no_rules(self):
        self.assertEqual(self.fired(aws_config()), set())


# ---------------------------------------------------------------------------
# GCP Claim Integrity
# ---------------------------------------------------------------------------

class TestCI01(_RuleTestBase):
    """Missing audience claim validation."""

    def test_positive(self):
        self.assertFires(gcp_config(lambda d: d.update(allowed_audiences=[])), "CI-01")

    def test_negative(self):
        self.assertSilent(gcp_config(), "CI-01")


class TestCI02(_RuleTestBase):
    """Attribute condition validates issuer only."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d.update(
                attribute_condition="assertion.iss == 'https://sts.windows.net/tenant-id/'"
            )),
            "CI-02",
        )

    def test_negative(self):
        # Baseline validates both sub and iss -> CI-02 must stay silent.
        self.assertSilent(gcp_config(), "CI-02")


class TestCI03(_RuleTestBase):
    """Attribute condition uses prefix matching on subject."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d.update(
                attribute_condition="assertion.sub.startsWith('workload-')"
            )),
            "CI-03",
        )

    def test_negative(self):
        self.assertSilent(gcp_config(), "CI-03")


# ---------------------------------------------------------------------------
# GCP Privilege Alignment
# ---------------------------------------------------------------------------

class TestPA01(_RuleTestBase):
    """Service account holds serviceAccountTokenCreator."""

    def test_positive(self):
        def m(d):
            d["service_account"]["iam_bindings"].append(
                {"role": "roles/iam.serviceAccountTokenCreator", "members": ["x"]}
            )
        self.assertFires(gcp_config(m), "PA-01")

    def test_negative(self):
        self.assertSilent(gcp_config(), "PA-01")


class TestPA02(_RuleTestBase):
    """Service account has project-level Editor or Owner."""

    def test_positive(self):
        def m(d):
            d["service_account"]["project_level_bindings"].append(
                {"role": "roles/editor", "scope": "project"}
            )
        self.assertFires(gcp_config(m), "PA-02")

    def test_positive_owner(self):
        def m(d):
            d["service_account"]["project_level_bindings"].append(
                {"role": "roles/owner", "scope": "project"}
            )
        self.assertFires(gcp_config(m), "PA-02")

    def test_negative(self):
        self.assertSilent(gcp_config(), "PA-02")


class TestPA03(_RuleTestBase):
    """Service account static keys present."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d["service_account"].update(key_files_present=True)),
            "PA-03",
        )

    def test_negative(self):
        self.assertSilent(gcp_config(), "PA-03")


# ---------------------------------------------------------------------------
# GCP Session Lifecycle
# ---------------------------------------------------------------------------

class TestSL01(_RuleTestBase):
    """Provider token lifetime exceeds 1 hour."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d.update(max_token_lifetime_seconds=7200)),
            "SL-01",
        )

    def test_negative(self):
        self.assertSilent(gcp_config(), "SL-01")

    def test_negative_when_unspecified(self):
        # Absent lifetime cannot be judged; rule must stay silent, not assume.
        self.assertSilent(
            gcp_config(lambda d: d.pop("max_token_lifetime_seconds")),
            "SL-01",
        )


# ---------------------------------------------------------------------------
# GCP Token Replay
# ---------------------------------------------------------------------------

class TestTR01(_RuleTestBase):
    """No proof-of-possession on token exchange."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d.update(require_proof_of_possession=False)),
            "TR-01",
        )

    def test_negative(self):
        self.assertSilent(gcp_config(), "TR-01")


# ---------------------------------------------------------------------------
# GCP Misconfiguration Surface
# ---------------------------------------------------------------------------

class TestMS01(_RuleTestBase):
    """No attribute condition configured at all."""

    def test_positive(self):
        self.assertFires(gcp_config(lambda d: d.update(attribute_condition=None)), "MS-01")

    def test_positive_empty_string(self):
        self.assertFires(gcp_config(lambda d: d.update(attribute_condition="   ")), "MS-01")

    def test_negative(self):
        self.assertSilent(gcp_config(), "MS-01")


class TestMS02(_RuleTestBase):
    """Issuer URI uses an untrusted (non-HTTPS) scheme."""

    def test_positive(self):
        self.assertFires(
            gcp_config(lambda d: d.update(issuer_uri="http://sts.windows.net/tenant-id/")),
            "MS-02",
        )

    def test_negative(self):
        self.assertSilent(gcp_config(), "MS-02")


class TestMS03(_RuleTestBase):
    """Workload identity binding overly broad (principalSet without subject)."""

    def test_positive(self):
        def m(d):
            d["service_account"]["iam_bindings"] = [
                {
                    "role": "roles/iam.workloadIdentityUser",
                    "members": [
                        "principalSet://iam.googleapis.com/projects/1/"
                        "locations/global/workloadIdentityPools/pool/*"
                    ],
                }
            ]
        self.assertFires(gcp_config(m), "MS-03")

    def test_negative(self):
        # Baseline binding scopes to /subject/ -> must stay silent.
        self.assertSilent(gcp_config(), "MS-03")


# ---------------------------------------------------------------------------
# AWS Claim Integrity
# ---------------------------------------------------------------------------

class TestCI04(_RuleTestBase):
    """Trust policy missing SAML audience condition."""

    def test_positive(self):
        def m(d):
            d["trust_policy"]["Statement"][0]["Condition"] = {
                "StringEquals": {"SAML:iss": "https://idp.example.com"}
            }
        self.assertFires(aws_config(m), "CI-04")

    def test_negative(self):
        self.assertSilent(aws_config(), "CI-04")


# ---------------------------------------------------------------------------
# AWS Privilege Alignment
# ---------------------------------------------------------------------------

class TestPA04(_RuleTestBase):
    """Federated role attaches AdministratorAccess."""

    def test_positive(self):
        self.assertFires(
            aws_config(lambda d: d.update(
                attached_policies=["arn:aws:iam::aws:policy/AdministratorAccess"]
            )),
            "PA-04",
        )

    def test_negative(self):
        self.assertSilent(aws_config(), "PA-04")


class TestPA05(_RuleTestBase):
    """No permissions boundary on federated role."""

    def test_positive(self):
        self.assertFires(
            aws_config(lambda d: d.update(permissions_boundary=None)),
            "PA-05",
        )

    def test_negative(self):
        self.assertSilent(aws_config(), "PA-05")


# ---------------------------------------------------------------------------
# AWS Session Lifecycle
# ---------------------------------------------------------------------------

class TestSL02(_RuleTestBase):
    """Role MaxSessionDuration exceeds 4 hours."""

    def test_positive(self):
        self.assertFires(
            aws_config(lambda d: d.update(max_session_duration_seconds=43200)),
            "SL-02",
        )

    def test_negative(self):
        self.assertSilent(aws_config(), "SL-02")

    def test_boundary_at_4h_silent(self):
        # Exactly 14,400s is the ceiling, not over it.
        self.assertSilent(
            aws_config(lambda d: d.update(max_session_duration_seconds=14400)),
            "SL-02",
        )


class TestSL03(_RuleTestBase):
    """SAML assertion validity exceeds 8 hours."""

    def test_positive(self):
        self.assertFires(
            aws_config(lambda d: d.update(saml_session_not_on_or_after_seconds=36000)),
            "SL-03",
        )

    def test_negative(self):
        self.assertSilent(aws_config(), "SL-03")

    def test_negative_when_unspecified(self):
        self.assertSilent(
            aws_config(lambda d: d.update(saml_session_not_on_or_after_seconds=None)),
            "SL-03",
        )


# ---------------------------------------------------------------------------
# AWS Misconfiguration Surface
# ---------------------------------------------------------------------------

class TestMS04(_RuleTestBase):
    """Trust policy with wildcard principal."""

    def test_positive_bare_wildcard(self):
        def m(d):
            d["trust_policy"]["Statement"][0]["Principal"] = "*"
        self.assertFires(aws_config(m), "MS-04")

    def test_positive_wildcard_in_dict(self):
        def m(d):
            d["trust_policy"]["Statement"][0]["Principal"] = {"AWS": "*"}
        self.assertFires(aws_config(m), "MS-04")

    def test_negative(self):
        self.assertSilent(aws_config(), "MS-04")


class TestMS05(_RuleTestBase):
    """SAML trust policy lacks principal-level (attribute) conditions."""

    def test_positive(self):
        # Audience only, no other SAML attribute condition.
        def m(d):
            d["trust_policy"]["Statement"][0]["Condition"] = {
                "StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}
            }
        self.assertFires(aws_config(m), "MS-05")

    def test_negative(self):
        # Baseline conditions on both SAML:aud and SAML:iss.
        self.assertSilent(aws_config(), "MS-05")


class TestMS06(_RuleTestBase):
    """Trust policy uses NotAction or NotPrincipal."""

    def test_positive_notaction(self):
        def m(d):
            d["trust_policy"]["Statement"][0]["NotAction"] = "sts:AssumeRole"
        self.assertFires(aws_config(m), "MS-06")

    def test_positive_notprincipal(self):
        def m(d):
            d["trust_policy"]["Statement"][0]["NotPrincipal"] = {"AWS": "arn:aws:iam::999:root"}
        self.assertFires(aws_config(m), "MS-06")

    def test_negative(self):
        self.assertSilent(aws_config(), "MS-06")


# ---------------------------------------------------------------------------
# Coverage guard: every registered rule must have a positive test here.
# This test fails if a new rule is added to the registry without a
# corresponding unit test, keeping the suite honest as the catalogue grows.
# ---------------------------------------------------------------------------

class TestCoverageGuard(_RuleTestBase):
    def test_every_rule_has_a_dedicated_test_class(self):
        import re

        from fedtrust.registry import registry

        # Derive tested rule IDs from class names like TestCI01 -> CI-01
        tested = set()
        for name in globals():
            if name.startswith("Test"):
                mobj = re.fullmatch(r"([A-Z]{2})(\d{2})", name[4:])
                if mobj:
                    tested.add(f"{mobj.group(1)}-{mobj.group(2)}")

        registered = {r["id"] for r in registry.all_rules()}
        missing = registered - tested
        self.assertEqual(
            missing,
            set(),
            f"These registered rules have no dedicated test class: {sorted(missing)}",
        )


if __name__ == "__main__":
    unittest.main()
