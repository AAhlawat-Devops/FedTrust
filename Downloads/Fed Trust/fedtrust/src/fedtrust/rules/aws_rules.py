"""
Detection rules for AWS IAM trust policies and SAML federation configurations.

Each rule examines a specific aspect of an AWS IAM role's trust policy
(and the associated permission attachments) and emits a Finding when a
trust-gap pattern is detected.

Input data shape (parsed from JSON):
    {
        "role_name": str,
        "max_session_duration_seconds": int,
        "trust_policy": {
            "Version": str,
            "Statement": [
                {
                    "Effect": str,
                    "Principal": {...},
                    "Action": str | [str],
                    "Condition": {...} | absent
                }
            ]
        },
        "attached_policies": [str, ...],
        "permissions_boundary": str | null,
        "saml_session_not_on_or_after_seconds": int | null
    }
"""

from typing import Optional

from ..models import Configuration, ConfigType, Dimension, Finding, Severity
from ..registry import make_finding, registry


AWS = ConfigType.AWS_IAM_TRUST_POLICY


# ---------- Claim Integrity (CI) rules ----------

@registry.register(
    rule_id="CI-04",
    config_type=AWS,
    dimension=Dimension.CLAIM_INTEGRITY,
    severity=Severity.HIGH,
    title="Trust policy missing SAML audience condition",
    provenance="AWS STS documentation on AssumeRoleWithSAML; Section 5.2.2 of dissertation",
)
def rule_ci_04(config: Configuration) -> Optional[Finding]:
    """Detect AWS IAM trust policies that do not condition on SAML audience.

    A trust policy that allows AssumeRoleWithSAML without a condition on
    SAML:aud allows any SAML assertion from the trusted identity provider
    to assume the role, regardless of the audience for which the
    assertion was issued.
    """
    statements = config.data.get("trust_policy", {}).get("Statement", [])
    for st in statements:
        action = st.get("Action", "")
        if isinstance(action, list):
            actions = action
        else:
            actions = [action]
        if not any("AssumeRoleWithSAML" in a for a in actions):
            continue
        cond = st.get("Condition", {})
        # Look for SAML:aud condition
        has_aud = False
        for op_dict in cond.values():
            if isinstance(op_dict, dict):
                if any("saml:aud" in k.lower() for k in op_dict.keys()):
                    has_aud = True
                    break
        if not has_aud:
            return make_finding(
                registry.get("CI-04"),
                explanation=(
                    "The trust policy permits AssumeRoleWithSAML but does "
                    "not include a condition on SAML:aud. Without an "
                    "audience restriction, any SAML assertion from the "
                    "trusted IdP can assume this role, regardless of "
                    "whether the assertion was issued for AWS."
                ),
                target_path="trust_policy.Statement",
            )
    return None


# ---------- Privilege Alignment (PA) rules ----------

@registry.register(
    rule_id="PA-04",
    config_type=AWS,
    dimension=Dimension.PRIVILEGE_ALIGNMENT,
    severity=Severity.CRITICAL,
    title="Federated role attaches AdministratorAccess",
    provenance="AWS Well-Architected Framework Security Pillar",
)
def rule_pa_04(config: Configuration) -> Optional[Finding]:
    """Detect federated IAM roles that attach AdministratorAccess.

    AdministratorAccess grants `*:*` permissions across the AWS account.
    Attaching this policy to a federated role is rarely justified and
    typically reflects copy-paste from administrator-targeted roles.
    """
    policies = config.data.get("attached_policies", [])
    for p in policies:
        if "AdministratorAccess" in p:
            return make_finding(
                registry.get("PA-04"),
                explanation=(
                    f"The federated role attaches '{p}', which grants full "
                    f"administrative permissions across the account. "
                    f"Federated workloads should be scoped to specific "
                    f"required permissions, not granted blanket "
                    f"administrator access."
                ),
                target_path="attached_policies",
            )
    return None


@registry.register(
    rule_id="PA-05",
    config_type=AWS,
    dimension=Dimension.PRIVILEGE_ALIGNMENT,
    severity=Severity.MEDIUM,
    title="No permissions boundary on federated role",
    provenance="AWS IAM documentation on permissions boundaries",
)
def rule_pa_05(config: Configuration) -> Optional[Finding]:
    """Detect federated roles without a permissions boundary attached.

    A permissions boundary acts as a hard upper bound on the effective
    permissions of a role. Federated roles, which are exposed to external
    identity providers, particularly benefit from this defence-in-depth
    measure.
    """
    if not config.data.get("permissions_boundary"):
        return make_finding(
            registry.get("PA-05"),
            explanation=(
                "The federated role has no permissions boundary attached. "
                "A permissions boundary provides a defence-in-depth "
                "ceiling on effective permissions, limiting the impact of "
                "future policy attachments and inadvertent privilege "
                "expansion."
            ),
            target_path="permissions_boundary",
        )
    return None


# ---------- Session Lifecycle (SL) rules ----------

@registry.register(
    rule_id="SL-02",
    config_type=AWS,
    dimension=Dimension.SESSION_LIFECYCLE,
    severity=Severity.MEDIUM,
    title="Role MaxSessionDuration exceeds 4 hours",
    provenance="AWS STS documentation; OWASP session management guidance",
)
def rule_sl_02(config: Configuration) -> Optional[Finding]:
    """Detect roles whose MaxSessionDuration exceeds 4 hours (14,400 seconds).

    Long session durations extend the window during which a captured
    session token remains valid. AWS permits values up to 12 hours, but
    most workloads do not require sessions longer than 4 hours.
    """
    duration = config.data.get("max_session_duration_seconds", 3600)
    if duration > 14400:
        return make_finding(
            registry.get("SL-02"),
            explanation=(
                f"The role's MaxSessionDuration is set to {duration} "
                f"seconds ({duration / 3600:.1f} hours), exceeding the "
                f"recommended ceiling of 4 hours (14,400 seconds). "
                f"Longer sessions increase the persistence window of any "
                f"compromise of the session token."
            ),
            target_path="max_session_duration_seconds",
        )
    return None


@registry.register(
    rule_id="SL-03",
    config_type=AWS,
    dimension=Dimension.SESSION_LIFECYCLE,
    severity=Severity.MEDIUM,
    title="SAML assertion validity exceeds session policy",
    provenance="OASIS SAML 2.0 specification; Section 5.4 of dissertation",
)
def rule_sl_03(config: Configuration) -> Optional[Finding]:
    """Detect SAML SessionNotOnOrAfter values exceeding 8 hours.

    The SessionNotOnOrAfter attribute in the SAML assertion governs how
    long AWS STS will issue session credentials valid for. Long values
    issued by the IdP are silently honoured by AWS up to the role's
    MaxSessionDuration ceiling.
    """
    session_validity = config.data.get("saml_session_not_on_or_after_seconds")
    if session_validity is not None and session_validity > 28800:
        return make_finding(
            registry.get("SL-03"),
            explanation=(
                f"The SAML assertion's SessionNotOnOrAfter is "
                f"{session_validity} seconds ({session_validity / 3600:.1f} "
                f"hours), exceeding the recommended 8-hour ceiling. AWS "
                f"will honour this value up to the role's "
                f"MaxSessionDuration, producing federated sessions of "
                f"unnecessarily long duration."
            ),
            target_path="saml_session_not_on_or_after_seconds",
        )
    return None


# ---------- Misconfiguration Surface (MS) rules ----------

@registry.register(
    rule_id="MS-04",
    config_type=AWS,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.CRITICAL,
    title="Trust policy with wildcard principal",
    provenance="AWS IAM Access Analyzer documentation; AWS Security Hub controls",
)
def rule_ms_04(config: Configuration) -> Optional[Finding]:
    """Detect trust policies that use a wildcard principal.

    A trust policy with `Principal: "*"` permits assumption by any AWS
    account, including external accounts. This is almost never the
    intended configuration and represents the most permissive trust
    policy possible.
    """
    statements = config.data.get("trust_policy", {}).get("Statement", [])
    for st in statements:
        principal = st.get("Principal")
        if principal == "*":
            return make_finding(
                registry.get("MS-04"),
                explanation=(
                    "The trust policy uses Principal: '*', permitting "
                    "assumption by any AWS account. This is the most "
                    "permissive trust configuration possible and is "
                    "almost certainly not the intended configuration."
                ),
                target_path="trust_policy.Statement[*].Principal",
            )
        if isinstance(principal, dict):
            for v in principal.values():
                if v == "*" or (isinstance(v, list) and "*" in v):
                    return make_finding(
                        registry.get("MS-04"),
                        explanation=(
                            "The trust policy contains a wildcard within "
                            "the Principal element, permitting assumption "
                            "by any matching identity. Wildcards in "
                            "Principal are almost never appropriate."
                        ),
                        target_path="trust_policy.Statement[*].Principal",
                    )
    return None


@registry.register(
    rule_id="MS-05",
    config_type=AWS,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.HIGH,
    title="SAML trust policy lacks principal-level conditions",
    provenance="Section 5.6.2 of dissertation",
)
def rule_ms_05(config: Configuration) -> Optional[Finding]:
    """Detect SAML trust policies that condition only on the IdP ARN.

    A trust policy that allows AssumeRoleWithSAML based only on the
    federated provider ARN, without conditions on SAML attributes,
    permits any user authenticated by the IdP to assume the role.
    """
    statements = config.data.get("trust_policy", {}).get("Statement", [])
    for st in statements:
        action = st.get("Action", "")
        if isinstance(action, list):
            actions = action
        else:
            actions = [action]
        if not any("AssumeRoleWithSAML" in a for a in actions):
            continue
        # Check whether any condition restricts beyond audience
        cond = st.get("Condition", {})
        has_attr_cond = False
        for op_dict in cond.values():
            if isinstance(op_dict, dict):
                for k in op_dict.keys():
                    kl = k.lower()
                    if kl != "saml:aud" and "saml:" in kl:
                        has_attr_cond = True
                        break
        if not has_attr_cond:
            return make_finding(
                registry.get("MS-05"),
                explanation=(
                    "The trust policy permits AssumeRoleWithSAML but does "
                    "not condition on any SAML attribute beyond the "
                    "audience. Any user authenticated by the federated IdP "
                    "can assume this role, regardless of group membership "
                    "or other authorisation context."
                ),
                target_path="trust_policy.Statement[*].Condition",
            )
    return None


@registry.register(
    rule_id="MS-06",
    config_type=AWS,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.HIGH,
    title="Trust policy uses NotAction or NotPrincipal",
    provenance="AWS IAM policy evaluation logic guidance",
)
def rule_ms_06(config: Configuration) -> Optional[Finding]:
    """Detect trust policies using NotAction or NotPrincipal elements.

    These negation elements are notoriously difficult to reason about and
    are a frequent source of unexpected permissive behaviour, particularly
    when combined with multiple statements.
    """
    statements = config.data.get("trust_policy", {}).get("Statement", [])
    for st in statements:
        if "NotAction" in st or "NotPrincipal" in st:
            return make_finding(
                registry.get("MS-06"),
                explanation=(
                    "The trust policy uses NotAction or NotPrincipal "
                    "elements. These negation forms are difficult to reason "
                    "about correctly and frequently produce unintended "
                    "permissive behaviour, especially in combination with "
                    "multiple statements."
                ),
                target_path="trust_policy.Statement",
            )
    return None
