"""
Detection rules for GCP Workload Identity Federation configurations.

Each rule examines a specific aspect of a GCP Workload Identity Pool
provider configuration (and the associated service account bindings)
and emits a Finding when a trust-gap pattern is detected.

The rules are grounded in the dissertation's five-dimensional
analytical framework (Sections 3.4 and 5.7) and in the published
cloud-provider security guidance cited in the provenance fields.

Input data shape (parsed from JSON):
    {
        "pool_id": str,
        "provider_id": str,
        "issuer_uri": str,
        "allowed_audiences": [str, ...],
        "attribute_mapping": { "google.subject": "assertion.sub", ... },
        "attribute_condition": str | null,
        "service_account": {
            "email": str,
            "iam_bindings": [
                {"role": str, "members": [str, ...]}
            ],
            "project_level_bindings": [
                {"role": str, "scope": str}
            ],
            "key_files_present": bool
        }
    }
"""

from typing import Optional

from ..models import Configuration, ConfigType, Dimension, Finding, Severity
from ..registry import make_finding, registry


GCP = ConfigType.GCP_WORKLOAD_IDENTITY


# ---------- Claim Integrity (CI) rules ----------

@registry.register(
    rule_id="CI-01",
    config_type=GCP,
    dimension=Dimension.CLAIM_INTEGRITY,
    severity=Severity.HIGH,
    title="Missing audience claim validation",
    provenance="Google Cloud Security (2022) Best Practices for Workload Identity Federation",
)
def rule_ci_01(config: Configuration) -> Optional[Finding]:
    """Detect WIF providers that do not constrain the OIDC audience claim.

    A provider configured without an `allowed_audiences` value will accept
    any audience in incoming tokens, permitting tokens issued for unrelated
    services to be replayed against this provider.
    """
    audiences = config.data.get("allowed_audiences", [])
    if not audiences:
        return make_finding(
            registry.get("CI-01"),
            explanation=(
                "The GCP Workload Identity provider does not specify any "
                "allowed_audiences value. Tokens with any audience claim "
                "will be accepted, defeating the audience-restriction "
                "control that is intended to prevent token replay across "
                "unrelated services."
            ),
            target_path="allowed_audiences",
        )
    return None


@registry.register(
    rule_id="CI-02",
    config_type=GCP,
    dimension=Dimension.CLAIM_INTEGRITY,
    severity=Severity.CRITICAL,
    title="Attribute condition validates issuer only",
    provenance="Google Cloud Security (2022); Section 5.6.1 of dissertation",
)
def rule_ci_02(config: Configuration) -> Optional[Finding]:
    """Detect WIF providers whose attribute condition does not constrain the subject.

    A condition that restricts only the issuer (e.g., `assertion.iss == '...'`)
    accepts any principal from the external identity provider, vastly
    expanding the eligible attacker population.
    """
    condition = (config.data.get("attribute_condition") or "").strip()

    if not condition:
        return make_finding(
            registry.get("CI-02"),
            explanation=(
                "No attribute_condition is set on the WIF provider. Any "
                "principal from the configured issuer can satisfy the "
                "trust relationship and impersonate the bound service "
                "account."
            ),
            target_path="attribute_condition",
        )

    # Conservative check: if condition mentions issuer but not subject, flag it
    has_subject_check = "assertion.sub" in condition or "google.subject" in condition
    has_issuer_check = "assertion.iss" in condition

    if has_issuer_check and not has_subject_check:
        return make_finding(
            registry.get("CI-02"),
            explanation=(
                "The attribute_condition validates the issuer but does not "
                "validate the subject (assertion.sub) claim. Any "
                "authenticated principal in the external identity provider "
                "tenant can satisfy this condition, regardless of whether "
                "they are the intended workload."
            ),
            target_path="attribute_condition",
        )
    return None


@registry.register(
    rule_id="CI-03",
    config_type=GCP,
    dimension=Dimension.CLAIM_INTEGRITY,
    severity=Severity.MEDIUM,
    title="Attribute condition uses prefix matching",
    provenance="Google Cloud Security (2022) on attribute condition anti-patterns",
)
def rule_ci_03(config: Configuration) -> Optional[Finding]:
    """Detect attribute conditions that use prefix matching on subject.

    Conditions using `startsWith` on the subject claim are vulnerable to
    prefix-injection attacks where a crafted subject value satisfies the
    prefix without being the intended principal.
    """
    condition = (config.data.get("attribute_condition") or "").lower()
    if "startswith" in condition and "assertion.sub" in condition:
        return make_finding(
            registry.get("CI-03"),
            explanation=(
                "The attribute_condition uses startsWith() against the "
                "subject claim. Prefix matching does not anchor the subject "
                "to a specific principal and is vulnerable to subject values "
                "that share the prefix but represent different principals."
            ),
            target_path="attribute_condition",
        )
    return None


# ---------- Privilege Alignment (PA) rules ----------

@registry.register(
    rule_id="PA-01",
    config_type=GCP,
    dimension=Dimension.PRIVILEGE_ALIGNMENT,
    severity=Severity.CRITICAL,
    title="Service account holds serviceAccountTokenCreator role",
    provenance="Rele (2021) GCP Service Account Privilege Escalation via Impersonation",
)
def rule_pa_01(config: Configuration) -> Optional[Finding]:
    """Detect federation target service accounts with token-creator privileges.

    A service account that holds `iam.serviceAccountTokenCreator` on other
    service accounts can mint tokens impersonating those accounts, creating
    a privilege escalation chain available to any federated principal.
    """
    sa = config.data.get("service_account", {})
    bindings = sa.get("iam_bindings", []) + sa.get("project_level_bindings", [])
    danger_role = "roles/iam.serviceAccountTokenCreator"
    for b in bindings:
        if b.get("role") == danger_role:
            return make_finding(
                registry.get("PA-01"),
                explanation=(
                    f"The federation target service account holds "
                    f"{danger_role}. A federated principal that authenticates "
                    f"as this service account can generate tokens "
                    f"impersonating any service account on which this role "
                    f"is held, creating a privilege escalation chain."
                ),
                target_path="service_account.iam_bindings",
            )
    return None


@registry.register(
    rule_id="PA-02",
    config_type=GCP,
    dimension=Dimension.PRIVILEGE_ALIGNMENT,
    severity=Severity.HIGH,
    title="Service account has project-level Editor or Owner",
    provenance="Gopalakrishnan et al. (2018) on overprivilege in cloud IAM",
)
def rule_pa_02(config: Configuration) -> Optional[Finding]:
    """Detect federation target service accounts with broad project bindings.

    Project-level Editor or Owner roles grant the federated principal
    broad write access across all resources in the project, far exceeding
    the typical workload requirements.
    """
    sa = config.data.get("service_account", {})
    bindings = sa.get("project_level_bindings", [])
    broad_roles = {"roles/owner", "roles/editor"}
    for b in bindings:
        if b.get("role") in broad_roles:
            return make_finding(
                registry.get("PA-02"),
                explanation=(
                    f"The service account inherits {b.get('role')} at "
                    f"project scope. This grants the federated principal "
                    f"broad write access across all resources in the "
                    f"project, including the ability to modify the IAM "
                    f"configuration itself."
                ),
                target_path="service_account.project_level_bindings",
            )
    return None


@registry.register(
    rule_id="PA-03",
    config_type=GCP,
    dimension=Dimension.PRIVILEGE_ALIGNMENT,
    severity=Severity.MEDIUM,
    title="Service account static keys present",
    provenance="GCP IAM service account key best practices",
)
def rule_pa_03(config: Configuration) -> Optional[Finding]:
    """Detect federation target service accounts with static key files.

    A service account that has long-lived JSON key files defeats one of the
    primary security benefits of workload identity federation, namely the
    elimination of long-lived credentials.
    """
    sa = config.data.get("service_account", {})
    if sa.get("key_files_present", False):
        return make_finding(
            registry.get("PA-03"),
            explanation=(
                "Static JSON key files exist for the federation target "
                "service account. This negates the primary security benefit "
                "of workload identity federation, which is the elimination "
                "of long-lived service-account credentials. Compromise of "
                "the key file persists indefinitely."
            ),
            target_path="service_account.key_files_present",
        )
    return None


# ---------- Session Lifecycle (SL) rules ----------

@registry.register(
    rule_id="SL-01",
    config_type=GCP,
    dimension=Dimension.SESSION_LIFECYCLE,
    severity=Severity.MEDIUM,
    title="Provider lacks token lifetime constraint",
    provenance="Section 5.4 of dissertation on temporal lifecycle discontinuities",
)
def rule_sl_01(config: Configuration) -> Optional[Finding]:
    """Detect WIF providers without an explicit token lifetime cap.

    GCP access tokens issued via WIF default to 1-hour validity, but if an
    organisation configures longer-lived tokens via the
    serviceAccountCredentials API the persistence of a compromise increases
    proportionately.
    """
    max_lifetime = config.data.get("max_token_lifetime_seconds")
    if max_lifetime is None:
        return None  # Not specified; can't determine
    if max_lifetime > 3600:
        return make_finding(
            registry.get("SL-01"),
            explanation=(
                f"The provider configuration permits tokens with "
                f"max_token_lifetime_seconds={max_lifetime}, exceeding the "
                f"recommended 1-hour ceiling. Longer token lifetimes "
                f"increase the window during which a captured token can be "
                f"replayed."
            ),
            target_path="max_token_lifetime_seconds",
        )
    return None


# ---------- Token Replay (TR) rules ----------

@registry.register(
    rule_id="TR-01",
    config_type=GCP,
    dimension=Dimension.TOKEN_REPLAY,
    severity=Severity.MEDIUM,
    title="No proof-of-possession on token exchange",
    provenance="Lodderstedt et al. (2020) OAuth 2.0 Security BCP",
)
def rule_tr_01(config: Configuration) -> Optional[Finding]:
    """Detect WIF providers that do not require proof-of-possession.

    Bearer tokens issued without binding to a client key can be replayed
    by any party in possession of them. WIF provider configurations that
    do not enforce DPoP or token binding rely on transport security alone.
    """
    pop = config.data.get("require_proof_of_possession", False)
    if not pop:
        return make_finding(
            registry.get("TR-01"),
            explanation=(
                "The WIF provider does not require proof-of-possession on "
                "token exchange. Tokens captured from logs, memory dumps, "
                "or SSRF exploitation can be replayed by any party during "
                "the token validity window."
            ),
            target_path="require_proof_of_possession",
        )
    return None


# ---------- Misconfiguration Surface (MS) rules ----------

@registry.register(
    rule_id="MS-01",
    config_type=GCP,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.CRITICAL,
    title="No attribute condition configured",
    provenance="Section 5.6.1 of dissertation; Google Cloud Security (2022)",
)
def rule_ms_01(config: Configuration) -> Optional[Finding]:
    """Detect WIF providers with no attribute condition at all.

    Without any attribute condition the provider accepts any token from
    the configured issuer, permitting any principal in the external
    identity provider to impersonate the bound service account.
    """
    condition = (config.data.get("attribute_condition") or "").strip()
    if not condition:
        return make_finding(
            registry.get("MS-01"),
            explanation=(
                "The WIF provider has no attribute_condition set. Any token "
                "from the configured issuer URI will be accepted, regardless "
                "of which principal in the external identity provider it "
                "represents. This is the most permissive configuration "
                "possible and effectively grants the bound service account "
                "to the entire external tenant population."
            ),
            target_path="attribute_condition",
        )
    return None


@registry.register(
    rule_id="MS-02",
    config_type=GCP,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.HIGH,
    title="Issuer URI uses untrusted scheme",
    provenance="OIDC Core 1.0; OAuth 2.0 Security BCP",
)
def rule_ms_02(config: Configuration) -> Optional[Finding]:
    """Detect issuer URIs that do not use HTTPS.

    OIDC requires issuer URIs to use HTTPS so that the OIDC discovery
    document and JWKS endpoint cannot be tampered with in transit.
    """
    issuer = config.data.get("issuer_uri", "")
    if issuer and not issuer.lower().startswith("https://"):
        return make_finding(
            registry.get("MS-02"),
            explanation=(
                f"The issuer_uri '{issuer}' does not use HTTPS. The OIDC "
                f"discovery document and JWKS endpoint must be retrieved "
                f"over a secure channel; an HTTP issuer permits man-in-the-"
                f"middle injection of forged signing keys."
            ),
            target_path="issuer_uri",
        )
    return None


@registry.register(
    rule_id="MS-03",
    config_type=GCP,
    dimension=Dimension.MISCONFIGURATION,
    severity=Severity.MEDIUM,
    title="Workload identity binding overly broad",
    provenance="Google Cloud Security (2022) on principal binding patterns",
)
def rule_ms_03(config: Configuration) -> Optional[Finding]:
    """Detect IAM bindings using principalSet:// without subject scope.

    A workloadIdentityUser binding using principalSet over the entire pool
    permits any principal in the pool to impersonate the service account,
    rather than restricting to a specific principal.
    """
    sa = config.data.get("service_account", {})
    bindings = sa.get("iam_bindings", [])
    for b in bindings:
        if b.get("role") != "roles/iam.workloadIdentityUser":
            continue
        members = b.get("members", [])
        for m in members:
            if m.startswith("principalSet://") and "/subject/" not in m:
                return make_finding(
                    registry.get("MS-03"),
                    explanation=(
                        f"The workloadIdentityUser binding uses "
                        f"'{m}' which scopes to a principal set rather than "
                        f"a specific subject. This permits any principal "
                        f"in the pool that satisfies the attribute "
                        f"condition to impersonate the service account."
                    ),
                    target_path="service_account.iam_bindings",
                )
    return None
