#!/usr/bin/env python3
"""
Check parameter rulesets for the Okta extension.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    List,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)

_DAY = 86400.0
_TIME_UNITS = [TimeMagnitude.DAY, TimeMagnitude.HOUR, TimeMagnitude.MINUTE]


def _count_levels(title, warn, crit, help_text=None):
    return SimpleLevels(
        title=Title(title),  # noqa: literal is intentional
        help_text=Help(help_text) if help_text else None,
        level_direction=LevelDirection.UPPER,
        form_spec_template=Integer(),
        prefill_fixed_levels=DefaultValue((warn, crit)),
    )


def _expiry_levels(title, warn_days, crit_days):
    return SimpleLevels(
        title=Title(title),
        help_text=Help(
            "Lower levels. The service warns when the remaining time falls "
            "below the first value and goes critical below the second. An "
            "object that has already expired is always critical."
        ),
        level_direction=LevelDirection.LOWER,
        form_spec_template=TimeSpan(displayed_magnitudes=_TIME_UNITS),
        prefill_fixed_levels=DefaultValue((warn_days * _DAY, crit_days * _DAY)),
    )


def _state(title, default):
    return DictElement(
        required=False,
        parameter_form=ServiceState(title=Title(title), prefill=DefaultValue(default)),
    )


def _event_levels(title, warn, crit, help_text):
    return DictElement(
        required=False,
        parameter_form=SimpleLevels(
            title=Title(title),
            help_text=Help(help_text + " Use the same number twice to go critical "
                                       "straight away, or no levels to only count."),
            level_direction=LevelDirection.UPPER,
            form_spec_template=Integer(),
            prefill_fixed_levels=DefaultValue((warn, crit)),
        ),
    )


def _status_map():
    return DictElement(
        required=False,
        parameter_form=Dictionary(
            title=Title("State for each Okta status"),
            elements={
                "OPERATIONAL": _state("Operational", 0),
                "DEGRADED": _state("Degraded", 1),
                "DISRUPTED": _state("Disrupted", 2),
                "INACTIVE": _state("Inactive", 1),
            },
        ),
    )


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------
def _agent_form():
    return Dictionary(
        help_text=Help(
            "The agent state follows the operationalStatus verdict reported by "
            "Okta. Override the mapping only where your operational practice "
            "differs from Okta's own severity judgement."
        ),
        elements={
            "status_map": _status_map(),
            "alert_on_version_drift": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Report agents not on the latest GA version"),
                    label=Label("Report version drift"),
                    prefill=DefaultValue(True),
                ),
            ),
            "version_drift_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when the agent is not on the latest version"),
                    prefill=DefaultValue(1),
                ),
            ),
            "update_failed_state": _state("State when the last agent update failed", 1),
            "last_connection_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Time since last connection"),
                    help_text=Help(
                        "Okta marks an agent disconnected after roughly 120 "
                        "seconds without contact, so values below a few "
                        "minutes produce noise rather than earlier detection."
                    ),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=TimeSpan(displayed_magnitudes=_TIME_UNITS),
                    prefill_fixed_levels=DefaultValue((900.0, 3600.0)),
                ),
            ),
        },
    )


rule_spec_okta_agent = CheckParameters(
    name="okta_agent",
    title=Title("Okta directory agent"),
    topic=Topic.APPLICATIONS,
    parameter_form=_agent_form,
    condition=HostAndItemCondition(item_title=Title("Agent")),
)


def _agent_pool_form():
    return Dictionary(
        elements={
            "status_map": _status_map(),
            "empty_state": _state("State when the pool has no agents", 1),
            "disrupted_levels": DictElement(
                required=False,
                parameter_form=_count_levels("Disrupted agents in pool", 1, 2),
            ),
            "inactive_levels": DictElement(
                required=False,
                parameter_form=_count_levels("Inactive agents in pool", 1, 3),
            ),
        },
    )


rule_spec_okta_agent_pool = CheckParameters(
    name="okta_agent_pool",
    title=Title("Okta agent pool"),
    topic=Topic.APPLICATIONS,
    parameter_form=_agent_pool_form,
    condition=HostAndItemCondition(item_title=Title("Agent pool")),
)


# ---------------------------------------------------------------------------
# Expiry. Services with and without an item need separate rulesets.
# ---------------------------------------------------------------------------
def _expiry_form(warn_days=30, crit_days=14):
    return Dictionary(
        help_text=Help(
            "Time left before an Okta credential or certificate expires."
        ),
        elements={
            "expiry_levels": DictElement(
                required=False,
                parameter_form=_expiry_levels("Time until expiry", warn_days, crit_days),
            ),
        },
    )


rule_spec_okta_expiry = CheckParameters(
    name="okta_expiry",
    title=Title("Okta domain and identity provider certificates"),
    topic=Topic.APPLICATIONS,
    parameter_form=_expiry_form,
    condition=HostAndItemCondition(item_title=Title("Domain or identity provider")),
)


rule_spec_okta_app_keys = CheckParameters(
    name="okta_app_keys",
    title=Title("Okta application signing keys"),
    topic=Topic.APPLICATIONS,
    parameter_form=_expiry_form,
    condition=HostCondition(),
)


def _api_tokens_form():
    # Okta extends a token to 30 days on each use, so higher levels than that
    # would always alert.
    return _expiry_form(14, 7)


rule_spec_okta_api_tokens = CheckParameters(
    name="okta_api_tokens",
    title=Title("Okta API tokens"),
    topic=Topic.APPLICATIONS,
    parameter_form=_api_tokens_form,
    condition=HostCondition(),
)


# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------
def _event_hooks_form():
    return Dictionary(
        elements={
            "unverified_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when an active hook is unverified"),
                    prefill=DefaultValue(1),
                ),
            ),
        },
    )


rule_spec_okta_event_hooks = CheckParameters(
    name="okta_event_hooks",
    title=Title("Okta event hooks"),
    topic=Topic.APPLICATIONS,
    parameter_form=_event_hooks_form,
    condition=HostCondition(),
)


def _log_streams_form():
    return Dictionary(
        elements={
            "inactive_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when a log stream is inactive"),
                    prefill=DefaultValue(1),
                ),
            ),
        },
    )


rule_spec_okta_log_streams = CheckParameters(
    name="okta_log_streams",
    title=Title("Okta log streams"),
    topic=Topic.APPLICATIONS,
    parameter_form=_log_streams_form,
    condition=HostAndItemCondition(item_title=Title("Log stream")),
)


def _ratelimit_form():
    return Dictionary(
        elements={
            "remaining_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Budget left for Checkmk"),
                    help_text=Help(
                        "Lower levels on the percentage of a bucket ceiling "
                        "still available. A single token may use 50 percent of "
                        "the org wide limit by default."
                    ),
                    level_direction=LevelDirection.LOWER,
                    form_spec_template=Integer(unit_symbol="%"),
                    prefill_fixed_levels=DefaultValue((40, 20)),
                ),
            ),
            "event_levels": _event_levels(
                "Tenant limit events", 1, 10,
                "Rate limit warnings and violations by anything in the tenant. "
                "Warns at 1 without a rule."),
        },
    )


rule_spec_okta_ratelimit = CheckParameters(
    name="okta_ratelimit",
    title=Title("Okta API rate limits"),
    topic=Topic.APPLICATIONS,
    parameter_form=_ratelimit_form,
    condition=HostCondition(),
)


def _posture_form():
    return Dictionary(
        elements={
            "expected_threatinsight_action": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Expected ThreatInsight action"),
                    help_text=Help(
                        "Any deviation from the expected action is reported. "
                        "Leave unset to report the action without judging it."
                    ),
                    elements=[
                        SingleChoiceElement(name="none", title=Title("None")),
                        SingleChoiceElement(name="audit", title=Title("Audit only")),
                        SingleChoiceElement(name="block", title=Title("Audit and block")),
                    ],
                    prefill=DefaultValue("block"),
                ),
            ),
            "threatinsight_drift_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when ThreatInsight differs from expected"),
                    prefill=DefaultValue(1),
                ),
            ),
            "support_access_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State while Okta Support holds tenant access"),
                    prefill=DefaultValue(1),
                ),
            ),
            "alert_inactive_behaviours": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Report inactive behaviour detection rules"),
                    label=Label("Report inactive rules"),
                    prefill=DefaultValue(False),
                ),
            ),
        },
    )


rule_spec_okta_posture = CheckParameters(
    name="okta_posture",
    title=Title("Okta tenant posture"),
    topic=Topic.APPLICATIONS,
    parameter_form=_posture_form,
    condition=HostCondition(),
)


# ---------------------------------------------------------------------------
# Identity and security
# ---------------------------------------------------------------------------
def _accounts_form():
    return Dictionary(
        help_text=Help(
            "Counts are produced by paginating filtered user queries, since "
            "Okta provides no count endpoint. The page cap in the special "
            "agent rule bounds how high a count can go before it is reported "
            "as truncated."
        ),
        elements={
            "levels": DictElement(
                required=False,
                parameter_form=Dictionary(
                    title=Title("Accounts by status right now"),
                    elements={
                        "locked_out": DictElement(
                            required=False,
                            parameter_form=_count_levels("Locked out accounts", 1, 2),
                        ),
                        "suspended": DictElement(
                            required=False,
                            parameter_form=_count_levels("Suspended accounts", 50, 100),
                        ),
                        "password_expired": DictElement(
                            required=False,
                            parameter_form=_count_levels(
                                "Password expired accounts", 50, 100),
                        ),
                        "recovery": DictElement(
                            required=False,
                            parameter_form=_count_levels("Accounts in recovery", 20, 50),
                        ),
                    },
                ),
            ),
        },
    )


rule_spec_okta_accounts = CheckParameters(
    name="okta_accounts",
    title=Title("Okta account status"),
    topic=Topic.APPLICATIONS,
    parameter_form=_accounts_form,
    condition=HostCondition(),
)


def _bruteforce_form():
    return Dictionary(
        help_text=Help(
            "A targeted brute force and a password spray produce the same "
            "total failure count but a different shape, so they are evaluated "
            "separately. Where the tenant is licensed for ThreatInsight or "
            "Identity Threat Protection, those detections carry Okta's own "
            "verdict and are the stronger signal."
        ),
        elements={
            "total_failure_levels": DictElement(
                required=False,
                parameter_form=_count_levels(
                    "Total failed sign-ins in the window", 100, 500),
            ),
            "per_account_levels": DictElement(
                required=False,
                parameter_form=_count_levels(
                    "Brute force: failures against one account", 10, 25),
            ),
            "spray_account_levels": DictElement(
                required=False,
                parameter_form=_count_levels(
                    "Password spray: accounts tried from one address", 5, 15,
                    "A spray uses few attempts per account, so these values "
                    "should be lower than the brute force levels."),
            ),
        },
    )


rule_spec_okta_bruteforce = CheckParameters(
    name="okta_bruteforce",
    title=Title("Okta brute force indicators"),
    topic=Topic.APPLICATIONS,
    parameter_form=_bruteforce_form,
    condition=HostCondition(),
)


def _suspicious_form():
    return Dictionary(
        help_text=Help("Every part of the service has its own setting. All counts "
                       "refer to the System Log lookback window of the agent rule."),
        elements={
            "attack_state": _state(
                "ThreatInsight: state when an attack is detected", 2),
            "breached_state": _state(
                "ThreatInsight: state for a breached password", 1),
            "threat_levels": _event_levels(
                "ThreatInsight: number of detections", 1, 10,
                "All ThreatInsight detections together. Only counted without a rule."),
            "high_risk_state": _state(
                "Identity risk detections: state at high risk", 2),
            "medium_risk_state": _state(
                "Identity risk detections: state at medium risk", 1),
            "risk_levels": _event_levels(
                "Identity risk detections: number of detections", 1, 10,
                "All risk levels together. Only counted without a rule."),
            "signin_levels": _event_levels(
                "High risk sign-ins", 1, 10, "Warns at 1 without a rule."),
            "report_levels": _event_levels(
                "User reports", 1, 10, "Warns at 1 without a rule."),
        },
    )


rule_spec_okta_suspicious = CheckParameters(
    name="okta_suspicious",
    title=Title("Okta suspicious activity"),
    topic=Topic.APPLICATIONS,
    parameter_form=_suspicious_form,
    condition=HostCondition(),
)


def _signin_failures_form():
    return Dictionary(
        elements={
            "mfa_levels": _event_levels(
                "MFA failures", 20, 50,
                "Failed second factors, without wrong passwords. Warns at 20 "
                "without a rule."),
            "sso_levels": _event_levels(
                "Application SSO failures", 20, 50, "Warns at 20 without a rule."),
        },
    )


rule_spec_okta_signin_failures = CheckParameters(
    name="okta_signin_failures",
    title=Title("Okta sign-in failures"),
    topic=Topic.APPLICATIONS,
    parameter_form=_signin_failures_form,
    condition=HostCondition(),
)


def _custom_events_form():
    return Dictionary(
        elements={
            "levels": _event_levels(
                "Number of events", 1, 10, "Only counted without a rule."),
        },
    )


rule_spec_okta_custom_events = CheckParameters(
    name="okta_custom_events",
    title=Title("Okta custom event filter"),
    topic=Topic.APPLICATIONS,
    parameter_form=_custom_events_form,
    condition=HostCondition(),
)


def _provisioning_form():
    return Dictionary(
        help_text=Help(
            "Accounts and passwords that Okta could not create, update or "
            "remove in an application. Without a rule the service warns from "
            "the first failure."
        ),
        elements={
            "levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Number of failures in the lookback window"),
                    help_text=Help(
                        "Ignored failures do not count. Use the same number "
                        "twice to go critical straight away."
                    ),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Integer(),
                    prefill_fixed_levels=DefaultValue((1, 10)),
                ),
            ),
            "ignore": DictElement(
                required=False,
                parameter_form=List(
                    title=Title("Ignore known failures"),
                    help_text=Help(
                        "Leaves out failures that are expected. Fill in both "
                        "fields to ignore one account in one application, or "
                        "only one field to ignore the whole application or the "
                        "account everywhere. Copy the names from the service "
                        "details. Ignored failures stay visible there."
                    ),
                    element_template=Dictionary(
                        elements={
                            "app": DictElement(
                                required=False,
                                parameter_form=String(title=Title("Application")),
                            ),
                            "account": DictElement(
                                required=False,
                                parameter_form=String(
                                    title=Title("Account (login or display name)")),
                            ),
                        },
                    ),
                ),
            ),
        },
    )


rule_spec_okta_provisioning = CheckParameters(
    name="okta_provisioning",
    title=Title("Okta provisioning failures"),
    topic=Topic.APPLICATIONS,
    parameter_form=_provisioning_form,
    condition=HostCondition(),
)
