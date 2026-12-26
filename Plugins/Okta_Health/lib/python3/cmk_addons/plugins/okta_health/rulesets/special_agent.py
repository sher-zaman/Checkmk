#!/usr/bin/env python3
"""
Configuration ruleset for the Okta special agent.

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
    CascadingSingleChoice,
    CascadingSingleChoiceElement,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    String,
    TimeMagnitude,
    TimeSpan,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic

_SECTIONS = [
    ("agents", "Directory agent health"),
    ("tokens", "API token expiry"),
    ("domains", "Custom domain certificates"),
    ("appkeys", "Application signing keys"),
    ("idpkeys", "Identity provider certificates"),
    ("hooks", "Event hooks"),
    ("streams", "Log streams"),
    ("posture", "Org, ThreatInsight, support access, behaviours"),
    ("accounts", "Account status counts"),
    ("events", "System Log derived security signals"),
    ("bruteforce", "Brute force and password spray analysis"),
]


_MINUTE, _HOUR, _DAY = 60.0, 3600.0, 86400.0

# Same names and values as INTERVALS in the agent.
_INTERVALS = [
    ("agents", "Directory agents and pools", 5 * _MINUTE),
    ("lockouts", "Locked out accounts", 5 * _MINUTE),
    ("threats", "Attacks and breached passwords", 10 * _MINUTE),
    ("bruteforce", "Brute force analysis", 10 * _MINUTE),
    ("events", "Sign-in and provisioning failures, high risk sign-ins, identity "
               "risk, user reports, rate limit events", 30 * _MINUTE),
    ("accounts", "Suspended, password expired and recovery accounts", _HOUR),
    ("hooks", "Event hooks", _HOUR),
    ("streams", "Log streams", _HOUR),
    ("tokens", "API tokens", _DAY),
    ("domains", "Custom domains", _DAY),
    ("idpkeys", "Identity provider certificates", _DAY),
    ("posture", "Tenant posture", _DAY),
    ("appkeys", "SAML applications and signing keys", _DAY),
]


def _interval(title, seconds):
    return DictElement(
        required=False,
        parameter_form=TimeSpan(
            title=Title(title),  # noqa
            displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR,
                                  TimeMagnitude.MINUTE],
            prefill=DefaultValue(seconds),
            custom_validate=(validators.NumberInRange(_MINUTE, 7 * _DAY),),
        ),
    )


def _known_sections(value):
    """Drop sections that no longer exist from rules saved earlier."""
    names = [name for name, _title in _SECTIONS]
    return [name for name in value if name in names] if isinstance(value, list) else value


def _formspec():
    return Dictionary(
        title=Title("Okta"),
        help_text=Help(
            "Monitors an Okta tenant through the Admin Management API. Use an "
            "API token created by a dedicated service account with the "
            "Read-Only Administrator role. Settings that role cannot see are "
            "left out."
        ),
        elements={
            "org": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Okta org host"),
                    help_text=Help(
                        "For example acme.okta.com or acme.oktapreview.com. "
                        "Defaults to the Checkmk host name."
                    ),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "auth": DictElement(
                required=True,
                parameter_form=CascadingSingleChoice(
                    title=Title("Authentication"),
                    prefill=DefaultValue("api_token"),
                    elements=[
                        CascadingSingleChoiceElement(
                            name="api_token",
                            title=Title("API token"),
                            parameter_form=Password(
                                title=Title("API token"),
                                help_text=Help(
                                    "Created in the Okta Admin Console under Security, API, "
                                    "Tokens. It has the permissions of the account that "
                                    "created it."
                                ),
                                migrate=migrate_to_password,
                            ),
                        ),
                    ],
                ),
            ),
            "sections": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Collect only these sections"),
                    help_text=Help(
                        "Leave empty to collect everything. Narrowing the "
                        "selection reduces the number of API calls."
                    ),
                    elements=[
                        MultipleChoiceElement(name=n, title=Title(t))  # noqa
                        for n, t in _SECTIONS
                    ],
                    prefill=DefaultValue([n for n, _ in _SECTIONS]),
                    migrate=_known_sections,
                ),
            ),
            "intervals": DictElement(
                required=False,
                parameter_form=Dictionary(
                    title=Title("How often to read from Okta"),
                    help_text=Help(
                        "Between two reads Checkmk shows the last known data and "
                        "makes no API call. A shorter time alerts sooner and "
                        "costs more calls. Anything not set here keeps its "
                        "default. The log is always read at least once per "
                        "lookback window, so that no event is missed."
                    ),
                    elements={name: _interval(title, seconds)
                              for name, title, seconds in _INTERVALS},
                ),
            ),
            "event_window_hours": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("System Log lookback window"),
                    unit_symbol="hours",
                    prefill=DefaultValue(24),
                    custom_validate=(validators.NumberInRange(1, 168),),
                ),
            ),
            "max_pages": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Page cap per collection"),
                    help_text=Help(
                        "Hard limit on pagination. Results beyond the cap are "
                        "reported as truncated rather than fetched, which "
                        "bounds the rate limit cost on large tenants."
                    ),
                    prefill=DefaultValue(5),
                    custom_validate=(validators.NumberInRange(1, 50),),
                ),
            ),
            "max_saml_apps": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Maximum SAML apps checked for signing keys"),
                    help_text=Help(
                        "Signing keys cost one API call per application. They are "
                        "read a few at a time and then remembered."
                    ),
                    prefill=DefaultValue(200),
                    custom_validate=(validators.NumberInRange(0, 1000),),
                ),
            ),
            "account_sample": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Account logins shown in service details"),
                    prefill=DefaultValue(25),
                    custom_validate=(validators.NumberInRange(0, 200),),
                ),
            ),
            "bruteforce_window_hours": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Brute force analysis window"),
                    unit_symbol="hours",
                    help_text=Help(
                        "Kept short by default. A long window delays detection "
                        "and increases the number of events read each time."
                    ),
                    prefill=DefaultValue(1),
                    custom_validate=(validators.NumberInRange(1, 24),),
                ),
            ),
            "extra_event_filter": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Additional System Log filter"),
                    help_text=Help(
                        "Optional SCIM filter counted as its own service "
                        "alongside the built-in security queries. The built-in "
                        "queries already cover ThreatInsight detections, "
                        "identity risk detections, high risk sign-ins, "
                        "user-reported suspicious activity, and MFA and SSO "
                        "failures, so this is only for tenant-specific needs."
                    ),
                ),
            ),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    unit_symbol="seconds",
                    prefill=DefaultValue(30),
                    custom_validate=(validators.NumberInRange(5, 300),),
                ),
            ),
            "no_cert_check": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Disable TLS certificate verification"),
                    label=Label("Do not verify the Okta TLS certificate"),
                    prefill=DefaultValue(False),
                ),
            ),
        },
    )


rule_spec_okta_health = SpecialAgent(
    name="okta_health",
    title=Title("Okta"),
    topic=Topic.APPLICATIONS,
    parameter_form=_formspec,
)
