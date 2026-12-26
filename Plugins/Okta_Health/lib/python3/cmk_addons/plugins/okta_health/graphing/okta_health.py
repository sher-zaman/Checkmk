#!/usr/bin/env python3
"""
Metrics, graphs and perfometers for the Okta extension.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import (
    Color,
    DecimalNotation,
    Metric,
    TimeNotation,
    Unit,
)
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

UNIT_COUNT = Unit(DecimalNotation(""))
UNIT_TIME = Unit(TimeNotation())
UNIT_PERCENT = Unit(DecimalNotation("%"))

# --- agents ---------------------------------------------------------------
metric_okta_agent_last_connection_age = Metric(
    name="okta_agent_last_connection_age",
    title=Title("Time since last agent connection"),
    unit=UNIT_TIME,
    color=Color.BLUE,
)
metric_okta_pool_agents_total = Metric(
    name="okta_pool_agents_total",
    title=Title("Agents in pool"),
    unit=UNIT_COUNT,
    color=Color.GRAY,
)
metric_okta_pool_agents_disrupted = Metric(
    name="okta_pool_agents_disrupted",
    title=Title("Disrupted agents"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_okta_pool_agents_inactive = Metric(
    name="okta_pool_agents_inactive",
    title=Title("Inactive agents"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)

graph_okta_agent_pool = Graph(
    name="okta_agent_pool",
    title=Title("Okta agent pool health"),
    simple_lines=[
        "okta_pool_agents_total",
        "okta_pool_agents_disrupted",
        "okta_pool_agents_inactive",
    ],
    minimal_range=MinimalRange(0, 5),
)

# --- expiry ---------------------------------------------------------------
metric_okta_token_expiry = Metric(
    name="okta_token_expiry",
    title=Title("Time until API token expiry"),
    unit=UNIT_TIME,
    color=Color.PURPLE,
)
metric_okta_cert_expiry = Metric(
    name="okta_cert_expiry",
    title=Title("Time until certificate expiry"),
    unit=UNIT_TIME,
    color=Color.CYAN,
)

perfometer_okta_cert_expiry = Perfometer(
    name="okta_cert_expiry",
    focus_range=FocusRange(Closed(0), Open(7776000)),
    segments=["okta_cert_expiry"],
)

# --- rate limit -----------------------------------------------------------
metric_okta_rate_limit_remaining_pct = Metric(
    name="okta_rate_limit_remaining_pct",
    title=Title("Rate limit budget remaining"),
    unit=UNIT_PERCENT,
    color=Color.GREEN,
)
metric_okta_api_calls = Metric(
    name="okta_api_calls",
    title=Title("API calls in the last hour"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)

perfometer_okta_rate_limit = Perfometer(
    name="okta_rate_limit_remaining_pct",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["okta_rate_limit_remaining_pct"],
)

# --- accounts -------------------------------------------------------------
metric_okta_users_locked_out = Metric(
    name="okta_users_locked_out",
    title=Title("Locked out accounts"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_okta_users_suspended = Metric(
    name="okta_users_suspended",
    title=Title("Suspended accounts"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_okta_users_password_expired = Metric(
    name="okta_users_password_expired",
    title=Title("Password expired accounts"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_okta_users_recovery = Metric(
    name="okta_users_recovery",
    title=Title("Accounts in recovery"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
graph_okta_account_status = Graph(
    name="okta_account_status",
    title=Title("Okta account status"),
    simple_lines=[
        "okta_users_locked_out",
        "okta_users_suspended",
        "okta_users_password_expired",
        "okta_users_recovery",
    ],
    minimal_range=MinimalRange(0, 10),
)

# --- security -------------------------------------------------------------
metric_okta_signin_failures = Metric(
    name="okta_signin_failures",
    title=Title("Failed sign-ins"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_okta_signin_failure_distinct_users = Metric(
    name="okta_signin_failure_distinct_users",
    title=Title("Accounts with failed sign-ins"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_okta_signin_failure_distinct_ips = Metric(
    name="okta_signin_failure_distinct_ips",
    title=Title("Source addresses with failed sign-ins"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)

graph_okta_bruteforce = Graph(
    name="okta_bruteforce",
    title=Title("Okta sign-in failure shape"),
    simple_lines=[
        "okta_signin_failures",
        "okta_signin_failure_distinct_users",
        "okta_signin_failure_distinct_ips",
    ],
    minimal_range=MinimalRange(0, 10),
)

metric_okta_events_rate_limit = Metric(
    name="okta_events_rate_limit",
    title=Title("Tenant limit events"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_okta_events_threat = Metric(
    name="okta_events_threat",
    title=Title("ThreatInsight detections"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_okta_events_risk = Metric(
    name="okta_events_risk",
    title=Title("Identity risk detections"),
    unit=UNIT_COUNT,
    color=Color.PURPLE,
)
metric_okta_events_user_reported = Metric(
    name="okta_events_user_reported",
    title=Title("User reported suspicious activity"),
    unit=UNIT_COUNT,
    color=Color.PINK,
)
metric_okta_events_sso_failure = Metric(
    name="okta_events_sso_failure",
    title=Title("Application SSO failures"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_okta_events_mfa_failure = Metric(
    name="okta_events_mfa_failure",
    title=Title("MFA verification failures"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_okta_events_high_risk_signin = Metric(
    name="okta_events_high_risk_signin",
    title=Title("High risk sign-ins"),
    unit=UNIT_COUNT,
    color=Color.DARK_RED,
)
metric_okta_events_provisioning = Metric(
    name="okta_events_provisioning",
    title=Title("Provisioning failures"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_okta_events_custom = Metric(
    name="okta_events_custom",
    title=Title("Custom filter events"),
    unit=UNIT_COUNT,
    color=Color.GRAY,
)

# --- platform -------------------------------------------------------------
metric_okta_event_hooks_active = Metric(
    name="okta_event_hooks_active",
    title=Title("Active event hooks"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)

graph_okta_suspicious_activity = Graph(
    name="okta_suspicious_activity",
    title=Title("Okta suspicious activity"),
    simple_lines=[
        "okta_events_threat",
        "okta_events_risk",
        "okta_events_high_risk_signin",
        "okta_events_user_reported",
    ],
    minimal_range=MinimalRange(0, 5),
)

graph_okta_login_failures = Graph(
    name="okta_login_failures",
    title=Title("Okta sign-in failures"),
    simple_lines=["okta_events_mfa_failure", "okta_events_sso_failure"],
    minimal_range=MinimalRange(0, 10),
)
