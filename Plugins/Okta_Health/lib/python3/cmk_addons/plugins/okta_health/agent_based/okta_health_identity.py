#!/usr/bin/env python3
"""
Okta identity and security checks.

Account status, suspicious activity, sign-in failures, provisioning failures
and brute force detection. Account services are aggregate by design: one
service per affected user would create thousands of services on a large tenant
and would churn on every lockout.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

import json

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
)

_EMPTY_HELP = (
    "Okta returned objects when this service was discovered and returns none "
    "now. Either they were removed, in which case a service discovery clears "
    "this service, or the API token's account lost its administrator role."
)

_STATUS_LABEL = {
    "LOCKED_OUT": "Locked out now",
    "SUSPENDED": "Suspended",
    "PASSWORD_EXPIRED": "Password expired",
    "RECOVERY": "In recovery",
}

# Used per status when the rule does not set it, so a rule for one status
# leaves the others alone.
_ACCOUNT_LEVELS = {"LOCKED_OUT": ("fixed", (1, 2))}

_STATUS_METRIC = {
    "LOCKED_OUT": "okta_users_locked_out",
    "SUSPENDED": "okta_users_suspended",
    "PASSWORD_EXPIRED": "okta_users_password_expired",
    "RECOVERY": "okta_users_recovery",
}


def _load(string_table: StringTable):
    if not string_table or not string_table[0]:
        return None
    try:
        return json.loads(string_table[0][0])
    except (json.JSONDecodeError, IndexError):
        return None


def _unusable(section):
    status = section.get("status")
    if status == "ok":
        return
    if status == "empty":
        yield Result(state=State.WARN,
                     summary="No data returned from Okta",
                     details=_EMPTY_HELP)
    elif status == "forbidden":
        yield Result(state=State.UNKNOWN,
                     summary="The API token is not allowed to read this",
                     details=f"Okta: {section.get('detail', 'unknown')}")
    else:
        yield Result(state=State.UNKNOWN,
                     summary=f"Collection failed: {section.get('detail', 'unknown')}")


def _state_for(value, levels):
    """State for a value against upper levels. None if they are not reached."""
    kind, limits = levels or ("no_levels", None)
    if kind != "fixed" or not limits or value < limits[0]:
        return None
    return State.CRIT if value >= limits[1] else State.WARN


def _count_str(value):
    return str(int(value))


def _check_count(count, levels, warn_at, metric_name, label):
    """
    Apply the levels of a rule. Without a rule, warn from warn_at on and never
    go critical by count alone.
    """
    if levels or not warn_at or count < warn_at:
        yield from check_levels(count, levels_upper=levels, metric_name=metric_name,
                                label=label, render_func=_count_str)
        return
    yield Result(state=State.WARN,
                 summary=f"{label}: {_count_str(count)} (warn at {warn_at})")
    yield Metric(metric_name, count)


# ---------------------------------------------------------------------------
# One part of a service
#
# Several related event counts share a service. Each part has its own line in
# the summary, its own levels, its own metric, and lists its latest events in
# the details.
# ---------------------------------------------------------------------------
def _entry(section, key):
    """One event category, or None if it is not collected."""
    if not section or section.get("status") != "ok":
        return None
    return (section.get("data") or {}).get(key)


def _readable(entry):
    return bool(entry) and not entry.get("denied")


def _event_line(event):
    parts = [f"{event['time']} UTC" if event.get("time") else None,
             event.get("account"),
             f"from {event['ip']}" if event.get("ip") else None]
    return "- " + ", ".join([p for p in parts if p] + list(event.get("about") or []))


def _latest(entry, title):
    """List the kinds and the latest events of one part in the details."""
    kinds = entry.get("by_event_type") or {}
    if len(kinds) > 1:
        yield Result(state=State.OK, notice=f"{title}: kinds",
                     details=f"{title}, kinds:\n" + "\n".join(
                         f"- {name}: {n}" for name, n in kinds.items()))
    events = entry.get("recent") or []
    if events:
        yield Result(state=State.OK, notice=f"{title}: latest events",
                     details=f"{title}, latest events:\n" + "\n".join(_event_line(e) for e in events))


def _event_part(entry, title, levels, warn_at, metric_name):
    """Count, levels, metric and latest events of one part."""
    if entry.get("denied"):
        yield Result(state=State.OK,
                     notice=f"{title}: not visible to this API token")
        return
    if entry.get("error"):
        yield Result(state=State.UNKNOWN, summary=f"{title}: could not be read",
                     details=f"{title}: could not be read, {entry['error']}")
        return
    yield from _check_count(entry.get("count", 0), levels, warn_at, metric_name, title)
    if entry.get("truncated"):
        yield Result(state=State.OK,
                     notice=f"{title}: page cap reached, the true count is higher")
    yield from _latest(entry, title)


def _window(*entries):
    hours = next((e["window_hours"] for e in entries if e and e.get("window_hours")), None)
    if hours:
        yield Result(state=State.OK, summary=f"last {hours}h")


# ---------------------------------------------------------------------------
# Account status
# ---------------------------------------------------------------------------
def parse_okta_accounts(string_table: StringTable):
    return _load(string_table)


agent_section_okta_lockouts = AgentSection(
    name="okta_lockouts", parse_function=parse_okta_accounts
)
agent_section_okta_accounts = AgentSection(
    name="okta_accounts", parse_function=parse_okta_accounts
)


def discover_okta_accounts(section_okta_lockouts, section_okta_accounts) -> DiscoveryResult:
    for section in (section_okta_lockouts, section_okta_accounts):
        if any("count" in e for e in ((section or {}).get("data") or {}).values()):
            yield Service()
            return


def check_okta_accounts(params, section_okta_lockouts, section_okta_accounts) -> CheckResult:
    for section in (section_okta_lockouts, section_okta_accounts):
        if section:
            yield from _check_statuses(params, section)


def _check_statuses(params, section):
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    data = section.get("data") or {}
    levels = params.get("levels") or {}

    for status, label in _STATUS_LABEL.items():
        entry = data.get(status)
        if entry is None:
            continue
        if entry.get("error") or entry.get("denied"):
            yield Result(state=State.UNKNOWN,
                         summary=f"{label}: could not be read",
                         details=f"Okta: {entry.get('error', 'not allowed')}")
            continue

        count = entry.get("count")
        if count is None:
            continue

        truncated = entry.get("truncated")
        yield from check_levels(
            count,
            levels_upper=levels.get(status.lower()) or _ACCOUNT_LEVELS.get(status),
            metric_name=_STATUS_METRIC[status],
            label=label + ("+" if truncated else ""),
            render_func=_count_str,
        )

        if truncated:
            yield Result(
                state=State.OK,
                notice=f"{label} count reached the page cap, the true total is "
                       f"higher than {count}",
            )

        sample = entry.get("sample") or []
        if sample:
            logins = [str(u.get("login") or u.get("id")) for u in sample]
            yield Result(
                state=State.OK,
                notice=f"{label}: accounts",
                details=f"{label}, accounts:\n"
                        + "\n".join(f"- {login}" for login in logins)
                        + ("\n- ..." if len(logins) < count else ""),
            )


check_plugin_okta_accounts = CheckPlugin(
    name="okta_accounts",
    sections=["okta_lockouts", "okta_accounts"],
    service_name="Okta account status",
    discovery_function=discover_okta_accounts,
    check_function=check_okta_accounts,
    check_default_parameters={},
    check_ruleset_name="okta_accounts",
)


# ---------------------------------------------------------------------------
# System Log sections, shared by the services below
# ---------------------------------------------------------------------------
def parse_okta_events(string_table: StringTable):
    return _load(string_table)


agent_section_okta_threats = AgentSection(
    name="okta_threats", parse_function=parse_okta_events
)
agent_section_okta_events = AgentSection(
    name="okta_events", parse_function=parse_okta_events
)


# ---------------------------------------------------------------------------
# Suspicious activity: everything that asks for a person to take a look
# ---------------------------------------------------------------------------
def _suspicious_parts(threats, events):
    return (_entry(threats, "threat"), _entry(events, "risk_detect"),
            _entry(events, "high_risk_signin"), _entry(events, "user_reported"))


def discover_okta_suspicious(section_okta_threats, section_okta_events,
                             section_okta_posture) -> DiscoveryResult:
    if any(_readable(e) for e in _suspicious_parts(section_okta_threats,
                                                   section_okta_events)):
        yield Service()


def check_okta_suspicious(params, section_okta_threats, section_okta_events,
                          section_okta_posture) -> CheckResult:
    for section in (section_okta_threats, section_okta_events):
        if section:
            yield from _unusable(section)
    threat, risk, signin, reports = _suspicious_parts(section_okta_threats,
                                                      section_okta_events)
    present = [e for e in (threat, risk, signin, reports) if e]
    if present and not any(_readable(e) for e in present):
        yield Result(state=State.UNKNOWN,
                     summary="The API token is not allowed to read this")
        return

    if threat:
        # With ThreatInsight off Okta raises no detections, so a zero does not
        # show that the tenant is quiet.
        insight = ((section_okta_posture or {}).get("data") or {}).get("threat_insight")
        off = (insight or {}).get("action") == "none"
        yield from _event_part(
            threat, "ThreatInsight detections" + (" (switched off)" if off else ""),
            params.get("threat_levels"), None, "okta_events_threat")
        types = threat.get("by_event_type") or {}
        for event_type, rule_key, default, text in (
            ("security.attack.start", "attack_state", 2, "Attack on the tenant"),
            ("security.breached_credential.detected", "breached_state", 1,
             "Breached passwords"),
        ):
            if types.get(event_type):
                yield Result(state=State(params.get(rule_key, default)),
                             summary=f"{text}: {types[event_type]}")
    if risk:
        yield from _event_part(risk, "Identity risk detections",
                               params.get("risk_levels"), None, "okta_events_risk")
        levels = risk.get("by_level") or {}
        for level, rule_key, default in (("HIGH", "high_risk_state", 2),
                                         ("MEDIUM", "medium_risk_state", 1)):
            if levels.get(level):
                yield Result(state=State(params.get(rule_key, default)),
                             summary=f"Identity risk {level.lower()}: {levels[level]}")
        found = risk.get("by_detection") or {}
        if found:
            yield Result(state=State.OK, notice="Identity risk detections: kinds",
                         details="Identity risk detections, kinds:\n" + "\n".join(
                             f"- {name}: {n}" for name, n in found.items()))
    if signin:
        yield from _event_part(signin, "High risk sign-ins",
                               params.get("signin_levels"), 1,
                               "okta_events_high_risk_signin")
    if reports:
        yield from _event_part(reports, "User reports",
                               params.get("report_levels"), 1,
                               "okta_events_user_reported")
    yield from _window(*present)


check_plugin_okta_suspicious = CheckPlugin(
    name="okta_suspicious",
    sections=["okta_threats", "okta_events", "okta_posture"],
    service_name="Okta suspicious activity",
    discovery_function=discover_okta_suspicious,
    check_function=check_okta_suspicious,
    check_default_parameters={},
    check_ruleset_name="okta_suspicious",
)


# ---------------------------------------------------------------------------
# Sign-in failures: second factor and application sign-ins
# ---------------------------------------------------------------------------
_FAILURES = (
    ("mfa_failure", "MFA failures", "mfa_levels", "okta_events_mfa_failure"),
    ("sso_failure", "Application SSO failures", "sso_levels", "okta_events_sso_failure"),
)


def discover_okta_signin_failures(section) -> DiscoveryResult:
    if any(_readable(_entry(section, key)) for key, *_rest in _FAILURES):
        yield Service()


def check_okta_signin_failures(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return
    present = [e for e in (_entry(section, key) for key, *_rest in _FAILURES) if e]
    if present and not any(_readable(e) for e in present):
        yield Result(state=State.UNKNOWN,
                     summary="The API token is not allowed to read this")
        return
    for key, title, rule_key, metric_name in _FAILURES:
        entry = _entry(section, key)
        if entry:
            yield from _event_part(entry, title, params.get(rule_key), 20, metric_name)
    yield from _window(*present)


check_plugin_okta_signin_failures = CheckPlugin(
    name="okta_signin_failures",
    sections=["okta_events"],
    service_name="Okta sign-in failures",
    discovery_function=discover_okta_signin_failures,
    check_function=check_okta_signin_failures,
    check_default_parameters={},
    check_ruleset_name="okta_signin_failures",
)


# ---------------------------------------------------------------------------
# Optional extra filter from the agent rule
# ---------------------------------------------------------------------------
def discover_okta_custom_events(section) -> DiscoveryResult:
    if _readable(_entry(section, "custom")):
        yield Service()


def check_okta_custom_events(params, section) -> CheckResult:
    entry = _entry(section, "custom")
    if not entry:
        return
    if entry.get("denied"):
        yield Result(state=State.UNKNOWN,
                     summary="The API token is not allowed to read this")
        return
    yield from _event_part(entry, "Events", params.get("levels"), None,
                           "okta_events_custom")
    yield from _window(entry)
    yield Result(state=State.OK, notice=f"Filter: {entry.get('filter', '')}")


check_plugin_okta_custom_events = CheckPlugin(
    name="okta_custom_events",
    sections=["okta_events"],
    service_name="Okta custom event filter",
    discovery_function=discover_okta_custom_events,
    check_function=check_okta_custom_events,
    check_default_parameters={},
    check_ruleset_name="okta_custom_events",
)


# ---------------------------------------------------------------------------
# Provisioning failures
#
# Accounts that Okta could not create, update or remove in an application, and
# passwords it could not push. Some failures are known and cannot be fixed, so
# a rule can leave out an application, an account, or one account in one
# application without hiding anything else.
# ---------------------------------------------------------------------------
def _is_ignored(failure, ignore):
    app = failure["app"].strip().lower()
    names = {name.strip().lower() for name in failure["names"]}
    for entry in ignore:
        want_app = (entry.get("app") or "").strip().lower()
        want_account = (entry.get("account") or "").strip().lower()
        if not want_app and not want_account:
            continue
        if (not want_app or want_app == app) and (
                not want_account or want_account in names):
            return True
    return False


def _failure_lines(failures):
    return [f"{f['app']}: {f['count']}x {f['operation']}, "
            + (" / ".join(f["names"]) or "no account named")
            for f in failures]


def discover_okta_provisioning(section) -> DiscoveryResult:
    entry = ((section or {}).get("data") or {}).get("provisioning")
    if entry and not entry.get("denied"):
        yield Service()


def check_okta_provisioning(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return
    entry = (section.get("data") or {}).get("provisioning")
    if entry is None:
        return
    if entry.get("error") or entry.get("denied"):
        yield Result(state=State.UNKNOWN,
                     summary="Query failed: "
                             + str(entry.get("error", "not allowed")))
        return

    ignore = params.get("ignore") or []
    shown, ignored = [], []
    for failure in entry.get("failures") or []:
        (ignored if _is_ignored(failure, ignore) else shown).append(failure)

    yield from _check_count(
        sum(f["count"] for f in shown), params.get("levels"), 1,
        "okta_events_provisioning",
        f"Failures in the last {entry.get('window_hours')}h")
    if shown:
        apps = {}
        for f in shown:
            apps[f["app"]] = apps.get(f["app"], 0) + f["count"]
        yield Result(
            state=State.OK,
            summary=", ".join(f"{app}: {n}" for app, n in list(apps.items())[:3]),
            details="\n".join(_failure_lines(shown[:30])))
    if ignored:
        total = sum(f["count"] for f in ignored)
        yield Result(
            state=State.OK,
            summary=f"{total} ignored by rule",
            details="Ignored by rule:\n" + "\n".join(_failure_lines(ignored[:30])))
    if entry.get("truncated"):
        yield Result(state=State.OK,
                     notice="Result reached the page cap, the true count is higher")


check_plugin_okta_provisioning = CheckPlugin(
    name="okta_provisioning",
    sections=["okta_events"],
    service_name="Okta provisioning failures",
    discovery_function=discover_okta_provisioning,
    check_function=check_okta_provisioning,
    check_default_parameters={},
    check_ruleset_name="okta_provisioning",
)


# ---------------------------------------------------------------------------
# Brute force and password spray
def parse_okta_bruteforce(string_table: StringTable):
    return _load(string_table)


agent_section_okta_bruteforce = AgentSection(
    name="okta_bruteforce", parse_function=parse_okta_bruteforce
)


def discover_okta_bruteforce(section) -> DiscoveryResult:
    if section and section.get("status") == "ok":
        yield Service()


def check_okta_bruteforce(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    data = section.get("data") or {}
    hours = data.get("window_hours", 1)
    total = data.get("total_failures", 0)
    users = data.get("distinct_users", 0)
    ips = data.get("distinct_ips", 0)

    yield from check_levels(
        total,
        levels_upper=params.get("total_failure_levels"),
        metric_name="okta_signin_failures",
        label=f"Failed sign-in attempts in the last {hours}h",
        render_func=_count_str,
    )
    yield Metric("okta_signin_failure_distinct_users", users)
    yield Metric("okta_signin_failure_distinct_ips", ips)

    if total == 0:
        yield Result(state=State.OK, notice="No failed sign-ins in the window")
        return

    yield Result(
        state=State.OK,
        summary=f"{users} account(s), {ips} source address(es)",
    )

    # Targeted brute force: concentration on a single account.
    worst_user = data.get("max_failures_single_user", 0)
    state = _state_for(worst_user, params.get("per_account_levels"))
    top_users = data.get("top_users") or []
    if state:
        name = top_users[0]["user"] if top_users else "unknown"
        yield Result(
            state=state,
            summary=f"Possible brute force: {worst_user} failures against "
                    f"a single account",
            details=f"Account: {name}\nTop accounts by failure count:\n"
                    + "\n".join(f"  {u['user']}: {u['failures']}"
                                for u in top_users[:5]),
        )

    # Password spray: one address, many distinct accounts.
    spray_accounts = data.get("spray_distinct_accounts", 0)
    spray_ip = data.get("spray_ip")
    state = _state_for(spray_accounts, params.get("spray_account_levels"))
    if state:
        yield Result(
            state=state,
            summary=f"Possible password spray: one address failed against "
                    f"{spray_accounts} distinct accounts",
            details=f"Source address: {spray_ip}\n"
                    f"A single address failing across many accounts is the "
                    f"signature of a spray rather than a targeted attack.",
        )

    top_ips = data.get("top_ips") or []
    if top_ips:
        yield Result(
            state=State.OK,
            notice="Top source addresses: " + ", ".join(
                f"{i['ip']} ({i['failures']})" for i in top_ips[:5]
            ),
        )

    if data.get("truncated"):
        yield Result(
            state=State.WARN,
            summary="Failure sample reached the page cap",
            details="The analysis is based on a truncated sample, so the "
                    "real totals are higher than shown. Shorten the window or "
                    "raise the page cap in the agent rule.",
        )


check_plugin_okta_bruteforce = CheckPlugin(
    name="okta_bruteforce",
    service_name="Okta brute force indicators",
    discovery_function=discover_okta_bruteforce,
    check_function=check_okta_bruteforce,
    check_default_parameters={
        "total_failure_levels": ("fixed", (100.0, 500.0)),
        "per_account_levels": ("fixed", (10, 25)),
        "spray_account_levels": ("fixed", (5, 15)),
    },
    check_ruleset_name="okta_bruteforce",
)
