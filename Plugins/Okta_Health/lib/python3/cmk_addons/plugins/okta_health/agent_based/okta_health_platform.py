#!/usr/bin/env python3
"""
Okta platform health and posture checks.

Covers event hooks, log streams, rate limit budget, and the posture settings
that drift silently: ThreatInsight action, Okta Support access, and behaviour
detection rules.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

import json
import time
from datetime import datetime, timezone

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
    render,
)

_EMPTY_HELP = (
    "Okta returned objects when this service was discovered and returns none "
    "now. Either they were removed, in which case a service discovery clears "
    "this service, or the API token's account lost its administrator role."
)


def _load(string_table: StringTable):
    if not string_table or not string_table[0]:
        return None
    try:
        return json.loads(string_table[0][0])
    except (json.JSONDecodeError, IndexError):
        return None


def _unusable(section, allow_empty=False):
    status = section.get("status")
    if status == "ok":
        return
    if status == "empty":
        if allow_empty:
            yield Result(state=State.OK, summary="None configured")
        else:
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


def _seconds_until(value):
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp() - time.time()


# ---------------------------------------------------------------------------
# Event hooks
# ---------------------------------------------------------------------------
def parse_okta_event_hooks(string_table: StringTable):
    return _load(string_table)


agent_section_okta_event_hooks = AgentSection(
    name="okta_event_hooks", parse_function=parse_okta_event_hooks
)


def discover_okta_event_hooks(section) -> DiscoveryResult:
    if section and section.get("status") == "ok":
        yield Service()


def check_okta_event_hooks(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section, allow_empty=True))
    if handled:
        yield from handled
        return

    hooks = section.get("data") or []
    active = [h for h in hooks if h.get("status") == "ACTIVE"]
    unverified = [h for h in active if h.get("verification_status") != "VERIFIED"]

    yield Result(state=State.OK,
                 summary=f"{len(hooks)} hook(s), {len(active)} active")
    yield Metric("okta_event_hooks_active", len(active))

    if unverified:
        yield Result(
            state=State(params.get("unverified_state", 1)),
            summary=f"{len(unverified)} active hook(s) unverified",
            details="An unverified hook does not deliver events. Unverified: "
                    + ", ".join(str(h.get("name")) for h in unverified),
        )

    inactive = [h for h in hooks if h.get("status") != "ACTIVE"]
    if inactive:
        yield Result(state=State.OK,
                     notice=f"{len(inactive)} inactive hook(s): "
                            + ", ".join(str(h.get("name")) for h in inactive))


check_plugin_okta_event_hooks = CheckPlugin(
    name="okta_event_hooks",
    service_name="Okta event hooks",
    discovery_function=discover_okta_event_hooks,
    check_function=check_okta_event_hooks,
    check_default_parameters={"unverified_state": 1},
    check_ruleset_name="okta_event_hooks",
)


# ---------------------------------------------------------------------------
# Log streams
# ---------------------------------------------------------------------------
def parse_okta_log_streams(string_table: StringTable):
    return _load(string_table)


agent_section_okta_log_streams = AgentSection(
    name="okta_log_streams", parse_function=parse_okta_log_streams
)


def discover_okta_log_streams(section) -> DiscoveryResult:
    if not section or section.get("status") != "ok":
        return
    for stream in section.get("data") or []:
        if stream.get("name"):
            yield Service(item=f"Log stream {stream['name']}")


def check_okta_log_streams(item: str, params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    stream = next((s for s in section.get("data") or []
                   if f"Log stream {s.get('name')}" == item), None)
    if stream is None:
        return

    status = stream.get("status")
    if status == "ACTIVE":
        yield Result(state=State.OK, summary="Status: ACTIVE")
    else:
        yield Result(
            state=State(params.get("inactive_state", 1)),
            summary=f"Status: {status or 'unknown'}",
            details="An inactive log stream stops delivering System Log "
                    "events to the downstream platform.",
        )
    if stream.get("type"):
        yield Result(state=State.OK, notice=f"Type: {stream['type']}")


check_plugin_okta_log_streams = CheckPlugin(
    name="okta_log_streams",
    service_name="Okta %s",
    discovery_function=discover_okta_log_streams,
    check_function=check_okta_log_streams,
    check_default_parameters={"inactive_state": 1},
    check_ruleset_name="okta_log_streams",
)


# ---------------------------------------------------------------------------
# Rate limit budget
# ---------------------------------------------------------------------------
def parse_okta_ratelimit(string_table: StringTable):
    return _load(string_table)


agent_section_okta_ratelimit = AgentSection(
    name="okta_ratelimit", parse_function=parse_okta_ratelimit
)


def _rate_limit_events(section):
    if not section or section.get("status") != "ok":
        return None
    return (section.get("data") or {}).get("rate_limit")


def discover_okta_ratelimit(section_okta_ratelimit, section_okta_events) -> DiscoveryResult:
    if section_okta_ratelimit:
        yield Service()


def check_okta_ratelimit(params, section_okta_ratelimit, section_okta_events) -> CheckResult:
    if section_okta_ratelimit:
        yield from _check_budget(params, section_okta_ratelimit)
    entry = _rate_limit_events(section_okta_events)
    if entry:
        yield from _check_limit_events(params, entry)


def _check_limit_events(params, entry):
    """Limits that anything in the tenant ran into, not only Checkmk."""
    title = f"Tenant limit events in {entry.get('window_hours', 24)}h"
    if entry.get("denied"):
        yield Result(state=State.OK, notice=f"{title}: not visible to this API token")
        return
    if entry.get("error"):
        yield Result(state=State.UNKNOWN, summary=f"{title}: could not be read",
                     details=f"{title}: could not be read, {entry['error']}")
        return
    count = entry.get("count", 0)
    levels = params.get("event_levels")
    if levels or not count:
        yield from check_levels(count, levels_upper=levels,
                                metric_name="okta_events_rate_limit", label=title,
                                render_func=lambda v: str(int(v)))
    else:
        yield Result(state=State.WARN, summary=f"{title}: {count} (warn at 1)")
        yield Metric("okta_events_rate_limit", count)
    kinds = entry.get("by_event_type") or {}
    if kinds:
        yield Result(state=State.OK, notice=f"{title}: kinds",
                     details=f"{title}, kinds:\n" + "\n".join(
                         f"- {name}: {n}" for name, n in kinds.items()))


def _check_budget(params, section):
    # The guard keeps a failed section from reading as a plain OK.
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    data = section.get("data") or {}
    buckets = data.get("buckets") or {}
    calls = data.get("calls_last_hour", 0)

    yield Result(state=State.OK, summary=f"Checkmk API calls in the last hour: {calls}")
    yield Metric("okta_api_calls", calls)

    if not buckets:
        yield Result(state=State.OK,
                     notice="No rate limit headers were observed")
        return

    worst_path, worst_pct = None, 100.0
    for path, info in buckets.items():
        limit = info.get("limit") or 0
        remaining = info.get("remaining")
        if not limit or remaining is None or remaining < 0:
            continue
        pct = 100.0 * remaining / limit
        if pct < worst_pct:
            worst_path, worst_pct = path, pct

    if worst_path is None:
        yield Result(state=State.OK, notice="No usable budget reading")
        return

    yield from check_levels(
        worst_pct,
        levels_lower=params.get("remaining_levels"),
        metric_name="okta_rate_limit_remaining_pct",
        label="Lowest budget left",
        render_func=render.percent,
        boundaries=(0.0, 100.0),
    )
    yield Result(
        state=State.OK,
        notice=f"Lowest budget left: {worst_path}",
        details="Budget left per API when it was last read, of what this token "
                "may use per minute:\n"
                + "\n".join(f"- {p}: {i.get('remaining')} of {i.get('limit')}"
                            for p, i in sorted(buckets.items())),
    )


check_plugin_okta_ratelimit = CheckPlugin(
    name="okta_ratelimit",
    sections=["okta_ratelimit", "okta_events"],
    service_name="Okta API rate limits",
    discovery_function=discover_okta_ratelimit,
    check_function=check_okta_ratelimit,
    check_default_parameters={"remaining_levels": ("fixed", (40.0, 20.0))},
    check_ruleset_name="okta_ratelimit",
)


# ---------------------------------------------------------------------------
# Posture: org, ThreatInsight, support access, behaviour rules
# ---------------------------------------------------------------------------
def parse_okta_posture(string_table: StringTable):
    return _load(string_table)


agent_section_okta_posture = AgentSection(
    name="okta_posture", parse_function=parse_okta_posture
)


def discover_okta_posture(section) -> DiscoveryResult:
    data = (section or {}).get("data") or {}
    if any(not (isinstance(e, dict) and e.get("denied")) for e in data.values()):
        yield Service()


def check_okta_posture(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    data = section.get("data") or {}

    # Anything the token's role may not read is named in the details. It is a
    # property of the role, not a fault, so it does not change the state.
    hidden = []

    def readable(entry, name):
        if entry.get("denied"):
            hidden.append(name)
            return False
        return bool(entry) and not entry.get("error")

    for entry, name in (("org", "Org settings"), ("threat_insight", "ThreatInsight"),
                        ("okta_support", "Okta Support access"),
                        ("behavior_access", "Behaviour rules")):
        error = (data.get(entry) or {}).get("error")
        if error:
            yield Result(state=State.UNKNOWN, summary=f"{name} could not be read",
                         details=f"Okta: {error}")

    org = data.get("org") or {}
    if readable(org, "org settings"):
        status = org.get("status")
        yield Result(state=State.OK if status == "ACTIVE" else State.CRIT,
                     summary=f"Org: {status}")

    ti = data.get("threat_insight") or {}
    if readable(ti, "ThreatInsight"):
        action = ti.get("action")
        expected = params.get("expected_threatinsight_action")
        text = f"ThreatInsight: {action}"
        if action == "none":
            text += " (switched off)"
        if expected and action != expected:
            yield Result(state=State(params.get("threatinsight_drift_state", 1)),
                         summary=f"{text}, expected {expected}")
        else:
            yield Result(state=State.OK, summary=text)
        if ti.get("exclude_zone_count"):
            yield Result(state=State.OK, notice="ThreatInsight excluded zones: "
                                                f"{ti['exclude_zone_count']}")

    support = data.get("okta_support") or {}
    if readable(support, "Okta Support access"):
        granted = support.get("support")
        if granted == "ENABLED":
            detail = "Okta Support currently has access to this tenant."
            if support.get("case_number"):
                detail += f" Case {support['case_number']}."
            remaining = _seconds_until(support.get("expiration"))
            if remaining and remaining > 0:
                detail += f" Ends in {render.timespan(remaining)}."
            yield Result(state=State(params.get("support_access_state", 1)),
                         summary=f"Okta Support access: {granted}", details=detail)
        else:
            yield Result(state=State.OK, notice=f"Okta Support access: {granted}")

    readable(data.get("behavior_access") or {}, "behaviour rules")
    behaviours = data.get("behaviors")
    if behaviours is not None:
        inactive = [b for b in behaviours if b.get("status") != "ACTIVE"]
        yield Result(state=State.OK,
                     notice=f"Behaviour rules: {len(behaviours)} total, "
                            f"{len(behaviours) - len(inactive)} active")
        if inactive and params.get("alert_inactive_behaviours", False):
            yield Result(state=State.WARN,
                         summary=f"{len(inactive)} behaviour rule(s) inactive",
                         details=", ".join(str(b.get("name")) for b in inactive))

    if len(hidden) == 4:
        yield Result(state=State.UNKNOWN,
                     summary="The API token is not allowed to read this")
    elif hidden:
        yield Result(state=State.OK, notice="Not visible to this API token: "
                                            + ", ".join(hidden))


check_plugin_okta_posture = CheckPlugin(
    name="okta_posture",
    service_name="Okta tenant posture",
    discovery_function=discover_okta_posture,
    check_function=check_okta_posture,
    check_default_parameters={
        "support_access_state": 1,
        "threatinsight_drift_state": 1,
        "alert_inactive_behaviours": False,
    },
    check_ruleset_name="okta_posture",
)
