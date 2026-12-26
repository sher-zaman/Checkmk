#!/usr/bin/env python3
"""
Okta directory agent health checks.

State is taken from the operationalStatus verdict reported by Okta rather than
from thresholds invented here. Okta knows whether an agent is reachable and
functioning; a locally computed guess would contradict the Admin Console.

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

_STATUS_STATE = {
    "OPERATIONAL": State.OK,
    "DEGRADED": State.WARN,
    "DISRUPTED": State.CRIT,
    "INACTIVE": State.WARN,
}


def _load(string_table: StringTable):
    if not string_table or not string_table[0]:
        return None
    try:
        return json.loads(string_table[0][0])
    except (json.JSONDecodeError, IndexError):
        return None


def _unusable(section):
    """Yield a Result when the section cannot be evaluated, else yield nothing."""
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


def parse_okta_agents(string_table: StringTable):
    return _load(string_table)


def parse_okta_agent_pools(string_table: StringTable):
    return _load(string_table)


agent_section_okta_agents = AgentSection(
    name="okta_agents", parse_function=parse_okta_agents
)
agent_section_okta_agent_pools = AgentSection(
    name="okta_agent_pools", parse_function=parse_okta_agent_pools
)


# ---------------------------------------------------------------------------
# Per agent
# ---------------------------------------------------------------------------
def discover_okta_agent(section) -> DiscoveryResult:
    if not section or section.get("status") != "ok":
        return
    for agent in section.get("data") or []:
        name = agent.get("name")
        if name:
            yield Service(item=f"{agent.get('type', 'Agent')} {name}")


def check_okta_agent(item: str, params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    agent = None
    for candidate in section.get("data") or []:
        if f"{candidate.get('type', 'Agent')} {candidate.get('name')}" == item:
            agent = candidate
            break
    if agent is None:
        return

    status = agent.get("operational_status") or "UNKNOWN"
    overrides = params.get("status_map") or {}
    state = _STATUS_STATE.get(status, State.UNKNOWN)
    if status in overrides:
        state = State(overrides[status])
    yield Result(state=state, summary=f"Status: {status}")

    version = agent.get("version")
    if version:
        is_latest = agent.get("is_latest")
        if is_latest is False and params.get("alert_on_version_drift", True):
            yield Result(
                state=State(params.get("version_drift_state", 1)),
                summary=f"Version {version} is not the latest GA release",
            )
        else:
            yield Result(state=State.OK, summary=f"Version {version}")

    last = agent.get("last_connection")
    if last:
        # Measured from when Okta was asked, not from now, so that a longer
        # interval in the agent rule does not look like a lost agent.
        age = max(0.0, (section.get("read") or time.time()) - last)
        yield from check_levels(
            age,
            levels_upper=params.get("last_connection_levels"),
            metric_name="okta_agent_last_connection_age",
            label="Last connection",
            render_func=render.timespan,
            notice_only=True,
        )
    elif agent.get("last_connection_raw") is not None:
        # The value was present but did not normalise to a usable timestamp.
        # Say so rather than silently omitting the check.
        yield Result(
            state=State.UNKNOWN,
            summary="Last connection timestamp could not be interpreted",
            details=f"Raw value from Okta: {agent.get('last_connection_raw')}",
        )

    update_status = agent.get("update_status")
    if update_status in ("Failed", "Cancelled"):
        yield Result(
            state=State(params.get("update_failed_state", 1)),
            summary=f"Last agent update: {update_status}",
            details=agent.get("update_message") or "",
        )

    pool = agent.get("pool_name")
    if pool:
        yield Result(state=State.OK, notice=f"Pool: {pool}")


check_plugin_okta_agent = CheckPlugin(
    name="okta_agent",
    sections=["okta_agents"],
    service_name="Okta %s",
    discovery_function=discover_okta_agent,
    check_function=check_okta_agent,
    check_default_parameters={
        "alert_on_version_drift": True,
        "version_drift_state": 1,
        "last_connection_levels": ("fixed", (900.0, 3600.0)),
    },
    check_ruleset_name="okta_agent",
)


# ---------------------------------------------------------------------------
# Per pool
# ---------------------------------------------------------------------------
def discover_okta_agent_pool(section) -> DiscoveryResult:
    if not section or section.get("status") != "ok":
        return
    for pool in section.get("data") or []:
        name = pool.get("name") or pool.get("type")
        if name:
            yield Service(item=f"Agent pool {name}")


def check_okta_agent_pool(item: str, params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    pool = None
    for candidate in section.get("data") or []:
        if f"Agent pool {candidate.get('name') or candidate.get('type')}" == item:
            pool = candidate
            break
    if pool is None:
        return

    status = pool.get("operational_status") or "UNKNOWN"
    state = _STATUS_STATE.get(status, State.UNKNOWN)
    overrides = params.get("status_map") or {}
    if status in overrides:
        state = State(overrides[status])
    yield Result(state=state, summary=f"Status: {status}")

    total = pool.get("agent_count") or 0
    disrupted = pool.get("disrupted_agents") or 0
    inactive = pool.get("inactive_agents") or 0

    yield Result(state=State.OK, summary=f"{total} agent(s)")
    yield Metric("okta_pool_agents_total", total)

    yield from check_levels(
        disrupted,
        levels_upper=params.get("disrupted_levels"),
        metric_name="okta_pool_agents_disrupted",
        label="Disrupted",
        render_func=lambda v: str(int(v)),
    )
    yield from check_levels(
        inactive,
        levels_upper=params.get("inactive_levels"),
        metric_name="okta_pool_agents_inactive",
        label="Inactive",
        render_func=lambda v: str(int(v)),
        notice_only=True,
    )

    if total == 0:
        yield Result(
            state=State(params.get("empty_state", 1)),
            summary="Pool contains no agents",
            details="A directory pool with no agents cannot service "
                    "authentication or import requests.",
        )


check_plugin_okta_agent_pool = CheckPlugin(
    name="okta_agent_pool",
    sections=["okta_agent_pools"],
    service_name="Okta %s",
    discovery_function=discover_okta_agent_pool,
    check_function=check_okta_agent_pool,
    check_default_parameters={
        "disrupted_levels": ("fixed", (1.0, 2.0)),
        "inactive_levels": ("fixed", (1.0, 3.0)),
    },
    check_ruleset_name="okta_agent_pool",
)
