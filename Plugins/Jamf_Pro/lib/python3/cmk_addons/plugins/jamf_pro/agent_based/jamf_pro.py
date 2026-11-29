#!/usr/bin/env python3
"""Check plugins for the Jamf Pro special agent.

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
from datetime import datetime, timedelta, timezone

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    check_levels,
    render,
)

DAY = 86400

# Notification types this plugin acts on. Anything else is reported as
# informational on the connection service rather than silently dropped.
APNS_CRIT = {
    "PUSH_CERT_EXPIRED",
    "PUSH_PROXY_CERT_EXPIRED",
    "APNS_CERT_REVOKED",
    "APNS_CONNECTION_FAILURE",
}
APNS_WARN = {
    "PUSH_CERT_WILL_EXPIRE",
}
ADE_CRIT = {
    "DEP_INSTANCE_EXPIRED",
}
ADE_WARN = {
    "DEP_INSTANCE_WILL_EXPIRE",
    "DEVICE_ENROLLMENT_PROGRAM_T_C_NOT_SIGNED",
}
VPP_CRIT = {
    "VPP_ACCOUNT_EXPIRED",
    "VPP_TOKEN_REVOKED",
}
VPP_WARN = {
    "VPP_ACCOUNT_WILL_EXPIRE",
}

NOTIFICATION_TEXT = {
    "PUSH_CERT_EXPIRED": "Jamf reports the push certificate has expired",
    "PUSH_CERT_WILL_EXPIRE": "Jamf reports the push certificate expires soon",
    "PUSH_PROXY_CERT_EXPIRED": "Jamf reports the push proxy certificate has expired",
    "APNS_CERT_REVOKED": "Jamf reports the APNs certificate has been revoked",
    "APNS_CONNECTION_FAILURE": "Jamf reports the connection to APNs is failing",
    "DEP_INSTANCE_EXPIRED": "Jamf reports this enrollment token has expired",
    "DEP_INSTANCE_WILL_EXPIRE": "Jamf reports this enrollment token expires soon",
    "DEVICE_ENROLLMENT_PROGRAM_T_C_NOT_SIGNED":
        "Apple Business Manager terms have not been accepted, enrollment is blocked",
    "VPP_ACCOUNT_EXPIRED": "Jamf reports this content token has expired",
    "VPP_ACCOUNT_WILL_EXPIRE": "Jamf reports this content token expires soon",
    "VPP_TOKEN_REVOKED": "Jamf reports this content token has been revoked",
}

HANDLED_TYPES = (APNS_CRIT | APNS_WARN | ADE_CRIT | ADE_WARN | VPP_CRIT | VPP_WARN)


def _parse_json(string_table):
    if not string_table:
        return None
    raw = "".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _expiry_from_date(value):
    """ADE gives a bare date. Treat it as the end of that day, UTC."""
    if not value:
        return None
    try:
        day = datetime.strptime(value[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return day + timedelta(days=1) - timedelta(seconds=1)


def _expiry_from_timestamp(value):
    """VPP gives a full ISO 8601 timestamp in UTC."""
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _levels_seconds(params):
    levels = params.get("levels_days")
    if not levels or levels[0] != "fixed":
        return ("no_levels", None)
    warn, crit = levels[1]
    return ("fixed", (warn * DAY, crit * DAY))


def _check_expiry(expires_at, params, label):
    """Yield the expiry result and metric for one token."""
    if expires_at is None:
        yield Result(state=State.UNKNOWN, summary="%s: no expiry date reported" % label)
        return

    remaining = expires_at.timestamp() - time.time()
    stamp = expires_at.strftime("%Y-%m-%d")

    if remaining <= 0:
        yield Result(
            state=State.CRIT,
            summary="Expired on %s" % stamp,
            details="%s expired on %s" % (label, expires_at.isoformat()),
        )
        yield Metric("jamf_cert_expiry", 0.0)
        return

    yield from check_levels(
        remaining,
        levels_lower=_levels_seconds(params),
        metric_name="jamf_cert_expiry",
        label="Expires in",
        render_func=render.timespan,
        notice_only=False,
    )
    yield Result(state=State.OK, notice="Expiry date: %s" % stamp)


def _notifications_for(notifications, instance_id, instance_name, crit_types, warn_types):
    """Return notifications that belong to one ADE instance or VPP location."""
    matched = []
    for entry in notifications or []:
        kind = entry.get("type")
        if kind not in crit_types and kind not in warn_types:
            continue
        params = entry.get("params") or {}
        entry_id = params.get("id")
        entry_name = params.get("instanceName") or params.get("name")
        if entry_id is not None and str(entry_id) == str(instance_id):
            matched.append(entry)
        elif entry_name and instance_name and entry_name == instance_name:
            matched.append(entry)
    return matched


def _notification_results(matched, crit_types):
    for entry in matched:
        kind = entry.get("type")
        text = NOTIFICATION_TEXT.get(kind, "Jamf notification: %s" % kind)
        state = State.CRIT if kind in crit_types else State.WARN
        yield Result(state=state, summary=text)


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------

agent_section_jamf_pro_info = AgentSection(
    name="jamf_pro_info",
    parse_function=_parse_json,
)

agent_section_jamf_pro_ade = AgentSection(
    name="jamf_pro_ade",
    parse_function=_parse_json,
)

agent_section_jamf_pro_vpp = AgentSection(
    name="jamf_pro_vpp",
    parse_function=_parse_json,
)

agent_section_jamf_pro_notifications = AgentSection(
    name="jamf_pro_notifications",
    parse_function=_parse_json,
)


# --------------------------------------------------------------------------
# ADE tokens
# --------------------------------------------------------------------------

def discover_jamf_pro_ade(section_jamf_pro_ade, section_jamf_pro_notifications) -> DiscoveryResult:
    for entry in section_jamf_pro_ade or []:
        name = entry.get("name")
        if name:
            yield Service(item=name)


def check_jamf_pro_ade(item, params, section_jamf_pro_ade,
                       section_jamf_pro_notifications) -> CheckResult:
    record = None
    for entry in section_jamf_pro_ade or []:
        if entry.get("name") == item:
            record = entry
            break

    if record is None:
        yield Result(state=State.UNKNOWN, summary="Enrollment instance not found in Jamf Pro")
        return

    yield from _check_expiry(
        _expiry_from_date(record.get("tokenExpirationDate")), params, "Enrollment token"
    )

    matched = _notifications_for(
        section_jamf_pro_notifications, record.get("id"), item, ADE_CRIT, ADE_WARN
    )
    yield from _notification_results(matched, ADE_CRIT)

    sync_status = record.get("syncStatus")
    if sync_status:
        if str(sync_status).upper() in ("COMPLETED", "SUCCESS", "SUCCESSFUL"):
            yield Result(state=State.OK, notice="Last Apple sync: %s" % sync_status)
        else:
            yield Result(state=State.WARN, summary="Last Apple sync: %s" % sync_status)


check_plugin_jamf_pro_ade = CheckPlugin(
    name="jamf_pro_ade",
    sections=["jamf_pro_ade", "jamf_pro_notifications"],
    service_name="Jamf ADE Token %s",
    discovery_function=discover_jamf_pro_ade,
    check_function=check_jamf_pro_ade,
    check_default_parameters={"levels_days": ("fixed", (30, 14))},
    check_ruleset_name="jamf_pro_token_expiry",
)


# --------------------------------------------------------------------------
# VPP tokens
# --------------------------------------------------------------------------

def discover_jamf_pro_vpp(section_jamf_pro_vpp, section_jamf_pro_notifications) -> DiscoveryResult:
    for entry in section_jamf_pro_vpp or []:
        name = entry.get("name")
        if name:
            yield Service(item=name)


def check_jamf_pro_vpp(item, params, section_jamf_pro_vpp,
                       section_jamf_pro_notifications) -> CheckResult:
    record = None
    for entry in section_jamf_pro_vpp or []:
        if entry.get("name") == item:
            record = entry
            break

    if record is None:
        yield Result(state=State.UNKNOWN, summary="Content token not found in Jamf Pro")
        return

    yield from _check_expiry(
        _expiry_from_timestamp(record.get("tokenExpiration")), params, "Content token"
    )

    matched = _notifications_for(
        section_jamf_pro_notifications, record.get("id"), item, VPP_CRIT, VPP_WARN
    )
    yield from _notification_results(matched, VPP_CRIT)

    if record.get("clientContextMismatch"):
        yield Result(
            state=State.WARN,
            summary="Client context mismatch, this token is in use by another Jamf instance",
        )

    last_sync = _expiry_from_timestamp(record.get("lastSyncTime"))
    if last_sync is not None:
        age = time.time() - last_sync.timestamp()
        if age > 7 * DAY:
            yield Result(
                state=State.WARN,
                summary="Last content sync %s ago" % render.timespan(age),
            )
        else:
            yield Result(state=State.OK, notice="Last content sync %s ago" % render.timespan(age))

    used = record.get("totalUsedLicenses")
    total = record.get("totalPurchasedLicenses")
    if isinstance(used, int) and isinstance(total, int):
        yield Result(state=State.OK, notice="Licences in use: %d of %d" % (used, total))


check_plugin_jamf_pro_vpp = CheckPlugin(
    name="jamf_pro_vpp",
    sections=["jamf_pro_vpp", "jamf_pro_notifications"],
    service_name="Jamf VPP Token %s",
    discovery_function=discover_jamf_pro_vpp,
    check_function=check_jamf_pro_vpp,
    check_default_parameters={"levels_days": ("fixed", (30, 14))},
    check_ruleset_name="jamf_pro_token_expiry",
)


# --------------------------------------------------------------------------
# APNs push certificate
# --------------------------------------------------------------------------

def discover_jamf_pro_apns(section_jamf_pro_info,
                           section_jamf_pro_notifications) -> DiscoveryResult:
    if section_jamf_pro_info is not None:
        yield Service()


def check_jamf_pro_apns(section_jamf_pro_info,
                        section_jamf_pro_notifications) -> CheckResult:
    if section_jamf_pro_info is None:
        yield Result(state=State.UNKNOWN, summary="No data from Jamf Pro")
        return

    hits = [entry for entry in (section_jamf_pro_notifications or [])
            if entry.get("type") in APNS_CRIT or entry.get("type") in APNS_WARN]

    if not hits:
        yield Result(
            state=State.OK,
            summary="No expiry warning from Jamf Pro",
            details=("Jamf Pro provides no API endpoint for the push certificate expiry date. "
                     "This service reports Jamf's own warning, which is raised roughly 30 days "
                     "before expiry, so an OK state is not a guarantee of a long remaining "
                     "lifetime. The exact date is in Settings, Global, Push Certificates."),
        )
        return

    for entry in hits:
        kind = entry.get("type")
        text = NOTIFICATION_TEXT.get(kind, "Jamf notification: %s" % kind)
        state = State.CRIT if kind in APNS_CRIT else State.WARN
        yield Result(
            state=state,
            summary=text,
            details=("%s. Jamf Pro does not expose the exact expiry date through its API, so no "
                     "countdown is available. Renew in Settings, Global, Push Certificates. "
                     "This warning can persist for a short period after renewal." % text),
        )


check_plugin_jamf_pro_apns = CheckPlugin(
    name="jamf_pro_apns",
    sections=["jamf_pro_info", "jamf_pro_notifications"],
    service_name="Jamf APNs Certificate",
    discovery_function=discover_jamf_pro_apns,
    check_function=check_jamf_pro_apns,
)


# --------------------------------------------------------------------------
# Connection and version
# --------------------------------------------------------------------------

def discover_jamf_pro_connection(section_jamf_pro_info,
                                 section_jamf_pro_notifications) -> DiscoveryResult:
    if section_jamf_pro_info is not None:
        yield Service()


def check_jamf_pro_connection(section_jamf_pro_info,
                              section_jamf_pro_notifications) -> CheckResult:
    if section_jamf_pro_info is None:
        yield Result(state=State.UNKNOWN, summary="No data from Jamf Pro")
        return

    version = section_jamf_pro_info.get("version") or "unknown"
    yield Result(state=State.OK, summary="Connected, Jamf Pro %s" % version)

    if section_jamf_pro_info.get("depAccountEnabled") is False:
        yield Result(state=State.OK, notice="Automated Device Enrollment is not configured")
    if section_jamf_pro_info.get("vppTokenEnabled") is False:
        yield Result(state=State.OK, notice="Volume purchasing is not configured")

    unhandled = sorted({entry.get("type") for entry in (section_jamf_pro_notifications or [])
                        if entry.get("type") and entry.get("type") not in HANDLED_TYPES})
    if unhandled:
        yield Result(
            state=State.OK,
            notice="Other Jamf notifications present: %s" % ", ".join(unhandled),
            details=("These notification types are raised by Jamf Pro but are not monitored by "
                     "this plugin: %s" % ", ".join(unhandled)),
        )


check_plugin_jamf_pro_connection = CheckPlugin(
    name="jamf_pro_connection",
    sections=["jamf_pro_info", "jamf_pro_notifications"],
    service_name="Jamf Pro Connection",
    discovery_function=discover_jamf_pro_connection,
    check_function=check_jamf_pro_connection,
)
