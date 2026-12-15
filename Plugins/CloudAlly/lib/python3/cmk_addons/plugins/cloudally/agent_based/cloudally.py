#!/usr/bin/env python3
"""Check plugins for the CloudAlly Backup special agent.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

import json
import re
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
    check_levels,
    render,
)

HOUR = 3600
DAY = 86400

# Display names for CloudAlly source identifiers. A source missing from this
# table is shown by its raw identifier, so a source CloudAlly adds later still
# gets a service, just with a less friendly name.
SOURCE_NAMES = {
    "GOOGLEAPPS": "Google Workspace",
    "GDRIVETEAM": "Google Shared Drives",
    "GMAIL": "Gmail",
    "GDOC": "Google Drive",
    "GCALENDAR": "Google Calendar",
    "GCONTACTS": "Google Contacts",
    "GTASK": "Google Tasks",
    "GSITES": "Google Sites",
    "GACCOUNTS": "Google Accounts",
    "MS365": "Microsoft 365",
    "O365MAIL": "Exchange Online",
    "O365CONTACTS": "Exchange Contacts",
    "O365CALENDAR": "Exchange Calendar",
    "O365TASKS": "Exchange Tasks",
    "O365NOTES": "OneNote",
    "ONEDRIVE": "OneDrive",
    "SHAREPOINT": "SharePoint",
    "SHAREPOINT_MULTI": "SharePoint",
    "MSTEAMS": "Microsoft Teams",
    "MS365TEAM_CHANNELS": "Teams Channels",
    "MS365TEAM_APPS": "Teams Apps",
    "MS365GROUPS": "Microsoft 365 Groups",
    "MSGROUPS": "Microsoft 365 Groups",
    "MS365GROUP_CONVERSATIONS": "Group Conversations",
    "MS365GROUP_CALENDAR": "Group Calendar",
    "MS365GROUP_SITE": "Group Site",
    "MS365GROUP_META": "Group Metadata",
    "MS365GROUP_PLANNER": "Group Planner",
    "DYNAMICS365": "Dynamics 365",
    "ENTRAID": "Entra ID",
    "SFC": "Salesforce",
    "DROPBOX": "Dropbox",
    "BOX": "Box",
    "IMAP": "IMAP",
    "YMAIL": "Yahoo Mail",
    "PUBLICWORDPRESS": "WordPress",
}

# Task and entity states as returned by the CloudAlly API.
RUNNING_STATES = {"ACTIVE", "PENDING", "DISPATCHED", "QUEUED", "INPROCESS"}
INACTIVE_STATES = {"NOTACTIVE", "ARCHIVED", "IN_ANOTHER", "SKIPPED"}
PAUSED_STATES = {"PAUSED"}

# Age levels used when the rule sets none, keyed by the task's backup frequency.
FREQUENCY_LEVELS = {
    "THREE_TIMES_DAILY": (12 * HOUR, 26 * HOUR),
    "DAILY": (26 * HOUR, 50 * HOUR),
    "EVERY_3_DAYS": (4 * DAY, 7 * DAY),
    "WEEKLY": (8 * DAY, 15 * DAY),
}

MAX_LISTED = 25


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


def _source_name(source):
    return SOURCE_NAMES.get(str(source or ""), str(source or "Unknown source"))


def _parse_stamp(value):
    """Return a UTC epoch for a CloudAlly backup timestamp, or None.

    lastBackupDates values are yyyyMMddHHmmss, as an integer or string, and are
    treated as UTC. Epoch and ISO 8601 forms are accepted defensively.
    """
    if value in (None, "", 0, "0"):
        return None
    text = str(value).strip()
    try:
        if re.fullmatch(r"\d{14}", text):
            parsed = datetime.strptime(text, "%Y%m%d%H%M%S")
            return parsed.replace(tzinfo=timezone.utc).timestamp()
        if re.fullmatch(r"\d{13}", text):
            return int(text) / 1000.0
        if re.fullmatch(r"\d{10}", text):
            return float(text)
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def _parse_attempt(value):
    """lastBackupAttemptDate is plain text such as 'December 15 2026 10:16'."""
    if not value:
        return None
    try:
        parsed = datetime.strptime(str(value).strip(), "%B %d %Y %H:%M")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc).timestamp()


def _stamps(dates):
    """Map of component name to epoch for a lastBackupDates object."""
    out = {}
    for key, value in (dates or {}).items():
        stamp = _parse_stamp(value)
        if stamp is not None:
            out[str(key)] = stamp
    return out


def _fmt_time(stamp):
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _entity_label(entity):
    name = entity.get("fullName") or entity.get("entity") or entity.get("id") or "unnamed"
    return str(name)


def _listing(lines):
    shown = lines[:MAX_LISTED]
    if len(lines) > MAX_LISTED:
        shown.append("... and %d more" % (len(lines) - MAX_LISTED))
    return "\n".join(shown)


def _task_items(tasks):
    """Give every task a stable, unique service item.

    The item is the source display name plus the task's domain, falling back to
    its alias, account and finally its ID. The domain is preferred because the
    alias can be renamed in the portal, which would rename the service. When two
    tasks would share an item, each gets a short ID suffix.
    """
    base = {}
    for task in tasks:
        task_id = str(task.get("id") or "")
        target = task.get("domain") or task.get("alias") or task.get("account") or task_id
        base[task_id] = "%s %s" % (_source_name(task.get("source")), target)

    counts = {}
    for name in base.values():
        counts[name] = counts.get(name, 0) + 1

    items = {}
    for task in tasks:
        task_id = str(task.get("id") or "")
        name = base[task_id]
        if counts[name] > 1:
            name = "%s %s" % (name, task_id[:8])
        items[name] = task
    return items


def parse_cloudally_tasks(string_table):
    data = _parse_json(string_table)
    if not isinstance(data, list):
        return None
    return _task_items([t for t in data if isinstance(t, dict)])


agent_section_cloudally_account = AgentSection(
    name="cloudally_account",
    parse_function=_parse_json,
)

agent_section_cloudally_tasks = AgentSection(
    name="cloudally_tasks",
    parse_function=parse_cloudally_tasks,
)


# --------------------------------------------------------------------------
# Account
# --------------------------------------------------------------------------

def discover_cloudally_account(section) -> DiscoveryResult:
    if isinstance(section, dict):
        yield Service()


def check_cloudally_account(section) -> CheckResult:
    if not isinstance(section, dict):
        yield Result(state=State.UNKNOWN, summary="No data from CloudAlly")
        return

    status = section.get("status")
    count = section.get("task_count", 0)
    if status is None:
        yield Result(state=State.UNKNOWN, summary="Account status not reported")
    elif str(status).upper() == "ACTIVE":
        yield Result(state=State.OK, summary="Account active")
    else:
        yield Result(state=State.WARN, summary="Account status: %s" % status)

    yield Result(state=State.OK, summary="%d backup task%s" % (count, "" if count == 1 else "s"))

    if section.get("region"):
        yield Result(state=State.OK, notice="Storage region: %s" % section["region"])
    if section.get("name"):
        yield Result(state=State.OK, notice="Account name: %s" % section["name"])

    for error in section.get("errors") or []:
        yield Result(state=State.WARN, summary="API request failed",
                     details=str(error))


check_plugin_cloudally_account = CheckPlugin(
    name="cloudally_account",
    sections=["cloudally_account"],
    service_name="CloudAlly Account",
    discovery_function=discover_cloudally_account,
    check_function=check_cloudally_account,
)


# --------------------------------------------------------------------------
# Backup tasks
# --------------------------------------------------------------------------

def _age_levels(params, task):
    """Levels for backup age: the rule's levels, else frequency-based defaults."""
    levels = params.get("age_levels")
    if levels is not None:
        if levels[0] == "fixed":
            return ("fixed", tuple(levels[1]))
        return ("no_levels", None)
    frequency = str(task.get("backupTaskFrequency") or "")
    return ("fixed", FREQUENCY_LEVELS.get(frequency, FREQUENCY_LEVELS["DAILY"]))


def _check_task_status(status, params):
    status_text = str(status or "unknown")
    upper = status_text.upper()
    if upper in RUNNING_STATES:
        yield Result(state=State.OK, notice="Task status: %s" % status_text)
    elif upper in PAUSED_STATES:
        yield Result(state=State(params["task_paused"]), summary="Task is paused")
    elif upper in INACTIVE_STATES:
        yield Result(state=State(params["task_inactive"]),
                     summary="Task status: %s" % status_text)
    else:
        yield Result(state=State(params["task_unknown_status"]),
                     summary="Task status: %s" % status_text)


def _check_task_age(task, levels, params, now):
    stamps = _stamps(task.get("lastBackupDates"))
    if not stamps:
        yield Result(state=State(params["never_backed_up"]),
                     summary="No completed backup recorded")
        return

    oldest_key = min(stamps, key=stamps.get)
    age = max(0.0, now - stamps[oldest_key])
    yield from check_levels(
        age,
        levels_upper=levels,
        metric_name="cloudally_backup_age",
        label="Time since last backup",
        render_func=render.timespan,
    )

    lines = []
    for key in sorted(stamps, key=stamps.get):
        lines.append("%s: %s (%s ago)" % (
            _source_name(key), _fmt_time(stamps[key]),
            render.timespan(max(0.0, now - stamps[key]))))
    if len(stamps) > 1:
        yield Result(state=State.OK,
                     notice="Oldest component: %s" % _source_name(oldest_key),
                     details="Last successful backup per component:\n" + "\n".join(lines))
    else:
        yield Result(state=State.OK, notice="Last successful backup: %s" % lines[0])


def _entity_lines(entities, now, with_age=True):
    lines = []
    for entity, age in entities:
        text = _entity_label(entity)
        if with_age and age is not None:
            text += ": last backup %s ago" % render.timespan(age)
        attempt = _parse_attempt(entity.get("attempt"))
        if attempt is not None:
            text += ", last attempt %s" % _fmt_time(attempt)
        lines.append(text)
    return lines


def _check_entities(task, levels, params, now):
    entities = task.get("entities")
    if entities is None:
        if task.get("detail_error"):
            yield Result(state=State.WARN, summary="Entity details unavailable",
                         details=str(task["detail_error"]))
        return

    active, paused, archived, other = [], [], [], []
    for entity in entities:
        status = str(entity.get("status") or "").upper()
        if status in RUNNING_STATES:
            active.append(entity)
        elif status in PAUSED_STATES:
            paused.append(entity)
        elif status == "ARCHIVED":
            archived.append(entity)
        else:
            other.append(entity)

    warn_level = crit_level = None
    if levels[0] == "fixed":
        warn_level, crit_level = levels[1]

    stale_warn, stale_crit, never = [], [], []
    for entity in active:
        stamps = _stamps(entity.get("lastBackupDates"))
        if not stamps:
            never.append((entity, None))
            continue
        age = max(0.0, now - min(stamps.values()))
        if crit_level is not None and age >= crit_level:
            stale_crit.append((entity, age))
        elif warn_level is not None and age >= warn_level:
            stale_warn.append((entity, age))

    summary = "%d active" % len(active)
    if paused:
        summary += ", %d paused" % len(paused)
    if archived:
        summary += ", %d archived" % len(archived)
    if other:
        summary += ", %d other" % len(other)
    yield Result(state=State.OK, summary="Entities: %s" % summary)

    stale = stale_crit + stale_warn
    yield Metric("cloudally_entities_active", len(active))
    yield Metric("cloudally_entities_paused", len(paused))
    yield Metric("cloudally_entities_archived", len(archived))
    yield Metric("cloudally_entities_stale", len(stale))

    if stale:
        state = State.CRIT if stale_crit else State.WARN
        summary = "%d stale (no backup for %s or more)" % (len(stale), render.timespan(warn_level))
        if stale_crit:
            summary += ", %d of them for %s or more" % (len(stale_crit), render.timespan(crit_level))
        stale.sort(key=lambda pair: pair[1], reverse=True)
        yield Result(
            state=state,
            summary=summary,
            details="Stale entities:\n" + _listing(_entity_lines(stale, now)),
        )

    if never:
        yield Result(
            state=State(params["never_backed_up"]),
            summary="%d never backed up" % len(never),
            details="Active entities with no completed backup:\n"
            + _listing(_entity_lines(never, now, with_age=False)),
        )

    if paused:
        yield Result(
            state=State(params["paused_entity"]),
            notice="%d paused entit%s" % (len(paused), "y" if len(paused) == 1 else "ies"),
            details="Paused entities, excluded from backup:\n"
            + _listing([_entity_label(e) for e in paused]),
        )

    if archived:
        yield Result(
            state=State.OK,
            notice="%d archived entit%s" % (len(archived), "y" if len(archived) == 1 else "ies"),
            details="Archived entities, for example deleted users, are not alerted on.",
        )

    yield from _check_errors(task, active, params)


def _check_errors(task, active, params):
    lines = []
    for entity in active:
        for err in entity.get("errors") or []:
            lines.append(_error_line(_entity_label(entity), err))
    for row in task.get("unmatched_errors") or []:
        for err in row.get("errors") or []:
            lines.append(_error_line(str(row.get("entityName") or "unnamed"), err))
    if lines:
        yield Result(
            state=State(params["entity_error"]),
            summary="%d backup error%s reported" % (len(lines), "" if len(lines) == 1 else "s"),
            details="Errors reported by CloudAlly:\n" + _listing(lines),
        )


def _error_line(name, err):
    text = "%s, %s: %s" % (name, err.get("subSource") or "backup", err.get("error"))
    if err.get("faq"):
        text += " (%s)" % err["faq"]
    return text


def discover_cloudally_backup(section) -> DiscoveryResult:
    for item in section or {}:
        yield Service(item=item)


def check_cloudally_backup(item, params, section) -> CheckResult:
    task = (section or {}).get(item)
    if task is None:
        yield Result(state=State.UNKNOWN, summary="Backup task not found in CloudAlly")
        return

    now = time.time()
    levels = _age_levels(params, task)

    yield from _check_task_age(task, levels, params, now)
    yield from _check_task_status(task.get("status"), params)
    yield from _check_entities(task, levels, params, now)

    if task.get("status_error"):
        yield Result(state=State.WARN, summary="Entity error status unavailable",
                     details=str(task["status_error"]))

    size = task.get("size")
    if isinstance(size, (int, float)) and not isinstance(size, bool):
        yield Result(state=State.OK, notice="Stored data: %s" % render.disksize(size))
        yield Metric("cloudally_backup_size", float(size))

    frequency = task.get("backupTaskFrequency")
    if frequency:
        yield Result(state=State.OK, notice="Backup frequency: %s" % frequency)
    billed = task.get("numOfBilledEntities")
    if isinstance(billed, int):
        yield Result(state=State.OK, notice="Billed entities: %d" % billed)
    if task.get("alias"):
        yield Result(state=State.OK, notice="Task name: %s" % task["alias"])


check_plugin_cloudally_backup = CheckPlugin(
    name="cloudally_backup",
    sections=["cloudally_tasks"],
    service_name="CloudAlly Backup %s",
    discovery_function=discover_cloudally_backup,
    check_function=check_cloudally_backup,
    check_default_parameters={
        "task_paused": 1,
        "task_inactive": 2,
        "task_unknown_status": 1,
        "never_backed_up": 1,
        "entity_error": 1,
        "paused_entity": 0,
    },
    check_ruleset_name="cloudally_backup",
)
