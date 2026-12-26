#!/usr/bin/env python3
"""
Okta credential and certificate expiry checks.

Covers API tokens, custom domain certificates, application signing keys and
identity provider certificates. Silent expiry of any of these takes a tenant
down without warning, which is the main reason this extension exists.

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

_DAY = 86400.0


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
            yield Result(state=State.OK, summary="No objects configured")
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
    """Parse an Okta ISO 8601 timestamp into seconds from now. None if absent."""
    if not value or not isinstance(value, str):
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp() - time.time()


def _expiry_result(label, expires_at, params, metric_name):
    """Shared expiry evaluation. Never invents a value when none is reported."""
    if not expires_at:
        yield Result(
            state=State.OK,
            notice=f"{label}: no expiry set",
        )
        return
    remaining = _seconds_until(expires_at)
    if remaining is None:
        yield Result(
            state=State.UNKNOWN,
            summary=f"{label}: expiry timestamp could not be parsed",
            details=f"Raw value from Okta: {expires_at}",
        )
        return
    if remaining <= 0:
        yield Result(
            state=State.CRIT,
            summary=f"{label}: expired {render.timespan(abs(remaining))} ago",
        )
        return
    yield from check_levels(
        remaining,
        levels_lower=params.get("expiry_levels"),
        metric_name=metric_name,
        label=label,
        render_func=render.timespan,
    )


# ---------------------------------------------------------------------------
# API tokens
# ---------------------------------------------------------------------------
def parse_okta_api_tokens(string_table: StringTable):
    return _load(string_table)


agent_section_okta_api_tokens = AgentSection(
    name="okta_api_tokens", parse_function=parse_okta_api_tokens
)


def discover_okta_api_tokens(section) -> DiscoveryResult:
    if section and section.get("status") == "ok":
        yield Service()


def check_okta_api_tokens(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section, allow_empty=True))
    if handled:
        yield from handled
        return

    tokens = section.get("data") or []
    yield Result(state=State.OK, summary=f"{len(tokens)} token(s)")

    soonest = None
    expired = []
    for token in tokens:
        remaining = _seconds_until(token.get("expires_at"))
        name = token.get("name") or token.get("id")
        if remaining is None:
            continue
        if remaining <= 0:
            expired.append(name)
        elif soonest is None or remaining < soonest[0]:
            soonest = (remaining, name)

    if expired:
        yield Result(
            state=State.CRIT,
            summary=f"{len(expired)} token(s) expired",
            details="Expired: " + ", ".join(expired),
        )

    if soonest:
        remaining, name = soonest
        yield from check_levels(
            remaining,
            levels_lower=params.get("expiry_levels"),
            metric_name="okta_token_expiry",
            label=f"Soonest expiry ({name})",
            render_func=render.timespan,
        )
        yield Result(
            state=State.OK,
            notice="Okta extends a token to 30 days each time it is used, so a "
                   "falling value means nothing is using that token any more",
        )
    elif not expired:
        yield Result(state=State.OK, notice="No token carries an expiry date")

    if section.get("truncated"):
        yield Result(state=State.WARN,
                     summary="Token list was truncated by the page cap")


check_plugin_okta_api_tokens = CheckPlugin(
    name="okta_api_tokens",
    service_name="Okta API tokens",
    discovery_function=discover_okta_api_tokens,
    check_function=check_okta_api_tokens,
    check_default_parameters={"expiry_levels": ("fixed", (14 * _DAY, 7 * _DAY))},
    check_ruleset_name="okta_api_tokens",
)


# ---------------------------------------------------------------------------
# Custom domain certificates
# ---------------------------------------------------------------------------
def parse_okta_domains(string_table: StringTable):
    return _load(string_table)


agent_section_okta_domains = AgentSection(
    name="okta_domains", parse_function=parse_okta_domains
)


def discover_okta_domains(section) -> DiscoveryResult:
    if not section or section.get("status") != "ok":
        return
    for domain in section.get("data") or []:
        # The tenant's own Okta address is always listed and has no
        # certificate of the customer's to watch.
        if domain.get("domain") and not domain.get("okta_owned"):
            yield Service(item=f"Domain {domain['domain']}")


def check_okta_domains(item: str, params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    domain = next((d for d in section.get("data") or []
                   if f"Domain {d.get('domain')}" == item), None)
    if domain is None:
        return

    validation = domain.get("validation_status")
    if validation in ("VERIFIED", "COMPLETED"):
        yield Result(state=State.OK, summary=f"Validation: {validation}")
    elif validation:
        yield Result(state=State.WARN, summary=f"Validation: {validation}")

    source = domain.get("certificate_source")
    if source:
        yield Result(state=State.OK, notice=f"Certificate source: {source}")

    yield from _expiry_result("Certificate", domain.get("expiration"),
                              params, "okta_cert_expiry")

    subject = domain.get("subject")
    if subject:
        yield Result(state=State.OK, notice=f"Subject: {subject}")


check_plugin_okta_domains = CheckPlugin(
    name="okta_domains",
    service_name="Okta %s",
    discovery_function=discover_okta_domains,
    check_function=check_okta_domains,
    check_default_parameters={"expiry_levels": ("fixed", (30 * _DAY, 14 * _DAY))},
    check_ruleset_name="okta_expiry",
)


# ---------------------------------------------------------------------------
# Application signing keys
# ---------------------------------------------------------------------------
def parse_okta_app_keys(string_table: StringTable):
    return _load(string_table)


agent_section_okta_app_keys = AgentSection(
    name="okta_app_keys", parse_function=parse_okta_app_keys
)


def discover_okta_app_keys(section) -> DiscoveryResult:
    if section and section.get("status") == "ok":
        yield Service()


def check_okta_app_keys(params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section, allow_empty=True))
    if handled:
        yield from handled
        return

    apps = section.get("data") or []
    selected = section.get("selected") or len(apps)
    total = section.get("saml_app_count") or selected
    yield Result(state=State.OK,
                 summary=f"{len(apps)} of {selected} SAML app(s) checked"
                 if len(apps) < selected else f"{len(apps)} SAML app(s) checked")
    if len(apps) < selected:
        yield Result(state=State.OK,
                     notice="Apps are read a few at a time to stay within the "
                            "rate limit, the rest follow in the next minutes")

    failed = [a for a in apps if a.get("failed")]
    if failed:
        yield Result(state=State.WARN,
                     summary=f"{len(failed)} app(s) could not be read",
                     details="\n".join(f"{a['app_label']}: {a['failed']}"
                                       for a in failed))

    # Only the key each app signs with is reported by the agent. Older keys
    # left over from a rotation expire without any effect.
    dated = sorted(
        (remaining, str(a["app_label"])) for a in apps
        if (remaining := _seconds_until(a.get("expires_at"))) is not None)
    expired = [label for remaining, label in dated if remaining <= 0]
    if expired:
        yield Result(state=State.CRIT,
                     summary=f"{len(expired)} app(s) sign with an expired certificate",
                     details="Expired: " + ", ".join(expired))

    valid = [pair for pair in dated if pair[0] > 0]
    if valid:
        remaining, label = valid[0]
        yield from check_levels(
            remaining,
            levels_lower=params.get("expiry_levels"),
            metric_name="okta_cert_expiry",
            label=f"Soonest expiry ({label})",
            render_func=render.timespan,
        )
        yield Result(state=State.OK, notice="Next to expire: " + ", ".join(
            f"{name} ({render.timespan(left)})" for left, name in valid[:5]))

    if total > selected or section.get("truncated"):
        yield Result(
            state=State.OK,
            notice=f"Only {selected} of {total}{'+' if section.get('truncated') else ''} "
                   f"SAML apps are checked, raise the limit in the agent rule",
        )


check_plugin_okta_app_keys = CheckPlugin(
    name="okta_app_keys",
    service_name="Okta application signing keys",
    discovery_function=discover_okta_app_keys,
    check_function=check_okta_app_keys,
    check_default_parameters={"expiry_levels": ("fixed", (30 * _DAY, 14 * _DAY))},
    check_ruleset_name="okta_app_keys",
)


# ---------------------------------------------------------------------------
# Identity provider certificates
# ---------------------------------------------------------------------------
def parse_okta_idp_keys(string_table: StringTable):
    return _load(string_table)


agent_section_okta_idp_keys = AgentSection(
    name="okta_idp_keys", parse_function=parse_okta_idp_keys
)


def discover_okta_idp_keys(section) -> DiscoveryResult:
    if not section or section.get("status") != "ok":
        return
    for idp in section.get("data") or []:
        if idp.get("name"):
            yield Service(item=f"IdP {idp['name']}")


def check_okta_idp_keys(item: str, params, section) -> CheckResult:
    if not section:
        return
    handled = list(_unusable(section))
    if handled:
        yield from handled
        return

    idp = next((i for i in section.get("data") or []
                if f"IdP {i.get('name')}" == item), None)
    if idp is None:
        return

    status = idp.get("status")
    yield Result(
        state=State.OK if status == "ACTIVE" else State.WARN,
        summary=f"Status: {status or 'unknown'}",
    )
    if idp.get("type"):
        yield Result(state=State.OK, notice=f"Type: {idp['type']}")

    if idp.get("error"):
        yield Result(state=State.UNKNOWN,
                     summary="Certificate could not be read",
                     details=f"Okta: {idp['error']}")

    certs = idp.get("certs") or []
    if not certs and not idp.get("error"):
        yield Result(state=State.OK, notice="This provider type uses no certificate")
    if certs:
        # A second certificate is there for a rollover, so sign-ins keep
        # working until the last one expires.
        last = max(certs, key=lambda c: str(c.get("expires_at") or ""))
        yield from _expiry_result("Partner certificate", last.get("expires_at"),
                                  params, "okta_cert_expiry")


check_plugin_okta_idp_keys = CheckPlugin(
    name="okta_idp_keys",
    service_name="Okta %s",
    discovery_function=discover_okta_idp_keys,
    check_function=check_okta_idp_keys,
    check_default_parameters={"expiry_levels": ("fixed", (30 * _DAY, 14 * _DAY))},
    check_ruleset_name="okta_expiry",
)
