#!/usr/bin/env python3
"""
Server side call configuration for the Okta special agent.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.server_side_calls.v1 import (
    HostConfig,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
    noop_parser,
)


def _agent_arguments(params, host_config: HostConfig):
    args: list[str | Secret] = ["--org", params.get("org") or host_config.name]

    auth = params.get("auth")
    if auth:
        method, secret = auth
        if method == "api_token":
            # The bare Secret is passed rather than Secret.unsafe(). Checkmk
            # replaces it with a password store reference at the process level,
            # so the plaintext credential never appears in argv or in the
            # process table. The agent resolves that reference in its own
            # memory via the password store.
            args += ["--secret-id", secret]

    if "timeout" in params:
        args += ["--timeout", str(params["timeout"])]
    if "event_window_hours" in params:
        args += ["--event-window-hours", str(params["event_window_hours"])]
    if "max_pages" in params:
        args += ["--max-pages", str(params["max_pages"])]
    if "max_saml_apps" in params:
        args += ["--max-saml-apps", str(params["max_saml_apps"])]
    if "account_sample" in params:
        args += ["--account-sample", str(params["account_sample"])]
    if "bruteforce_window_hours" in params:
        args += ["--bruteforce-window-hours", str(params["bruteforce_window_hours"])]
    if params.get("extra_event_filter"):
        args += ["--extra-event-filter", params["extra_event_filter"]]
    for name, seconds in (params.get("intervals") or {}).items():
        args += ["--interval", f"{name}={int(seconds)}"]
    if params.get("sections"):
        args += ["--sections", ",".join(params["sections"])]
    if params.get("no_cert_check"):
        args.append("--no-cert-check")

    yield SpecialAgentCommand(command_arguments=args)


special_agent_okta_health = SpecialAgentConfig(
    name="okta_health",
    parameter_parser=noop_parser,
    commands_function=_agent_arguments,
)
