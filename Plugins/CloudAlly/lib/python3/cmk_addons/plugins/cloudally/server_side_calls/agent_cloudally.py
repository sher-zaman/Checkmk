#!/usr/bin/env python3
"""Server side call configuration for the CloudAlly special agent.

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


def _commands_function(params, host_config: HostConfig):
    args: list[str | Secret] = [
        "--email",
        str(params["email"]).strip(),
        "--client-id",
        str(params["client_id"]).strip(),
        "--timeout",
        str(params.get("timeout", 30)),
    ]

    # The bare Secret objects are passed rather than Secret.unsafe(). Checkmk
    # replaces each with a password store reference at the process level, so
    # neither the account password nor the client secret appears in argv or in
    # the process table. The agent resolves both references in its own memory
    # via the password store.
    args.extend(["--password-id", params["password"]])
    args.extend(["--secret-id", params["client_secret"]])

    yield SpecialAgentCommand(command_arguments=args)


special_agent_cloudally = SpecialAgentConfig(
    name="cloudally",
    parameter_parser=noop_parser,
    commands_function=_commands_function,
)
