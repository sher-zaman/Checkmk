#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# License: GNU General Public License v2
#
###############################################################################
# dell_powervault_me5 - Server side call for the special agent
###############################################################################
# Author:   Sher Zaman
# Company:  FirmaTRUST | Managed IT and Cybersecurity
# Email:    sher[at]sherz[dot]dev
# Website:  https://sherz.dev
# LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
# Repo:     https://github.com/sher-zaman/Checkmk
###############################################################################
from cmk.server_side_calls.v1 import (
    noop_parser,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
)


def _agent_arguments(params, host_config):
    args: list[str | Secret] = [
        "--host", host_config.primary_ip_config.address,
        "--user", params["user"],
    ]

    # The bare Secret is passed rather than Secret.unsafe(). Checkmk replaces it
    # with a password store reference at the process level, so the plaintext
    # credential never appears in argv or in the process table. The agent
    # resolves that reference in its own memory via the password store.
    args += ["--secret-id", params["password"]]

    timeout = params.get("timeout")
    if timeout is not None:
        args += ["--timeout", str(timeout)]

    if params.get("verify_ssl"):
        args.append("--verify-ssl")

    yield SpecialAgentCommand(command_arguments=args)


special_agent_dell_powervault_me5 = SpecialAgentConfig(
    name="dell_powervault_me5",
    parameter_parser=noop_parser,
    commands_function=_agent_arguments,
)
