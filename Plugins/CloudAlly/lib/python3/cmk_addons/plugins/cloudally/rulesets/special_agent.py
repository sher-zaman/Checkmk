#!/usr/bin/env python3
"""Special agent ruleset for CloudAlly Backup.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    Password,
    String,
    migrate_to_password,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _parameter_form():
    return Dictionary(
        title=Title("CloudAlly Backup"),
        help_text=Help(
            "Monitors the backup tasks of one CloudAlly customer account: every task "
            "the account holds, whatever the source. CloudAlly requires both the "
            "account login and a REST API key. Create the key in the CloudAlly portal "
            "under Settings, Integrations, API, Create key. Use one Checkmk host per "
            "CloudAlly account."
        ),
        elements={
            "email": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("Account email"),
                    help_text=Help(
                        "Email address used to sign in to the CloudAlly portal. The "
                        "account must sign in with a password, not only through Google, "
                        "Microsoft or Okta single sign-on. A dedicated monitoring user "
                        "is recommended."
                    ),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("Account password"),
                    help_text=Help("Password of the account above."),
                    migrate=migrate_to_password,
                ),
            ),
            "client_id": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("REST API client ID"),
                    help_text=Help(
                        "Client ID of the REST API key, shown in the CloudAlly portal "
                        "under Settings, Integrations, API."
                    ),
                ),
            ),
            "client_secret": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("REST API client secret"),
                    help_text=Help(
                        "Client secret of the REST API key. The CloudAlly portal shows it "
                        "once only, when the key is created."
                    ),
                    migrate=migrate_to_password,
                ),
            ),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    help_text=Help("Timeout in seconds for each API request."),
                    unit_symbol="seconds",
                    prefill=DefaultValue(30),
                ),
            ),
        },
    )


rule_spec_cloudally = SpecialAgent(
    name="cloudally",
    title=Title("CloudAlly Backup"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form,
)
