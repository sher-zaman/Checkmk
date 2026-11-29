#!/usr/bin/env python3
"""Special agent ruleset for Jamf Pro.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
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
        title=Title("Jamf Pro"),
        help_text=Help(
            "Monitors Apple Business Manager certificate and token expiry in a Jamf Pro "
            "tenant. Requires an API Role with the privileges Read Device Enrollment "
            "Program Instances and Read Volume Purchasing Locations, assigned to an "
            "enabled API Client. Create both under Settings, System, API Roles and Clients."
        ),
        elements={
            "url": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("Jamf Pro URL"),
                    help_text=Help(
                        "Full base URL of the tenant, for example "
                        "https://yourcompany.jamfcloud.com. Do not append /api."
                    ),
                    prefill=DefaultValue("https://yourcompany.jamfcloud.com"),
                ),
            ),
            "client_id": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("API client ID"),
                    help_text=Help("Client ID of the API Client in Jamf Pro."),
                ),
            ),
            "client_secret": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("API client secret"),
                    help_text=Help(
                        "Client secret generated for the API Client. Jamf Pro shows this "
                        "once only. Store it in the Checkmk password store."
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
            "no_cert_check": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Disable TLS certificate verification"),
                    label=Label("Do not verify the Jamf Pro TLS certificate"),
                    help_text=Help(
                        "Leave this off for Jamf Cloud. Enable it only for an on-premises "
                        "instance using a certificate the Checkmk site does not trust."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
        },
    )


rule_spec_jamf_pro = SpecialAgent(
    name="jamf_pro",
    title=Title("Jamf Pro"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form,
)
