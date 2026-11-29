#!/usr/bin/env python3
"""Check parameters for Jamf Pro token expiry, shared by ADE and VPP services.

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
    LevelDirection,
    SimpleLevels,
)
from cmk.rulesets.v1.rule_specs import CheckParameters, HostAndItemCondition, Topic


def _parameter_form():
    return Dictionary(
        title=Title("Jamf Pro token expiry"),
        help_text=Help(
            "Thresholds for the remaining lifetime of Automated Device Enrollment tokens "
            "and Volume Purchasing content tokens. Both token types renew yearly and both "
            "break device enrollment or app distribution when they lapse, so one set of "
            "levels covers both. Scope this rule by service name if a particular token "
            "needs different levels. These levels do not apply to the APNs certificate "
            "service, which has no expiry date available through the Jamf Pro API."
        ),
        elements={
            "levels_days": DictElement(
                required=True,
                parameter_form=SimpleLevels(
                    title=Title("Remaining lifetime"),
                    help_text=Help(
                        "Warning and critical thresholds in days before the token expires."
                    ),
                    form_spec_template=Integer(unit_symbol="days"),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue(value=(30, 14)),
                ),
            ),
        },
    )


rule_spec_jamf_pro_token_expiry = CheckParameters(
    name="jamf_pro_token_expiry",
    title=Title("Jamf Pro token expiry"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form,
    condition=HostAndItemCondition(item_title=Title("Token name")),
)
