#!/usr/bin/env python3
"""Check parameters for CloudAlly backup task services.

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
    LevelDirection,
    ServiceState,
    SimpleLevels,
    TimeMagnitude,
    TimeSpan,
)
from cmk.rulesets.v1.rule_specs import CheckParameters, HostAndItemCondition, Topic


def _parameter_form():
    return Dictionary(
        title=Title("CloudAlly backup task"),
        help_text=Help(
            "Thresholds and monitoring states for CloudAlly backup tasks. One service is "
            "created per backup task, whatever its source. Scope this rule by service "
            "name to give a particular task different levels."
        ),
        elements={
            "age_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Maximum age of the last successful backup"),
                    help_text=Help(
                        "Applies to the task as a whole, using its oldest backed up "
                        "component, and to each active entity in the task, such as a "
                        "mailbox, drive or site. Entities older than the warning level "
                        "count as stale. When this rule does not set levels, they follow "
                        "the backup frequency configured on the task: 26 and 50 hours "
                        "for daily, 12 and 26 hours for three times daily, 4 and 7 days "
                        "for every three days, and 8 and 15 days for weekly."
                    ),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=TimeSpan(
                        displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR]
                    ),
                    prefill_fixed_levels=DefaultValue((93600.0, 180000.0)),
                ),
            ),
            "task_paused": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Backup task is paused"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "task_inactive": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Backup task is not active"),
                    help_text=Help(
                        "Applies when CloudAlly reports the task as not active, archived, "
                        "skipped or in use by another account."
                    ),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
            "task_unknown_status": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Backup task reports a status this plugin does not recognise"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "never_backed_up": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Task or active entity has no completed backup"),
                    help_text=Help(
                        "Applies to a task with no recorded backup at all, and to active "
                        "entities that have never completed a backup, such as a mailbox "
                        "added since the last run."
                    ),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "entity_error": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("An active entity reports a backup error"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "paused_entity": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("An entity in the task is paused"),
                    help_text=Help(
                        "Paused entities are excluded from backup. They are counted and "
                        "listed in the service details without raising an alarm by "
                        "default. Archived entities, such as deleted users, are always "
                        "informational."
                    ),
                    prefill=DefaultValue(ServiceState.OK),
                ),
            ),
        },
    )


rule_spec_cloudally_backup = CheckParameters(
    name="cloudally_backup",
    title=Title("CloudAlly backup task"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form,
    condition=HostAndItemCondition(item_title=Title("Backup task")),
)
