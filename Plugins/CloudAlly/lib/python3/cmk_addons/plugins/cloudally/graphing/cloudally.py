#!/usr/bin/env python3
"""Graphing definitions for the CloudAlly Backup plugin.

Author:   Sher Zaman
Company:  FirmaTRUST | Managed IT and Cybersecurity
Email:    sher[at]sherz[dot]dev
Website:  https://sherz.dev
LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/
Repo:     https://github.com/sher-zaman/Checkmk

License: GPL-2.0-only
"""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import (
    Color,
    DecimalNotation,
    Metric,
    SINotation,
    StrictPrecision,
    TimeNotation,
    Unit,
)
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

HOUR = 3600
UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))

metric_cloudally_backup_age = Metric(
    name="cloudally_backup_age",
    title=Title("Time since last backup"),
    unit=Unit(TimeNotation()),
    color=Color.BLUE,
)

metric_cloudally_backup_size = Metric(
    name="cloudally_backup_size",
    title=Title("Stored backup data"),
    unit=Unit(SINotation("B")),
    color=Color.PURPLE,
)

metric_cloudally_entities_active = Metric(
    name="cloudally_entities_active",
    title=Title("Active entities"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)

metric_cloudally_entities_paused = Metric(
    name="cloudally_entities_paused",
    title=Title("Paused entities"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)

metric_cloudally_entities_archived = Metric(
    name="cloudally_entities_archived",
    title=Title("Archived entities"),
    unit=UNIT_COUNT,
    color=Color.GRAY,
)

metric_cloudally_entities_stale = Metric(
    name="cloudally_entities_stale",
    title=Title("Stale entities"),
    unit=UNIT_COUNT,
    color=Color.RED,
)

graph_cloudally_backup_age = Graph(
    name="cloudally_backup_age",
    title=Title("Time since last backup"),
    minimal_range=MinimalRange(0, 48 * HOUR),
    simple_lines=["cloudally_backup_age"],
)

graph_cloudally_backup_size = Graph(
    name="cloudally_backup_size",
    title=Title("Stored backup data"),
    simple_lines=["cloudally_backup_size"],
)

graph_cloudally_entities = Graph(
    name="cloudally_entities",
    title=Title("Backup entities"),
    simple_lines=[
        "cloudally_entities_active",
        "cloudally_entities_paused",
        "cloudally_entities_archived",
        "cloudally_entities_stale",
    ],
)

perfometer_cloudally_backup_age = Perfometer(
    name="cloudally_backup_age",
    focus_range=FocusRange(Closed(0), Open(48 * HOUR)),
    segments=["cloudally_backup_age"],
)
