#!/usr/bin/env python3
"""Graphing definitions for the Jamf Pro plugin.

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
from cmk.graphing.v1.metrics import Color, Metric, TimeNotation, Unit
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

DAY = 86400

metric_jamf_cert_expiry = Metric(
    name="jamf_cert_expiry",
    title=Title("Time until expiry"),
    unit=Unit(TimeNotation()),
    color=Color.BLUE,
)

graph_jamf_cert_expiry = Graph(
    name="jamf_cert_expiry",
    title=Title("Time until expiry"),
    minimal_range=MinimalRange(0, 90 * DAY),
    compound_lines=["jamf_cert_expiry"],
)

perfometer_jamf_cert_expiry = Perfometer(
    name="jamf_cert_expiry",
    focus_range=FocusRange(Closed(0), Open(365 * DAY)),
    segments=["jamf_cert_expiry"],
)
