"""Calculations for the Analytics page.

The selected period (for example the last 15 minutes) is compared with
the period of the same length just before it.
"""

from datetime import datetime, timedelta

from storage.db import format_local


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# value -> (label, period length in minutes, chart step in minutes)
ANALYTICS_PERIODS = {
    "15": ("Last 15 minutes", 15, 1),
    "60": ("Last hour", 60, 5),
    "360": ("Last 6 hours", 360, 30),
    "1440": ("Last 24 hours", 1440, 60),
    "10080": ("Last 7 days", 10080, 720),
}

DEFAULT_PERIOD = "15"

CATEGORIES = [
    "Dos / DDoS",
    "Reconnaissance",
    "Exploitation",
    "Other suspicious activity",
]

SEVERITIES = ["Critical", "High", "Medium", "Low"]


def parse_time(value):
    """Read a SQLite timestamp. Returns None for wrong values."""

    try:
        return datetime.strptime(str(value), TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def get_period_bounds(period_key, end_time):
    """Return start of previous period, start and end of current period."""

    _, minutes, _ = ANALYTICS_PERIODS[period_key]
    length = timedelta(minutes=minutes)

    current_start = end_time - length
    previous_start = current_start - length

    return previous_start, current_start, end_time


def percent_change(previous, current):
    """Change from previous to current in percent, or None if previous is 0."""

    if previous == 0:
        return None

    return round((current - previous) / previous * 100, 1)


def build_analytics(incidents, period_key, end_time):
    """Count incidents of the current and previous period for the charts."""

    _, minutes, step = ANALYTICS_PERIODS[period_key]
    previous_start, current_start, end_time = get_period_bounds(
        period_key, end_time
    )

    bucket_count = minutes // step
    step_length = timedelta(minutes=step)

    timeline_current = [0] * bucket_count
    timeline_previous = [0] * bucket_count

    current = {
        "total": 0,
        "category": {name: 0 for name in CATEGORIES},
        "severity": {name: 0 for name in SEVERITIES},
    }
    previous = {
        "total": 0,
        "category": {name: 0 for name in CATEGORIES},
        "severity": {name: 0 for name in SEVERITIES},
    }

    for incident in incidents:
        detected = parse_time(incident["detected_at"])

        if detected is None or detected < previous_start or detected > end_time:
            continue

        if detected >= current_start:
            period, timeline, period_start = (
                current, timeline_current, current_start
            )
        else:
            period, timeline, period_start = (
                previous, timeline_previous, previous_start
            )

        index = int((detected - period_start) / step_length)
        index = min(index, bucket_count - 1)

        timeline[index] += 1
        period["total"] += 1

        if incident["category"] in period["category"]:
            period["category"][incident["category"]] += 1

        if incident["severity"] in period["severity"]:
            period["severity"][incident["severity"]] += 1

    # Chart labels show the local time of each step in the current period.
    label_format = "%d.%m %H:%M" if minutes > 1440 else "%H:%M"
    timeline_labels = [
        format_local(current_start + step_length * index, label_format)
        for index in range(bucket_count)
    ]

    category_rows = [
        {
            "name": name,
            "previous": previous["category"][name],
            "current": current["category"][name],
            "change": current["category"][name] - previous["category"][name],
        }
        for name in CATEGORIES
    ]

    severity_rows = [
        {
            "name": name,
            "previous": previous["severity"][name],
            "current": current["severity"][name],
            "change": current["severity"][name] - previous["severity"][name],
        }
        for name in SEVERITIES
    ]

    top_category = None
    if current["total"]:
        top_category = max(
            CATEGORIES, key=lambda name: current["category"][name]
        )

    return {
        "current_start": current_start.strftime(TIME_FORMAT),
        "previous_start": previous_start.strftime(TIME_FORMAT),
        "end_time": end_time.strftime(TIME_FORMAT),
        "current_total": current["total"],
        "previous_total": previous["total"],
        "change": current["total"] - previous["total"],
        "change_percent": percent_change(previous["total"], current["total"]),
        "top_category": top_category,
        "timeline": {
            "labels": timeline_labels,
            "current": timeline_current,
            "previous": timeline_previous,
        },
        "categories": category_rows,
        "severities": severity_rows,
    }
