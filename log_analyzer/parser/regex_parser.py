import re
from datetime import datetime
from typing import Optional

from pydantic import ValidationError

from log_analyzer.models.log_entry import LogEntry

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

LOGCAT_LEVEL_MAP = {
    "V": "VERBOSE",
    "D": "DEBUG",
    "I": "INFO",
    "W": "WARNING",
    "E": "ERROR",
    "F": "FATAL",
}

RX_CBS = re.compile(
    r"^(?P<dt>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\s+"
    r"(?P<level>\w+)\s+"
    r"(?P<context>\w+)\s+"
    r"(?P<message>.+)$"
)

RX_APACHE = re.compile(
    r"^\[(?P<dow>\w{3}) (?P<mon>\w{3}) (?P<day>\d{2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<year>\d{4})\]\s+"
    r"\[(?P<level>\w+)\]\s+"
    r"(?P<message>.+)$"
)

RX_SYSLOG = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<context>\S+)\s+"
    r"(?P<message>.+)$"
)

RX_ANDROID = re.compile(
    r"^(?P<mon>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}\.\d{3})\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+"
    r"(?P<level>[VDIWEF])\s+"
    r"(?P<context>[^:]+):\s+"
    r"(?P<message>.+)$"
)

def _dt_from_syslog(mon: str, day: str, t: str, default_year: int) -> Optional[datetime]:
    m = MONTHS.get(mon)
    if not m:
        return None
    return datetime(default_year, m, int(day), int(t[0:2]), int(t[3:5]), int(t[6:8]))

def parse(line: str) -> Optional[LogEntry]:
    line = line.rstrip("\n")
    if not line.strip():
        return None

    default_year = datetime.now().year
    payload: Optional[dict] = None

    # 1) CBS
    m = RX_CBS.match(line)
    if m:
        payload = {
            "timestamp": datetime.strptime(m.group("dt"), "%Y-%m-%d %H:%M:%S"),
            "level": m.group("level").upper(),
            "context": m.group("context"),
            "message": m.group("message"),
        }

    # 2) Apache error log
    if payload is None:
        m = RX_APACHE.match(line)
        if m:
            mon = MONTHS.get(m.group("mon"))
            if mon is None:
                return None
            hh, mm, ss = map(int, m.group("time").split(":"))
            payload = {
                "timestamp": datetime(int(m.group("year")), mon, int(m.group("day")), hh, mm, ss),
                "level": m.group("level").upper(),
                "context": "apache",
                "message": m.group("message"),
            }

    # 3) Syslog-like (Linux/macOS)
    if payload is None:
        m = RX_SYSLOG.match(line)
        if m:
            ts = _dt_from_syslog(m.group("mon"), m.group("day"), m.group("time"), default_year)
            if ts is None:
                return None
            payload = {
                "timestamp": ts,
                "level": "INFO",
                "context": m.group("context"),
                "message": m.group("message"),
            }

    # 4) Android logcat
    if payload is None:
        m = RX_ANDROID.match(line)
        if m:
            t = m.group("time")
            ts = datetime(
                default_year,
                int(m.group("mon")),
                int(m.group("day")),
                int(t[0:2]),
                int(t[3:5]),
                int(t[6:8]),
                int(t[9:12]) * 1000,
            )
            payload = {
                "timestamp": ts,
                "level": LOGCAT_LEVEL_MAP.get(m.group("level"), m.group("level")),
                "context": m.group("context").strip(),
                "message": m.group("message"),
            }

    if payload is None:
        return None

    try:
        return LogEntry.model_validate(payload)
    except ValidationError:
        return None
