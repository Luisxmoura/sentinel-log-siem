"""Multi-format log parsers (SSH/auth.log, Nginx/Apache, UFW/iptables, JSON)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Iterable

from .models import LogEvent

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Syslog header: "Dec 28 03:14:05 host process[123]: message"
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# ISO syslog header: "2026-12-28T03:14:05Z host process[123]: message"
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# SSH messages
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)"
)
_SSH_INVALID_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)"
)

# sudo failures
_SUDO_FAIL_RE = re.compile(
    r"(?:(?P<user>\S+)\s*:\s*(?:\d+\s+incorrect password attempts|user NOT in sudoers)|"
    r"pam_unix\(sudo:auth\): authentication failure;.*?(?:user=(?P<pam_user>\S+)|$))"
)

# Nginx / Apache combined access log
_NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# UFW / iptables firewall log key-value extraction
_FW_ACTION_RE = re.compile(r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT|LIMIT)\]|(?P<ipt>DROP|REJECT|ACCEPT)")
_FW_KV_RE = re.compile(r"\b(SRC|DST|PROTO|DPT|SPT)=([^\s]+)")


def _to_iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_syslog_ts(mon: str, day: str, time_str: str, default_year: int | None = None) -> str:
    year = default_year or datetime.now(timezone.utc).year
    hour, minute, second = (int(p) for p in time_str.split(":"))
    month = _MONTHS.get(mon, 1)
    dt = datetime(year, month, int(day), hour, minute, second, tzinfo=timezone.utc)
    return _to_iso_utc(dt)


def _parse_iso_ts(ts: str) -> str:
    normalized = ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return _to_iso_utc(dt)
    except ValueError:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_nginx_ts(ts: str) -> str:
    try:
        dt = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
        return _to_iso_utc(dt)
    except ValueError:
        try:
            dt = datetime.strptime(ts.split()[0], "%d/%b/%Y:%H:%M:%S")
            return _to_iso_utc(dt)
        except ValueError:
            return _parse_iso_ts(ts)


def _parse_json_line(line: str) -> LogEvent | None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_ts = str(data.get("timestamp") or data.get("ts") or data.get("time") or "")
    timestamp = _parse_iso_ts(raw_ts) if raw_ts else _to_iso_utc(datetime.now(timezone.utc))
    status_raw = data.get("status_code", data.get("status"))
    dpt_raw = data.get("dest_port", data.get("dpt"))

    return LogEvent(
        timestamp=timestamp,
        source=str(data.get("source") or "json"),
        event_type=str(data.get("event_type") or data.get("event") or "json_log"),
        raw_line=line,
        source_ip=str(data.get("source_ip") or data.get("src_ip") or data.get("ip") or ""),
        dest_ip=str(data.get("dest_ip") or data.get("dst_ip") or ""),
        dest_port=int(dpt_raw) if dpt_raw is not None and str(dpt_raw).isdigit() else None,
        protocol=str(data.get("protocol") or data.get("proto") or ""),
        username=str(data.get("username") or data.get("user") or ""),
        action=str(data.get("action") or ""),
        method=str(data.get("method") or ""),
        path=str(data.get("path") or data.get("url") or ""),
        status_code=int(status_raw) if status_raw is not None and str(status_raw).isdigit() else None,
        user_agent=str(data.get("user_agent") or data.get("ua") or ""),
        message=str(data.get("message") or data.get("msg") or ""),
        extra={k: v for k, v in data.items() if k not in {
            "timestamp", "ts", "time", "source", "event_type", "event",
            "source_ip", "src_ip", "ip", "dest_ip", "dst_ip", "dest_port", "dpt",
            "protocol", "proto", "username", "user", "action", "method", "path",
            "url", "status_code", "status", "user_agent", "ua", "message", "msg",
        }},
    )


def _parse_syslog_message(ts: str, proc: str, msg: str, raw_line: str) -> LogEvent | None:
    proc_lower = proc.lower()

    # Firewall (UFW / kernel iptables)
    fw_action_m = _FW_ACTION_RE.search(msg)
    if fw_action_m and "SRC=" in msg:
        kv = dict(_FW_KV_RE.findall(msg))
        action = (fw_action_m.group("action") or fw_action_m.group("ipt") or "").upper()
        if action in ("DROP", "REJECT"):
            event_type = "fw_block"
        elif action == "BLOCK":
            event_type = "fw_block"
        else:
            event_type = f"fw_{action.lower()}"
        dpt = int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None
        return LogEvent(
            timestamp=ts,
            source="firewall",
            event_type=event_type,
            raw_line=raw_line,
            source_ip=kv.get("SRC", ""),
            dest_ip=kv.get("DST", ""),
            dest_port=dpt,
            protocol=kv.get("PROTO", ""),
            action=action,
            message=msg,
        )

    # SSH events
    if "ssh" in proc_lower or "Failed " in msg or "Accepted " in msg or "Invalid user" in msg:
        m = _SSH_FAILED_RE.search(msg)
        if m:
            return LogEvent(
                timestamp=ts,
                source="ssh",
                event_type="ssh_failed",
                raw_line=raw_line,
                source_ip=m.group("ip"),
                username=m.group("user"),
                action="deny",
                message=msg,
            )
        m = _SSH_ACCEPTED_RE.search(msg)
        if m:
            return LogEvent(
                timestamp=ts,
                source="ssh",
                event_type="ssh_accepted",
                raw_line=raw_line,
                source_ip=m.group("ip"),
                username=m.group("user"),
                action="allow",
                message=msg,
            )
        m = _SSH_INVALID_RE.search(msg)
        if m:
            return LogEvent(
                timestamp=ts,
                source="ssh",
                event_type="ssh_failed",
                raw_line=raw_line,
                source_ip=m.group("ip"),
                username=m.group("user"),
                action="deny",
                message=msg,
            )

    # Sudo failures
    if "sudo" in proc_lower:
        m = _SUDO_FAIL_RE.search(msg)
        if m:
            user = m.group("user") or m.group("pam_user") or "unknown"
            return LogEvent(
                timestamp=ts,
                source="sudo",
                event_type="sudo_failure",
                raw_line=raw_line,
                username=user,
                action="deny",
                message=msg,
            )

    return None


def parse_line(line: str, source_hint: str | None = None, default_year: int | None = None) -> LogEvent | None:
    """Parse a single raw log line into a normalized LogEvent, or None if unrecognized."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    # JSON log line
    if stripped.startswith("{") and stripped.endswith("}"):
        return _parse_json_line(stripped)

    # Nginx / Apache combined access log
    if source_hint in (None, "nginx", "apache", "web"):
        m = _NGINX_RE.match(stripped)
        if m:
            return LogEvent(
                timestamp=_parse_nginx_ts(m.group("ts")),
                source="nginx",
                event_type="http_request",
                raw_line=stripped,
                source_ip=m.group("ip"),
                username="" if m.group("user") == "-" else m.group("user"),
                method=m.group("method"),
                path=m.group("path"),
                status_code=int(m.group("status")),
                user_agent=m.group("ua") or "",
                message=f"{m.group('method')} {m.group('path')} -> {m.group('status')}",
            )

    # ISO-timestamped syslog
    m_iso = _ISO_SYSLOG_RE.match(stripped)
    if m_iso:
        ts = _parse_iso_ts(m_iso.group("ts"))
        event = _parse_syslog_message(ts, m_iso.group("proc"), m_iso.group("msg"), stripped)
        if event:
            return event

    # Classic BSD syslog
    m_sys = _SYSLOG_RE.match(stripped)
    if m_sys:
        ts = _parse_syslog_ts(m_sys.group("mon"), m_sys.group("day"), m_sys.group("time"), default_year)
        event = _parse_syslog_message(ts, m_sys.group("proc"), m_sys.group("msg"), stripped)
        if event:
            return event

    return None


def parse_logs(text: str | Iterable[str], source_hint: str | None = None, default_year: int | None = None) -> list[LogEvent]:
    """Parse multi-line text or iterable of lines into LogEvent objects."""
    lines = text.splitlines() if isinstance(text, str) else text
    events: list[LogEvent] = []
    for line in lines:
        evt = parse_line(line, source_hint=source_hint, default_year=default_year)
        if evt is not None:
            events.append(evt)
    return events
