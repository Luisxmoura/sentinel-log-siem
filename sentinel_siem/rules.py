"""Detection engine with 10 rules mapped to MITRE ATT&CK."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from .models import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    Alert,
    DetectionRule,
    LogEvent,
)

DETECTION_RULES: dict[str, DetectionRule] = {
    "SSH_BRUTE_FORCE": DetectionRule(
        rule_id="SSH_BRUTE_FORCE",
        title="SSH Brute Force Attack",
        severity=SEVERITY_HIGH,
        mitre_id="T1110.001",
        mitre_tactic="Credential Access",
        description="5 or more failed SSH login attempts from the same IP within 5 minutes (CRITICAL at 10+).",
    ),
    "SSH_CREDENTIAL_STUFFING": DetectionRule(
        rule_id="SSH_CREDENTIAL_STUFFING",
        title="SSH User Enumeration / Credential Stuffing",
        severity=SEVERITY_HIGH,
        mitre_id="T1110.004",
        mitre_tactic="Credential Access",
        description="Failed SSH logins targeting 4 or more distinct usernames from the same IP within 10 minutes.",
    ),
    "SSH_BRUTE_FORCE_SUCCESS": DetectionRule(
        rule_id="SSH_BRUTE_FORCE_SUCCESS",
        title="Successful SSH Login After Brute Force",
        severity=SEVERITY_CRITICAL,
        mitre_id="T1078",
        mitre_tactic="Initial Access",
        description="Successful SSH login from an IP with 3 or more failed attempts in the preceding 15 minutes.",
    ),
    "WEB_SQLI_ATTEMPT": DetectionRule(
        rule_id="WEB_SQLI_ATTEMPT",
        title="SQL Injection Attempt",
        severity=SEVERITY_HIGH,
        mitre_id="T1190",
        mitre_tactic="Initial Access",
        description="HTTP request path or query string matches known SQL injection patterns.",
    ),
    "WEB_XSS_ATTEMPT": DetectionRule(
        rule_id="WEB_XSS_ATTEMPT",
        title="Cross-Site Scripting (XSS) Attempt",
        severity=SEVERITY_MEDIUM,
        mitre_id="T1059.007",
        mitre_tactic="Execution",
        description="HTTP request path or query string contains script/XSS injection payloads.",
    ),
    "WEB_PATH_TRAVERSAL": DetectionRule(
        rule_id="WEB_PATH_TRAVERSAL",
        title="Path Traversal / LFI Attempt",
        severity=SEVERITY_HIGH,
        mitre_id="T1083",
        mitre_tactic="Discovery",
        description="HTTP request attempts directory traversal or access to sensitive OS files.",
    ),
    "WEB_SCANNER_RECON": DetectionRule(
        rule_id="WEB_SCANNER_RECON",
        title="Automated Web Vulnerability Scanning",
        severity=SEVERITY_MEDIUM,
        mitre_id="T1595.002",
        mitre_tactic="Reconnaissance",
        description="Scanner User-Agent signature detected or 10+ HTTP 404 responses from the same IP within 2 minutes.",
    ),
    "FIREWALL_PORT_SCAN": DetectionRule(
        rule_id="FIREWALL_PORT_SCAN",
        title="Network Port Scan Detected",
        severity=SEVERITY_HIGH,
        mitre_id="T1046",
        mitre_tactic="Discovery",
        description="Firewall blocked connection attempts to 8 or more distinct destination ports from one IP within 2 minutes.",
    ),
    "PRIV_ESC_SUDO_FAILURE": DetectionRule(
        rule_id="PRIV_ESC_SUDO_FAILURE",
        title="Repeated Sudo Authentication Failures",
        severity=SEVERITY_HIGH,
        mitre_id="T1548.003",
        mitre_tactic="Privilege Escalation",
        description="3 or more sudo authentication failures or unauthorized sudoers attempts.",
    ),
    "OFF_HOURS_ADMIN_LOGIN": DetectionRule(
        rule_id="OFF_HOURS_ADMIN_LOGIN",
        title="Off-Hours Privileged Login",
        severity=SEVERITY_MEDIUM,
        mitre_id="T1078",
        mitre_tactic="Persistence",
        description="Successful SSH login as root/admin between 00:00 and 05:59 UTC.",
    ),
}

_SQLI_RE = re.compile(
    r"(?:union(?:\s+all)?\s+select|or\s+1\s*=\s*1|'?\s*or\s+'[^']*'\s*=\s*'[^']*|"
    r";\s*drop\s+table|sleep\(\d+\)|benchmark\(|information_schema|sqlmap)",
    re.IGNORECASE,
)

_XSS_RE = re.compile(
    r"(?:<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=|document\.cookie|alert\s*\()",
    re.IGNORECASE,
)

_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e|%252e%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)",
    re.IGNORECASE,
)

_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|gobuster|dirbuster|nmap|masscan|acunetix|wpscan|nuclei|hydra)\b",
    re.IGNORECASE,
)

_PRIV_USERS = {"root", "admin", "administrator"}


def _parse_dt(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _fingerprint(rule_id: str, subject: str, first_seen: str) -> str:
    # Bucket to 5-minute windows to deduplicate repeated evaluation while preserving new bursts
    dt = _parse_dt(first_seen)
    bucket = dt.replace(minute=(dt.minute // 5) * 5, second=0, microsecond=0).isoformat()
    payload = f"{rule_id}|{subject}|{bucket}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _make_alert(
    rule_id: str,
    source_ip: str,
    events: list[LogEvent],
    severity_override: str | None = None,
    description_override: str | None = None,
    subject: str | None = None,
) -> Alert:
    rule = DETECTION_RULES[rule_id]
    sorted_evts = sorted(events, key=lambda e: e.timestamp)
    first_seen = sorted_evts[0].timestamp
    last_seen = sorted_evts[-1].timestamp
    evidence = [e.raw_line[:300] for e in sorted_evts[:5]]
    return Alert(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=severity_override or rule.severity,
        mitre_id=rule.mitre_id,
        mitre_tactic=rule.mitre_tactic,
        description=description_override or rule.description,
        source_ip=source_ip,
        event_count=len(sorted_evts),
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=evidence,
        fingerprint=_fingerprint(rule.rule_id, subject or source_ip, first_seen),
    )


class DetectionEngine:
    """Evaluates normalized log events against MITRE ATT&CK detection rules."""

    def evaluate(self, events: list[LogEvent]) -> list[Alert]:
        if not events:
            return []

        ordered = sorted(events, key=lambda e: _parse_dt(e.timestamp))
        alerts: list[Alert] = []
        alerts.extend(self._detect_ssh_rules(ordered))
        alerts.extend(self._detect_web_rules(ordered))
        alerts.extend(self._detect_firewall_port_scan(ordered))
        alerts.extend(self._detect_sudo_failures(ordered))
        return alerts

    def _detect_ssh_rules(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        failed_by_ip: dict[str, list[tuple[datetime, LogEvent]]] = defaultdict(list)

        for evt in events:
            if evt.source != "ssh":
                continue
            dt = _parse_dt(evt.timestamp)
            ip = evt.source_ip or "unknown"

            if evt.event_type == "ssh_failed":
                failed_by_ip[ip].append((dt, evt))
            elif evt.event_type == "ssh_accepted":
                # Rule 3: SSH_BRUTE_FORCE_SUCCESS (3+ failures within prior 15 min)
                recent_fails = [
                    e for t, e in failed_by_ip.get(ip, [])
                    if timedelta(0) <= (dt - t) <= timedelta(minutes=15)
                ]
                if len(recent_fails) >= 3:
                    alerts.append(
                        _make_alert(
                            "SSH_BRUTE_FORCE_SUCCESS",
                            ip,
                            recent_fails + [evt],
                            description_override=(
                                f"Successful SSH login as '{evt.username}' from {ip} "
                                f"after {len(recent_fails)} failed attempts within 15 minutes."
                            ),
                        )
                    )

                # Rule 10: OFF_HOURS_ADMIN_LOGIN (00:00 - 05:59 UTC)
                if evt.username.lower() in _PRIV_USERS and 0 <= dt.hour <= 5:
                    alerts.append(
                        _make_alert(
                            "OFF_HOURS_ADMIN_LOGIN",
                            ip,
                            [evt],
                            description_override=(
                                f"Privileged SSH login as '{evt.username}' from {ip} "
                                f"at {dt.strftime('%H:%M UTC')} (off-hours window 00:00-05:59 UTC)."
                            ),
                            subject=f"{ip}:{evt.username}:{evt.timestamp[:13]}",
                        )
                    )

        # Rule 1: SSH_BRUTE_FORCE (>=5 failed in 5 min; CRITICAL if >=10)
        # Rule 2: SSH_CREDENTIAL_STUFFING (>=4 distinct usernames in 10 min)
        for ip, pairs in failed_by_ip.items():
            # Sliding window for brute force
            win_5m: list[tuple[datetime, LogEvent]] = []
            best_bf: list[LogEvent] = []
            for dt, evt in pairs:
                win_5m = [(t, e) for t, e in win_5m if dt - t <= timedelta(minutes=5)]
                win_5m.append((dt, evt))
                if len(win_5m) >= 5 and len(win_5m) > len(best_bf):
                    best_bf = [e for _, e in win_5m]
            if best_bf:
                severity = SEVERITY_CRITICAL if len(best_bf) >= 10 else SEVERITY_HIGH
                alerts.append(
                    _make_alert(
                        "SSH_BRUTE_FORCE",
                        ip,
                        best_bf,
                        severity_override=severity,
                        description_override=(
                            f"{len(best_bf)} failed SSH login attempts from {ip} within 5 minutes."
                        ),
                    )
                )

            # Sliding window for credential stuffing / user enumeration
            win_10m: list[tuple[datetime, LogEvent]] = []
            best_cs: list[LogEvent] = []
            best_users: set[str] = set()
            for dt, evt in pairs:
                win_10m = [(t, e) for t, e in win_10m if dt - t <= timedelta(minutes=10)]
                win_10m.append((dt, evt))
                users = {e.username for _, e in win_10m if e.username}
                if len(users) >= 4 and len(users) > len(best_users):
                    best_users = users
                    best_cs = [e for _, e in win_10m]
            if best_cs:
                sample_users = ", ".join(sorted(best_users)[:6])
                alerts.append(
                    _make_alert(
                        "SSH_CREDENTIAL_STUFFING",
                        ip,
                        best_cs,
                        description_override=(
                            f"Failed SSH logins from {ip} targeted {len(best_users)} distinct usernames "
                            f"({sample_users}) within 10 minutes."
                        ),
                    )
                )

        return alerts

    def _detect_web_rules(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        sqli_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        xss_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        trav_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        scanner_ua_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        not_found_by_ip: dict[str, list[tuple[datetime, LogEvent]]] = defaultdict(list)

        for evt in events:
            if evt.source != "nginx" and evt.event_type != "http_request":
                continue
            ip = evt.source_ip or "unknown"
            decoded_path = unquote(unquote(evt.path))

            if _SQLI_RE.search(decoded_path):
                sqli_by_ip[ip].append(evt)
            if _XSS_RE.search(decoded_path):
                xss_by_ip[ip].append(evt)
            if _TRAVERSAL_RE.search(evt.path) or _TRAVERSAL_RE.search(decoded_path):
                trav_by_ip[ip].append(evt)
            if evt.user_agent and _SCANNER_UA_RE.search(evt.user_agent):
                scanner_ua_by_ip[ip].append(evt)
            if evt.status_code == 404:
                not_found_by_ip[ip].append((_parse_dt(evt.timestamp), evt))

        for ip, evts in sqli_by_ip.items():
            alerts.append(_make_alert("WEB_SQLI_ATTEMPT", ip, evts))
        for ip, evts in xss_by_ip.items():
            alerts.append(_make_alert("WEB_XSS_ATTEMPT", ip, evts))
        for ip, evts in trav_by_ip.items():
            alerts.append(_make_alert("WEB_PATH_TRAVERSAL", ip, evts))

        scanner_alerted: set[str] = set()
        for ip, evts in scanner_ua_by_ip.items():
            scanner_alerted.add(ip)
            ua = evts[0].user_agent[:80]
            alerts.append(
                _make_alert(
                    "WEB_SCANNER_RECON",
                    ip,
                    evts,
                    description_override=f"Automated scanner User-Agent detected from {ip}: {ua}",
                )
            )

        for ip, pairs in not_found_by_ip.items():
            if ip in scanner_alerted:
                continue
            win_2m: list[tuple[datetime, LogEvent]] = []
            best_404: list[LogEvent] = []
            for dt, evt in pairs:
                win_2m = [(t, e) for t, e in win_2m if dt - t <= timedelta(minutes=2)]
                win_2m.append((dt, evt))
                if len(win_2m) >= 10 and len(win_2m) > len(best_404):
                    best_404 = [e for _, e in win_2m]
            if best_404:
                alerts.append(
                    _make_alert(
                        "WEB_SCANNER_RECON",
                        ip,
                        best_404,
                        description_override=(
                            f"{len(best_404)} HTTP 404 probing responses triggered by {ip} within 2 minutes."
                        ),
                    )
                )

        return alerts

    def _detect_firewall_port_scan(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        blocks_by_ip: dict[str, list[tuple[datetime, LogEvent]]] = defaultdict(list)
        for evt in events:
            if evt.source == "firewall" and evt.event_type == "fw_block" and evt.dest_port is not None:
                blocks_by_ip[evt.source_ip or "unknown"].append((_parse_dt(evt.timestamp), evt))

        for ip, pairs in blocks_by_ip.items():
            win_2m: list[tuple[datetime, LogEvent]] = []
            best_evts: list[LogEvent] = []
            best_ports: set[int] = set()
            for dt, evt in pairs:
                win_2m = [(t, e) for t, e in win_2m if dt - t <= timedelta(minutes=2)]
                win_2m.append((dt, evt))
                ports = {e.dest_port for _, e in win_2m if e.dest_port is not None}
                if len(ports) >= 8 and len(ports) > len(best_ports):
                    best_ports = ports
                    best_evts = [e for _, e in win_2m]
            if best_evts:
                sample_ports = ", ".join(str(p) for p in sorted(best_ports)[:12])
                alerts.append(
                    _make_alert(
                        "FIREWALL_PORT_SCAN",
                        ip,
                        best_evts,
                        description_override=(
                            f"Port scan from {ip} probed {len(best_ports)} distinct blocked ports "
                            f"({sample_ports}) within 2 minutes."
                        ),
                    )
                )
        return alerts

    def _detect_sudo_failures(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        fails_by_user: dict[str, list[LogEvent]] = defaultdict(list)
        for evt in events:
            if evt.source == "sudo" and evt.event_type == "sudo_failure":
                fails_by_user[evt.username or "unknown"].append(evt)

        for user, evts in fails_by_user.items():
            if len(evts) >= 3:
                alerts.append(
                    _make_alert(
                        "PRIV_ESC_SUDO_FAILURE",
                        "local",
                        evts,
                        subject=f"local:{user}",
                        description_override=(
                            f"User '{user}' triggered {len(evts)} sudo authentication/authorization failures."
                        ),
                    )
                )
        return alerts
