# Sentinel Log SIEM

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20External-22c55e)
![License](https://img.shields.io/badge/License-MIT-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-10%20Rules-ef4444)

A lightweight, zero-dependency **SIEM & log analyzer** built for Blue Team / SOC workflows. It ingests logs from multiple sources (SSH, Nginx/Apache, UFW/iptables, sudo, and structured JSON), correlates events using sliding time windows, maps detections to **MITRE ATT&CK**, persists alerts in SQLite, and serves a self-contained dark-mode SOC dashboard.

## Architecture

```mermaid
flowchart LR
    A["SSH / auth.log"] --> P["Multi-Format Parser"]
    B["Nginx / Apache"] --> P
    C["UFW / iptables"] --> P
    D["JSON Logs"] --> P
    P --> E["Detection Engine (10 MITRE Rules)"]
    E --> S[("SQLite WAL Store (Parameterized SQL)")]
    S --> API["REST API + Security Headers"]
    API --> UI["SOC Web Dashboard"]
    E --> CLI["CLI Analyzer (Text / JSON)"]
```

## Features

- **Multi-format log parsing**: BSD/ISO syslog (`sshd`, `sudo`), Nginx/Apache combined access logs, UFW/iptables firewall logs, and structured JSON.
- **10 MITRE ATT&CK detection rules** with sliding time windows and fingerprint-based deduplication:

| Rule ID | Severity | MITRE ID | Tactic | Detection Logic |
| --- | --- | --- | --- | --- |
| `SSH_BRUTE_FORCE` | HIGH / CRITICAL | `T1110.001` | Credential Access | ≥5 failed SSH logins from one IP in 5 min (CRITICAL at ≥10) |
| `SSH_CREDENTIAL_STUFFING` | HIGH | `T1110.004` | Credential Access | Failed SSH logins targeting ≥4 usernames from one IP in 10 min |
| `SSH_BRUTE_FORCE_SUCCESS` | CRITICAL | `T1078` | Initial Access | Successful SSH login after ≥3 failures from same IP within 15 min |
| `WEB_SQLI_ATTEMPT` | HIGH | `T1190` | Initial Access | SQL injection signatures in URL-decoded request path/query |
| `WEB_XSS_ATTEMPT` | MEDIUM | `T1059.007` | Execution | Script/XSS payloads in HTTP request path/query |
| `WEB_PATH_TRAVERSAL` | HIGH | `T1083` | Discovery | Directory traversal (`../`, `%2e%2e`, `/etc/passwd`, `win.ini`) |
| `WEB_SCANNER_RECON` | MEDIUM | `T1595.002` | Reconnaissance | Scanner User-Agents (`sqlmap`, `nikto`, `gobuster`, etc.) or ≥10 404s in 2 min |
| `FIREWALL_PORT_SCAN` | HIGH | `T1046` | Discovery | ≥8 distinct blocked `DPT` ports from one source IP in 2 min |
| `PRIV_ESC_SUDO_FAILURE` | HIGH | `T1548.003` | Privilege Escalation | ≥3 `sudo` auth or sudoers authorization failures |
| `OFF_HOURS_ADMIN_LOGIN` | MEDIUM | `T1078` | Persistence | Privileged (`root`/`admin`) SSH login between 00:00 and 05:59 UTC |

- **Triage & SOC Dashboard**: KPI counters, MITRE technique breakdown, top attacker IPs, search/severity/status filters, analyst notes, live log ingestion box, and JSON/CSV export.
- **Zero external runtime dependencies**: Runs purely on Python 3.11+ standard library.

## Quickstart

### Local

```bash
# Analyze the bundled multi-stage attack log
python main.py analyze samples/mixed_attack.log

# Export findings to JSON and persist to SQLite
python main.py analyze samples/mixed_attack.log --db sentinel.db --json-out report.json

# Start the SOC dashboard seeded with sample data
python main.py serve --host 127.0.0.1 --port 8080 --db sentinel.db --seed
```

Open `http://127.0.0.1:8080` in your browser.

### Docker Compose

```bash
docker compose up --build
```

The container runs as a non-root user with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, and binds to `127.0.0.1:8080`.

## REST API

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Healthcheck endpoint |
| `GET` | `/api/stats` | Event totals, severity counts, MITRE breakdown, top IPs |
| `GET` | `/api/alerts` | List alerts (query filters: `severity`, `status`, `mitre_id`, `q`) |
| `PATCH` | `/api/alerts/<id>` | Update triage status (`open`, `investigating`, `resolved`, `false_positive`) and `notes` |
| `POST` | `/api/ingest` | Ingest raw text or JSON `{"logs": "..."}` and run detections |
| `GET` | `/api/export?format=json\|csv` | Export filtered alerts |

## Security Design & Limitations

- **SQL injection defense**: Every database operation uses parameterized SQLite queries.
- **XSS defense**: The dashboard creates DOM nodes exclusively via `textContent` (no `innerHTML` with untrusted log strings) and enforces strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` headers.
- **DoS mitigation**: Request bodies are capped at 5 MiB.
- **Limitations**: Intended as an educational/portfolio SIEM. It does not implement user authentication or TLS termination (place behind a reverse proxy with auth if exposed beyond localhost) and uses in-process sliding windows rather than a distributed stream processor.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
sentinel-log-siem/
├── main.py
├── sentinel_siem/
│   ├── cli.py          # CLI subcommands (analyze, serve)
│   ├── models.py       # LogEvent, Alert, DetectionRule dataclasses
│   ├── parsers.py      # SSH, Nginx, UFW/iptables, sudo, JSON parsers
│   ├── rules.py        # 10 MITRE ATT&CK detection rules
│   ├── storage.py      # Thread-safe SQLite WAL store
│   ├── server.py       # REST API & security-hardened HTTP server
│   └── static/
│       └── index.html  # Self-contained dark-mode SOC dashboard
├── samples/
│   └── mixed_attack.log
├── tests/
│   └── test_siem.py
├── Dockerfile
├── docker-compose.yml
├── SECURITY.md
└── .github/workflows/ci.yml
```

## License

MIT License — see [LICENSE](LICENSE).
