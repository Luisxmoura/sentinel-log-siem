"""Command-line interface for Sentinel Log SIEM."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .parsers import parse_logs
from .rules import DetectionEngine
from .server import SIEMServer
from .storage import SIEMStorage


def _seed_sample_data(storage: SIEMStorage, engine: DetectionEngine) -> None:
    sample_path = Path(__file__).resolve().parent.parent / "samples" / "mixed_attack.log"
    if not sample_path.is_file():
        return
    events = parse_logs(sample_path.read_text(encoding="utf-8"))
    alerts = engine.evaluate(events)
    storage.insert_events(events)
    storage.insert_alerts(alerts)


def cmd_analyze(args: argparse.Namespace) -> int:
    log_path = Path(args.file)
    if not log_path.is_file():
        print(f"Error: file not found: {log_path}", file=sys.stderr)
        return 1

    text = log_path.read_text(encoding="utf-8", errors="replace")
    events = parse_logs(text)
    engine = DetectionEngine()
    alerts = engine.evaluate(events)

    if args.db:
        storage = SIEMStorage(args.db)
        try:
            storage.insert_events(events)
            created = storage.insert_alerts(alerts)
        finally:
            storage.close()
    else:
        created = len(alerts)

    print(f"Parsed {len(events)} log events from {log_path}")
    print(f"Generated {len(alerts)} alerts ({created} new persisted)")
    print("-" * 72)
    for a in alerts:
        print(f"[{a.severity:<8}] {a.mitre_id:<10} {a.rule_id} ({a.source_ip}, {a.event_count} events)")
        print(f"           {a.description}")

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(
            json.dumps(
                {
                    "file": str(log_path),
                    "events_parsed": len(events),
                    "alerts": [a.to_dict() for a in alerts],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"\nSaved JSON report to {out_path}")

    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    storage = SIEMStorage(args.db)
    engine = DetectionEngine()
    if args.seed:
        _seed_sample_data(storage, engine)
    server = SIEMServer((args.host, args.port), storage, engine)
    print(f"Sentinel Log SIEM running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()
        storage.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-siem",
        description="Lightweight SIEM & log analyzer with MITRE ATT&CK detection rules.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Parse and analyze a log file")
    p_analyze.add_argument("file", help="Path to log file")
    p_analyze.add_argument("--json-out", help="Write alerts report to JSON file")
    p_analyze.add_argument("--db", help="Optional SQLite DB path to persist events and alerts")
    p_analyze.set_defaults(func=cmd_analyze)

    p_serve = sub.add_parser("serve", help="Start the SOC web dashboard and REST API")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    p_serve.add_argument("--db", default="sentinel.db", help="SQLite DB file path")
    p_serve.add_argument("--seed", action="store_true", help="Seed DB with sample multi-stage attack log")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
