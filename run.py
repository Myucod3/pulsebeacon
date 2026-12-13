#!/usr/bin/env python3
"""PulseBeacon one-command launcher."""

from __future__ import annotations

import argparse
import signal
import sys

from pulsebeacon.api import PulseBeaconApp
from pulsebeacon.config import Settings
from pulsebeacon.server import make_http_server


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the PulseBeacon SaaS server.")
    parser.add_argument("--host", default=None, help="Bind host (default from env or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from env or 8080)")
    parser.add_argument("--db", default=None, help="SQLite DB file path override")
    parser.add_argument("--no-demo", action="store_true", help="Skip seeding the Acme Cloud demo workspace")
    args = parser.parse_args()

    settings = Settings.from_env(db_override=args.db)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
        if settings.base_url.startswith("http://127.0.0.1:") or settings.base_url.startswith("http://localhost:"):
            settings.base_url = f"http://{settings.host}:{settings.port}"

    app = PulseBeaconApp(settings)
    if not args.no_demo:
        app.seed_demo_data()

    app.monitor.start()
    httpd = make_http_server(app, settings.host, settings.port)

    def _shutdown(signum: int, _frame: object) -> None:
        app.monitor.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(f"PulseBeacon running at http://{settings.host}:{settings.port}")
    print(f"  Landing page : http://{settings.host}:{settings.port}/")
    print(f"  Dashboard    : http://{settings.host}:{settings.port}/app")
    print(f"  Demo status  : http://{settings.host}:{settings.port}/s/acme-cloud")
    print(f"  Demo login   : founder@pulsebeacon.demo / DemoPass123!")
    try:
        httpd.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        app.monitor.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
