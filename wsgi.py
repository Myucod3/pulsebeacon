"""Production WSGI entrypoint (works with gunicorn, uwsgi, Render, Fly.io)."""

from __future__ import annotations

from pulsebeacon.api import PulseBeaconApp
from pulsebeacon.config import Settings
from pulsebeacon.server import make_wsgi_app

settings = Settings.from_env()
pb_app = PulseBeaconApp(settings)
pb_app.seed_demo_data()
pb_app.monitor.start()

application = make_wsgi_app(pb_app)
app = application
