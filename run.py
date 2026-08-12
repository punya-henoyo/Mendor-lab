"""Entrypoint. `python run.py`, or gunicorn-free in the container — debug mode is part of
the target, not an accident."""
from __future__ import annotations

import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # docket:DEBUG-01 — Flask's debug server exposes the Werkzeug console at /console.
    # With the pinned Werkzeug (see requirements.txt) the PIN can be computed from
    # information the app itself leaks, which is remote code execution.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")),
            debug=True)  # docket:DEBUG-01
