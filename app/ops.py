"""Ops tooling. Independent of billing and downloads."""
from __future__ import annotations
import subprocess
from flask import Blueprint, request

ops_bp = Blueprint("ops", __name__)


@ops_bp.route("/ops/ping")
def ping():
    host = request.args.get("host", "")
    # V-B — COMMAND INJECTION: host passed to a shell.
    out = subprocess.check_output("ping -c 1 " + host, shell=True, text=True)
    return {"output": out}
