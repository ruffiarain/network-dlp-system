"""Password-protected Flask dashboard.

Run from the project root:  python -m src.dashboard.app [--host 127.0.0.1] [--port 5000]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import secrets
import time
from datetime import timedelta
from functools import wraps

from flask import (Flask, Response, abort, flash, redirect, render_template, request,
                   session, url_for)

from ..storage import HASHED_FIELDS, Storage

FILTERS = {"risk": ("low", "medium", "high"), "action": ("allow", "alert", "block"),
           "data_type": ("cnic", "credit_card", "api_key", "password", "dns_tunnel", "oversize")}
MAX_FAILURES, LOCK_SECONDS = 5, 300


def csv_safe(value) -> str:
    """Stop spreadsheet programs from executing attacker-supplied text as a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def create_app(storage: Storage | None = None) -> Flask:
    app = Flask(__name__)
    store = storage or Storage()
    app.secret_key = hmac.new(store._key, b"flask-session", hashlib.sha256).digest()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
                      MAX_CONTENT_LENGTH=64 * 1024)
    failures: dict[str, list[float]] = {}

    def locked(key: str) -> bool:
        failures[key] = [t for t in failures.get(key, []) if time.monotonic() - t < LOCK_SECONDS]
        return len(failures[key]) >= MAX_FAILURES

    def csrf_token() -> str:
        return session.setdefault("csrf", secrets.token_urlsafe(24))

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf():
        if request.method == "POST":
            sent = request.form.get("csrf", "")
            if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
                abort(400, "Your session expired. Reload the page and try again.")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user" not in session:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def filters() -> dict:
        return {name: request.args.get(name, "") if request.args.get(name) in allowed else ""
                for name, allowed in FILTERS.items()}

    def render_dashboard(**extra):
        selected = filters()
        everything = store.list_events(limit=None)
        counts = {a: sum(e["action"] == a for e in everything) for a in FILTERS["action"]}
        return render_template("dashboard.html", events=store.list_events(**selected),
                               selected=selected, options=FILTERS, counts=counts,
                               total=len(everything), chain=store.verify_chain(), **extra)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            client = request.remote_addr or "?"
            username = request.form.get("username", "")[:64]
            if locked(client):
                flash("Too many failed attempts. Wait five minutes, then sign in again.")
                return render_template("login.html"), 429
            if store.check_user(username, request.form.get("password", "")[:256]):
                session.clear()
                session.permanent = True
                session["user"] = username
                return redirect(url_for("dashboard"))
            failures[client].append(time.monotonic())
            flash("Username or password is incorrect.")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        return render_dashboard()

    @app.post("/evidence/<int:event_id>")
    @login_required
    def evidence(event_id: int):
        user = session["user"]
        key = "evidence:" + user
        if locked(key):
            flash("Too many failed attempts. Evidence viewing is locked for five minutes.")
            return render_dashboard(), 429
        if not store.check_user(user, request.form.get("password", "")[:256]):
            failures[key].append(time.monotonic())
            flash("Password is incorrect. Evidence stays encrypted.")
            return render_dashboard(), 403
        try:
            text = store.read_evidence(event_id, user)
        except KeyError:
            abort(404)
        except ValueError as error:
            flash(str(error))
            return render_dashboard(), 409
        return render_dashboard(evidence_id=event_id, evidence_text=text)

    @app.get("/report.csv")
    @login_required
    def report():
        chain = store.verify_chain()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["# chain_status", "intact" if chain["ok"] else "BROKEN",
                         f"verified={chain['checked']}", f"bad_id={chain['bad_id']}",
                         chain["reason"]])
        columns = list(HASHED_FIELDS) + ["entry_hash"]
        writer.writerow(columns)
        for event in store.list_events(limit=None, **filters()):
            writer.writerow([csv_safe(event[c]) for c in columns])
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=dlp_audit_report.csv"})

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="DLP admin dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    create_app().run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
