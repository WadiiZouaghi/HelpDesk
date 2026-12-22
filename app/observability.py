"""Structured JSON logs, request correlation IDs and security metrics (§4.7).

Rules: every log line is one JSON object carrying the request_id; no password,
token, cookie, e-mail or request payload is ever logged — only the *kind* of
event and the name of the parameter that triggered it.
"""
import json
import logging
import re
import sys
import time
import uuid
from datetime import datetime, timezone

from flask import g, request, session
from prometheus_client import Counter, Histogram

SECURITY_EVENTS = Counter(
    "helpdesk_security_events_total",
    "Security-relevant events detected by the application",
    ["event"],
)
HTTP_REQUESTS = Counter(
    "helpdesk_http_requests_total",
    "HTTP requests handled",
    ["method", "endpoint", "status"],
)
HTTP_LATENCY = Histogram(
    "helpdesk_http_request_duration_seconds",
    "HTTP request latency",
    ["endpoint"],
)

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_RESERVED = set(vars(logging.makeLogRecord({})))

log = logging.getLogger("helpdesk")


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__
        return json.dumps(payload, ensure_ascii=False, default=str)


def _context():
    ctx = {"request_id": getattr(g, "request_id", None)}
    if "user_id" in session:
        ctx["user_id"] = session["user_id"]
    return ctx


def security_event(event, level=logging.WARNING, **fields):
    """Count a security event and log it with its correlation ID."""
    SECURITY_EVENTS.labels(event=event).inc()
    log.log(level, event, extra={"event": event, "category": "security",
                                 "remote_addr": request.remote_addr,
                                 "path": request.path, **_context(), **fields})


KNOWN_EVENTS = ("sqli_attempt", "xss_attempt", "login_failed", "access_denied",
                "csrf_failure", "role_changed")


def init_app(app):
    # Start every series at 0 so that Prometheus' increase() sees the very first
    # attack (a counter born at 1 would be invisible to increase()).
    for event in KNOWN_EVENTS:
        SECURITY_EVENTS.labels(event=event)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    log.handlers = [handler]
    log.setLevel(logging.INFO)
    log.propagate = False

    @app.before_request
    def _start():
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex
        g.started = time.perf_counter()

    @app.after_request
    def _finish(response):
        elapsed = time.perf_counter() - getattr(g, "started", time.perf_counter())
        endpoint = request.url_rule.rule if request.url_rule else "unmatched"
        HTTP_REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
        HTTP_LATENCY.labels(endpoint).observe(elapsed)
        response.headers["X-Request-ID"] = g.request_id
        if request.path != "/healthz":
            # Path only: the query string may carry user data.
            log.info("http_request", extra={
                "event": "http_request", "method": request.method, "path": request.path,
                "status": response.status_code, "duration_ms": round(elapsed * 1000, 1),
                "remote_addr": request.remote_addr, **_context()})
        return response
