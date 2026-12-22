"""Cross-cutting security controls: CSRF tokens, security headers, safe redirects
and a lightweight attack detector feeding the security metrics."""
import hmac
import re
import secrets

from flask import abort, request, session

from .observability import security_event

# Tuned to stay quiet on ordinary French text ("l'écran", "aujourd'hui"):
# a quote only counts when followed by SQL syntax.
_SQLI = re.compile(
    r"('\s*(or|and)\s|'\s*(--|#|;|\))|\bunion\b[\s\S]*\bselect\b|\bpg_sleep\s*\("
    r"|\bsleep\s*\(|;\s*(drop|delete|update|insert)\b|/\*)",
    re.I,
)
_XSS = re.compile(r"(<\s*script|on\w+\s*=|javascript:|<\s*img|<\s*svg|<\s*iframe)", re.I)
_NOT_INSPECTED = {"password", "csrf_token"}

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def is_safe_redirect(target):
    """Only same-site relative paths are allowed as post-login destinations (F8)."""
    return bool(target) and target.startswith("/") and not target.startswith("//") \
        and "\\" not in target


def init_app(app):
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def _detect_attacks():
        for name, value in list(request.args.items()) + list(request.form.items()):
            if name in _NOT_INSPECTED or not value:
                continue
            if _SQLI.search(value):
                security_event("sqli_attempt", parameter=name)
            if _XSS.search(value):
                security_event("xss_attempt", parameter=name)

    @app.before_request
    def _check_csrf():
        # F9 fix: every state-changing request must carry the session's token.
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token", "")
            sent = request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(expected, sent):
                security_event("csrf_failure")
                abort(400)

    @app.after_request
    def _headers(response):
        # F7 fix: browser-side hardening headers on every response.
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(400)
    def _bad_request(_):
        return "Requête invalide.", 400

    @app.errorhandler(403)
    def _forbidden(_):
        return "Accès refusé.", 403

    @app.errorhandler(404)
    def _not_found(_):
        return "Introuvable.", 404

    @app.errorhandler(500)
    def _server_error(_):
        # No stack trace or SQL error ever reaches the client (F7).
        return "Erreur interne.", 500


__all__ = ["abort", "csrf_token", "init_app", "is_safe_redirect"]
