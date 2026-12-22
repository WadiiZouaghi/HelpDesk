import os


def _required(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


class Config:
    # F5 fix: secrets are injected at runtime (environment / Kubernetes Secret).
    # Nothing secret lives in the code or the image any more.
    SECRET_KEY = _required("SECRET_KEY")
    DATABASE_URL = _required("DATABASE_URL")

    # Session cookie hardening (F7). The Secure flag needs HTTPS: it is on by
    # default and only switched off explicitly for the local plain-HTTP demo.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
    PERMANENT_SESSION_LIFETIME = 3600

    # Demo accounts are only created when explicitly asked for.
    SEED_DEMO_DATA = os.environ.get("SEED_DEMO_DATA", "false").lower() == "true"
