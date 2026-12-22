"""Container entrypoint (no shell in the distroless image).

1. wait until PostgreSQL accepts TCP connections,
2. create the schema (idempotent, retried),
3. replace this process with gunicorn.
"""
import os
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse


def wait_for_tcp(host, port, timeout=90):
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, port), timeout=2):
                return
        except OSError:
            if time.monotonic() > deadline:
                sys.exit(f"database {host}:{port} unreachable after {timeout}s")
            time.sleep(1)


def main():
    url = urlparse(os.environ["DATABASE_URL"])
    wait_for_tcp(url.hostname, url.port or 5432)

    for attempt in range(1, 11):
        result = subprocess.run([sys.executable, "-m", "flask", "--app", "wsgi", "init-db"])
        if result.returncode == 0:
            break
        print(f"init-db failed (attempt {attempt}/10), retrying", flush=True)
        time.sleep(3)
    else:
        sys.exit("init-db kept failing")

    os.execv(sys.executable,
             [sys.executable, "-m", "gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"])


if __name__ == "__main__":
    main()
