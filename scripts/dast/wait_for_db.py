"""Block until the PostgreSQL host in DATABASE_URL accepts TCP connections."""
import os
import socket
import sys
import time
from urllib.parse import urlparse

url = urlparse(os.environ.get("DATABASE_URL", "postgresql://db:5432/"))
deadline = time.monotonic() + 120
while True:
    try:
        socket.create_connection((url.hostname, url.port or 5432), timeout=2).close()
        break
    except OSError:
        if time.monotonic() > deadline:
            sys.exit("database unreachable")
        time.sleep(1)
time.sleep(2)  # let PostgreSQL finish its first-start initialisation
