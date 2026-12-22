# HelpDesk — hardened image (F7 fix).
#   - multi-stage: pip and build tooling stay in the builder stage
#   - distroless runtime: no shell, no package manager, minimal CVE surface
#   - non-root numeric user (65532) — compatible with runAsNonRoot in Kubernetes
#   - no secret and no VCS history inside the image (.dockerignore + env injection)
#   - production WSGI server, no debugger
# The vulnerable v0 image is still reproducible from the `v0-vulnerable` tag.

# Python 3.13 matches the interpreter shipped in distroless/python3-debian13
# (the Debian 12 line is no longer refreshed: 121 fixable HIGH/CRITICAL vs 0 here).
FROM python:3.13-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-compile --target /deps -r requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot
ENV PYTHONPATH=/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder /deps /deps
COPY app ./app
COPY wsgi.py gunicorn.conf.py ./
COPY docker/entrypoint.py ./docker/entrypoint.py
USER 65532:65532
EXPOSE 5000 9100
ENTRYPOINT ["python3", "docker/entrypoint.py"]
