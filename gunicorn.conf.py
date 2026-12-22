"""Gunicorn settings for the HelpDesk container.

One worker with threads keeps Prometheus counters in a single process (no
multiprocess mode needed). Metrics are served on a separate internal port
(9100) so /metrics is never reachable through the public port 5000.
"""
bind = "0.0.0.0:5000"
workers = 1
threads = 4
timeout = 30
worker_tmp_dir = "/dev/shm"   # writable even with a read-only root filesystem
control_socket_disable = True # no admin socket (less attack surface, read-only FS)
accesslog = None              # the app writes its own structured access log
errorlog = "-"
loglevel = "info"
forwarded_allow_ips = "*"     # behind the cluster's service / ingress


def post_worker_init(worker):
    try:
        from prometheus_client import start_http_server
    except ImportError:       # older builds (v0 baseline image) have no metrics
        return
    start_http_server(9100)
