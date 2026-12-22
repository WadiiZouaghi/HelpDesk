from flask import Flask, redirect, url_for

from .config import Config


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    from . import db, observability, security
    observability.init_app(app)
    security.init_app(app)
    db.init_app(app)

    from .auth import bp as auth_bp
    from .tickets import bp as tickets_bp
    from .admin import bp as admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(tickets_bp)
    app.register_blueprint(admin_bp)

    @app.get("/")
    def index():
        return redirect(url_for("tickets.list_tickets"))

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
