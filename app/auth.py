from functools import wraps

from flask import (Blueprint, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .observability import security_event
from .security import is_safe_redirect

bp = Blueprint("auth", __name__)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login", next=request.path))
        # The role is re-read from the database on every request, so a demotion
        # takes effect immediately and the cookie is never trusted for privileges.
        g.user = get_db().execute(
            "SELECT id, username, role FROM users WHERE id = %s", (session["user_id"],)
        ).fetchone()
        if g.user is None:
            session.clear()
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                security_event("access_denied", resource=request.endpoint)
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:
            flash("Champs obligatoires manquants (mot de passe : 8 caractères minimum).", "error")
            return render_template("register.html"), 400

        db = get_db()
        if db.execute("SELECT 1 FROM users WHERE username = %s", (username,)).fetchone():
            flash("Ce nom d'utilisateur est déjà pris.", "error")
            return render_template("register.html"), 400

        # F4 fix: the role is never taken from the request; promotion is an
        # admin-only action (admin.set_role).
        db.execute(
            "INSERT INTO users (username, email, phone, password_hash, role) "
            "VALUES (%s, %s, %s, %s, 'user')",
            (username, email, phone, generate_password_hash(password)),
        )
        flash("Compte créé, vous pouvez vous connecter.", "ok")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = %s",
            (username,),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            security_event("login_failed")
            flash("Identifiants invalides.", "error")
            return render_template("login.html"), 401

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]  # display only; authorisation uses g.user

        # F8 fix: only same-site relative paths are accepted as destination.
        target = request.args.get("next", "")
        if not is_safe_redirect(target):
            target = url_for("tickets.list_tickets")
        return redirect(target)  # nosemgrep: python.flask.security.open-redirect.open-redirect

    return render_template("login.html")


@bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
