import logging

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .auth import role_required
from .db import get_db
from .observability import security_event

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/users")
@role_required("admin")
def users():
    rows = get_db().execute(
        "SELECT id, username, email, phone, role, created_at FROM users ORDER BY id"
    ).fetchall()
    return render_template("admin_users.html", users=rows)


@bp.post("/users/<int:user_id>/role")
@role_required("admin")
def set_role(user_id):
    role = request.form.get("role")
    if role not in ("user", "agent", "admin"):
        abort(400)
    get_db().execute("UPDATE users SET role = %s WHERE id = %s", (role, user_id))
    # Privilege changes are audit events (repudiation, STRIDE "R").
    security_event("role_changed", level=logging.INFO, target_user_id=user_id,
                   new_role=role, actor_user_id=g.user["id"])
    return redirect(url_for("admin.users"))
