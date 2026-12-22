from flask import (Blueprint, abort, flash, g, redirect, render_template, request,
                   url_for)

from .auth import login_required, role_required
from .db import get_db
from .observability import security_event

bp = Blueprint("tickets", __name__, url_prefix="/tickets")

STAFF = ("agent", "admin")


def _escape_like(value):
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _ticket_for_current_user(ticket_id):
    """Load a ticket, enforcing object-level access control (F3 fix)."""
    ticket = get_db().execute(
        "SELECT t.*, u.username AS owner, u.email AS owner_email, u.phone AS owner_phone "
        "FROM tickets t JOIN users u ON u.id = t.owner_id WHERE t.id = %s",
        (ticket_id,),
    ).fetchone()
    if ticket is None:
        abort(404)
    if g.user["role"] not in STAFF and ticket["owner_id"] != g.user["id"]:
        security_event("access_denied", resource="ticket", resource_id=ticket_id)
        abort(403)
    return ticket


@bp.get("")
@login_required
def list_tickets():
    q = request.args.get("q", "").strip()[:100]

    # F1 fix: the search term and the owner filter are bound parameters,
    # never concatenated into the SQL text.
    clauses = ["SELECT t.id, t.title, t.status, t.priority, u.username AS owner",
               "FROM tickets t JOIN users u ON u.id = t.owner_id",
               "WHERE (t.title ILIKE %(pattern)s OR t.description ILIKE %(pattern)s)"]
    params = {"pattern": "%" + _escape_like(q) + "%"}
    if g.user["role"] not in STAFF:
        clauses.append("AND t.owner_id = %(uid)s")
        params["uid"] = g.user["id"]
    clauses.append("ORDER BY t.id DESC")

    tickets = get_db().execute(" ".join(clauses), params).fetchall()
    return render_template("tickets.html", tickets=tickets, q=q)


@bp.route("/new", methods=["GET", "POST"])
@login_required
def new_ticket():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        priority = request.form.get("priority", "medium")
        if not title or not description or priority not in ("low", "medium", "high"):
            flash("Titre, description et priorité valides requis.", "error")
            return render_template("new_ticket.html"), 400

        row = get_db().execute(
            "INSERT INTO tickets (owner_id, title, description, priority) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (g.user["id"], title[:200], description[:5000], priority),
        ).fetchone()
        return redirect(url_for("tickets.view_ticket", ticket_id=row["id"]))

    return render_template("new_ticket.html")


@bp.get("/<int:ticket_id>")
@login_required
def view_ticket(ticket_id):
    ticket = _ticket_for_current_user(ticket_id)
    comments = get_db().execute(
        "SELECT c.body, c.created_at, u.username AS author "
        "FROM comments c JOIN users u ON u.id = c.author_id "
        "WHERE c.ticket_id = %s ORDER BY c.id",
        (ticket_id,),
    ).fetchall()
    return render_template("ticket.html", ticket=ticket, comments=comments)


@bp.post("/<int:ticket_id>/comments")
@login_required
def add_comment(ticket_id):
    _ticket_for_current_user(ticket_id)  # F3 fix on write as well
    body = request.form.get("body", "").strip()
    if body:
        get_db().execute(
            "INSERT INTO comments (ticket_id, author_id, body) VALUES (%s, %s, %s)",
            (ticket_id, g.user["id"], body[:5000]),
        )
    return redirect(url_for("tickets.view_ticket", ticket_id=ticket_id))


@bp.post("/<int:ticket_id>/status")
@role_required(*STAFF)
def set_status(ticket_id):
    status = request.form.get("status")
    if status not in ("open", "in_progress", "closed"):
        abort(400)
    get_db().execute(
        "UPDATE tickets SET status = %s, assignee_id = %s WHERE id = %s",
        (status, g.user["id"], ticket_id),
    )
    return redirect(url_for("tickets.view_ticket", ticket_id=ticket_id))
