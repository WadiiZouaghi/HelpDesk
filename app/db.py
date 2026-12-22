from importlib import resources

import click
import psycopg
from flask import current_app, g
from psycopg.rows import dict_row
from werkzeug.security import generate_password_hash


def get_db():
    if "db" not in g:
        g.db = psycopg.connect(
            current_app.config["DATABASE_URL"],
            row_factory=dict_row,
            autocommit=True,
        )
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# Demo data only — every value below is fictitious and only loaded when
# SEED_DEMO_DATA=true (local demo, DAST environment).
SEED_USERS = [
    # username, email, phone, password, role
    ("admin", "admin@helpdesk.test", "+216 20 000 001", "admin123", "admin"),
    ("agent1", "agent1@helpdesk.test", "+216 20 000 002", "agent123", "agent"),
    ("alice", "alice@helpdesk.test", "+216 20 000 003", "alice123", "user"),
    ("bob", "bob@helpdesk.test", "+216 20 000 004", "bob123", "user"),
]

SEED_TICKETS = [
    # owner, title, description, priority
    ("alice", "VPN ne se connecte plus",
     "Depuis ce matin le VPN refuse ma connexion. Mon matricule est EMP-4471.", "high"),
    ("alice", "Remboursement de frais",
     "Merci de verser le remboursement sur mon RIB TN59 1000 6035 1835 9847 8831.", "medium"),
    ("bob", "Mot de passe expiré",
     "Je n'arrive plus à me connecter à la messagerie. Numéro de CIN : 09876543.", "high"),
    ("bob", "Écran cassé", "L'écran de mon portable de service est fissuré.", "low"),
]


def init_db(seed):
    conn = get_db()
    # Serialise concurrent replicas starting at the same time.
    conn.execute("SELECT pg_advisory_lock(424242)")
    try:
        schema = resources.files("app").joinpath("schema.sql").read_text(encoding="utf-8")
        conn.execute(schema)
        if not seed or conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]:
            return False

        ids = {}
        for username, email, phone, password, role in SEED_USERS:
            row = conn.execute(
                "INSERT INTO users (username, email, phone, password_hash, role) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (username, email, phone, generate_password_hash(password), role),
            ).fetchone()
            ids[username] = row["id"]

        for owner, title, description, priority in SEED_TICKETS:
            conn.execute(
                "INSERT INTO tickets (owner_id, title, description, priority) "
                "VALUES (%s, %s, %s, %s)",
                (ids[owner], title, description, priority),
            )
        return True
    finally:
        conn.execute("SELECT pg_advisory_unlock(424242)")


@click.command("init-db")
def init_db_command():
    """Create tables (idempotent) and load demo data when SEED_DEMO_DATA=true."""
    seeded = init_db(current_app.config["SEED_DEMO_DATA"])
    click.echo("Database initialised" + (" and seeded." if seeded else "."))


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
