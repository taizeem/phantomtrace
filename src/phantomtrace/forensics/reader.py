"""A database account that can read evidence but never change it."""

from psycopg import sql

from phantomtrace.forensics.store import EvidenceStore


def create_reader(store: EvidenceStore, role: str, password: str) -> None:
    """Create the role, or update its password. Safe to repeat."""
    connection = store.connection
    exists = connection.execute(
        "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)
    ).fetchone()
    verb = sql.SQL("ALTER ROLE" if exists else "CREATE ROLE")
    name = sql.Identifier(role)

    with connection.transaction():
        # These statements cannot take %s parameters, so psycopg.sql quotes them.
        connection.execute(
            sql.SQL("{} {} LOGIN PASSWORD {}").format(verb, name, sql.Literal(password))
        )
        connection.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(name))
        connection.execute(
            sql.SQL("GRANT SELECT ON cases, evidence_records TO {}").format(name)
        )
