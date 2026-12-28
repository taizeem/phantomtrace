"""PostgreSQL storage for cases and their evidence records."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources

import psycopg

from phantomtrace.config import Settings
from phantomtrace.forensics.chain import GENESIS, Record, make_record

_CASE_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_BATCH = 500


class EvidenceError(Exception):
    """Evidence could not be stored or read."""


@dataclass(frozen=True, slots=True)
class Case:
    name: str
    source: str
    source_sha256: str | None
    record_count: int
    head_hash: str
    closed: bool


class EvidenceStore:
    def __init__(self, settings: Settings) -> None:
        password = settings.db_password
        if password is None or not password.get_secret_value():
            raise EvidenceError("set PHANTOMTRACE_DB_PASSWORD in .env")
        self.connection = psycopg.connect(
            host=settings.db_host,
            port=settings.db_port,
            dbname=settings.db_name,
            user=settings.db_user,
            password=password.get_secret_value(),
            connect_timeout=5,
            autocommit=True,  # transactions are opened explicitly
        )

    def close(self) -> None:
        self.connection.close()

    def init_schema(self) -> None:
        schema = resources.files("phantomtrace.forensics") / "schema.sql"
        with self.connection.transaction():
            self.connection.execute(schema.read_text(encoding="utf-8"))

    def create_case(
        self, name: str, source: str, source_sha256: str | None
    ) -> "CaseWriter":
        if not _CASE_NAME.fullmatch(name):
            raise EvidenceError("case names use letters, digits, '.', '_' and '-'")
        try:
            self.connection.execute(
                "INSERT INTO cases (name, source, source_sha256, head_hash) "
                "VALUES (%s, %s, %s, %s)",
                (name, source, source_sha256, GENESIS),
            )
        except psycopg.errors.UniqueViolation as error:
            raise EvidenceError(f"case '{name}' already exists") from error
        return CaseWriter(self.connection, name)

    def cases(self) -> list[Case]:
        rows = self.connection.execute(
            "SELECT name, source, source_sha256, record_count, head_hash, "
            "closed_at IS NOT NULL FROM cases ORDER BY created_at"
        )
        return [Case(*row) for row in rows]

    def case(self, name: str) -> Case:
        for case in self.cases():
            if case.name == name:
                return case
        raise EvidenceError(f"no case named '{name}'")

    def records(self, name: str) -> list[Record]:
        rows = self.connection.execute(
            "SELECT seq, kind, occurred_ns, payload, hash FROM evidence_records "
            "WHERE case_name = %s ORDER BY seq",
            (name,),
        )
        return [Record(*row) for row in rows]


class CaseWriter:
    """Appends records to one new case. Only one writer per case."""

    def __init__(self, connection: psycopg.Connection, name: str) -> None:
        self.connection = connection
        self.name = name
        self.head = GENESIS
        self.count = 0
        self._pending: list[Record] = []

    def add(self, kind: str, occurred_ns: int, payload: Mapping[str, object]) -> None:
        self.count += 1
        record = make_record(
            self.name, self.head, self.count, kind, occurred_ns, payload
        )
        self.head = record.hash
        self._pending.append(record)
        if len(self._pending) >= _BATCH:
            self.flush()

    def flush(self) -> None:
        """Save records and the new head together: all of it, or nothing."""
        if not self._pending:
            return
        with self.connection.transaction(), self.connection.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO evidence_records VALUES (%s, %s, %s, %s, %s, %s)",
                [
                    (self.name, r.seq, r.kind, r.occurred_ns, r.payload, r.hash)
                    for r in self._pending
                ],
            )
            cursor.execute(
                "UPDATE cases SET record_count = %s, head_hash = %s WHERE name = %s",
                (self.count, self.head, self.name),
            )
        self._pending.clear()

    def seal(self) -> None:
        """Mark the case complete. No further changes are allowed."""
        self.flush()
        self.connection.execute(
            "UPDATE cases SET closed_at = now() WHERE name = %s", (self.name,)
        )
