"""REST endpoints over stored evidence. Nothing here changes data."""

import json
from collections.abc import Iterator
from dataclasses import asdict
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request

from phantomtrace.api.auth import require_token
from phantomtrace.flows.models import iso_time
from phantomtrace.forensics.chain import verify_chain
from phantomtrace.forensics.correlate import correlate
from phantomtrace.forensics.store import EvidenceStore

router = APIRouter(prefix="/api", dependencies=[Depends(require_token)])

Kind = Literal["run", "flow", "stream", "alert", "capture_stats"]


def get_store(request: Request) -> Iterator[EvidenceStore]:
    """One database connection per request, always closed."""
    store = EvidenceStore(request.app.state.settings)
    try:
        yield store
    finally:
        store.close()


Store = Annotated[EvidenceStore, Depends(get_store)]


@router.get("/cases")
def list_cases(store: Store) -> list[dict[str, object]]:
    return [asdict(case) for case in store.cases()]


@router.get("/cases/{name}")
def get_case(name: str, store: Store) -> dict[str, object]:
    return asdict(store.case(name))


@router.get("/cases/{name}/records")
def list_records(
    name: str,
    store: Store,
    kind: Kind | None = None,
    after: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    """Page through records: pass the last `seq` you saw as `after`."""
    store.case(name)
    rows = store.connection.execute(
        "SELECT seq, kind, occurred_ns, payload FROM evidence_records "
        "WHERE case_name = %s AND seq > %s "
        "AND (%s::text IS NULL OR kind = %s) ORDER BY seq LIMIT %s",
        (name, after, kind, kind, limit),
    )
    return [
        {
            "seq": seq,
            "kind": record_kind,
            "occurred_at": iso_time(occurred_ns),
            "data": json.loads(payload),
        }
        for seq, record_kind, occurred_ns, payload in rows
    ]


@router.get("/cases/{name}/verify")
def verify_case(name: str, store: Store) -> dict[str, object]:
    case = store.case(name)
    problems = verify_chain(
        name, store.records(name), case.record_count, case.head_hash
    )
    if not case.closed:
        problems.append("the case was never sealed")
    return {"ok": not problems, "problems": problems, "head": case.head_hash}


@router.get("/cases/{name}/incidents")
def list_incidents(name: str, store: Store) -> list[dict[str, object]]:
    store.case(name)
    records = store.records(name)
    alerts = [json.loads(r.payload) for r in records if r.kind == "alert"]
    flows = [json.loads(r.payload) for r in records if r.kind == "flow"]
    return [
        asdict(incident)
        | {
            "first_time": iso_time(incident.first_ns),
            "last_time": iso_time(incident.last_ns),
        }
        for incident in correlate(alerts, flows)
    ]
