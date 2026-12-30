"""The `phantomtrace evidence` commands."""

import argparse
import json
import sys

import psycopg

from phantomtrace.config import Settings
from phantomtrace.flows.models import iso_time
from phantomtrace.forensics.chain import verify_chain
from phantomtrace.forensics.correlate import correlate
from phantomtrace.forensics.reader import create_reader
from phantomtrace.forensics.store import EvidenceError, EvidenceStore

READER_ROLE = "phantomtrace_reader"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("init", help="create the database tables")
    actions.add_parser("list", help="list cases")
    actions.add_parser("create-reader", help="create the read-only account")
    verify = actions.add_parser("verify", help="check a case for tampering")
    verify.add_argument("case")
    verify.add_argument("--head", help="final hash you noted when the case was made")
    incidents = actions.add_parser("incidents", help="correlate a case's alerts")
    incidents.add_argument("case")


def run(args: argparse.Namespace, settings: Settings) -> int:
    try:
        store = EvidenceStore(settings)
        try:
            return _dispatch(store, args, settings)
        finally:
            store.close()
    except (EvidenceError, psycopg.Error) as error:
        print(f"evidence error: {error}", file=sys.stderr)
        return 1


def _dispatch(
    store: EvidenceStore, args: argparse.Namespace, settings: Settings
) -> int:
    if args.action == "init":
        store.init_schema()
        print("database ready")
    elif args.action == "create-reader":
        password = settings.db_reader_password
        if password is None or not password.get_secret_value():
            raise EvidenceError("set PHANTOMTRACE_DB_READER_PASSWORD in .env")
        create_reader(store, READER_ROLE, password.get_secret_value())
        print(f"read-only account ready: {READER_ROLE}")
    elif args.action == "list":
        for case in store.cases():
            state = "sealed" if case.closed else "OPEN"
            print(f"{case.name}  {state}  records={case.record_count}  {case.source}")
    elif args.action == "verify":
        return _verify(store, args.case, args.head)
    else:
        _incidents(store, args.case)
    return 0


def _verify(store: EvidenceStore, name: str, noted_head: str | None) -> int:
    case = store.case(name)
    problems = verify_chain(
        name, store.records(name), case.record_count, case.head_hash
    )
    if noted_head and noted_head != case.head_hash:
        problems.append("the final hash differs from the one you noted")
    if not case.closed:
        problems.append("the case was never sealed, so it may be incomplete")
    if problems:
        print(f"FAILED {name}: {'; '.join(problems)}")
        return 1
    print(f"OK {name}: {case.record_count} records, head={case.head_hash}")
    if case.source_sha256:
        print(f"source file sha256={case.source_sha256}")
    return 0


def _incidents(store: EvidenceStore, name: str) -> None:
    store.case(name)  # fails clearly if the case does not exist
    records = store.records(name)
    alerts = [json.loads(r.payload) for r in records if r.kind == "alert"]
    flows = [json.loads(r.payload) for r in records if r.kind == "flow"]
    found = correlate(alerts, flows)
    print(f"{len(found)} incident(s) from {len(alerts)} alert(s)")
    for incident in found:
        print(
            f"[{incident.severity}] source={incident.source} "
            f"alerts={incident.alerts} from={iso_time(incident.first_ns)}\n"
            f"    rules={','.join(sorted(incident.rules))}\n"
            f"    flows={incident.flows} bytes_out={incident.bytes_out} "
            f"top={','.join(incident.top_destinations) or 'none'}"
        )
