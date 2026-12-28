CREATE TABLE IF NOT EXISTS cases (
    name          text PRIMARY KEY,
    created_at    timestamptz NOT NULL DEFAULT now(),
    closed_at     timestamptz,
    source        text NOT NULL,
    source_sha256 text,
    record_count  bigint NOT NULL DEFAULT 0,
    head_hash     text NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_records (
    case_name   text NOT NULL REFERENCES cases (name),
    seq         bigint NOT NULL,
    kind        text NOT NULL,
    occurred_ns bigint NOT NULL,
    payload     text NOT NULL,
    hash        text NOT NULL,
    PRIMARY KEY (case_name, seq)
);

CREATE OR REPLACE FUNCTION refuse_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'evidence is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER records_no_change
    BEFORE UPDATE OR DELETE ON evidence_records
    FOR EACH ROW EXECUTE FUNCTION refuse_change();

CREATE OR REPLACE TRIGGER records_no_truncate
    BEFORE TRUNCATE ON evidence_records
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();

CREATE OR REPLACE TRIGGER closed_cases_no_update
    BEFORE UPDATE ON cases
    FOR EACH ROW WHEN (OLD.closed_at IS NOT NULL)
    EXECUTE FUNCTION refuse_change();

CREATE OR REPLACE TRIGGER cases_no_delete
    BEFORE DELETE ON cases
    FOR EACH ROW EXECUTE FUNCTION refuse_change();