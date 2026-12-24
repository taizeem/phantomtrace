import io
import json
import logging

from phantomtrace.config import Settings
from phantomtrace.logging_setup import configure_logging


def _json_logger(stream: io.StringIO) -> logging.Logger:
    configure_logging(Settings(log_format="json"), stream=stream)
    return logging.getLogger("phantomtrace.test")


def test_json_log_contains_message_and_context() -> None:
    stream = io.StringIO()

    _json_logger(stream).info("packet dropped", extra={"queue_size": 5})

    record = json.loads(stream.getvalue())
    assert record["message"] == "packet dropped"
    assert record["level"] == "INFO"
    assert record["context"] == {"queue_size": 5}


def test_hostile_text_cannot_forge_a_second_log_line() -> None:
    stream = io.StringIO()

    _json_logger(stream).warning("host=%s", "evil\nCRITICAL forged entry")

    assert len(stream.getvalue().splitlines()) == 1


def test_exception_is_recorded() -> None:
    stream = io.StringIO()
    logger = _json_logger(stream)

    try:
        raise ValueError("bad frame")
    except ValueError:
        logger.exception("parse failed")

    assert "ValueError: bad frame" in json.loads(stream.getvalue())["exception"]


def test_reconfiguring_does_not_duplicate_output() -> None:
    stream = io.StringIO()
    _json_logger(stream)

    _json_logger(stream).info("once")

    assert len(stream.getvalue().splitlines()) == 1
