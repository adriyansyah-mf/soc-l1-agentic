"""Exception detail formatting for operator CLI."""


def test_format_shows_type_message_and_soc_details():
    from soc_agent.core.error_report import format_operator_exception_detail
    from soc_agent.core.exceptions import GeminiError

    exc = GeminiError("rate limit", details='{"status":429}')
    out = format_operator_exception_detail(exc, log_level="INFO")
    assert "GeminiError:" in out
    assert "rate limit" in out
    assert 'details: {"status":429}' in out


def test_format_includes_trace_when_debug():
    from soc_agent.core.error_report import format_operator_exception_detail

    try:
        raise ValueError("boom")
    except ValueError as exc:
        out_info = format_operator_exception_detail(exc, log_level="INFO")
        out_debug = format_operator_exception_detail(exc, log_level="DEBUG")
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")

    assert "traceback:" not in out_info
    assert "traceback:" in out_debug
    assert "ValueError" in out_debug


def test_chained_causes_listing():
    from soc_agent.core.error_report import format_operator_exception_detail

    try:
        try:
            raise OSError("disk full")
        except OSError as inner:
            raise RuntimeError("export failed") from inner
    except RuntimeError as exc:
        out = format_operator_exception_detail(exc, log_level="INFO")
    else:  # pragma: no cover
        raise AssertionError("expected RuntimeError")

    assert "RuntimeError:" in out
    assert "caused by OSError:" in out
