"""Wazuh Indexer client tests.

Every test uses a **mocked** HTTP session: the suite must never need a running
Wazuh deployment, Docker, or network access.
"""

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

from ingestion.wazuh_client import (
    MAX_SIZE,
    REDACTED,
    WazuhAuthError,
    WazuhConfig,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhIndexClient,
    WazuhQueryError,
    build_alert_query,
    build_time_range,
    format_timestamp,
    load_dotenv_file,
    parse_timestamp,
    redact_headers,
    redact_url,
)

ENV = {
    "WAZUH_INDEXER_URL": "https://localhost:9200",
    "WAZUH_INDEXER_USERNAME": "soc-reader",
    "WAZUH_INDEXER_PASSWORD": "sup3r-s3cret-value",
    "WAZUH_INDEXER_VERIFY_TLS": "false",
}


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text

    def json(self):
        return self._payload


class FakeSession:
    """Records every request and replays queued responses."""

    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []
        self.headers = {}

    def _next(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        if not self.responses:
            return FakeResponse(200, {"hits": {"hits": []}})
        return self.responses.pop(0)

    def get(self, url, **kwargs):
        return self._next("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self._next("POST", url, **kwargs)


def hits(*docs):
    return {"hits": {"total": {"value": len(docs)}, "hits": [{"_source": d} for d in docs]}}


# ---------------------------------------------------------------------------
# Configuration: environment only, never a file, never a flag
# ---------------------------------------------------------------------------
def test_config_reads_environment_only():
    config = WazuhConfig.from_env(dict(ENV))
    assert config.username == "soc-reader"
    assert config.password == "sup3r-s3cret-value"
    assert config.base_url == "https://localhost:9200"
    assert config.index_pattern == "wazuh-alerts-*"
    assert config.has_credentials is True


def test_config_rejects_an_invalid_url():
    with pytest.raises(WazuhConfigError):
        WazuhConfig.from_env({"WAZUH_INDEXER_URL": "localhost:9200"})


def test_config_reports_missing_credentials_instead_of_guessing():
    config = WazuhConfig.from_env({"WAZUH_INDEXER_URL": "https://localhost:9200"})
    assert config.has_credentials is False
    assert config.password == ""


def test_password_never_leaks_in_repr_or_public_dict():
    config = WazuhConfig.from_env(dict(ENV))
    for text in (repr(config), str(config.public_dict())):
        assert "sup3r-s3cret-value" not in text
    assert config.public_dict()["password"] == REDACTED
    assert "sup3r" not in repr(config)


def test_auth_error_message_hides_credentials():
    session = FakeSession([FakeResponse(401, {"error": "unauthorized"}, text="unauthorized")])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    with pytest.raises(WazuhAuthError) as excinfo:
        client.ping()
    message = str(excinfo.value)
    assert "sup3r-s3cret-value" not in message
    assert "401" in message
    assert "WAZUH_INDEXER_USERNAME" in message


def test_error_text_scrubs_the_password_even_if_the_server_echoes_it():
    error = WazuhAuthError("server said: sup3r-s3cret-value", "sup3r-s3cret-value")
    assert "sup3r-s3cret-value" not in str(error)
    assert REDACTED in str(error)


def test_redaction_helpers_mask_secrets():
    headers = redact_headers({"Authorization": "Basic abc123", "Accept": "application/json"})
    assert "abc123" not in str(headers)
    assert headers["Accept"] == "application/json"
    assert "pass" not in redact_url("https://user:pass@localhost:9200/wazuh-alerts-*")
    assert redact_url("https://localhost:9200") == "https://localhost:9200"


# ---------------------------------------------------------------------------
# TLS policy
# ---------------------------------------------------------------------------
def test_localhost_may_skip_verification_with_a_warning():
    config = WazuhConfig.from_env(dict(ENV))
    assert config.is_local is True
    assert config.verify is False
    assert config.tls_verified is False
    assert config.enforce_tls_policy() is None


def test_remote_host_refuses_disabled_verification():
    env = dict(ENV, WAZUH_INDEXER_URL="https://wazuh.example.com:9200")
    with pytest.raises(WazuhConfigError):
        WazuhConfig.from_env(env)


def test_remote_host_allows_insecure_only_with_explicit_opt_in():
    env = dict(ENV, WAZUH_INDEXER_URL="https://wazuh.example.com:9200",
               WAZUH_INDEXER_ALLOW_INSECURE_TLS="true")
    config = WazuhConfig.from_env(env)
    assert config.enforce_tls_policy() is None


def test_verified_tls_is_preferred_for_remote_hosts():
    env = dict(ENV, WAZUH_INDEXER_URL="https://wazuh.example.com:9200",
               WAZUH_INDEXER_VERIFY_TLS="true")
    config = WazuhConfig.from_env(env)
    assert config.verify is True
    assert config.tls_verified is True


def test_ca_certificate_is_used_when_supplied():
    env = dict(ENV, WAZUH_INDEXER_CA_CERT="/etc/wazuh/ca.pem")
    config = WazuhConfig.from_env(env)
    assert config.verify == "/etc/wazuh/ca.pem"
    assert config.tls_verified is True


# ---------------------------------------------------------------------------
# Transport security messaging
# ---------------------------------------------------------------------------
def test_uses_tls_reflects_the_url_scheme():
    assert WazuhConfig.from_env(dict(ENV)).uses_tls is True
    http = dict(ENV, WAZUH_INDEXER_URL="http://localhost:9200")
    assert WazuhConfig.from_env(http).uses_tls is False


def test_plaintext_http_is_reported_as_unencrypted_not_merely_unverified(caplog):
    """An http:// endpoint sends the password in clear text.

    It must not be described with the milder "verification disabled" warning,
    which wrongly claims the traffic is encrypted.
    """
    env = dict(ENV, WAZUH_INDEXER_URL="http://localhost:9200")
    client = WazuhIndexClient(WazuhConfig.from_env(env))
    with caplog.at_level(logging.WARNING):
        client._warn_tls()

    records = [r for r in caplog.records if "http://localhost:9200" in r.getMessage()]
    assert records, "the plaintext endpoint must be reported"
    message = records[0].getMessage()
    assert records[0].levelno == logging.ERROR
    assert "PLAINTEXT" in message
    assert "Traffic is encrypted" not in message


def test_https_without_verification_keeps_the_encryption_warning(caplog):
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)))
    with caplog.at_level(logging.WARNING):
        client._warn_tls()

    message = "\n".join(r.getMessage() for r in caplog.records)
    assert "Traffic is encrypted" in message
    assert "PLAINTEXT" not in message


def test_password_never_appears_in_the_transport_warnings(caplog):
    for url in ("https://localhost:9200", "http://localhost:9200"):
        client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV, WAZUH_INDEXER_URL=url)))
        with caplog.at_level(logging.DEBUG):
            client._warn_tls()
        assert "sup3r-s3cret-value" not in "\n".join(
            r.getMessage() for r in caplog.records)
        caplog.clear()


# ---------------------------------------------------------------------------
# Bounded queries
# ---------------------------------------------------------------------------
def test_time_range_is_bounded_to_seven_days():
    start, end = build_time_range(minutes=60, now=datetime(2026, 3, 1, 12, tzinfo=timezone.utc))
    assert end - start == timedelta(minutes=60)
    with pytest.raises(WazuhQueryError):
        build_time_range(minutes=8 * 24 * 60)


def test_query_filters_agent_window_level_and_event_id():
    start = datetime(2026, 3, 1, 11, tzinfo=timezone.utc)
    end = datetime(2026, 3, 1, 12, tzinfo=timezone.utc)
    body = build_alert_query(agent_id="001", start=start, end=end, size=50, level=5,
                             event_id=4625)
    filters = body["query"]["bool"]["filter"]
    assert any("001" in json.dumps(f) for f in filters)
    assert any("rule.level" in json.dumps(f) for f in filters)
    assert any("4625" in json.dumps(f) for f in filters)
    assert any("range" in f and "timestamp" in f["range"] for f in filters)
    assert body["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
    assert body["size"] == 50


def test_size_is_capped_and_validated():
    assert build_alert_query(size=MAX_SIZE * 10)["size"] == MAX_SIZE
    with pytest.raises(WazuhQueryError):
        build_alert_query(size=0)
    with pytest.raises(WazuhQueryError):
        build_alert_query(size="not-a-number")


# ---------------------------------------------------------------------------
# Client behaviour against mocked HTTP
# ---------------------------------------------------------------------------
def test_search_returns_source_documents():
    session = FakeSession([FakeResponse(200, hits({"rule": {"id": 1}, "agent": {"id": "001"}}))])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    alerts = client.search_alerts(agent_id="001", minutes=60)
    assert alerts == [{"rule": {"id": 1}, "agent": {"id": "001"}}]
    call = session.calls[0]
    assert call["url"].startswith("https://localhost:9200/wazuh-alerts-*")
    assert call["method"] == "POST"


def test_successful_ping_reports_cluster_info():
    session = FakeSession([FakeResponse(200, {"name": "wazuh-cluster",
                                               "cluster_name": "wazuh-cluster",
                                               "version": {"number": "4.9.0"},
                                               "tagline": "You are talking to Wazuh"})])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    info = client.ping()
    assert info["connection"] == "OK"
    assert info["cluster_name"] == "wazuh-cluster"
    assert info["version"] == "4.9.0"
    assert "sup3r-s3cret-value" not in str(info)
    client.check_connection()


def test_connection_failure_is_reported_clearly():
    def boom(*a, **kw):
        raise requests.exceptions.ConnectionError("connection refused")

    session = FakeSession()
    session.get = boom
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    with pytest.raises(WazuhConnectionError) as excinfo:
        client.ping()
    assert "WAZUH_INDEXER_URL" in str(excinfo.value)
    assert "sup3r-s3cret-value" not in str(excinfo.value)


def test_timeout_is_reported_as_a_connection_error():
    def boom(*a, **kw):
        raise requests.exceptions.Timeout("too slow")

    session = FakeSession()
    session.get = boom
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    with pytest.raises(WazuhConnectionError):
        client.ping()


def test_invalid_response_is_reported_as_a_query_error():
    session = FakeSession([FakeResponse(200, {"unexpected": True})])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    with pytest.raises(WazuhQueryError):
        client.search_alerts(minutes=60)


def test_malformed_json_response_is_reported_as_a_query_error():
    """A non-JSON body (e.g. an HTML error page) must not be parsed as alerts."""

    class MalformedResponse(FakeResponse):
        def json(self):
            raise ValueError("Expecting value: line 1 column 1 (char 0)")

    session = FakeSession([MalformedResponse(200, None, text="<html>error</html>")])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    with pytest.raises(WazuhQueryError) as excinfo:
        client.search_alerts(minutes=60)
    assert "non-JSON" in str(excinfo.value)
    assert "sup3r-s3cret-value" not in str(excinfo.value)


def test_empty_result_set_is_returned_as_an_empty_list():
    session = FakeSession([FakeResponse(200, {"hits": {"total": {"value": 0}, "hits": []}})])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    assert client.fetch_recent_alerts(agent_id="001", minutes=30, size=100) == []


def test_hits_without_a_source_document_are_skipped():
    payload = {"hits": {"hits": [{"_source": {"rule": {"id": "60101"}}}, {"_id": "no-source"}]}}
    session = FakeSession([FakeResponse(200, payload)])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    assert client.search_alerts(minutes=60) == [{"rule": {"id": "60101"}}]


def test_agent_identity_is_none_when_telemetry_does_not_report_it():
    """A missing agent name/IP must stay None - it is never invented."""
    session = FakeSession([FakeResponse(200, hits({"rule": {"id": "60101"}, "timestamp": "x"}))])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    info = client.resolve_agent("001", window_minutes=30)
    assert info["id"] == "001"
    assert info["name"] is None
    assert info["ip"] is None
    assert info["version"] is None
    assert info["resolved"] is False


def test_agent_identity_uses_the_canonical_wazuh_agent_keys():
    document = {"agent": {"id": "001", "name": "Abhii0079", "ip": "192.168.244.131",
                          "version": "Wazuh v4.9.0"},
                "timestamp": "2026-03-01T12:00:00.000Z"}
    session = FakeSession([FakeResponse(200, hits(document))])
    client = WazuhIndexClient(WazuhConfig.from_env(dict(ENV)), session=session)
    info = client.resolve_agent("001", window_minutes=30)
    # Mirrors the raw Wazuh agent sub-document, so the dry-run summary and the
    # report both read the same keys the telemetry itself uses.
    assert set(info) == {"id", "name", "ip", "version", "os", "last_seen", "resolved"}
    assert info["name"] == "Abhii0079"
    assert info["ip"] == "192.168.244.131"
    assert info["last_seen"] == "2026-03-01T12:00:00.000Z"
    assert info["resolved"] is True


# ---------------------------------------------------------------------------
# .env loading (section 20): the secret must reach the config, never the output
# ---------------------------------------------------------------------------
DOTENV_VARS = (
    "WAZUH_INDEXER_URL",
    "WAZUH_INDEXER_USERNAME",
    "WAZUH_INDEXER_PASSWORD",
    "WAZUH_INDEXER_VERIFY_TLS",
    "WAZUH_INDEXER_INDEX",
    "WAZUH_INDEXER_CA_CERT",
    "WAZUH_INDEXER_TIMEOUT",
    "WAZUH_INDEXER_ALLOW_INSECURE_TLS",
)
DOTENV_SECRET = "dotenv-only-secret-value"


def test_configuration_loads_from_a_dotenv_file_without_exposing_the_secret(
        tmp_path, monkeypatch, caplog):
    # monkeypatch records the pre-test state and restores it on teardown, so the
    # values load_dotenv() injects cannot leak into other tests.
    for name in DOTENV_VARS:
        monkeypatch.delenv(name, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "WAZUH_INDEXER_URL=https://localhost:9200\n"
        "WAZUH_INDEXER_USERNAME=dotenv-reader\n"
        f"WAZUH_INDEXER_PASSWORD={DOTENV_SECRET}\n"
        "WAZUH_INDEXER_VERIFY_TLS=false\n",
        encoding="utf-8",
    )

    assert load_dotenv_file(str(env_file)) is True
    assert os.environ["WAZUH_INDEXER_PASSWORD"] == DOTENV_SECRET

    with caplog.at_level(logging.DEBUG):
        config = WazuhConfig.from_env()
        client = WazuhIndexClient(config)

    # The configuration really came from the file.
    assert config.base_url == "https://localhost:9200"
    assert config.username == "dotenv-reader"
    assert config.password == DOTENV_SECRET
    assert config.has_credentials is True
    assert config.index_pattern == "wazuh-alerts-*"

    # ...but the secret is absent from every rendering and from the logs.
    assert DOTENV_SECRET not in caplog.text
    assert DOTENV_SECRET not in repr(config)
    assert DOTENV_SECRET not in str(config)
    assert DOTENV_SECRET not in str(config.public_dict())
    assert config.public_dict()["password"] == REDACTED

    # requests applies HTTP Basic auth at send time through session.auth, so no
    # Authorization header is ever materialised in the loggable header set.
    log_headers = client.headers_for_log()
    assert DOTENV_SECRET not in str(log_headers)
    assert "Authorization" not in log_headers


def test_a_real_environment_variable_wins_over_the_dotenv_file(tmp_path, monkeypatch):
    for name in DOTENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WAZUH_INDEXER_USERNAME", "exported-user")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", DOTENV_SECRET)

    env_file = tmp_path / ".env"
    env_file.write_text("WAZUH_INDEXER_USERNAME=from-file\n", encoding="utf-8")
    assert load_dotenv_file(str(env_file)) is True

    config = WazuhConfig.from_env()
    assert config.username == "exported-user", "an exported value must not be overwritten"


def test_a_missing_dotenv_file_is_not_fatal(tmp_path):
    assert load_dotenv_file(str(tmp_path / "does-not-exist.env")) is False


def test_a_utf8_bom_dotenv_file_is_still_read(tmp_path, monkeypatch):
    """Notepad saves .env as UTF-8 *with* BOM; the first variable must survive."""
    for name in DOTENV_VARS:
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "WAZUH_INDEXER_URL=https://localhost:9200\n"
        "WAZUH_INDEXER_USERNAME=notepad-user\n"
        f"WAZUH_INDEXER_PASSWORD={DOTENV_SECRET}\n",
        encoding="utf-8-sig",
    )
    assert load_dotenv_file(str(env_file)) is True
    config = WazuhConfig.from_env()
    assert config.base_url == "https://localhost:9200"
    assert config.username == "notepad-user"
    assert config.password == DOTENV_SECRET
    assert DOTENV_SECRET not in repr(config)


def test_no_wazuh_credential_is_hard_coded_in_the_shipped_source():
    """Acceptance check: the password never appears in a non-test source file."""
    root = Path(__file__).resolve().parent.parent
    offenders = []
    for path in root.rglob("*.py"):
        parts = path.relative_to(root).parts
        if parts[0] in ("tests", ".venv", "venv") or "__pycache__" in parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if "WAZUH_INDEXER_PASSWORD" in line:
                # An assignment from the environment is fine; a literal is not.
                assignment = line.split("=", 1)[1].strip() if "=" in line else ""
                if assignment not in ("", "None", "os.environ", '""', "''") \
                        and not assignment.startswith(("os.environ", "env.get", "str(", "_env")):
                    offenders.append(f"{path.name}: {line.strip()}")
    assert offenders == []


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    "2026-03-01T12:00:00.000Z",
    "2026-03-01T12:00:00+00:00",
    "2026-03-01T12:00:00.123456Z",
])
def test_parse_timestamp_accepts_common_shapes(value):
    parsed = parse_timestamp(value)
    assert parsed is not None and parsed.tzinfo is not None


@pytest.mark.parametrize("value", [None, "", "not-a-timestamp"])
def test_parse_timestamp_returns_none_for_unusable_input(value):
    assert parse_timestamp(value) is None


def test_parse_timestamp_accepts_epoch_numbers():
    parsed = parse_timestamp(12345)
    assert parsed is not None and parsed.tzinfo is not None
    assert parsed.year == 1970


def test_format_timestamp_is_iso_with_an_explicit_offset():
    text = format_timestamp(datetime(2026, 3, 1, 12, tzinfo=timezone.utc))
    assert text.startswith("2026-03-01T12:00:00")
    assert text.endswith("+00:00") or text.endswith("Z")


import json  # noqa: E402  (used by the query assertions above)
