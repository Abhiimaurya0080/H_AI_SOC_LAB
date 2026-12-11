"""Wazuh Indexer client: HTTPS + HTTP Basic authentication, safe alert search.

Design constraints (production-style, credential-safe)
-----------------------------------------------------
* **Credentials come from the environment only.**  ``WazuhIndexClient`` never
  embeds a username, password, API key or token.  Copy ``.env.example`` to
  ``.env`` and export the values; ``.env`` is git-ignored.
* **No secret reaches a log, an exception, a report or a test assertion.**
  ``WazuhConfig.__repr__``/``public_dict()`` redact the password, Authorization
  headers are redacted by :func:`redact_headers`, and every exception is passed
  through :func:`redact_text` so a password echoed back by a remote server can
  never be surfaced.
* **TLS verification is explicit.**  The stock Wazuh Docker deployment uses a
  self-signed certificate, so ``WAZUH_INDEXER_VERIFY_TLS=false`` is the local
  development default - but disabling verification against a **non-local** host
  is refused unless ``WAZUH_INDEXER_ALLOW_INSECURE_TLS`` is explicitly set.
* **Searches are bounded.**  ``size`` is clamped, the time window is capped and
  results are sorted by ``timestamp`` descending.  There is no "fetch
  everything" path.

The client returns Wazuh alert documents exactly as the indexer stored them;
no key is renamed, removed or rewritten.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence
from urllib.parse import urlparse

import requests
from requests.auth import HTTPBasicAuth

logger = logging.getLogger("wazuh_client")

# ---------------------------------------------------------------------------
# Defaults (development-friendly, credential-free)
# ---------------------------------------------------------------------------
DEFAULT_INDEXER_URL = "https://localhost:9200"
DEFAULT_INDEX_PATTERN = "wazuh-alerts-*"
DEFAULT_AGENT_ID = "001"
DEFAULT_MINUTES = 30
DEFAULT_SIZE = 100
MIN_SIZE = 1
MAX_SIZE = 1000
DEFAULT_TIMEOUT = 30.0
MAX_WINDOW = timedelta(days=7)

LOCAL_HOSTS = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "host.docker.internal",
    "wazuh.indexer",
    "wazuh-manager",
}

#: Fields the indexer may use for the agent id, across Wazuh versions.
AGENT_ID_FIELDS = ("agent.id", "agent.id.keyword")

#: Fields that may carry the Windows event id in ``wazuh-alerts-*``.
WINDOWS_EVENT_ID_FIELDS = (
    "rule.eventid",
    "rule.eventid.keyword",
    "rule.event_id",
    "rule.event_id.keyword",
    "data.winlog.event_id",
    "data.winlog.event_id.keyword",
    "sysmon.event_id",
    "sysmon.event_id.keyword",
)

REDACTED = "***REDACTED***"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class WazuhError(Exception):
    """Base class for every Wazuh ingestion error.

    ``secret`` is scrubbed from the rendered message so a password can never be
    leaked through an exception even if the remote server echoes it back.
    """

    def __init__(self, message: str, *secrets: Optional[str]) -> None:
        super().__init__(redact_text(message, *secrets))
        self._secrets = tuple(s for s in secrets if s)


class WazuhConfigError(WazuhError):
    """Invalid or incomplete configuration (missing env vars, unsafe TLS...)."""


class WazuhAuthError(WazuhError):
    """The indexer rejected the supplied credentials (HTTP 401/403)."""


class WazuhConnectionError(WazuhError):
    """The indexer could not be reached (DNS, refused, TLS handshake...)."""


class WazuhTimeoutError(WazuhConnectionError):
    """The indexer did not answer within the configured timeout."""


class WazuhQueryError(WazuhError):
    """The indexer answered with something that is not a usable search result."""


# ---------------------------------------------------------------------------
# Redaction helpers
# ---------------------------------------------------------------------------
def redact_text(text: Any, *secrets: Optional[str]) -> str:
    """Return ``text`` with every non-empty secret replaced by ``***REDACTED***``."""
    out = str(text)
    for secret in secrets:
        if secret and len(str(secret)) >= 3:
            out = out.replace(str(secret), REDACTED)
    return out


def redact_headers(headers: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    """Copy ``headers`` with every credential-bearing value redacted."""
    if not headers:
        return {}
    sensitive = {"authorization", "proxy-authorization", "x-api-key", "apikey",
                 "x-apikey", "cookie", "security"}
    out: dict[str, Any] = {}
    for key, value in headers.items():
        if str(key).lower() in sensitive:
            scheme = str(value).split(" ", 1)[0] if " " in str(value) else ""
            out[key] = f"{scheme} {REDACTED}".strip() if scheme else REDACTED
        else:
            out[key] = value
    return out


def redact_url(url: str) -> str:
    """Strip any ``user:password@`` credentials embedded in a URL."""
    try:
        parts = urlparse(str(url))
    except ValueError:
        return REDACTED
    if not parts.netloc or "@" not in parts.netloc:
        return str(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    return str(parts._replace(netloc=host))


# ---------------------------------------------------------------------------
# Timestamp helpers (Wazuh emits 'YYYY-MM-DDTHH:MM:SS.sss+0000')
# ---------------------------------------------------------------------------
_TS_RE = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:[.,](?P<frac>\d+))?\s*(?P<tz>Z|z|[+-]\d{2}:?\d{2})?$"
)


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse a Wazuh/ISO-8601 timestamp into an aware UTC datetime.

    Returns ``None`` when the value cannot be parsed - a missing timestamp is
    reported as missing, never guessed.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return _as_utc(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
        if seconds > 1e11:  # epoch milliseconds
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    match = _TS_RE.match(text)
    if not match:
        try:
            return _as_utc(datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00")))
        except ValueError:
            return None
    frac = (match.group("frac") or "").ljust(6, "0")[:6]
    tz_token = match.group("tz")
    if tz_token in (None, "", "Z", "z"):
        tzinfo = timezone.utc
    else:
        token = tz_token if ":" in tz_token else f"{tz_token[:3]}:{tz_token[3:]}"
        try:
            tzinfo = datetime.fromisoformat(f"2000-01-01T00:00:00{token}").tzinfo
        except ValueError:
            tzinfo = timezone.utc
    try:
        parsed = datetime(
            int(match.group("y")), int(match.group("mo")), int(match.group("d")),
            int(match.group("h")), int(match.group("mi")), int(match.group("s")),
            int(frac or 0), tzinfo=tzinfo,
        )
    except ValueError:
        return None
    return _as_utc(parsed)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    """Render an aware datetime the way the Wazuh indexer expects it."""
    return _as_utc(value).isoformat(timespec="milliseconds")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_TRUE_VALUES = {"1", "true", "yes", "on", "y", "t"}
_FALSE_VALUES = {"0", "false", "no", "off", "n", "f", ""}


def _env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    value = str(raw).strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    raise WazuhConfigError(
        f"{name} must be a boolean value (true/false), got {raw!r}"
    )


def _env_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise WazuhConfigError(f"{name} must be a number, got {raw!r}") from None
    if value <= 0:
        raise WazuhConfigError(f"{name} must be greater than 0, got {value}")
    return value


@dataclass(frozen=True)
class WazuhConfig:
    """Connection settings for one Wazuh Indexer.

    The password is held as a private attribute so that ``repr()`` and
    ``dataclasses.asdict()``-style debugging never print it.
    """

    url: str = DEFAULT_INDEXER_URL
    username: str = ""
    password: str = field(default="", repr=False)  # type: ignore[valid-type]
    verify_tls: bool = False
    ca_cert: Optional[str] = None
    timeout: float = DEFAULT_TIMEOUT
    index_pattern: str = DEFAULT_INDEX_PATTERN
    allow_insecure_tls: bool = False

    # -- derived ----------------------------------------------------------
    @property
    def base_url(self) -> str:
        return str(self.url).rstrip("/")

    @property
    def host(self) -> str:
        try:
            return (urlparse(self.base_url).hostname or "").lower()
        except ValueError:
            return ""

    @property
    def is_local(self) -> bool:
        host = self.host
        if not host:
            return False
        return host in LOCAL_HOSTS or host.endswith(".localhost") or host.endswith(".local")

    @property
    def uses_tls(self) -> bool:
        """True when the Indexer URL is https, i.e. the transport is encrypted.

        Separate from :attr:`verify_tls`: turning verification *off* still leaves
        an https connection encrypted, whereas an ``http://`` URL is plaintext
        no matter what the verification flag says.
        """
        try:
            return urlparse(self.base_url).scheme == "https"
        except ValueError:
            return False

    @property
    def verify(self) -> Any:
        """Value handed to ``requests``: a CA bundle path, or a bool."""
        if self.ca_cert:
            return self.ca_cert
        return bool(self.verify_tls)

    @property
    def has_credentials(self) -> bool:
        return bool(self.username) and bool(self.password)

    @property
    def tls_verified(self) -> bool:
        return bool(self.verify_tls or self.ca_cert)

    # -- safety -----------------------------------------------------------
    def enforce_tls_policy(self) -> Optional[str]:
        """Refuse unsafe TLS configuration; return a warning message or None.

        TLS verification may be disabled for a local development deployment
        (the Wazuh Docker image uses a self-signed certificate).  Disabling it
        for any other host must be requested explicitly, so verification is
        never turned off silently.
        """
        if self.tls_verified or self.is_local or self.allow_insecure_tls:
            return None
        raise WazuhConfigError(
            f"TLS verification is disabled for non-local host '{self.host}'. "
            "Enable verification (WAZUH_INDEXER_VERIFY_TLS=true or "
            "WAZUH_INDEXER_CA_CERT=/path/to/ca.pem) or set "
            "WAZUH_INDEXER_ALLOW_INSECURE_TLS=true to override deliberately."
        )

    # -- env --------------------------------------------------------------
    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None,
                 overrides: Optional[Mapping[str, Any]] = None) -> "WazuhConfig":
        """Build a config from environment variables (optionally ``.env``)."""
        if env is None:
            # Only meaningful when the real environment is the source: an
            # explicitly supplied mapping is the caller's sole authority.
            load_dotenv_file()
        env = os.environ if env is None else env

        url = str(env.get("WAZUH_INDEXER_URL") or env.get("WAZUH_INDEXER") or DEFAULT_INDEXER_URL).strip()
        scheme = (urlparse(url).scheme or "").lower()
        if scheme not in ("http", "https"):
            raise WazuhConfigError(
                f"WAZUH_INDEXER_URL must start with http:// or https:// (got {url!r})"
            )
        if not urlparse(url).netloc:
            raise WazuhConfigError(f"WAZUH_INDEXER_URL is missing a host: {url!r}")

        config = cls(
            url=url.rstrip("/"),
            username=str(env.get("WAZUH_INDEXER_USERNAME") or ""),
            password=str(env.get("WAZUH_INDEXER_PASSWORD") or ""),
            # Local development default: the Wazuh Docker image is self-signed.
            verify_tls=_env_bool(env, "WAZUH_INDEXER_VERIFY_TLS", False),
            ca_cert=(str(env.get("WAZUH_INDEXER_CA_CERT") or "").strip() or None),
            timeout=_env_float(env, "WAZUH_INDEXER_TIMEOUT", DEFAULT_TIMEOUT),
            index_pattern=str(
                env.get("WAZUH_INDEXER_INDEX") or env.get("WAZUH_INDEX_PATTERN") or DEFAULT_INDEX_PATTERN
            ).strip() or DEFAULT_INDEX_PATTERN,
            allow_insecure_tls=_env_bool(env, "WAZUH_INDEXER_ALLOW_INSECURE_TLS", False),
        )
        if overrides:
            config = replace_config(config, overrides)
        config.enforce_tls_policy()
        return config

    # -- redaction --------------------------------------------------------
    def public_dict(self) -> dict[str, Any]:
        """A dict safe to log or attach to a report (no password)."""
        return {
            "url": redact_url(self.base_url),
            "username": self.username,
            "password": REDACTED if self.password else "",
            "has_credentials": self.has_credentials,
            "verify_tls": bool(self.verify_tls),
            "ca_cert": self.ca_cert,
            "tls_verified": self.tls_verified,
            "timeout": self.timeout,
            "index_pattern": self.index_pattern,
        }

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return (
            f"WazuhConfig(url={redact_url(self.base_url)!r}, username={self.username!r}, "
            f"password={'***' if self.password else ''!r}, verify_tls={bool(self.verify_tls)}, "
            f"ca_cert={self.ca_cert!r}, timeout={self.timeout}, "
            f"index_pattern={self.index_pattern!r})"
        )

    __str__ = __repr__


def replace_config(config: WazuhConfig, overrides: Mapping[str, Any]) -> WazuhConfig:
    """Return a copy of ``config`` with non-``None`` ``overrides`` applied."""
    from dataclasses import replace

    clean = {k: v for k, v in overrides.items() if v is not None and hasattr(config, k)}
    return replace(config, **clean) if clean else config


def find_dotenv_file(start: Optional[str] = None) -> Optional[str]:
    """Locate a ``.env`` file by walking up from ``start`` (default: the CWD).

    ``python-dotenv``'s own ``find_dotenv()`` walks up from the *calling frame's
    file*, which means an unrelated ancestor directory can silently supply
    credentials - a test running in a temporary directory would still pick up
    the repository's real ``.env``.  Discovery is therefore done here, anchored
    on the working directory the operator actually chose, which is the same
    convention git and docker-compose use.

    Returns the first existing ``.env`` path, or ``None``.
    """
    try:
        base = Path(start).resolve() if start else Path.cwd()
    except OSError:
        return None
    for directory in (base, *base.parents):
        candidate = directory / ".env"
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def load_dotenv_file(dotenv_path: Optional[str] = None) -> bool:
    """Load a ``.env`` file into ``os.environ``; return True if one was read.

    With no ``dotenv_path`` a ``.env`` is discovered from the working directory
    upwards (see :func:`find_dotenv_file`).  Real environment variables always
    win: dotenv is called with ``override=False``, so an exported value is never
    replaced by the file.  The import is optional so the project keeps working
    without python-dotenv, and a missing or broken ``.env`` is ignored instead of
    being fatal.
    """
    try:
        from dotenv import load_dotenv  # type: ignore
    except Exception:  # noqa: BLE001 - optional dependency
        return False
    path = dotenv_path if dotenv_path is not None else find_dotenv_file()
    if not path:
        return False
    try:
        # utf-8-sig transparently accepts both a plain UTF-8 file and one saved
        # with a BOM, which is what Windows Notepad writes by default. Without
        # it the first variable of a BOM'd .env is silently dropped and the
        # pipeline falls back to defaults with no warning.
        return bool(load_dotenv(dotenv_path=path, override=False,
                                encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001 - a broken .env must not break the CLI
        return False


# ---------------------------------------------------------------------------
# Query building
# ---------------------------------------------------------------------------
def _any_term(fields: Sequence[str], value: str) -> dict[str, Any]:
    """Match ``value`` against the first usable keyword field."""
    return {
        "bool": {
            "should": [{"term": {field: value}} for field in fields],
            "minimum_should_match": 1,
        }
    }


def build_time_range(minutes: int = DEFAULT_MINUTES,
                     start: Optional[Any] = None,
                     end: Optional[Any] = None,
                     now: Optional[datetime] = None) -> tuple[datetime, datetime]:
    """Resolve a bounded ``[start, end]`` UTC window.

    A window is always bounded: a caller can narrow it but never remove the cap.
    """
    if minutes is not None and int(minutes) <= 0:
        raise WazuhQueryError(f"minutes must be greater than 0, got {minutes!r}")
    reference = _as_utc(now) if now else datetime.now(timezone.utc)

    end_dt = parse_timestamp(end) if end is not None else reference
    if end_dt is None:
        raise WazuhQueryError(f"unparseable end timestamp: {end!r}")
    if start is not None:
        start_dt = parse_timestamp(start)
        if start_dt is None:
            raise WazuhQueryError(f"unparseable start timestamp: {start!r}")
    else:
        start_dt = end_dt - timedelta(minutes=int(minutes or DEFAULT_MINUTES))

    if start_dt > end_dt:
        raise WazuhQueryError("start timestamp must not be after end timestamp")
    if (end_dt - start_dt) > MAX_WINDOW:
        raise WazuhQueryError(
            f"refusing to query more than {int(MAX_WINDOW.total_seconds() // 3600)} hours "
            "of telemetry in one request; narrow the window"
        )
    return start_dt, end_dt


def build_alert_query(agent_id: Optional[str] = None,
                      start: Optional[datetime] = None,
                      end: Optional[datetime] = None,
                      size: int = DEFAULT_SIZE,
                      level: Optional[int] = None,
                      event_id: Optional[Any] = None) -> dict[str, Any]:
    """Build the bounded, timestamp-descending ``wazuh-alerts-*`` search body."""
    if size is None:
        size = DEFAULT_SIZE
    try:
        size = int(size)
    except (TypeError, ValueError):
        raise WazuhQueryError(f"size must be an integer, got {size!r}") from None
    if size < MIN_SIZE:
        raise WazuhQueryError(f"size must be at least {MIN_SIZE}, got {size}")
    if size > MAX_SIZE:
        logger.warning("Requested size %s exceeds the %s cap; clamping.", size, MAX_SIZE)
        size = MAX_SIZE

    filters: list[dict[str, Any]] = []
    if agent_id not in (None, ""):
        filters.append(_any_term(AGENT_ID_FIELDS, str(agent_id)))
    if start is not None and end is not None:
        filters.append({
            "range": {
                "timestamp": {
                    "gte": format_timestamp(start),
                    "lte": format_timestamp(end),
                    "format": "strict_date_optional_time",
                }
            }
        })
    if level is not None:
        try:
            min_level = int(level)
        except (TypeError, ValueError):
            raise WazuhQueryError(f"level must be an integer, got {level!r}") from None
        filters.append({"range": {"rule.level": {"gte": min_level}}})
    if event_id not in (None, ""):
        filters.append(_any_term(WINDOWS_EVENT_ID_FIELDS, str(event_id)))

    return {
        "size": size,
        "track_total_hits": False,
        "_source": True,
        "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": filters}},
    }


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------
class WazuhIndexClient:
    """Minimal, credential-safe Wazuh Indexer client."""

    def __init__(self, config: Optional[WazuhConfig] = None,
                 session: Optional[requests.Session] = None,
                 env: Optional[Mapping[str, str]] = None) -> None:
        self.config = config or WazuhConfig.from_env(env)
        self.config.enforce_tls_policy()
        self._session = session or requests.Session()
        if self.config.has_credentials:
            self._session.auth = HTTPBasicAuth(self.config.username, self.config.password)
        self._session.verify = self.config.verify
        self._session.headers.update({
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "ai-soc-lab-wazuh-ingestor/1.0",
        })
        self._warn_tls()

    # -- helpers ---------------------------------------------------------
    def _warn_tls(self) -> None:
        if not self.config.uses_tls:
            # Separate and more serious than a verification failure: the
            # password is transmitted in clear text, and no TLS setting can
            # change that. Never let this read like a hardening warning.
            logger.error(
                "WAZUH_INDEXER_URL is '%s', a PLAINTEXT http:// endpoint. The Indexer "
                "username and password are sent unencrypted on every request and can be "
                "captured on the network. WAZUH_INDEXER_VERIFY_TLS does not encrypt "
                "anything. Use https:// (for example https://localhost:9200) instead.",
                self.config.base_url,
            )
            return
        if self.config.tls_verified:
            return
        scope = "local development host" if self.config.is_local else "non-local host (explicit override)"
        logger.warning(
            "TLS certificate verification is DISABLED for %s '%s'. Traffic is encrypted but "
            "the indexer identity is NOT verified. Use WAZUH_INDEXER_VERIFY_TLS=true or "
            "WAZUH_INDEXER_CA_CERT in production.",
            scope, self.config.host,
        )

    def headers_for_log(self) -> dict[str, Any]:
        """Redacted copy of the outgoing headers, safe to log."""
        return redact_headers(dict(self._session.headers))

    @property
    def base_url(self) -> str:
        return self.config.base_url

    def index_url(self, index: Optional[str] = None) -> str:
        return f"{self.base_url}/{index or self.config.index_pattern}/_search"

    # -- transport -------------------------------------------------------
    def _request(self, method: str, url: str, *, json_body: Optional[dict[str, Any]] = None,
                 timeout: Optional[float] = None) -> requests.Response:
        logger.debug("Wazuh request %s %s headers=%s", method, redact_url(url),
                     self.headers_for_log())
        try:
            if method == "GET":
                return self._session.get(url, timeout=timeout or self.config.timeout)
            return self._session.post(url, json=json_body,
                                      timeout=timeout or self.config.timeout)
        except requests.exceptions.Timeout as exc:
            raise WazuhTimeoutError(
                f"Wazuh indexer timed out after {timeout or self.config.timeout}s "
                f"({method} {redact_url(url)})", self.config.password
            ) from exc
        except requests.exceptions.SSLError as exc:
            raise WazuhConnectionError(
                "TLS handshake with the Wazuh indexer failed. For a self-signed local "
                "deployment set WAZUH_INDEXER_VERIFY_TLS=false, or point "
                "WAZUH_INDEXER_CA_CERT at the Wazuh root CA for a verified connection.",
                self.config.password,
            ) from exc
        except requests.exceptions.ConnectionError as exc:
            raise WazuhConnectionError(
                f"Cannot reach the Wazuh indexer at {redact_url(url)}. Is the Wazuh "
                "Docker stack running and is WAZUH_INDEXER_URL correct?",
                self.config.password,
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise WazuhError(
                f"Wazuh request failed ({method} {redact_url(url)}): "
                f"{redact_text(type(exc).__name__, self.config.password)}",
                self.config.password,
            ) from exc

    def _parse(self, response: requests.Response, context: str) -> dict[str, Any]:
        status = getattr(response, "status_code", 0)
        if status in (401, 403):
            raise WazuhAuthError(
                f"Wazuh indexer rejected the credentials for {context} (HTTP {status}). "
                "Verify WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD and that the "
                "user has read access to the alerts index.",
                self.config.password,
            )
        try:
            payload = response.json()
        except ValueError:
            content_type = ""
            headers = getattr(response, "headers", {}) or {}
            try:
                content_type = str(headers.get("Content-Type", ""))
            except Exception:  # noqa: BLE001
                content_type = ""
            raise WazuhQueryError(
                f"Wazuh indexer returned a non-JSON response for {context} "
                f"(HTTP {status}, content-type {content_type or 'unknown'}). "
                "A self-signed certificate that is not trusted by this client can also "
                "produce an empty/HTML body."
            ) from None
        if status >= 400:
            raise WazuhQueryError(
                f"Wazuh indexer returned HTTP {status} for {context}: "
                f"{_error_summary(payload, self.config.password)}"
            )
        if not isinstance(payload, dict):
            raise WazuhQueryError(
                f"Wazuh indexer returned a JSON {type(payload).__name__} for {context}; "
                "an object was expected"
            )
        return payload

    # -- public API ------------------------------------------------------
    def ping(self) -> dict[str, Any]:
        """Return cluster information, proving connectivity and credentials."""
        url = f"{self.base_url}/"
        response = self._request("GET", url)
        payload = self._parse(response, "the cluster-info request")
        return {
            "connection": "OK",
            "indexer_url": redact_url(self.base_url),
            "name": payload.get("name") or payload.get("cluster_name"),
            "cluster_name": payload.get("cluster_name"),
            "version": (payload.get("version") or {}).get("number")
            if isinstance(payload.get("version"), dict) else payload.get("version"),
            "tagline": payload.get("tagline"),
        }

    def check_connection(self) -> dict[str, Any]:
        """Alias of :meth:`ping` used by the ``--dry-run`` summary."""
        return self.ping()

    def search(self, body: Mapping[str, Any], index: Optional[str] = None,
               timeout: Optional[float] = None) -> dict[str, Any]:
        """Run one ``POST /<index>/_search`` and return the raw response body."""
        url = self.index_url(index)
        response = self._request("POST", url, json_body=dict(body), timeout=timeout)
        payload = self._parse(response, "the alert search")
        if not isinstance(payload.get("hits"), dict):
            raise WazuhQueryError(
                "Wazuh indexer response has no 'hits' object; the request may have "
                f"targeted the wrong index ({index or self.config.index_pattern!r})"
            )
        return payload

    def search_alerts(self, agent_id: Optional[str] = None,
                      minutes: int = DEFAULT_MINUTES,
                      size: int = DEFAULT_SIZE,
                      level: Optional[int] = None,
                      event_id: Optional[Any] = None,
                      start: Optional[Any] = None,
                      end: Optional[Any] = None,
                      index: Optional[str] = None) -> list[dict[str, Any]]:
        """Fetch recent alerts as raw Wazuh documents, newest first.

        ``agent_id=None`` (the default) places **no** ``agent.id`` filter, so
        alerts from every agent in the window are returned.  Pass an agent id to
        restrict the search to that agent.
        """
        start_dt, end_dt = build_time_range(minutes=minutes, start=start, end=end)
        body = build_alert_query(agent_id=agent_id, start=start_dt, end=end_dt,
                                 size=size, level=level, event_id=event_id)
        payload = self.search(body, index=index)
        return self.hits_to_alerts(payload)

    #: Primary entry point required by the pipeline.
    def fetch_recent_alerts(self, agent_id: Optional[str] = None,
                            minutes: int = DEFAULT_MINUTES,
                            size: int = DEFAULT_SIZE,
                            level: Optional[int] = None,
                            event_id: Optional[Any] = None,
                            start: Optional[Any] = None,
                            end: Optional[Any] = None,
                            index: Optional[str] = None) -> list[dict[str, Any]]:
        """Return up to ``size`` recent Wazuh alert documents.

        The documents are returned exactly as stored in the indexer: no field is
        renamed, removed, retyped or synthesised.  ``None`` is never substituted
        for a missing value inside the document.  ``agent_id=None`` returns alerts
        for every agent.
        """
        return self.search_alerts(agent_id=agent_id, minutes=minutes, size=size,
                                  level=level, event_id=event_id, start=start,
                                  end=end, index=index)

    def resolve_agent(self, agent_id: Optional[str] = None,
                      window_minutes: int = DEFAULT_MINUTES) -> dict[str, Any]:
        """Look up agent identity (name / IP / version) from real telemetry.

        The returned dict mirrors Wazuh's own ``agent`` sub-document
        (``id``/``name``/``ip``/``version``/``os``), so it matches both the raw
        alert documents and the rest of the pipeline.  Every field is ``None``
        when the indexer has not reported it; the pipeline must not invent an
        agent name.

        With ``agent_id=None`` no single agent was selected, so no lookup is
        performed and ``resolved`` is ``False``: an unfiltered run covers many
        agents and there is no one identity to report.
        """
        start_dt, end_dt = build_time_range(minutes=window_minutes)
        info: dict[str, Any] = {
            "id": agent_id,
            "name": None,
            "ip": None,
            "version": None,
            "os": None,
            "last_seen": None,
            "resolved": False,
        }
        if agent_id in (None, ""):
            # No agent filter: this run spans many agents, so there is no single
            # identity to resolve and nothing would be truthful to report.
            return info
        body = build_alert_query(agent_id=agent_id, start=start_dt, end=end_dt, size=1)
        payload = self.search(body)
        alerts = self.hits_to_alerts(payload)
        if not alerts:
            return info
        agent = alerts[0].get("agent")
        if not isinstance(agent, dict):
            agent = {}
        info["name"] = agent.get("name") or None
        info["ip"] = agent.get("ip") or None
        info["version"] = agent.get("version") or None
        info["os"] = (agent.get("os") or {}).get("full") if isinstance(agent.get("os"), dict) else None
        info["last_seen"] = alerts[0].get("timestamp") or None
        info["resolved"] = bool(info["name"] or info["ip"])
        return info

    def newest_alert(self, agent_id: Optional[str] = None,
                     index: Optional[str] = None) -> Optional[dict[str, Any]]:
        """The single most recent alert in the index, ignoring the time window.

        Used only to explain an empty result: when a windowed search finds
        nothing, "the newest alert is 8 hours old" tells the analyst whether the
        window is too narrow or the agent has genuinely stopped reporting. The
        lookup is still bounded (one document) and still sorted newest-first.
        """
        body = build_alert_query(agent_id=agent_id, size=1)
        try:
            payload = self.search(body, index=index)
        except WazuhError:
            return None
        alerts = self.hits_to_alerts(payload)
        return alerts[0] if alerts else None

    # -- payload helpers -------------------------------------------------
    @staticmethod
    def hits_to_alerts(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Extract ``_source`` documents from a search response, in order."""
        hits = (payload.get("hits") or {}).get("hits") or []
        alerts: list[dict[str, Any]] = []
        skipped = 0
        for hit in hits:
            if not isinstance(hit, Mapping):
                skipped += 1
                continue
            source = hit.get("_source")
            if isinstance(source, dict):
                alerts.append(source)
            else:
                skipped += 1
        if skipped:
            logger.warning("%d Wazuh hit(s) had no _source document and were skipped", skipped)
        return alerts


def _error_summary(payload: Any, secret: Optional[str]) -> str:
    """Short, redacted error description extracted from a JSON error body."""
    if isinstance(payload, Mapping):
        error = payload.get("error")
        if isinstance(error, Mapping):
            reason = error.get("reason") or error.get("type") or error
        else:
            reason = error
        if reason:
            return redact_text(json.dumps(reason, default=str)[:300], secret)
    return redact_text(json.dumps(payload, default=str)[:300], secret)


__all__ = [
    "WazuhConfig",
    "WazuhIndexClient",
    "WazuhError",
    "WazuhConfigError",
    "WazuhAuthError",
    "WazuhConnectionError",
    "WazuhTimeoutError",
    "WazuhQueryError",
    "build_alert_query",
    "build_time_range",
    "find_dotenv_file",
    "parse_timestamp",
    "format_timestamp",
    "redact_headers",
    "redact_text",
    "redact_url",
    "DEFAULT_INDEXER_URL",
    "DEFAULT_INDEX_PATTERN",
    "DEFAULT_AGENT_ID",
    "DEFAULT_MINUTES",
    "DEFAULT_SIZE",
    "MAX_SIZE",
    "MAX_WINDOW",
]
