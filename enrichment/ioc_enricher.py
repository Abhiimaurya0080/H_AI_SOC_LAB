import argparse
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("ioc_enricher")

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}(?:\b|$)|[a-fA-F0-9]{40}(?:\b|$)|[a-fA-F0-9]{64}(?:\b|$)")
DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE

)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
URL_RE = re.compile(r'\b(?:https?|ftp)://[^\s"\'<>]+')
FILE_RE = re.compile(r"\b[\w.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|scr|cpl|lnk)\b", re.IGNORECASE)

IOC_TYPES = (
    "IP", "Domain", "URL", "Hash",
    "Email", "File", "Process", "Path",
    "User", "Host"
)

_TYPE_ACTION = {
  "IP": "Review the IP, validate its reputation and event context, and consider firewall blocking only after analyst verification and approval.",
    "Domain": "Validate the domain and its role in the event; analyst review is required before any DNS or proxy control.",
    "URL": "Review the URL, verify its context and reputation, and assess whether any proxy or email-security action is justified.",
    "Hash": "Validate the hash with trusted threat intelligence and investigate matching endpoint files; analyst approval is required before any EDR action.",
    "File": "Verify the file and path, check its signature, and investigate endpoint execution; do not quarantine on name alone.",
    "Process": "Review process telemetry and parent/child activity on the endpoint.",
    "Path": "Verify the executable path and signature, then investigate endpoint execution.",
    "Email": "Review sender identity, message context, and supporting evidence before considering email-security controls.",
   "User": "Review authentication events, account ownership, and supporting evidence; consider an account disable only after analyst verification and approval.",
"Host": "Identify the asset owner and review endpoint telemetry; isolation requires analyst evidence and approval.",
}


def extract_iocs(text: str) -> dict[str, list[str]]:
    return {
        "ipv4": list(dict.fromkeys(IPV4_RE.findall(text))),
        "domain": list(dict.fromkeys(DOMAIN_RE.findall(text))),
        "hash": list(dict.fromkeys(HASH_RE.findall(text))),
        "email": list(dict.fromkeys(EMAIL_RE.findall(text))),
        "url": list(dict.fromkeys(URL_RE.findall(text))),
    }


def classify_ioc(value: str, hint: str = "") -> str:
    """Classify an IOC using value patterns and field context."""

    value = str(value).strip()
    hint = str(hint).strip().lower()

    if not value:
        return "Unknown"

    if hint in {"username", "user", "account"}:
        return "User"

    if hint in {"hostname", "host", "machine", "computer"}:
        return "Host"

    if hint == "process":
     return "File"

    if hint in {"path", "executable_path"}:
        return "Path"

    if URL_RE.fullmatch(value):
        return "URL"

    if EMAIL_RE.fullmatch(value):
        return "Email"

    if IPV4_RE.fullmatch(value):
        try:
            ipaddress.IPv4Address(value)
            return "IP"
        except ValueError:
            return "Unknown"

    if HASH_RE.fullmatch(value):
        return "Hash"

    if FILE_RE.fullmatch(value):
        return "File"

    if DOMAIN_RE.fullmatch(value):
        return "Domain"

    if hint in {"file", "image"}:
        return "File"

    return "Unknown"

def type_recommendation(ioc_type: str) -> str:
    return _TYPE_ACTION.get(ioc_type, "no standard containment action; review context")


def _public_network_value(value: str, kind: str) -> bool:
    """Only public network indicators may leave the environment for TI."""
    value = str(value).strip().rstrip(".").lower()
    if kind == "ip":
        try:
            return ipaddress.ip_address(value).is_global
        except ValueError:
            return False
    if kind == "domain":
        labels = value.split(".")
        reserved_suffixes = (".local", ".internal", ".lan", ".localhost", ".home",
                             ".corp", ".test", ".example", ".invalid")
        return (
            len(labels) >= 2
            and len(value) <= 253
            and all(DOMAIN_LABEL_RE.fullmatch(label) and len(label) <= 63 for label in labels)
            and bool(re.fullmatch(r"[a-z]{2,63}", labels[-1]))
            and not value.endswith(reserved_suffixes)
        )
    if kind == "hash":
        return len(value) in {32, 40, 64} and bool(re.fullmatch(r"[a-f0-9]+", value))
    return False


def _ti_candidates(event: dict[str, Any]) -> dict[str, list[str]]:
    """Extract only structured network destinations and hashes, never identities/raw text."""
    found: dict[str, list[str]] = {"ipv4": [], "domain": [], "hash": []}
    # These aliases are part of the repository's generic normalized schema.
    # Wazuh's curated IOC projection provides public values as an ``ipv4`` list.
    # Source IPs are retained only when explicitly structured and globally routable.
    ip_keys = {"source_ip", "src_ip", "src", "destination_ip", "dest_ip", "dst_ip",
               "dst", "dest", "destination.address", "destination.ip"}
    # ``domain`` by itself is common in Windows identity/event fields (for
    # example TargetDomainName / the AD account domain), so it is never a TI
    # candidate. Only fields that name a network destination or DNS question
    # may contribute domain indicators.
    domain_keys = {"destination_domain", "dest_domain", "dns_query", "query_name",
                   "question", "destinationhostname"}
    identity_domain_keys = {"domain", "targetdomainname", "accountdomain",
                            "userdomain", "logondomain", "machine_domain",
                            "ad_domain", "dns_domain"}
    hash_keys = {"file_hash", "hash", "sha256", "sha1", "md5"}
    identity_domains: set[str] = set()

    def visit(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                name = str(key).lower()
                if (isinstance(value, list) and name == "domain"
                        and obj.get("_wazuh_ioc_view") is True):
                    found["domain"].extend(
                        str(item).strip().lower() for item in value
                        if isinstance(item, (str, int, float))
                        and _public_network_value(str(item).strip(), "domain")
                    )
                elif isinstance(value, list) and name in {"ipv4", "hash"}:
                    kind = {"ipv4": "ip", "domain": "domain", "hash": "hash"}[name]
                    target = {"ipv4": "ipv4", "domain": "domain", "hash": "hash"}[name]
                    found[target].extend(
                        str(item).strip().lower() if kind != "ip" else str(item).strip()
                        for item in value
                        if isinstance(item, (str, int, float))
                        and _public_network_value(str(item).strip(), kind)
                    )
                elif isinstance(value, (str, int, float)):
                    text = str(value).strip()
                    if name in identity_domain_keys and _public_network_value(text, "domain"):
                        identity_domains.add(text.lower().rstrip("."))
                    if name in ip_keys and _public_network_value(text, "ip"):
                        found["ipv4"].append(text)
                    elif name in domain_keys and _public_network_value(text, "domain"):
                        found["domain"].append(text.lower())
                    elif name in hash_keys and _public_network_value(text, "hash"):
                        found["hash"].append(text.lower())
                else:
                    visit(value)
        elif isinstance(obj, list):
            for value in obj:
                visit(value)

    visit(event)
    found["domain"] = [domain for domain in found["domain"]
                        if not any(domain == internal or domain.endswith("." + internal)
                                   for internal in identity_domains)]
    return {key: list(dict.fromkeys(values)) for key, values in found.items()}


def _is_private_ip(value: str) -> bool:
    try:
        addr = __import__("ipaddress").ip_address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


# ---------------------------------------------------------------------------
# Cache + threat-intelligence providers (unchanged behavior, kept for compat)
# ---------------------------------------------------------------------------
class Cache:
    def __init__(self, cache_dir: str, ttl: float = 86400.0):
        self.cache_dir = cache_dir
        self.ttl = ttl
        os.makedirs(cache_dir, exist_ok=True)

    def _path(self, provider: str, value: str) -> str:
        key = hashlib.sha256(f"{provider}:{value}".encode()).hexdigest()
        return os.path.join(self.cache_dir, f"{provider}_{key}.json")

    def get(self, provider: str, value: str) -> dict[str, Any] | None:
        path = self._path(provider, value)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                entry = json.load(fh)
        except (json.JSONDecodeError, OSError):
            return None
        if time.time() - entry.get("fetched_at", 0) > self.ttl:
            return None
        return entry.get("payload")

    def put(self, provider: str, value: str, payload: dict[str, Any]) -> None:
        path = self._path(provider, value)
        entry = {"provider": provider, "value": value, "fetched_at": time.time(), "payload": payload}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(entry, fh, default=str)


def api_key(name: str) -> str | None:
    value = os.environ.get(name, "")
    return value or None


class AbuseIPDB:
    def __init__(self, api_key: str, cache: Cache, timeout: float = 30.0):
        self.api_key = api_key
        self.cache = cache
        self.timeout = timeout

    def check(self, ip: str) -> dict[str, Any]:
        cached = self.cache.get("abuseipdb", ip)
        if cached is not None:
            return cached
        payload: dict[str, Any] = {}
        try:
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                body = resp.json()
                data = body.get("data", {}) if isinstance(body, dict) else {}
                payload = data if isinstance(data, dict) else {}
            else:
                logger.warning("abuseipdb %s: HTTP %d", ip, resp.status_code)
                payload = {"error": f"HTTP {resp.status_code}"}
        except Exception as exc:
            logger.warning("abuseipdb %s: lookup failed: %s", ip, type(exc).__name__)
            payload = {"error": f"lookup failed: {type(exc).__name__}"}
        self.cache.put("abuseipdb", ip, payload)
        return payload


class VirusTotal:
    def __init__(self, api_key: str, cache: Cache, timeout: float = 30.0):
        self.api_key = api_key
        self.cache = cache
        self.timeout = timeout

    def check(self, value: str, kind: str, id_value: str) -> dict[str, Any]:
        cached = self.cache.get("virustotal", id_value)
        if cached is not None:
            return cached
        payload: dict[str, Any] = {}
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/{kind}/{id_value}",
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                body = resp.json()
                data = body.get("data", {}) if isinstance(body, dict) else {}
                if not isinstance(data, dict):
                    data = {}
                attributes = data.get("attributes", {})
                if not isinstance(attributes, dict):
                    attributes = {}
                stats = attributes.get("last_analysis_stats", {})
                payload = {"id": data.get("id"), "reputation": attributes.get("reputation"), "stats": stats}
            else:
                logger.warning("virustotal %s: HTTP %d", value, resp.status_code)
                payload = {"error": f"HTTP {resp.status_code}"}
        except Exception as exc:
            logger.warning("virustotal %s: lookup failed: %s", value, type(exc).__name__)
            payload = {"error": f"lookup failed: {type(exc).__name__}"}
        self.cache.put("virustotal", id_value, payload)
        return payload


def load_events(path: str) -> Iterable[dict[str, Any]]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                logger.warning("Skipping invalid JSON line in %s", path)


def _make_providers(args: argparse.Namespace, cache: Cache) -> dict[str, Any]:
    names = [p.strip().lower() for p in args.providers.split(",") if p.strip()]
    return make_providers(names, cache)


def make_providers(names: list[str], cache: Cache) -> dict[str, Any]:
    providers: dict[str, Any] = {}
    if "abuseipdb" in names:
        key = api_key("ABUSEIPDB_KEY")
        if not key:
            logger.warning("ABUSEIPDB_KEY not set; skipping abuseipdb")
        else:
            providers["abuseipdb"] = AbuseIPDB(key, cache)
    if "virustotal" in names:
        key = api_key("VT_API_KEY")
        if not key:
            logger.warning("VT_API_KEY not set; skipping virustotal")
        else:
            providers["virustotal"] = VirusTotal(key, cache)
    return providers


def run_enrichment(events: Iterable[dict[str, Any]], providers: dict[str, Any],
                   args, cache: Cache, annotate: bool = True) -> list[dict[str, Any]]:
    """Enrich events with threat-intelligence lookups.  Returns event list.

    When ``annotate`` is True the original behavior is preserved: every event
    receives an ``enrichment`` key (possibly empty).  Original event fields
    are never removed.
    """
    def safe_check(provider_name: str, check, value: str, *extra: Any) -> dict[str, Any]:
        try:
            result = check(value, *extra)
            return result if isinstance(result, dict) else {}
        except Exception as exc:
            logger.warning("%s lookup for %s failed: %s", provider_name, value, type(exc).__name__)
            return {"error": f"lookup failed: {type(exc).__name__}"}

    out: list[dict[str, Any]] = []
    for event in events:
        found = _ti_candidates(event)
        result: dict[str, Any] = {}
        if "abuseipdb" in providers and found["ipv4"]:
            result["abuseipdb"] = {
                ip: safe_check("abuseipdb", providers["abuseipdb"].check, ip)
                for ip in found["ipv4"]
            }
            if args.delay > 0:
                time.sleep(args.delay)
        if "virustotal" in providers:
            checks: dict[str, Any] = {}
            for ip in found["ipv4"]:
                checks[ip] = safe_check("virustotal", providers["virustotal"].check,
                                        ip, "ip_addresses", ip)
            for dom in found["domain"]:
                checks[dom] = safe_check("virustotal", providers["virustotal"].check,
                                         dom, "domains", dom)
            for h in found["hash"]:
                checks[h] = safe_check("virustotal", providers["virustotal"].check,
                                       h, "files", h)
            if checks:
                result["virustotal"] = checks
                if args.delay > 0:
                    time.sleep(args.delay)
        if annotate:
            event["enrichment"] = result
        out.append(event)
    return out


def merge_threat_intel(enrichment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Flatten per-event enrichment into a {value: {provider: payload}} map."""
    merged: dict[str, dict[str, Any]] = {}
    for provider, payloads in (enrichment or {}).items():
        if not isinstance(payloads, dict):
            continue
        for value, payload in payloads.items():
            merged.setdefault(value, {})[provider] = payload
    return merged


def ti_is_malicious(ti: dict[str, Any]) -> bool:
    """Determine maliciousness across providers.

    - AbuseIPDB abuseConfidenceScore >= 50 (or isTor true)
    - VirusTotal malicious engine count >= 3
    """
    abuse = ti.get("abuseipdb") or {}
    if abuse.get("isTor"):
        return True
    abuse_score = abuse.get("abuseConfidenceScore")
    if isinstance(abuse_score, (int, float)) and abuse_score >= 50:
        return True
    vt = ti.get("virustotal") or {}
    stats = vt.get("stats") or {}
    mal = stats.get("malicious")
    if isinstance(mal, int) and mal >= 3:
        return True
    return False


# ---------------------------------------------------------------------------
# IOC analysis: threat intelligence vs internal telemetry evidence
# ---------------------------------------------------------------------------
@dataclass
class IOCAnalysis:
    ioc_id: str
    ioc_type: str
    value: str
    threat_intel: dict[str, Any] = field(default_factory=dict)
    ti_available: bool = False
    ti_malicious: bool = False
    internal_evidence: list[str] = field(default_factory=list)
    internal_context: str = ""
    status: str = "unknown"
    note: str = ""
    recommendation: str = ""
    classification: str = "threat_indicator"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_id": self.ioc_id,
            "ioc_type": self.ioc_type,
            "value": self.value,
            "threat_intel": dict(self.threat_intel),
            "ti_available": self.ti_available,
            "ti_malicious": self.ti_malicious,
            "internal_evidence": list(self.internal_evidence),
            "internal_context": self.internal_context,
            "status": self.status,
            "note": self.note,
            "recommendation": self.recommendation,
            "classification": self.classification,
        }


class IOCAnalyzer:
    """Evaluate IOCs, separating threat-intelligence from internal evidence.

    An IOC is only treated as a compromise indicator when it is malicious in
    threat intelligence AND internal telemetry shows the organization actually
    communicated with / used it.
    """

    def __init__(self, evidence_items: list[Any]):
        self.evidence_items = evidence_items

    def internal_evidence_for(self, value: str, ioc_type: str) -> tuple[list[str], str]:
        """Return (evidence_ids, context) of internal telemetry referencing the IOC.

        Structured fields provide strong evidence; substring matches against
        raw event text are weak evidence and are labelled as such.
        """
        value_l = value.lower()
        strong: list[tuple[str, str]] = []
        weak: list[tuple[str, str]] = []

        for e in self.evidence_items:
            m = e.metadata or {}
            if ioc_type == "IP":
                for ip in {e.source_ip, e.destination_ip, m.get("destination_ip", "")}:
                    if ip and ip.lower() == value_l:
                        strong.append((e.evidence_id, ip))
                        break
                else:
                    if value_l in (str(m.get("real_dest_ip") or "").lower()):
                        strong.append((e.evidence_id, "network destination"))
            elif ioc_type == "Domain":
                dom = str(m.get("destination_domain") or "").lower()
                if dom and dom == value_l:
                    strong.append((e.evidence_id, "outbound connection destination"))
            elif ioc_type in {"User", "Account"}:
                if e.username.lower() == value_l:
                    strong.append((e.evidence_id, "account activity"))
            elif ioc_type in {"Host", "Hostname"}:
                if e.hostname.lower() == value_l:
                    strong.append((e.evidence_id, "host activity"))
            elif ioc_type == "File":
                proc = (e.process or "").lower()
                cmd = (e.command_line or "").lower()
                if proc and value_l in proc:
                    strong.append((e.evidence_id, "process/image"))
                elif cmd and value_l in cmd:
                    strong.append((e.evidence_id, "process arguments"))
            elif ioc_type == "Hash":
                h = str(m.get("file_hash") or "").lower()
                if h and h == value_l:
                    strong.append((e.evidence_id, "file hash"))
            if not strong:
                raw_text = json.dumps(e.raw_event, default=str).lower()
                if value_l in raw_text:
                    weak.append((e.evidence_id, "mentioned in raw event text"))

        ordered = strong + weak
        ids = [eid for eid, _ in ordered]
        ctx = "; ".join(f"{eid} ({what})" for eid, what in ordered[:8])
        return ids, ctx

    def analyze(self, iocs: Iterable[tuple[str, str, dict[str, Any]]]) -> list[IOCAnalysis]:
        """iocs is an iterable of (value, ioc_type, ti_payload_map)."""
        out: list[IOCAnalysis] = []
        for i, (value, ioc_type, ti) in enumerate(iocs, 1):
            eids, ctx = self.internal_evidence_for(value, ioc_type)
            has_internal = bool(eids)
            has_ti = bool(ti)
            malicious = ti_is_malicious(ti) if has_ti else False

            if has_ti and malicious and has_internal:
                status = "ti_flagged_internal_observed"
                note = (f"Malicious IOC observed in threat intelligence AND internal telemetry "
                        f"evidence found (evidence {', '.join(eids)}). Confidence in related "
                        f"findings may be raised; compromise is not automatically established.")
            elif has_ti and malicious and not has_internal:
                status = "ti_flagged_no_internal"
                note = ("Malicious IOC observed in threat intelligence, but no internal "
                        "communication evidence found. Do NOT mark the incident compromised "
                        "based on reputation alone.")
            elif has_ti and not has_internal:
                status = "ti_only_no_internal"
                note = ("Threat-intelligence lookup returned, but no internal telemetry "
                        "references this IOC.")
            elif not has_ti and has_internal:
                status = "internal_observed_no_ti"
                note = "Observed in internal telemetry; no threat-intelligence data available."
            elif not has_ti and not has_internal:
                status = "no_relevance"
                note = "No threat-intelligence and no internal telemetry relevance."
            else:
                status = "observed_clean"
                note = "Observed in internal telemetry; threat intelligence reports no maliciousness."

            if has_ti and not malicious:
                note += " Threat intelligence does not currently flag this IOC."

            recommendation = type_recommendation(ioc_type)
            if ioc_type == "IP" and _is_private_ip(value):
                recommendation = "Internal address; not an external block target - verify asset ownership"
            if not has_internal:
                recommendation = "Corroborate internal visibility before taking action"
            elif status == "ti_flagged_no_internal":
                recommendation = "Monitor for internal contact; do not isolate on reputation alone"

            observed_entity_types = {"User": "account_observation", "Host": "asset_observation",
                                     "File": "file_observation"}
            classification = observed_entity_types.get(ioc_type, "threat_indicator")
            if ioc_type == "File" and not (":\\" in value or value.startswith("/")):
                classification = "process_observation"
            if ioc_type == "File":
                recommendation = type_recommendation("Path" if ":\\" in value or value.startswith("/") else "Process")
            if ioc_type in {"User", "Host"}:
                recommendation = (
                    "Review authentication events, ownership, and recent account changes; an analyst decides whether credentials need resetting"
                    if ioc_type == "User" else
                    "Confirm asset ownership and review endpoint telemetry; an analyst decides whether containment is warranted"
                )

            out.append(IOCAnalysis(
                ioc_id=f"IOC-{i:03d}",
                ioc_type=ioc_type,
                value=value,
                threat_intel=ti,
                ti_available=has_ti,
                ti_malicious=malicious,
                internal_evidence=eids,
                internal_context=ctx,
                status=status,
                note=note,
                recommendation=recommendation,
                classification=classification,
            ))
        return out


def build_ioc_report(evidence_items: list[Any],
                     enrichment_events: Iterable[dict[str, Any]]) -> list[IOCAnalysis]:
    """Collect all IOCs across evidence + enrichment and analyze them.

    ``enrichment_events`` are the events annotated with ``enrichment`` (or the
    raw events containing an existing ``enrichment`` key) whose TI payloads we
    merge.  Structured evidence fields determine IOC types; TI payloads come
    from the enrichment annotations.
    """
    merged_ti: dict[str, dict[str, Any]] = {}
    for event in enrichment_events:
        for value, providers in merge_threat_intel(event.get("enrichment") or {}).items():
            merged_ti.setdefault(value, {}).update(providers)

    candidates: dict[tuple[str, str], dict[str, Any]] = {}
    for e in evidence_items:
        m = e.metadata or {}
        for value, hint in [
            (e.source_ip, "ip"),
            (e.destination_ip, "ip"),
            (m.get("destination_domain"), "domain"),
            (m.get("destination_ip"), "ip"),
            (e.username, "username"),
            (e.hostname, "hostname"),
            (e.process, "process"),
        ]:
            value = str(value).strip() if value else ""
            if not value or value in {"", "Not available in telemetry"}:
                continue
            ioc_type = classify_ioc(value, hint)
            if ioc_type == "Unknown":
                if re.fullmatch(r"[a-fA-F0-9]{32,64}", value):
                    ioc_type = "Hash"
                else:
                    continue
            candidates[(ioc_type, value)] = merged_ti.get(value, {})

        # Network URLs and hashes may appear as values in a process command line.
        # Do not classify the entire command as a file or infer a domain from tokens.
        for regex, hint in [(HASH_RE, "hash"), (URL_RE, "url")]:
            for msub in regex.findall(e.command_line or ""):
                candidates[(classify_ioc(msub, hint), msub)] = merged_ti.get(msub, {})

    ordered = sorted(candidates.keys(), key=lambda kv: (kv[1], kv[0]))
    iocs = [(value, ioc_type, candidates[(ioc_type, value)]) for ioc_type, value in ordered]
    return IOCAnalyzer(evidence_items).analyze(iocs)


# ---------------------------------------------------------------------------
# CLI (kept for backward compatibility)
# ---------------------------------------------------------------------------
def enrich(args: argparse.Namespace) -> None:
    output_dir = os.path.abspath(args.output_dir or os.getcwd())
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, args.output_file)

    cache = Cache(os.path.join(output_dir, args.cache_dir), ttl=args.cache_ttl)
    providers = _make_providers(args, cache)

    events = list(load_events(args.input))
    enriched = run_enrichment(events, providers, args, cache, annotate=True)

    with open(output_path, "w", encoding="utf-8") as out:
        for event in enriched:
            out.write(json.dumps(event, default=str) + "\n")

    logger.info("Enriched %d events into %s", len(enriched), output_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Enrich SOC events with IOC threat intelligence lookups.")
    parser.add_argument("--input", required=True, help="Path to source events (.jsonl).")
    parser.add_argument("--providers", default="abuseipdb,virustotal",
                        help="Comma-separated providers: abuseipdb, virustotal.")
    parser.add_argument("--output-dir", default=None, help="Directory to write output .jsonl.")
    parser.add_argument("--output-file", default="enriched.jsonl", help="Output file name.")
    parser.add_argument("--cache-dir", default=".enrich_cache", help="Cache directory relative to output-dir.")
    parser.add_argument("--cache-ttl", type=float, default=86400.0, help="Cache TTL in seconds.")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds to sleep between API calls.")
    args = parser.parse_args()

    if not os.path.isfile(args.input):
        raise SystemExit(f"Input file not found: {args.input}")

    enrich(args)


if __name__ == "__main__":
    main()
