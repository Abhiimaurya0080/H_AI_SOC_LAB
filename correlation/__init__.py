from .rules import (
    ALL_CORRELATIONS,
    CorrelationResult,
    correlate_brute_force_compromise,
    correlate_post_compromise,
    correlate_c2,
    correlate_exfiltration,
)
from .wazuh_rules import (
    ALL_WAZUH_CORRELATIONS,
    CORRELATION_NAME,
    DEFAULT_MIN_FAILURES,
    DEFAULT_WINDOW_MINUTES,
    correlate_wazuh_auth_sequence,
    find_auth_sequences,
    make_wazuh_auth_correlator,
    wazuh_correlations,
)
from .correlation_engine import CorrelationEngine, to_dicts

#: Catalogue for a Wazuh run: the original correlations first, Wazuh appended.
#: ``ALL_CORRELATIONS`` itself is left untouched.
WAZUH_ALL_CORRELATIONS: list = [*ALL_CORRELATIONS, *ALL_WAZUH_CORRELATIONS]

__all__ = [
    "ALL_CORRELATIONS",
    "CorrelationResult",
    "CorrelationEngine",
    "to_dicts",
    "correlate_brute_force_compromise",
    "correlate_post_compromise",
    "correlate_c2",
    "correlate_exfiltration",
    # Wazuh extension (appended to - never replacing - ALL_CORRELATIONS)
    "ALL_WAZUH_CORRELATIONS",
    "WAZUH_ALL_CORRELATIONS",
    "correlate_wazuh_auth_sequence",
    "make_wazuh_auth_correlator",
    "find_auth_sequences",
    "wazuh_correlations",
    "CORRELATION_NAME",
    "DEFAULT_WINDOW_MINUTES",
    "DEFAULT_MIN_FAILURES",
]
