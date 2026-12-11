from .rules import (
    ALL_RULES,
    DetectionMatch,
    DetectionResult,
    assess_c2,
    is_public_ip,
)
from .wazuh_rules import (
    WAZUH_ALL_RULES,
    WAZUH_RULES,
    is_wazuh,
    rule_wazuh_account_creation,
    rule_wazuh_account_lockout,
    rule_wazuh_audit_log_cleared,
    rule_wazuh_failed_logon,
    rule_wazuh_group_modification,
    rule_wazuh_powershell,
    rule_wazuh_scheduled_task,
    rule_wazuh_service_configuration,
    rule_wazuh_successful_logon,
)
from .detection_engine import DetectionEngine, to_dicts

__all__ = [
    "ALL_RULES",
    "DetectionMatch",
    "DetectionResult",
    "DetectionEngine",
    "to_dicts",
    "assess_c2",
    "is_public_ip",
    # Wazuh extension (appended to - never replacing - ALL_RULES)
    "WAZUH_RULES",
    "WAZUH_ALL_RULES",
    "rule_wazuh_failed_logon",
    "rule_wazuh_successful_logon",
    "rule_wazuh_service_configuration",
    "rule_wazuh_scheduled_task",
    "rule_wazuh_account_creation",
    "rule_wazuh_group_modification",
    "rule_wazuh_account_lockout",
    "rule_wazuh_audit_log_cleared",
    "rule_wazuh_powershell",
    "is_wazuh",
]
