# H_AI_SOC_LAB — System Architecture

## Lab Architecture

```mermaid
flowchart TD
A[Windows Host] --> B[VMware Windows VM]
B --> C[Wazuh Agent]
C --> D[Wazuh Manager]
D --> E[Wazuh Indexer]
E --> F[Python SOC Pipeline]
F --> G[Normalization and Evidence]
G --> H[Detection and Correlation]
H --> I[IOC Enrichment and ATT&CK Mapping]
I --> J[Deterministic Risk Assessment]
J --> K[Optional AI Explanation]
K --> L[JSON Markdown PDF Reports]
L --> M[Human Analyst Review]
```

## Security Principles
- Read-only Wazuh access.
- Evidence-first investigation.
- Deterministic severity and confidence.
- AI provides explanations only.
- No automatic containment.
- No Kali Linux or attacker VM required.
