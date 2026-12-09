# Runbook: FIN-VEL-001 — Fintech Outbound Transfer Velocity Drain

- **Rule ID:** `FIN-VEL-001`
- **Frameworks:** MITRE ATT&CK `T1078`, `PCI-DSS 10.2`, `OJK-POJK11`, `OWASP API4:2023`
- **Automated Action:** `trip_circuit_breaker` (Human approval: `false`)

## 1. Triage Checklist

1. Inspect `group_keys` (`user_id`, `src_ip`) and total `sum(amount_idr)` across the 5-minute window.
2. Confirm whether the activity aligns with a scheduled treasury batch or represents an unauthorized outbound settlement drain.
3. Check for correlated `FIN-TPRM-002` webhook replay alerts indicating partner credential compromise.

## 2. Containment & Operational Safeguard

1. Eidolon automatically executes `trip_circuit_breaker` on the offending `user_id` outbound settlement queue while keeping `core_clearing`, `bi_fast_clearing`, and `rtgs_core` allowlisted.
2. Place holds on unsettled outgoing transfers with counterparty banks / clearing houses.
3. Rotate compromised API keys, OAuth client secrets, and mTLS certificates.

## 3. Compliance & Post-Incident

1. Log incident timeline and financial exposure for **OJK POJK 11** and **PCI-DSS 10.2** reporting.
2. Reconcile ledger balances and enforce per-client velocity caps at the transfer gateway.

