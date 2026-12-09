# Runbook: API-AUTH-001 — BOLA / Object ID Enumeration

- **Rule ID:** `API-AUTH-001`
- **Frameworks:** MITRE ATT&CK `T1087`, OWASP `API1:2023` (Broken Object Level Authorization)
- **Automated Action:** `revoke_user_sessions` (Human approval: `false`)

## 1. Triage Checklist

1. Confirm the offending `user_id` and `route_template` from the alert evidence (`group_keys`).
2. Check whether `severity_boosted` is `true` (indicates a `critical` route such as `/api/v1/invoices/{id}` or a known malicious `ioc_match`).
3. Verify the ratio of `200` vs `403`/`404` responses in the gateway logs:
   - High `200` count on sequential IDs indicates active unauthorized data exfiltration.
   - High `403`/`404` count indicates active probing/enumeration.
4. Check `API-AUTH-002` alerts to determine whether the user's JWT was stolen and replayed.

## 2. Containment & Eradication

1. Confirm `revoke_user_sessions` executed in `data/audit.jsonl` (or manually revoke refresh tokens if blocked by safeguard).
2. If `ioc_match == True`, block the associated `src_ip` at the WAF/edge layer.
3. Inspect the backend handler for the affected `route_template` and verify tenant/owner authorization checks before returning object records.

## 3. Recovery & Post-Incident

1. Quantify affected `resource_id` records for incident reporting.
2. Add a regression test asserting cross-tenant access returns `403 Forbidden`.

