# Runbook: HLTH-PHI-001 — Healthcare Bulk PHI / EHR Enumeration

- **Rule ID:** `HLTH-PHI-001`
- **Frameworks:** MITRE ATT&CK `T1530`, `HIPAA §164.312(b)`, `UU-PDP`, `OWASP API1:2023`
- **Automated Action:** `suspend_ehr_session` (Clinical-Safety Guardrail active for `icu_er`)

## 1. Triage Checklist

1. Identify the clinician/user (`user_id`), `src_ip`, `department_or_unit`, and count of distinct patient MRNs accessed.
2. Check if `department_or_unit == "icu_er"`:
   - Eidolon's **Clinical-Safety Override** downgrades hard lockout to `pending_approval` to prevent patient care disruption.
   - Immediately call the ER/ICU charge nurse or shift supervisor to verify whether the workstation is in active emergency use or compromised.
3. Check for correlated `HLTH-PRIV-002` off-hours bulk clinical exports (`20:00–07:00` WIB).

## 2. Containment & Eradication

1. For non-ER/ICU accounts, confirm `suspend_ehr_session` executed in `audit.jsonl`.
2. For `icu_er` sessions, approve termination only after confirming zero active patient-care dependency or issuing a clean break-glass workstation.
3. Force password/MFA reset and inspect workstation for credential theft malware.

## 3. Compliance & Post-Incident

1. Compile the list of accessed patient MRNs for **HIPAA §164.312(b)** and **UU-PDP** breach notification assessment.
2. Review RBAC scoping to ensure clinicians can only query assigned ward rosters.

