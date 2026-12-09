# Runbook: GOV-INFRA-001 — Government CMS Webshell Upload Precursor

- **Rule ID:** `GOV-INFRA-001`
- **Frameworks:** MITRE ATT&CK `T1505.003`, `NIST SP 800-53 SI-4`, `BSSN-SPBE`, `OWASP A05:2021`
- **Automated Action:** `revoke_admin_session_and_lock_write` (Human approval: `false`)

## 1. Triage Checklist

1. Verify the uploaded `url_path` and executable extension (`.php`, `.jsp`, `.aspx`, `.sh`), `user_id`, and `src_ip`.
2. Check web server logs for follow-up `GET`/`POST` requests to the uploaded file path (indicating webshell execution).
3. Check for correlated `GOV-PII-002` bulk citizen NIK lookups from the same host or agency token.

## 2. Containment & Continuity Safeguard

1. Eidolon automatically executes `revoke_admin_session_and_lock_write` to revoke the compromised CMS admin session and lock write operations on `/admin/*` and `/wp-admin/*` while keeping public read-only portal endpoints online.
2. Quarantine the uploaded artifact and preserve its SHA-256 hash and HTTP request body for forensic analysis.
3. Scan webroot and scheduled jobs (`cron`, `systemd`) for secondary persistence.

## 3. Compliance & Post-Incident

1. Submit incident notification per **BSSN-SPBE** and **NIST SP 800-53 SI-4** procedures.
2. Enforce server-side MIME/extension allowlists and disable script execution in upload directories.

