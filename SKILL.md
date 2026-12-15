---
name: pdpi-audit
description: Run and remediate Vietnam PDPL (Law 91/2025/QH15 and Decree 356/2025/ND-CP) static compliance audits step by step using the pdpi CLI (vn-pdpl-cli). Use whenever scanning a codebase, .env, or SQL/Prisma schema with pdpi, make pdpl-check, or make pdpl-diff, triaging PDPL findings, configuring .pdpl.yml, or adding pdpl-ignore directives.
---

# PDPI CLI Audit & Remediation Workflow

Execute static compliance audits for Vietnam's Personal Data Protection Law (Law 91/2025/QH15) and Decree 356/2025/ND-CP using `pdpi`, then triage, remediate, or suppress findings systematically.

## When to Use

- Running `pdpi`, `make pdpl-check`, or `make pdpl-diff` on a backend, frontend, or monorepo codebase.
- Triaging CLI or JSON findings across Go, TypeScript/Vue, `.env*`, infrastructure configs, and `.sql`/`.prisma` schemas.
- Deciding whether to fix a violation in code/schema or suppress a verified false positive with `pdpl-ignore` or `.pdpl.yml`.
- Verifying whether a project preserves its startup/SME administrative exemption under Article 41.

## Step 1: Verify Tooling and `.pdpl.yml`

1. Confirm `bearer` and `pdpi` are available in `PATH` (or run `make pdpl-install` if the repository Makefile defines it).
2. Check whether `.pdpl.yml` exists in the repository root. If missing, run `pdpi init` and verify the baseline metadata:
    - `entity_size`: `micro`, `small`, `startup`, `medium`, `large`, or `enterprise`.
    - `is_data_processor_b2b`: `true` only when the product processes personal data commercially on behalf of third-party controllers (Article 21).
    - `estimated_subjects`: estimated cumulative data subjects (statutory threshold is `100000`).

## Step 2: Run the Compliance Scan

Prefer repository Makefile targets (`make pdpl-diff` or `make pdpl-check`) when available so project-specific `--skip-path` flags (such as `*.pb.go` or `*_swagger.json`) are applied automatically. Otherwise, run `pdpi` directly:

- **Pre-push or PR incremental check:**
  ```bash
  pdpi --target . --diff --fail-on-high
  ```
- **Full repository audit (source code, `.env*`, configs, and DB schemas):**
  ```bash
  pdpi --target .
  ```
- **Machine-readable JSON output for batch triage:**
  ```bash
  pdpi --target . --format json > pdpl-report.json
  ```

## Step 3: Evaluate Top-Level Summary & Article 41 Status

Inspect the summary flags before editing individual lines:

1. **`HasSensitiveData` (Article 4):** Any confirmed finding involving CCCD/CMND card images, bank/payment account credentials or transaction history, GPS/location coordinates, biometrics, or health records immediately revokes Article 41 startup/SME exemptions and requires DPIA (`Mẫu số 10`) and DPO appointment (`Article 13`).
2. **`HasCrossBorder` (Article 17):** Triggered when code, `.env*`, or infrastructure configs reference non-Vietnam cloud regions or external SaaS/AI endpoints (such as R2, S3, GCS, MongoDB Atlas, OpenAI, or PostHog). Startups/SMEs with no Article 4 data remain exempt/deferred from filing `Mẫu số 09` for 5 years under Article 41, though vendor DPAs are still required.
3. **`ExemptionStatus`:** Confirm that `KHÔNG ĐƯỢC MIỄN ĐIỀU 41` is triggered only by genuine sensitive data, B2B data processing, >= 100,000 subjects, or medium/large enterprise size—not by false positives.

## Step 4: Triage Findings (Fix vs. Suppress)

Process findings by article and severity:

- **Article 4 (`HIGH` - Sensitive Personal Data):**
    - **Real user data:** Keep the finding, enforce RBAC and at-rest encryption, and ensure consent UI explicitly warns that the data is *"dữ liệu cá nhân nhạy cảm"* (Article 6).
    - **False positive (non-personal data):** Suppress only that specific line using `pdpl-ignore` (see Step 5)—for example, a corporate merchant settlement account or a UI font variable misidentified as a username.
- **Article 5 (`MEDIUM` - DSAR & 20-Day Deletion SLA):**
    - Replace GDPR-style 30-day hard-delete intervals (`720 * time.Hour`, `INTERVAL '30 days'`, `AddDate(0, 0, 30)`) with `<= 20` days (typically `15` to `20` days) and ensure a 2-working-day acknowledgment workflow exists.
- **Article 6 (`HIGH` - Consent Opt-In):**
    - Change pre-ticked checkboxes (`checked`, `defaultChecked`) and default-true reactive consent flags (`ref(true)`) to `false` so users opt in actively.
- **Article 10 & Article 17 (`MEDIUM` - External AI, Analytics & Cloud Configs):**
    - Anonymize or strip personal identifiers before calling third-party AI APIs, and gate analytics SDKs behind explicit user consent.
    - If an `.env*` or config variable points to a public static asset bucket or non-PII endpoint, suppress that line with `pdpl-ignore`.
- **Article 3 & Article 12 (`LOW` - Basic Personal Data):**
    - Verify transport encryption (TLS), password hashing (Argon2id/bcrypt), and inclusion in user data export/deletion endpoints.

## Step 5: Suppress Verified False Positives (`pdpl-ignore` & `.pdpl.yml`)

Use line-level `pdpl-ignore` directives rather than disabling rules globally so real violations elsewhere in the repository remain visible:

- **Inline comment on the same line (`.env*`, `.yml`, Go, TS):**
  ```env
  R2_PUBLIC_ASSETS=[https://cdn.r2.cloudflarestorage.com](https://cdn.r2.cloudflarestorage.com) # pdpl-ignore: pdpl_env_cross_border_endpoint
  ```
- **Contiguous comment on the line immediately above (`.sql`, `.prisma`, Vue `<template>`):**
  ```sql
  -- pdpl-ignore: pdpl_schema_sensitive_column
  merchant_settlement_bank_account VARCHAR(64),
  ```
- **Multiple rule IDs on one line:** Separate IDs with commas:
  ```text
  // pdpl-ignore: pdpl_env_cross_border_endpoint, pdpl_env_cross_border_storage_key
  ```
- **Project-wide configuration (`.pdpl.yml`):** Use `disabled_rules` or `severity_overrides` only when an entire rule category does not apply anywhere in the project.

## Step 6: Re-Verify and Clean Up

1. Re-run `pdpi --target . --diff --fail-on-high` (or `make pdpl-diff`) and confirm exit code `0`.
2. Remove any temporary JSON report artifacts (such as `pdpl-report.json`) before committing.
3. Keep raw `.env` values out of commit messages or custom logs (`pdpi` masks `.env*` values as `***REDACTED***` in its own output).

## Gotchas

- **Avoid global `disabled_rules` for single-line false positives:** Disabling `pdpl_env_cross_border_endpoint` or `pdpl_schema_sensitive_column` in `.pdpl.yml` hides real leaks across the entire repo. Use `pdpl-ignore: <rule_id>` on the specific line instead.
- **No blank lines between `pdpl-ignore` and the target line:** `pdpi` scans contiguous comment lines immediately above the matched line and stops at the first blank line or code line.
- **Plain CCCD number vs. CCCD card image:** Under Decree 356/2025/ND-CP, plain national ID numbers (`cccd`, `so_cccd`) are Basic Personal Data (Article 3), whereas ID card images (`cccd_image`, `anh_cccd`) are Sensitive Personal Data (Article 4) that void Article 41 startup/SME exemptions.