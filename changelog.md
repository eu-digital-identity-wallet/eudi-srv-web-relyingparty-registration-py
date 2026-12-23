# Changelog

## [Unreleased]

### Added
- Optional `NATURAL_PERSON_CERTIFICATE_PROFILE_NAME` and `NATURAL_PERSON_END_ENTITY_PROFILE_NAME`: EJBCA profiles for the access certificates of natural persons. A natural person's subject has no `organizationName`, so with the legal person policy NCP-l wallets reject it ("Subject DN missing required organizationName"). With these variables set to a profile with the NCP-n policy, natural persons get a consistent certificate. Unset, nothing changes (#50).

### Changed
- The `intermediary` object of the WRPRC now uses `name` instead of `sname` for the intermediary's name (EC errata #679). Breaking change for consumers that read `intermediary.sname`.
- The Management CA environment variable is now `MANAGEMENT_CA` in the code and in `docker/docker-compose.yml` (the code read `managementCA` and the compose file set `MANAGMENT_CA`). Breaking change: deployments must rename the variable.
- README: new Deploy section (files to copy by hand, database creation, required environment variables); `EJBCA_URL` corrected to `CA_HOST`.

### Fixed
- Requests for Age Verification (`AV`) access certificates failed because `avCertificateProfile` and `avEndEntityProfile` were missing from the EJBCA configuration. They are back, read from `AV_CERTIFICATE_PROFILE` and `AV_END_ENTITY_PROFILE` (defaults: `mDL_Reader_Auth_AgeV_ISO_18013-7`, `IACA_AgeV-mdocReader_ISO-18013-7`).
- `/wallet_rp/certificate` and `/wallet_rp/certificate_error` crashed with `UnboundLocalError` when the EJBCA Management CA file was missing or invalid. They now answer HTTP 500 with a JSON error, before EJBCA is called.
- The p12 returned by /wallet_rp/certificate and /wallet_rp/certificate_error now includes the issuing CA chain returned by EJBCA instead of omitting it or including the Management CA (#56).
- /wrp/check-intended-use compared credential_meta and claim_path as text, so compact or reordered JSON returned false (#55).
- Credentials, claims and provided attestations stored by old versions of /credential/create and /provided_attestation/create (path as text such as `$.address`, meta as a plain string) made /credential/list, /list_claim and /provided_attestation/list fail with HTTP 500. The lists now return those rows as stored, marked with `"legacy": true` (#51).
- /intended_use/certificate, /intended_use/certificate_error, /wallet_rp/certificate and /wallet_rp/certificate_error failed with HTTP 500 on those rows, and a path or meta stored as valid JSON of the wrong type (`"address"`, `42`) was signed into the WRPRC. They now answer HTTP 422 naming the credential, claim or provided attestation to fix, and nothing is signed (#51).
- Claim path elements are validated against DCQL (string, non-negative integer or null) in /credential/create and /wrp/check-intended-use; other elements are rejected with HTTP 400 (#52).
- /pid_authorization answered HTTP 500 while the wallet had not yet presented the PID and for unknown ids, and crashed when `presentation_id` was missing. It now answers 202 (`status: pending`, poll again; also for a presentation that expired without being presented), 404 for an invalid or expired `presentation_id`, 400 when `presentation_id` is missing, and 502 when the verifier answers with an error or cannot be reached. /getpidoid4vp, which answered 400 with the verifier's status code, now answers 409 while the presentation is pending, 404 for an invalid or expired `presentation_id` and 502 for a verifier error. Requests from both endpoints to the verifier now time out (5 s to connect, 30 s to read) and answer 502 (#18).

---

## [0.2.2]

21 Jul 2026

### Added
- Modify the database and add new tables (access_certificate, registration_certificate) to store the certificate history.

### Fixed
- Fix for the error when entering dates in the “Intended Uses” field.

### Changed
- Changes to the database to support changes to the meta format in the provided attestations and credentials.
- The “meta” field is now an object instead of a string in the “provided attestation”.
- The “meta” field is now an object instead of a string in the “Credential.
- Swagger Update.
- Update to the registration certificate endpoint (/intended_use/certificate), if you want the certificate to include intermediary information, you must now specify the intermediary id.

---

## [0.2.1]

06 Jul 2026

### Fixed
- Fixed Certificate Authority fallback selection in the EJBCA integration when the country code is not configured.
- Fixed the `credential/create` section in the Guide documentation.

### Changed
- Updated Docker configuration and environment variables.
- Improved API error handling and validation messages.
- Minor improvements to the authentication flow documentation.

---

## [0.2.0]

03 Jun 2026

### Added
- Full implementation aligned with **EU Technical Specification 5** (Common formats and API for Relying Party Registration Information).
- Full implementation aligned with **EU Technical Specification 6** (Common Set of Relying Party Information to be Registered).
- Support for Wallet Relying Party registration.
- Registration certificate generation.
- Wallet access certificate generation.
- Public WRP search endpoints.
- Swagger API documentation.
- HTML User Guide.
- Complete REST API for:
  - Authentication
  - Legal Persons
  - Natural Persons
  - Legal Entities
  - Providers
  - Wallet Relying Parties
  - Intended Uses
  - Credentials
  - Policies
  - Laws
  - Identifiers
  - Supervisory Authorities
  - Provided Attestations

### Changed
- Refactored the registration workflow to comply with ETSI TS 119 475.
- Updated API responses to provide a consistent structure across endpoints.
- Improved certificate generation workflow.
- Improved validation and ownership checks for protected resources.