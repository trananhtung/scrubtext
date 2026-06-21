# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-06-21

### Added

- `redact` / `redactWithReport` — remove secrets and PII from text.
- `findSecrets` — scan without modifying, with overlap resolution.
- Built-in detectors: email, credit card (Luhn-validated), US SSN, phone, IPv4/IPv6,
  MAC address, JWT, AWS access key, GitHub token, OpenAI key, Slack token, PEM private
  key, and URL credentials.
- Replacement strategies: `label`, `mask`, `partial`, and custom functions.
- `extraDetectors` and `allowlist` hooks for domain-specific tuning.
- `scrubtext` CLI with redact and `scan` (incl. `--json`) modes.
- Full TypeScript types, ESM + CJS builds, and CI across Node 18 / 20 / 22.
