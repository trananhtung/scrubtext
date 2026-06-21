/**
 * Built-in detectors for common secrets and PII.
 *
 * Each detector pairs a global regular expression with an optional `validate`
 * step that rejects false positives (e.g. a 16-digit number that fails the
 * Luhn checksum is not treated as a credit card).
 */

/** A category of sensitive data that a {@link Detector} can find. */
export type SecretType =
  | "email"
  | "credit_card"
  | "ssn"
  | "phone"
  | "ipv4"
  | "ipv6"
  | "mac_address"
  | "jwt"
  | "aws_access_key"
  | "github_token"
  | "openai_key"
  | "slack_token"
  | "private_key"
  | "url_credentials";

/** A single pattern-based detector. */
export interface Detector {
  /** Category emitted for matches. Built-in {@link SecretType}s or any custom string. */
  type: SecretType | (string & {});
  /** Human-readable label used by the `"label"` strategy, e.g. `EMAIL`. */
  label: string;
  /** Global (`g` flag) regular expression. */
  pattern: RegExp;
  /**
   * Optional validator. Return `false` to reject a candidate match (reduces
   * false positives). Receives the matched substring.
   */
  validate?: (match: string) => boolean;
}

/**
 * Luhn checksum — the modulo-10 algorithm used by virtually all payment cards.
 * @internal
 */
export function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;

  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48; // '0' === 48
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * The default set of detectors, ordered most-specific first so that overlapping
 * matches resolve in favour of the more precise category.
 */
export const defaultDetectors: readonly Detector[] = [
  {
    type: "private_key",
    label: "PRIVATE_KEY",
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    type: "jwt",
    label: "JWT",
    pattern: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  },
  {
    type: "aws_access_key",
    label: "AWS_ACCESS_KEY",
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
  },
  {
    type: "github_token",
    label: "GITHUB_TOKEN",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g,
  },
  {
    type: "openai_key",
    label: "OPENAI_KEY",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    type: "slack_token",
    label: "SLACK_TOKEN",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    type: "url_credentials",
    label: "URL_CREDENTIALS",
    pattern: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s:/@]+@[^\s/]+/gi,
  },
  {
    type: "email",
    label: "EMAIL",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    type: "credit_card",
    label: "CREDIT_CARD",
    pattern: /\b(?:\d[ -]?){13,19}\b/g,
    validate: luhnValid,
  },
  {
    type: "ssn",
    label: "SSN",
    // US SSN: not all zeros in any group; area not 000/666/9xx.
    pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    type: "mac_address",
    label: "MAC_ADDRESS",
    pattern: /\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/g,
  },
  {
    type: "ipv6",
    label: "IPV6",
    pattern: /\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b/g,
    validate: (m) => m.includes(":") && m.split(":").length >= 3,
  },
  {
    type: "ipv4",
    label: "IPV4",
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  },
  {
    type: "phone",
    label: "PHONE",
    pattern:
      /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}\b/g,
  },
];
