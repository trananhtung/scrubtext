import { defaultDetectors, type Detector, type SecretType } from "./detectors.js";

/** A single piece of sensitive data found in the input. */
export interface Finding {
  /** Category of the match. */
  type: SecretType | string;
  /** Human-readable label (e.g. `EMAIL`). */
  label: string;
  /** The exact matched substring. */
  value: string;
  /** Start index in the original text (inclusive). */
  start: number;
  /** End index in the original text (exclusive). */
  end: number;
}

/**
 * How to replace a finding:
 * - `"label"`   → `[EMAIL]`, `[CREDIT_CARD]`, … (default)
 * - `"mask"`    → each character replaced with the mask char (length preserved)
 * - `"partial"` → mask all but the last `keepLast` characters
 * - function    → full control; receives the {@link Finding}
 */
export type RedactStrategy =
  | "label"
  | "mask"
  | "partial"
  | ((finding: Finding) => string);

/** Options shared by {@link findSecrets} and {@link redact}. */
export interface ScrubOptions {
  /** Detectors to run. Defaults to {@link defaultDetectors}. */
  detectors?: readonly Detector[];
  /** Extra detectors appended to the active set (built-in unless `detectors` given). */
  extraDetectors?: readonly Detector[];
  /** Exact substrings to never redact (e.g. known-safe sample data). */
  allowlist?: readonly string[];
}

/** Options for {@link redact}. */
export interface RedactOptions extends ScrubOptions {
  /** Replacement strategy. Default `"label"`. */
  strategy?: RedactStrategy;
  /** Character used by the `"mask"` and `"partial"` strategies. Default `"*"`. */
  maskChar?: string;
  /** Number of trailing characters to keep for the `"partial"` strategy. Default `4`. */
  keepLast?: number;
}

function activeDetectors(options: ScrubOptions): readonly Detector[] {
  const base = options.detectors ?? defaultDetectors;
  return options.extraDetectors ? [...base, ...options.extraDetectors] : base;
}

/**
 * Find all secrets / PII in `text` without modifying it.
 *
 * Overlapping matches are resolved in favour of the detector listed earlier
 * (the defaults are ordered most-specific first), so a JWT is never also
 * reported as a generic token.
 *
 * @param text - The text to scan.
 * @param options - See {@link ScrubOptions}.
 * @returns Findings sorted by their position in the text.
 */
export function findSecrets(text: string, options: ScrubOptions = {}): Finding[] {
  const detectors = activeDetectors(options);
  const allow = new Set(options.allowlist ?? []);
  const found: Finding[] = [];

  for (const detector of detectors) {
    // Clone so we never mutate a shared detector's lastIndex.
    const re = new RegExp(detector.pattern.source, detector.pattern.flags.includes("g")
      ? detector.pattern.flags
      : detector.pattern.flags + "g");

    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const value = m[0];
      if (value.length === 0) {
        re.lastIndex++; // guard against zero-width matches
        continue;
      }
      if (allow.has(value)) continue;
      if (detector.validate && !detector.validate(value)) continue;

      found.push({
        type: detector.type,
        label: detector.label,
        value,
        start: m.index,
        end: m.index + value.length,
      });
    }
  }

  return resolveOverlaps(found);
}

/**
 * Drop overlapping findings, keeping the one that starts earliest and, on a
 * tie, the longer one. Stable with respect to detector order.
 * @internal
 */
function resolveOverlaps(findings: Finding[]): Finding[] {
  const sorted = [...findings].sort((a, b) => a.start - b.start || b.end - a.end);
  const result: Finding[] = [];
  let lastEnd = -1;

  for (const f of sorted) {
    if (f.start >= lastEnd) {
      result.push(f);
      lastEnd = f.end;
    }
  }
  return result;
}

function replacement(finding: Finding, options: RedactOptions): string {
  const strategy = options.strategy ?? "label";
  if (typeof strategy === "function") return strategy(finding);

  const maskChar = options.maskChar ?? "*";

  if (strategy === "label") return `[${finding.label}]`;
  if (strategy === "mask") return maskChar.repeat(finding.value.length);

  // "partial"
  const keepLast = options.keepLast ?? 4;
  const visible = finding.value.slice(-keepLast);
  const hiddenLen = Math.max(0, finding.value.length - visible.length);
  return maskChar.repeat(hiddenLen) + visible;
}

/** The result of a {@link redact} call. */
export interface RedactResult {
  /** The redacted text. */
  text: string;
  /** Everything that was found and replaced. */
  findings: Finding[];
}

/**
 * Redact secrets / PII from `text`.
 *
 * Convenient form returns just the cleaned string; use {@link redactWithReport}
 * (or {@link findSecrets}) when you also need to know what was removed.
 *
 * @example
 * ```ts
 * redact("email me at a@b.com");            // "email me at [EMAIL]"
 * redact(card, { strategy: "partial" });    // "************4242"
 * ```
 */
export function redact(text: string, options: RedactOptions = {}): string {
  return redactWithReport(text, options).text;
}

/**
 * Like {@link redact}, but also returns the list of {@link Finding}s.
 */
export function redactWithReport(text: string, options: RedactOptions = {}): RedactResult {
  const findings = findSecrets(text, options);
  if (findings.length === 0) return { text, findings };

  let out = "";
  let cursor = 0;
  for (const f of findings) {
    out += text.slice(cursor, f.start) + replacement(f, options);
    cursor = f.end;
  }
  out += text.slice(cursor);

  return { text: out, findings };
}
