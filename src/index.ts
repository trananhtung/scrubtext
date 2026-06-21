/**
 * scrubtext — redact secrets and PII from text, with zero dependencies.
 *
 * @packageDocumentation
 */

export {
  findSecrets,
  redact,
  redactWithReport,
  type Finding,
  type RedactOptions,
  type RedactResult,
  type RedactStrategy,
  type ScrubOptions,
} from "./redact.js";

export {
  defaultDetectors,
  luhnValid,
  type Detector,
  type SecretType,
} from "./detectors.js";
