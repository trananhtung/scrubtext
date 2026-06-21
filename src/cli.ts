#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { findSecrets, redact, type RedactOptions, type RedactStrategy } from "./redact.js";

const HELP = `scrubtext — redact secrets and PII from text

Usage:
  scrubtext [file]                  Redact text (reads stdin if no file)
  scrubtext scan [file]             List findings without modifying text

Options:
  --strategy, -s <s>   label | mask | partial          (default: label)
  --keep-last <n>      Trailing chars kept by "partial" (default: 4)
  --mask-char <c>      Character used by mask/partial   (default: *)
  --json               (scan only) emit findings as JSON

Examples:
  cat app.log | scrubtext
  scrubtext --strategy partial secrets.env
  cat app.log | scrubtext scan --json`;

function readStdin(): string {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function getInput(file: string | undefined): string {
  return file ? readFileSync(file, "utf8") : readStdin();
}

function parseFlags(args: string[]): { flags: Map<string, string>; positionals: string[] } {
  const flags = new Map<string, string>();
  const positionals: string[] = [];
  const alias: Record<string, string> = { "-s": "strategy" };
  const boolean = new Set(["json"]);

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === undefined) continue;
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      if (boolean.has(key)) flags.set(key, "true");
      else flags.set(key, args[++i] ?? "");
    } else if (arg.startsWith("-")) {
      flags.set(alias[arg] ?? arg.slice(1), args[++i] ?? "");
    } else {
      positionals.push(arg);
    }
  }
  return { flags, positionals };
}

function main(argv: string[]): number {
  const [first, ...maybeRest] = argv;

  if (first === "--help" || first === "-h" || first === "help") {
    process.stdout.write(HELP + "\n");
    return 0;
  }

  const isScan = first === "scan";
  const rest = isScan ? maybeRest : argv;
  const { flags, positionals } = parseFlags(rest);

  const options: RedactOptions = {
    strategy: (flags.get("strategy") as RedactStrategy) || "label",
    keepLast: flags.has("keep-last") ? Number(flags.get("keep-last")) : undefined,
    maskChar: flags.get("mask-char") || undefined,
  };

  const text = getInput(positionals[0]);

  if (isScan) {
    const findings = findSecrets(text, options);
    if (flags.get("json") === "true") {
      process.stdout.write(JSON.stringify(findings, null, 2) + "\n");
    } else {
      for (const f of findings) {
        process.stdout.write(`${f.label}\t${f.start}-${f.end}\t${f.value}\n`);
      }
      process.stderr.write(`${findings.length} finding(s)\n`);
    }
    return 0;
  }

  process.stdout.write(redact(text, options));
  return 0;
}

process.exit(main(process.argv.slice(2)));
