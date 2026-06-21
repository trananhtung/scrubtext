import { describe, expect, it } from "vitest";
import { redact, redactWithReport, findSecrets } from "../src/redact.js";

describe("redact", () => {
  it("replaces with a label by default", () => {
    expect(redact("email me at a@b.com")).toBe("email me at [EMAIL]");
  });

  it("returns text unchanged when nothing matches", () => {
    expect(redact("nothing sensitive here")).toBe("nothing sensitive here");
  });

  it("supports the mask strategy (length preserved)", () => {
    const out = redact("a@b.com", { strategy: "mask" });
    expect(out).toBe("*".repeat("a@b.com".length));
  });

  it("supports the partial strategy", () => {
    const out = redact("4242 4242 4242 4242", { strategy: "partial", keepLast: 4 });
    expect(out.endsWith("4242")).toBe(true);
    expect(out.startsWith("*")).toBe(true);
  });

  it("supports a custom mask character", () => {
    expect(redact("a@b.com", { strategy: "mask", maskChar: "#" })).toBe(
      "#".repeat("a@b.com".length),
    );
  });

  it("supports a function strategy", () => {
    const out = redact("a@b.com", { strategy: (f) => `<${f.type}>` });
    expect(out).toBe("<email>");
  });

  it("honours the allowlist", () => {
    const out = redact("contact support@example.com", { allowlist: ["support@example.com"] });
    expect(out).toBe("contact support@example.com");
  });

  it("redacts multiple findings in one pass", () => {
    const out = redact("a@b.com and 192.168.0.1");
    expect(out).toBe("[EMAIL] and [IPV4]");
  });

  it("reports findings via redactWithReport", () => {
    const { text, findings } = redactWithReport("a@b.com");
    expect(text).toBe("[EMAIL]");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("email");
  });

  it("supports extra custom detectors", () => {
    const out = redact("internal id EMP-12345", {
      extraDetectors: [
        { type: "employee_id", label: "EMPLOYEE_ID", pattern: /\bEMP-\d+\b/g },
      ],
    });
    expect(out).toBe("internal id [EMPLOYEE_ID]");
  });

  it("does not double-report overlapping matches", () => {
    const jwt =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    const findings = findSecrets(jwt);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("jwt");
  });

  it("preserves surrounding text exactly", () => {
    expect(redact("<<a@b.com>>")).toBe("<<[EMAIL]>>");
  });
});
