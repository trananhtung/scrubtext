import { describe, expect, it } from "vitest";
import { luhnValid } from "../src/detectors.js";
import { findSecrets } from "../src/redact.js";

function types(text: string) {
  return findSecrets(text).map((f) => f.type);
}

describe("luhnValid", () => {
  it("accepts a valid card number", () => {
    expect(luhnValid("4242 4242 4242 4242")).toBe(true);
  });
  it("rejects an invalid card number", () => {
    expect(luhnValid("4242 4242 4242 4243")).toBe(false);
  });
  it("rejects too-short sequences", () => {
    expect(luhnValid("4242")).toBe(false);
  });
});

describe("detectors", () => {
  it("finds emails", () => {
    expect(types("ping me at jane.doe@example.com please")).toContain("email");
  });

  it("finds a Luhn-valid credit card but not a random 16-digit number", () => {
    expect(types("card 4242 4242 4242 4242")).toContain("credit_card");
    expect(types("order 1234 5678 9012 3456")).not.toContain("credit_card");
  });

  it("finds JWTs", () => {
    const jwt =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    expect(types(`token ${jwt}`)).toContain("jwt");
  });

  it("finds AWS access keys", () => {
    expect(types("AKIAIOSFODNN7EXAMPLE")).toContain("aws_access_key");
  });

  it("finds GitHub tokens", () => {
    expect(types("ghp_" + "a".repeat(36))).toContain("github_token");
  });

  it("finds OpenAI-style keys", () => {
    expect(types("sk-" + "A1b2C3d4".repeat(3))).toContain("openai_key");
  });

  it("finds IPv4 addresses and rejects out-of-range octets", () => {
    expect(types("server at 192.168.1.1")).toContain("ipv4");
    expect(types("version 999.999.999.999")).not.toContain("ipv4");
  });

  it("finds US SSNs and rejects invalid area numbers", () => {
    expect(types("ssn 123-45-6789")).toContain("ssn");
    expect(types("ssn 000-45-6789")).not.toContain("ssn");
  });

  it("finds PEM private keys", () => {
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----";
    expect(types(pem)).toContain("private_key");
  });

  it("finds credentials embedded in URLs", () => {
    expect(types("postgres://user:p4ss@db.example.com:5432/app")).toContain("url_credentials");
  });
});
