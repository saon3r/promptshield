import assert from "node:assert/strict";
import test from "node:test";
import { redactSecrets, scanPrompt } from "../src/index.js";

test("detects and redacts AWS keys and API tokens without leaking raw secrets", () => {
  const secretKey = "AKIAIOSFODNN7EXAMPLE";
  const fakePat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
  const payload = `Deploy using ${secretKey} and token ${fakePat}`;

  const scan = scanPrompt(payload);
  assert.equal(scan.action, "block");
  assert.ok(scan.findings.some((f) => f.ruleId === "PS101"));
  assert.ok(scan.findings.some((f) => f.ruleId === "PS102"));
  // Raw credential must never appear verbatim in finding evidence
  assert.ok(scan.findings.every((f) => !f.evidence.includes(secretKey) && !f.evidence.includes(fakePat)));

  const { redacted, count } = redactSecrets(payload);
  assert.equal(count, 2);
  assert.ok(!redacted.includes(secretKey));
  assert.ok(!redacted.includes(fakePat));
  assert.match(redacted, /\[REDACTED:PS101\]/);
  assert.match(redacted, /\[REDACTED:PS102\]/);
});
