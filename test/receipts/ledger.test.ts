import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { validateReceipt, type Receipt } from "../../receipts/schema.ts";

const ROOT = path.resolve(import.meta.dir, "../..");
const RECEIPTS_DIR = path.join(ROOT, "receipts");

describe("bitproof Gate 2 receipt ledger", () => {
  const files = fs.readdirSync(RECEIPTS_DIR).filter((f) => f.endsWith(".json")).sort();
  const receipts: Receipt[] = files.map((f) => JSON.parse(fs.readFileSync(path.join(RECEIPTS_DIR, f), "utf8")));

  test("has at least 5 honest receipts sharing receipts/schema.ts", () => {
    expect(receipts.length).toBeGreaterThanOrEqual(5);
    for (const r of receipts) {
      expect(validateReceipt(r)).toEqual([]);
    }
  });

  test("records at least one proven claim AND at least one verified-disproved result", () => {
    expect(receipts.some((r) => r.verdict === "proven")).toBe(true);
    expect(receipts.some((r) => r.verdict === "verified-disproved")).toBe(true);
  });

  test("records realized leverage (not only projected)", () => {
    expect(receipts.some((r) => Array.isArray(r.realized) && r.realized.length > 0)).toBe(true);
  });
});
