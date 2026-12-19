import { scan } from "../src/scan.js";
import { createFake } from "../src/sample/fake.js";
import type { ScanOptions, SourceFile } from "../src/types.js";

export const fake = createFake(7);

/** A Vite + React package.json, so files under src/ count as browser code. */
export const VITE_PKG: SourceFile = {
  path: "package.json",
  content: JSON.stringify({ dependencies: { react: "^19.0.0" }, devDependencies: { vite: "^7.0.0" } }),
};

/** A Next.js package.json: files without "use client" are of unknown kind. */
export const NEXT_PKG: SourceFile = {
  path: "package.json",
  content: JSON.stringify({ dependencies: { next: "^16.0.0", react: "^19.0.0" } }),
};

/** Scan the given files and return only the findings of one rule. */
export function findingsOf(ruleId: string, files: SourceFile[], options: ScanOptions = {}) {
  return scan(files, { ...options, rules: [ruleId] }).findings;
}
