import { describe, expect, it } from "vitest";
import { firebaseOpenRules, stripComments } from "../src/rules/firebase-open-rules.js";
import { scan } from "../src/scan.js";
import { cleanSampleProject, sampleProject } from "../src/sample/index.js";
import { resolveFinding } from "../src/text.js";
import type { Finding, SourceFile } from "../src/types.js";
import { findingsOf, VITE_PKG } from "./helpers.js";

const RULE = "firebase-open-rules";

/** A Firestore rules file with the given statements inside `match <path> { … }`. */
function firestore(body: string, path = "/{document=**}"): string {
  return `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match ${path} {
      ${body}
    }
  }
}
`;
}

function storage(body: string, path = "/{allPaths=**}"): string {
  return `rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match ${path} {
      ${body}
    }
  }
}
`;
}

const scanOne = (path: string, content: string) => findingsOf(RULE, [VITE_PKG, { path, content }]);

describe("firebase-open-rules: Cloud Firestore and Cloud Storage", () => {
  it("flags test-mode rules as critical until their date", () => {
    const findings = scanOne("firestore.rules", firestore("allow read, write: if request.time < timestamp.date(2099, 1, 15);"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "test-mode", file: "firestore.rules", line: 5, column: 7 });
    expect(findings[0]!.vars).toMatchObject({
      service: "Cloud Firestore",
      date: "2099-01-15",
      path: "`/{document=**}`, i.e. everything",
      access: "read, add, change and delete",
      accessPl: "czytać, dodawać, zmieniać i usuwać",
      deploy: "firebase deploy --only firestore",
    });
    expect(findings[0]!.excerpt).toContain("timestamp.date(2099, 1, 15)");
  });

  it("only warns about test-mode rules whose date has passed", () => {
    const findings = scanOne("firestore.rules", firestore("allow read, write: if request.time < timestamp.date(2020, 1, 15);"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "test-mode-expired" });
    expect(findings[0]!.vars.date).toBe("2020-01-15");
  });

  it("flags `if true` and a missing condition as open", () => {
    const findings = scanOne(
      "firestore.rules",
      `service cloud.firestore {
  match /databases/{database}/documents {
    match /tasks/{taskId} {
      allow read, write: if true;
    }
    match /notes/{noteId} {
      allow write;
    }
    match /lists/{listId} {
      allow update: if (true);
    }
  }
}
`,
    );
    expect(findings.map((f) => [f.line, f.severity, f.variant, f.vars.path])).toEqual([
      [4, "critical", "open-write", "`/tasks/{taskId}`"],
      [7, "critical", "open-write", "`/notes/{noteId}`"],
      [10, "critical", "open-write", "`/lists/{listId}`"],
    ]);
    expect(findings[1]!.vars.access).toBe("add, change and delete");
    expect(findings[2]!.vars.access).toBe("change");
  });

  it("treats a condition as open when one of its || alternatives is", () => {
    const findings = scanOne("firestore.rules", firestore("allow write: if request.auth != null || true;"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "open-write" });
  });

  it("reports read and write in the same block once, with both accesses", () => {
    const findings = scanOne("firestore.rules", firestore("allow read: if true;\n      allow write: if true;", "/posts/{postId}"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", line: 6 });
    expect(findings[0]!.vars.access).toBe("read, add, change and delete");
  });

  it("only warns about public reads, which may be intentional", () => {
    const findings = scanOne(
      "firestore.rules",
      firestore("allow read: if true;\n      allow write: if request.auth != null && request.auth.uid == resource.data.author;", "/posts/{postId}"),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "open-read", line: 5 });
    expect(findings[0]!.vars).toMatchObject({ access: "read", path: "`/posts/{postId}`" });
  });

  it("only warns about create-only rules (e.g. a public contact form)", () => {
    const findings = scanOne("firestore.rules", firestore("allow create: if true;", "/messages/{id}"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "open-create" });
    expect(findings[0]!.vars).toMatchObject({ access: "add", accessPl: "dodawać" });
  });

  it("handles Cloud Storage rules, including `allow read;`", () => {
    const findings = scanOne(
      "storage.rules",
      storage("allow read;\n      allow write: if request.time < timestamp.date(2099, 6, 1);"),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "test-mode", line: 6 });
    expect(findings[0]!.vars).toMatchObject({
      service: "Cloud Storage for Firebase",
      things: "files",
      path: "`/{allPaths=**}`, i.e. everything",
      deploy: "firebase deploy --only storage",
    });
    const reads = scanOne("storage.rules", storage("allow read;", "/public/{file}"));
    expect(reads[0]).toMatchObject({ severity: "warning", variant: "open-read" });
  });

  it("reads any *.rules file that declares a Firebase service", () => {
    const findings = scanOne("firebase/app.rules", firestore("allow read, write;"));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.file).toBe("firebase/app.rules");
  });

  it("reads rules files that firebase.json deploys, whatever their name", () => {
    const config = (value: unknown, path = "firebase.json"): SourceFile => ({ path, content: JSON.stringify(value) });
    const named = findingsOf(RULE, [
      VITE_PKG,
      config({ firestore: { rules: "config/firestore-rules.txt", indexes: "firestore.indexes.json" } }),
      { path: "config/firestore-rules.txt", content: firestore("allow read, write: if true;") },
    ]);
    expect(named.map((f) => [f.file, f.variant])).toEqual([["config/firestore-rules.txt", "open-write"]]);
    // Lists of buckets and databases, paths relative to firebase.json, and no double findings for *.rules files.
    const nested = findingsOf(RULE, [
      VITE_PKG,
      config({ storage: [{ bucket: "main", rules: "./rules/storage.txt" }], database: [{ instance: "x", rules: "../db/rules.txt" }, { rules: "app.rules" }] }, "app/firebase.json"),
      { path: "app/rules/storage.txt", content: storage("allow write;") },
      { path: "db/rules.txt", content: JSON.stringify({ rules: { ".write": true } }) },
      { path: "app/app.rules", content: firestore("allow write;") },
    ]);
    expect(nested.map((f) => f.file).sort()).toEqual(["app/app.rules", "app/rules/storage.txt", "db/rules.txt"]);
    // A text file that no firebase.json names is not read as rules.
    expect(scanOne("config/firestore-rules.txt", firestore("allow read, write: if true;"))).toEqual([]);
  });

  it("keeps only the end of very deep paths, so crafted nesting stays fast", () => {
    const depth = 2_000;
    const opens = Array.from({ length: depth }, (_, i) => `match /a${i} {`).join("\n");
    const content = `service cloud.firestore {\n${opens}\nallow write;\n${"}".repeat(depth)}\n}\n`;
    const findings = scanOne("firestore.rules", content);
    expect(findings).toHaveLength(1);
    const path = findings[0]!.vars.path ?? "";
    expect(path.length).toBeLessThan(320);
    expect(path).toMatch(/^`….*\/a1999`$/);
  });

  it("judges test-mode dates against the scan's clock", () => {
    const rules = firestore("allow read, write: if request.time < timestamp.date(2030, 1, 15);");
    const at = (now: number) => findingsOf(RULE, [VITE_PKG, { path: "firestore.rules", content: rules }], { now }).map((f) => f.variant);
    expect(at(Date.UTC(2029, 0, 1))).toEqual(["test-mode"]);
    expect(at(Date.UTC(2031, 0, 1))).toEqual(["test-mode-expired"]);
  });

  it("does not flag rules that check who is signed in", () => {
    const rules = [
      "allow read: if request.auth != null;",
      "allow read, write: if request.auth != null && request.auth.uid == userId;",
      "allow read, write: if false;",
      "allow read, write: if request.auth != null && request.time < timestamp.date(2099, 1, 1);",
      "allow write: if true && request.auth != null;",
      "allow read: if resource.data.visibility == 'public' && request.auth != null;",
      "allow read: if isTrue();",
      // Expired test mode that only allowed reading: nothing is open any more.
      "allow read: if request.time < timestamp.date(2020, 1, 1);",
    ];
    for (const rule of rules) {
      expect(scanOne("firestore.rules", firestore(rule, "/users/{userId}")), rule).toEqual([]);
    }
  });

  it("ignores open rules inside comments and strings", () => {
    const content = firestore(
      `// allow read, write: if true;
      /* Test mode, removed before launch:
         allow read, write: if request.time < timestamp.date(2099, 1, 1);
      */
      allow read: if resource.data.note == 'allow write: if true; // not code';`,
      "/users/{userId}",
    );
    expect(scanOne("firestore.rules", content)).toEqual([]);
  });

  it("ignores .rules files of other tools and Firebase rules in code or test fixtures", () => {
    expect(scanOne("udev/99-usb.rules", 'SUBSYSTEM=="usb", MODE="0666"\nallow read, write;\n')).toEqual([]);
    const inline = `export const rules = \`${firestore("allow read, write: if true;")}\`;\n`;
    expect(scanOne("src/test-setup.ts", inline)).toEqual([]);
    expect(scanOne("test/fixtures/firestore.rules", firestore("allow read, write: if true;"))).toEqual([]);
  });

  it("respects shipbelt-ignore comments", () => {
    const content = firestore("// shipbelt-ignore-next-line\n      allow read: if true;", "/products/{id}");
    expect(scanOne("firestore.rules", content)).toEqual([]);
  });
});

describe("firebase-open-rules: Realtime Database", () => {
  it("flags `.write: true` as critical, together with `.read`", () => {
    const content = JSON.stringify({ rules: { ".read": true, ".write": true } }, null, 2);
    const findings = scanOne("database.rules.json", content);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "open-write", line: 3 });
    expect(findings[0]!.vars).toMatchObject({
      service: "Realtime Database",
      path: "`/`, i.e. everything",
      rule: '".read": true, ".write": true',
      access: "read, add, change and delete",
      deploy: "firebase deploy --only database",
    });
  });

  it('flags ".write": "true" in a nested path', () => {
    const content = JSON.stringify({ rules: { chat: { $room: { ".write": "true", ".read": "auth != null" } } } }, null, 2);
    const findings = scanOne("database.rules.json", content);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "open-write" });
    expect(findings[0]!.vars).toMatchObject({ path: "`/chat/$room`", access: "add, change and delete" });
  });

  it("only warns about a public read", () => {
    const content = JSON.stringify(
      { rules: { public: { ".read": true }, users: { $uid: { ".read": "auth != null && auth.uid == $uid", ".write": "auth != null && auth.uid == $uid" } } } },
      null,
      2,
    );
    const findings = scanOne("database.rules.json", content);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "open-read", line: 4 });
    expect(findings[0]!.vars.path).toBe("`/public`");
  });

  it("reads console-style test-mode rules with comments and trailing commas", () => {
    const future = Date.UTC(2099, 0, 1);
    const content = `{
  "rules": {
    ".read": "now < ${future}",  // 2099-1-1
    ".write": "now < ${future}",  // 2099-1-1
  }
}
`;
    const findings = scanOne("database.rules.json", content);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "test-mode", line: 3 });
    expect(findings[0]!.vars.date).toBe("2099-01-01");

    const past = Date.UTC(2021, 8, 6);
    const expired = scanOne("database.rules.json", content.replaceAll(String(future), String(past)));
    expect(expired).toHaveLength(1);
    expect(expired[0]).toMatchObject({ severity: "warning", variant: "test-mode-expired" });
  });

  it("does not report a path again when its parent is already open", () => {
    const content = JSON.stringify({ rules: { ".write": true, ".read": true, users: { ".write": true, ".read": true } } }, null, 2);
    expect(scanOne("database.rules.json", content)).toHaveLength(1);
  });

  it("finds Realtime Database rules in any JSON file with a top-level rules object", () => {
    const content = JSON.stringify({ rules: { ".read": false, ".write": true } });
    expect(scanOne("firebase/db-rules.json", content)).toHaveLength(1);
  });

  it("does not flag rules that check who is signed in, or JSON that isn't database rules", () => {
    const safe = JSON.stringify({ rules: { ".read": "auth != null", ".write": "auth != null && auth.uid === $uid", tasks: { ".read": false } } });
    expect(scanOne("database.rules.json", safe)).toEqual([]);
    expect(scanOne(".eslintrc.json", JSON.stringify({ rules: { "no-console": "off", ".read": "off" } }))).toEqual([]);
    expect(scanOne("config.json", JSON.stringify({ database: { rules: { ".read": true, ".write": true } } }))).toEqual([]);
    expect(scanOne("firebase.json", JSON.stringify({ database: { rules: "database.rules.json" } }))).toEqual([]);
    expect(scanOne("database.rules.json", '{ "rules": { ".write": true ')).toEqual([]);
  });
});

describe("firebase-open-rules: texts", () => {
  /** Placeholders a template uses that the finding can't fill. */
  function missingVars(template: string, finding: Finding): string[] {
    const known = new Set(["file", "line", "secret", ...Object.keys(finding.vars)]);
    return [...template.matchAll(/\{([a-zA-Z]+)\}/g)].map((m) => m[1]!).filter((name) => !known.has(name));
  }

  const future = Date.UTC(2099, 0, 1);
  const past = Date.UTC(2020, 0, 1);
  const files: SourceFile[] = [
    VITE_PKG,
    { path: "a/firestore.rules", content: firestore("allow read, write: if true;") },
    { path: "b/firestore.rules", content: firestore("allow read, write: if request.time < timestamp.date(2099, 1, 1);") },
    { path: "c/firestore.rules", content: firestore("allow read, write: if request.time < timestamp.date(2020, 1, 1);") },
    { path: "d/storage.rules", content: storage("allow create;") },
    { path: "e/storage.rules", content: storage("allow read;") },
    { path: "f/database.rules.json", content: JSON.stringify({ rules: { ".read": `now < ${future}`, ".write": `now < ${future}` } }) },
    { path: "g/database.rules.json", content: JSON.stringify({ rules: { ".write": `now < ${past}` } }) },
  ];
  const findings = findingsOf(RULE, files);

  it("covers every variant", () => {
    expect(new Set(findings.map((f) => f.variant))).toEqual(new Set(["open-write", "test-mode", "test-mode-expired", "open-create", "open-read"]));
    expect(findings).toHaveLength(7);
  });

  it("fills every placeholder in both languages", () => {
    const rule = firebaseOpenRules;
    for (const finding of findings) {
      const variant = rule.text.variants?.[finding.variant!] ?? {};
      const text = { ...rule.text, ...variant };
      const prompts = { ...rule.prompts, ...rule.promptVariants?.[finding.variant!] };
      for (const lang of ["en", "pl"] as const) {
        const templates = [
          text.title[lang],
          text.what[lang],
          text.impact[lang],
          ...text.fix[lang],
          prompts.generic[lang],
          prompts.builder[lang],
          prompts.agent[lang],
        ];
        for (const template of templates) {
          expect(missingVars(template, finding), `${finding.variant} ${lang}: ${template}`).toEqual([]);
          expect(template).not.toMatch(/TODO/);
        }
        const resolved = resolveFinding(rule, finding, lang);
        expect(resolved.title.length).toBeGreaterThan(10);
        expect(resolved.fix.length).toBeGreaterThan(1);
      }
    }
  });

  it("uses the Polish placeholders in Polish texts and the English ones in English texts", () => {
    const rule = firebaseOpenRules;
    const all = [rule.text, ...Object.values(rule.text.variants ?? {})];
    const prompts = [rule.prompts, ...Object.values(rule.promptVariants ?? {})];
    const en = [...all.flatMap((t) => [t.title?.en, t.what?.en, t.impact?.en, ...(t.fix?.en ?? [])]), ...prompts.flatMap((p) => [p.generic?.en, p.builder?.en, p.agent?.en])];
    const pl = [...all.flatMap((t) => [t.title?.pl, t.what?.pl, t.impact?.pl, ...(t.fix?.pl ?? [])]), ...prompts.flatMap((p) => [p.generic?.pl, p.builder?.pl, p.agent?.pl])];
    for (const s of en) expect(s ?? "").not.toMatch(/\{(accessPl|thingsPl|pathPl)\}/);
    for (const s of pl) expect(s ?? "").not.toMatch(/\{(access|things|path)\}/);
  });
});

describe("firebase-open-rules: sample project", () => {
  it("fires once on TaskNest's legacy Firestore rules", () => {
    const findings = findingsOf(RULE, sampleProject());
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ file: "firestore.rules", severity: "critical", variant: "test-mode" });
  });

  it("stays quiet on the clean twin", () => {
    expect(findingsOf(RULE, cleanSampleProject())).toEqual([]);
  });

  it("adds files that trigger no other rule", () => {
    const added = new Set(["firestore.rules", "firebase.json"]);
    const project = [...cleanSampleProject(), ...sampleProject().filter((f) => added.has(f.path))];
    const result = scan(project, { gitTracked: new Set(project.map((f) => f.path)) });
    expect(result.findings.map((f) => f.ruleId)).toEqual([RULE]);
  });
});

describe("stripComments", () => {
  it("keeps offsets and line breaks", () => {
    const text = "a // b\n/* c\n d */ 'e // f' \"g /* h\"";
    const stripped = stripComments(text);
    expect(stripped).toHaveLength(text.length);
    expect(stripped.split("\n").length).toBe(text.split("\n").length);
    expect(stripped).toContain("'e // f'");
    expect(stripped).toContain('"g /* h"');
    expect(stripped).not.toContain("b");
  });
});
