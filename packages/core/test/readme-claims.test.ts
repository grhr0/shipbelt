import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { fake, NEXT_PKG } from "./helpers.js";

/** A README with its line breaks and indentation folded into single spaces. */
function readme(name: string): string {
  return readFileSync(new URL(`../../../${name}`, import.meta.url), "utf8").replace(/\s+/g, " ");
}

describe("what the READMEs say about Next.js pages-router pages", () => {
  const findings = scan([
    NEXT_PKG,
    { path: "pages/pay.tsx", content: `const key = "${fake.openai()}";\nexport default function Pay() { return <div>{key.length}</div>; }\n` },
    { path: "pages/admin.tsx", content: `import { createClient } from "@supabase/supabase-js";\nconst sb = createClient("https://abcdefghijklmnopqrst.supabase.co", "${fake.supabaseSecret()}");\nexport default function Admin() { return <div />; }\n` },
    {
      path: "pages/ask.tsx",
      content: `export default function Ask() {\n  const go = () => fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: \`Bearer \${process.env.NEXT_PUBLIC_OPENAI_API_KEY}\` } });\n  return <button onClick={go}>ask</button>;\n}\n`,
    },
  ]).findings.map((f) => `${f.ruleId} ${f.severity} ${f.variant ?? "-"} ${f.file}`);

  it("a key written into such a page is critical, with the hedged 'source' wording", () => {
    expect(findings).toContain("hardcoded-secret critical source pages/pay.tsx");
    expect(findings).toContain("supabase-secret-key critical source pages/admin.tsx");
  });

  it("a direct request from such a page isn't reported; its public variable gets a warning", () => {
    expect(findings.filter((f) => f.includes("pages/ask.tsx"))).toEqual(["public-env-secret warning code pages/ask.tsx"]);
  });

  it("both READMEs say so, and no longer promise a warning for every key there", () => {
    const en = readme("README.md");
    const pl = readme("README.pl.md");
    expect(en).not.toContain("so a key used there only gets a warning");
    expect(pl).not.toContain("więc klucz użyty na niej dostaje tylko ostrzeżenie");
    expect(en).toContain("such as a Next.js pages-router page, they aren't reported; a key written into such a file is still critical (`hardcoded-secret`)");
    expect(pl).toContain("np. na stronie Next.js w routerze pages, ich nie zgłasza; klucz wpisany w taki plik i tak jest problemem krytycznym (`hardcoded-secret`)");
  });
});

describe("the READMEs' sources", () => {
  it("say that Lovable disputes CVE-2025-48757, as the rule's own references do", () => {
    expect(readme("README.md")).toContain("insufficient Row Level Security in projects generated with Lovable (Lovable disputes it).");
    expect(readme("README.pl.md")).toContain("niewystarczające Row Level Security w projektach wygenerowanych w Lovable (Lovable je kwestionuje).");
  });
});
