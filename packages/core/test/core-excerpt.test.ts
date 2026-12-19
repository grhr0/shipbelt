import { describe, expect, it } from "vitest";
import { k } from "../src/sample/fake.js";
import { excerptAt, scan } from "../src/scan.js";
import type { SourceFile } from "../src/types.js";
import { fake, VITE_PKG } from "./helpers.js";

const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Every 8-character piece of a secret: none of them may appear in a report. */
function pieces(secret: string): string[] {
  const out: string[] = [];
  for (let i = 0; i + 8 <= secret.length; i += 4) out.push(secret.slice(i, i + 8));
  return out;
}

function expectHidden(text: string, secrets: string[]) {
  for (const secret of secrets) for (const piece of pieces(secret)) expect(text).not.toContain(piece);
}

// fp-secrets-2: a finding's excerpt is its whole line, and other secrets often share it.
describe("excerpts never show a secret, whichever check reports the line", () => {
  const awsSecret = fake.random(40, BASE64);
  const whsec = k("wh", "sec_", fake.random(32));
  const dbPassword = fake.random(20);
  const sessionSecret = fake.random(32);
  const stripe = fake.stripe();
  const openai = fake.openai();
  const secrets = [awsSecret, whsec.slice(6), dbPassword, sessionSecret, stripe.slice(8), openai.slice(8)];

  const files: SourceFile[] = [
    VITE_PKG,
    {
      path: "src/lib/s3.ts",
      content: `export const s3 = new S3Client({ region: "eu-central-1", credentials: { accessKeyId: "${fake.aws()}", secretAccessKey: "${awsSecret}" } });\n`,
    },
    { path: "src/lib/payments.ts", content: `export const stripe = new Stripe("${stripe}"); export const endpointSecret = "${whsec}";\n` },
    {
      path: "src/lib/ai.ts",
      content: `const client = new OpenAI({ apiKey: "${openai}", dangerouslyAllowBrowser: true }); const db = "postgres://postgres:${dbPassword}@db.abcdefghijklmnopqrst.supabase.co:5432/postgres";\n`,
    },
    {
      path: ".env",
      content: `VITE_OPENAI_API_KEY=${openai}\nDATABASE_URL=postgres://postgres:${dbPassword}@db.abcdefghijklmnopqrst.supabase.co:5432/postgres\nSESSION_SECRET=${sessionSecret}\nSTRIPE_WEBHOOK_SECRET=${whsec}\n`,
    },
    {
      path: "dist/assets/index-4f2a.js",
      content: `var a=1;${"x".repeat(300)};const c={accessKeyId:"${fake.aws()}",secretAccessKey:"${awsSecret}"},o=new OpenAI({apiKey:"${openai}",dangerouslyAllowBrowser:!0});${"y".repeat(300)}`,
    },
    { path: "config/database.yml", content: `production:\n  url: postgres://app:${dbPassword}@db.example.com/app\n  password: ${dbPassword}\n  token: ${stripe}\n` },
  ];

  it("in every finding of every check", () => {
    const result = scan(files, { gitTracked: new Set() });
    expect(new Set(result.findings.map((f) => f.ruleId)).size).toBeGreaterThanOrEqual(4);
    expectHidden(JSON.stringify(result), secrets);
  });

  it("on a long minified line, next to the finding", () => {
    const line = `${"z;".repeat(1500)}k="${awsSecret}",fetch(u);${"z;".repeat(1500)}`;
    expectHidden(excerptAt(line, line.indexOf("fetch"), 5), [awsSecret]);
  });

  it("while keeping ordinary excerpts as they are", () => {
    const code = `const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });`;
    expect(excerptAt(code, code.indexOf("dangerously"), 29)).toBe(code);
    const sql = `create policy "Anyone can update tasks" on public.tasks for update using (true);`;
    expect(excerptAt(sql, sql.indexOf("using"), 12)).toBe(sql);
  });

  // Round 3: a value named on the line above (Kubernetes, a .netrc entry over several lines).
  it("when the value's name is on a line above", () => {
    const hex = fake.random(16, "0123456789abcdef");
    const k8s = `env:\n  - name: DB_PASSWORD\n    value: ${hex}\n  - name: NODE_ENV\n    value: production\n`;
    const valueLine = k8s.indexOf("value:");
    expectHidden(excerptAt(k8s, valueLine, 5, { config: true }), [hex]);
    expect(excerptAt(k8s, k8s.lastIndexOf("value:"), 5, { config: true })).toBe("value: production");
    const netrc = `machine api.example.com\n  login deploy\n  password ${hex}\n`;
    expectHidden(excerptAt(netrc, netrc.indexOf("password"), 8), [hex]);
  });
});
