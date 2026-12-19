import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { ruleById } from "../src/rules/index.js";
import { resolveFinding } from "../src/text.js";
import { sampleProject } from "../src/sample/index.js";
import { k } from "../src/sample/fake.js";
import type { Finding, SourceFile } from "../src/types.js";
import { fake, findingsOf, VITE_PKG } from "./helpers.js";

const RULE = "env-file-exposed";

/** A service_role JWT like the demo keys of local Supabase (`"iss": "supabase-demo"`), built at run time. */
function localSupabaseDemoKey(): string {
  const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return [b64({ alg: "HS256", typ: "JWT" }), b64({ iss: "supabase-demo", role: "service_role", exp: 1983812996 }), fake.random(43)].join(".");
}

const password = fake.random(24);
const emailKey = k("re", "_", fake.random(32));
const SECRET_ENV = `# App
PORT=3000
NODE_ENV=development
VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co

SUPABASE_DB_PASSWORD=${password}
RESEND_API_KEY="${emailKey}"
`;

const env = (path: string, content = SECRET_ENV): SourceFile => ({ path, content });
const ignore = (path: string, content: string): SourceFile => ({ path, content });
const tracked = (...paths: string[]) => ({ gitTracked: new Set(paths) });

/** No secret value may leak into a finding (excerpt, vars, masked secret). */
function expectNoValues(findings: Finding[], ...values: string[]) {
  const text = JSON.stringify(findings);
  for (const value of values) expect(text).not.toContain(value);
}

describe("env-file-exposed: git status", () => {
  it("is critical when the .env file is tracked by git", () => {
    const findings = findingsOf(RULE, [env(".env")], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "tracked", file: ".env", line: 6, column: 1 });
    expect(findings[0]!.vars).toMatchObject({ count: "2", names: "SUPABASE_DB_PASSWORD, RESEND_API_KEY", more: "", ignoreLines: ".env, .env.* and !.env.example" });
    expect(findings[0]!.excerpt).toBe("SUPABASE_DB_PASSWORD=••••••••");
    expect(findings[0]!.secret).toBeUndefined();
    expectNoValues(findings, password, emailKey, emailKey.slice(3, 20));
  });

  it("stays critical when .gitignore was fixed after the file was committed", () => {
    const findings = findingsOf(RULE, [env(".env"), ignore(".gitignore", ".env\n")], tracked(".env", ".gitignore"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "tracked" });
  });

  it("warns when git knows the file but it is untracked and not ignored", () => {
    const findings = findingsOf(RULE, [env(".env"), ignore(".gitignore", "node_modules\ndist\n")], tracked(".gitignore"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "not-ignored" });
    // It may have been committed before: only "right now" is certain.
    expect(findings[0]!.vars.gitNote).toContain("Git isn't tracking it right now");
    expect(findings[0]!.vars.gitNotePl).toContain("Git go teraz nie śledzi");
  });

  it("warns with a hedged note when there is no git information", () => {
    const findings = findingsOf(RULE, [env("apps/web/.env.local")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "not-ignored", file: "apps/web/.env.local" });
    expect(findings[0]!.vars.gitNote).toContain("couldn't check git");
    expect(findings[0]!.vars.gitNote).toContain("git log --all -- apps/web/.env.local");
    expect(findings[0]!.vars.gitNotePl).toContain("git log --all -- apps/web/.env.local");
  });

  it("is silent for an ignored, untracked file, with or without git information", () => {
    const files = [env(".env"), env(".env.local"), ignore(".gitignore", ".env\n.env.*\n!.env.example\n")];
    expect(findingsOf(RULE, files)).toEqual([]);
    expect(findingsOf(RULE, files, tracked(".gitignore"))).toEqual([]);
  });

  it("follows nested .gitignore files", () => {
    const files = [
      env("apps/api/.env"),
      env("apps/web/.env"),
      ignore("apps/api/.gitignore", ".env\n"),
      ignore(".gitignore", "node_modules\n"),
    ];
    const findings = findingsOf(RULE, files);
    expect(findings.map((f) => f.file)).toEqual(["apps/web/.env"]);
  });

  it("follows negation patterns", () => {
    const files = [env(".env.local"), env(".env.production"), ignore(".gitignore", ".env*\n!.env.production\n")];
    const findings = findingsOf(RULE, files);
    expect(findings.map((f) => f.file)).toEqual([".env.production"]);
  });

  it("treats a file in an ignored directory as ignored", () => {
    expect(findingsOf(RULE, [env("secrets/.env"), ignore(".gitignore", "secrets/\n")])).toEqual([]);
  });
});

describe("env-file-exposed: which files and entries count", () => {
  it("never guesses from names in templates, even when they are committed", () => {
    const files = [".env.example", ".env.sample", ".env.template", ".env.local.example", "example.env"].map((p) => env(p));
    expect(findingsOf(RULE, files, tracked(...files.map((f) => f.path)))).toEqual([]);
  });

  it("does not report a committed .env with only public-prefixed values (Lovable style)", () => {
    const content = `VITE_SUPABASE_PROJECT_ID="abcdefghijklmnopqrst"
VITE_SUPABASE_PUBLISHABLE_KEY="${fake.supabaseJwt("anon")}"
VITE_SUPABASE_URL="https://abcdefghijklmnopqrst.supabase.co"
NEXT_PUBLIC_STRIPE_KEY=${fake.random(30)}
EXPO_PUBLIC_API_TOKEN=${fake.random(30)}
`;
    expect(findingsOf(RULE, [VITE_PKG, env(".env", content)], tracked(".env"))).toEqual([]);
  });

  it("does not report plain configuration", () => {
    const content = `PORT=3000
NODE_ENV=development
LOG_LEVEL=debug
API_URL=https://api.tasknest.app/v1
NEXTAUTH_URL=http://localhost:3000
DATABASE_URL="file:./dev.db"
DIRECT_URL=postgresql://postgres:postgres@localhost:54322/postgres
REDIS_URL=redis://default:${fake.random(20)}@redis:6379
MONGODB_URI=mongodb://127.0.0.1:27017/tasknest
SENTRY_DSN=https://${fake.random(32, "abcdef0123456789")}@o450000.ingest.sentry.io/4500000
DB_DSN="mysql:host=db.tasknest.app;dbname=tasks"
SECRETS_PATH=/run/secrets/tasknest
`;
    expect(findingsOf(RULE, [env(".env", content)], tracked(".env"))).toEqual([]);
  });

  it("does not report placeholders, references or encrypted values", () => {
    const content = `OPENAI_API_KEY=your-openai-api-key
STRIPE_SECRET_KEY=${k("sk", "_live_", "x".repeat(24))}
JWT_SECRET=changeme
SESSION_SECRET=<generate with openssl rand -hex 32>
DB_PASSWORD=\${POSTGRES_PASSWORD}
API_TOKEN=$VAULT_TOKEN
DATABASE_URL=postgresql://postgres:[YOUR-PASSWORD]@db.abcdefghijklmnopqrst.supabase.co:5432/postgres
DOTENV_PUBLIC_KEY="03${fake.random(64, "abcdef0123456789")}"
RESEND_API_KEY="encrypted:${fake.random(80)}"
SMTP_PASSWORD=ENC[AES256_GCM,data:${fake.random(24)},iv:${fake.random(16)},type:str]
`;
    expect(findingsOf(RULE, [env(".env", content)], tracked(".env"))).toEqual([]);
  });

  it("does not guess from names that only look secret", () => {
    const content = `BYPASS_CACHE=${fake.random(12)}
PASSPORT_STRATEGY=${fake.random(12)}
GOOGLE_APPLICATION_CREDENTIALS=./service-account.json
OPENAI_MAX_TOKENS=4096
JWT_EXPIRES_IN=7d
API_KEY_HEADER=X-TaskNest-Api-Key
STRIPE_PUBLISHABLE_KEY=${k("pk", "_live_", fake.random(40))}
STRIPE_PK=${k("pk", "_live_", fake.random(40))}
FIREBASE_API_KEY=${fake.firebaseWebKey()}
SUPABASE_KEY=${fake.supabaseJwt("anon")}
SUPABASE_ANON_KEY=${fake.supabaseJwt("anon")}
RECAPTCHA_SITE_KEY=${fake.random(40)}
VAPID_PUBLIC_KEY=${fake.random(60)}
ALGOLIA_SEARCH_KEY=${fake.random(32)}
APPLE_KEY_ID=${fake.random(10, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")}
SEO_KEYWORDS=tasks,planner,productivity,checklist
PASSWORD_HINT="Ask the team lead"
KEYCLOAK_REALM=tasknest-realm
TOKENIZERS_PARALLELISM=false
PRIVATE_BETA_INVITE=early-access-2026
PASSWORDLESS_LOGIN=magic-link-email
SECRETARY_EMAIL=jane@tasknest.app
SECRET_KEY=django-insecure-${fake.random(50)}
AUTH_SECRET=dev-secret-${fake.random(20)}
SUPABASE_SERVICE_ROLE_KEY=${localSupabaseDemoKey()}
`;
    expect(findingsOf(RULE, [env(".env", content)], tracked(".env"))).toEqual([]);
  });

  it("does not report a default Laravel .env without an app key", () => {
    const content = `APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\nDB_HOST=127.0.0.1\nDB_USERNAME=root\nDB_PASSWORD=\nREDIS_PASSWORD=null\nMAIL_PASSWORD=null\nAWS_SECRET_ACCESS_KEY=\nVITE_PUSHER_APP_KEY="\${PUSHER_APP_KEY}"\n`;
    expect(findingsOf(RULE, [env(".env", content)], tracked(".env"))).toEqual([]);
  });

  it("recognises credential words joined to other words", () => {
    const content = `MAILGUN_APIKEY=${fake.random(32)}\nAPP_SECRETKEY=${fake.random(32)}\nSSH_PASSPHRASE=${fake.random(16)}\nSMTP_PASS=${fake.random(14)}\n`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings[0]!.vars).toMatchObject({ count: "4" });
  });

  it("recognises secrets by name, by format and in connection strings", () => {
    const remotePw = fake.random(20);
    const openai = fake.openai();
    const content = `JWT_SECRET=${fake.random(40)}
OPENAI=${openai}
DATABASE_URL=postgresql://postgres.abcdefghijklmnopqrst:${remotePw}@aws-0-eu-central-1.pooler.supabase.com:6543/postgres
SQLSERVER="Server=tasknest.database.windows.net;Database=tasks;User Id=app;Password=${fake.random(18)};"
SUPABASE_SECRET_KEY=${fake.supabaseSecret()}
`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars).toMatchObject({ count: "5", names: "JWT_SECRET, OPENAI, DATABASE_URL", more: ", …" });
    expectNoValues(findings, remotePw, openai, openai.slice(8, 40));
  });

  it("masks only the password of a connection URL in the excerpt", () => {
    const remotePw = fake.random(20);
    const content = `MONGODB_URI=mongodb+srv://admin:${remotePw}@cluster0.ab1cd.mongodb.net/tasks\n`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.excerpt).toBe("MONGODB_URI=mongodb+srv://admin:****@cluster0.ab1cd.mongodb.net/tasks");
  });

  it("masks a provider key in the excerpt the usual way", () => {
    const key = fake.stripe();
    const findings = findingsOf(RULE, [env(".env", `STRIPE_SECRET_KEY=${key}\n`)], tracked(".env"));
    expect(findings[0]!.excerpt).toMatch(/^STRIPE_SECRET_KEY=sk_live_.{4}….{4}$/);
    expectNoValues(findings, key);
  });

  it("tells a Gemini key from a Firebase key next to it", () => {
    const content = `FIREBASE_API_KEY=${fake.firebaseWebKey()}\nGEMINI_API_KEY=${fake.gemini()}\n`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 2, vars: { names: "GEMINI_API_KEY", count: "1" } });
  });

  it("finds private keys, on one line or spread over several", () => {
    const pem = fake.privateKey();
    const oneLine = `FIREBASE_ADMIN_KEY="${pem.replace(/\n/g, "\\n")}"\n`;
    const multiLine = `APP_NAME=TaskNest\nSIGNING_KEY="${pem}"\n`;
    const a = findingsOf(RULE, [env(".env", oneLine)], tracked(".env"));
    const b = findingsOf(RULE, [env(".env", multiLine)], tracked(".env"));
    expect(a).toHaveLength(1);
    expect(b).toHaveLength(1);
    expect(b[0]).toMatchObject({ line: 2, vars: { names: "SIGNING_KEY" } });
    expectNoValues([...a, ...b], pem.split("\n")[1]!);
  });

  it("counts commented-out keys only when they have a recognisable format", () => {
    const old = fake.openai();
    const content = `# OLD_OPENAI_API_KEY=${old}\n# DB_PASSWORD=${fake.random(20)}\nPORT=3000\n`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 1, vars: { names: "OLD_OPENAI_API_KEY", count: "1" } });
    expect(findings[0]!.excerpt).toMatch(/^# OLD_OPENAI_API_KEY=sk-proj-.{4}….{4}$/);
  });

  it("only trusts key formats in committed test env files", () => {
    const nameOnly = `JWT_SECRET=${fake.random(30)}\nAPP_KEY=base64:${fake.random(44)}\n`;
    expect(findingsOf(RULE, [env(".env.test", nameOnly)], tracked(".env.test"))).toEqual([]);
    const withKey = `${nameOnly}STRIPE_SECRET_KEY=${fake.stripe()}\n`;
    const findings = findingsOf(RULE, [env(".env.test", withKey)], tracked(".env.test"));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars.names).toBe("STRIPE_SECRET_KEY");
    // .env.test.local is a local file again: names count.
    expect(findingsOf(RULE, [env(".env.test.local", nameOnly)])).toHaveLength(1);
  });

  it("skips env files in test fixture folders", () => {
    const files = [env("test/fixtures/app/.env"), env("src/__fixtures__/.env"), env("pkg/testdata/.env")];
    expect(findingsOf(RULE, files, tracked(...files.map((f) => f.path)))).toEqual([]);
  });

  it("respects shipbelt-ignore per entry", () => {
    const content = `# shipbelt-ignore-next-line\nSUPABASE_DB_PASSWORD=${password}\nRESEND_API_KEY=${emailKey} # shipbelt-ignore\nJWT_SECRET=${fake.random(40)}\n`;
    const findings = findingsOf(RULE, [env(".env", content)], tracked(".env"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 4, vars: { names: "JWT_SECRET", count: "1" } });
    const allSilenced = `# shipbelt-ignore-next-line\nSUPABASE_DB_PASSWORD=${password}\n`;
    expect(findingsOf(RULE, [env(".env", allSilenced)], tracked(".env"))).toEqual([]);
  });

  it("reports one finding per file", () => {
    const findings = findingsOf(RULE, [env(".env"), env(".env.production"), env("docker.env")], tracked(".env", ".env.production", "docker.env"));
    expect(findings.map((f) => f.file).sort()).toEqual([".env", ".env.production", "docker.env"]);
  });
});

describe("env-file-exposed: example files", () => {
  const realKeys = () => `# Copy to .env and fill in\nOPENAI_API_KEY=${fake.openai()}\nSUPABASE_SERVICE_ROLE_KEY=${fake.supabaseJwt("service_role")}\nNEXT_PUBLIC_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\n`;

  it("reports real key formats in a committed example file as critical", () => {
    const findings = findingsOf(RULE, [env(".env.example", realKeys())], tracked(".env.example"));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "template", line: 2, vars: { names: "OPENAI_API_KEY, SUPABASE_SERVICE_ROLE_KEY", count: "2" } });
    expect(findings[0]!.vars.gitNote).toContain("committed to your git repository");
    expect(findings[0]!.excerpt).toMatch(/^OPENAI_API_KEY=sk-proj-.{4}….{4}$/);
  });

  it("warns about an example file that git doesn't track yet or that can't be checked, and skips ignored ones", () => {
    const pem = fake.privateKey();
    const files = [env("example.env", realKeys()), env(".env.template", `SIGNING_KEY="${pem}"\n`), ignore(".gitignore", "node_modules\n")];
    const untracked = findingsOf(RULE, files, tracked(".gitignore"));
    expect(untracked.map((f) => [f.file, f.severity, f.variant])).toEqual([
      [".env.template", "warning", "template"],
      ["example.env", "warning", "template"],
    ]);
    expect(untracked[1]!.vars.gitNote).toContain("example files are meant to be committed");
    expect(findingsOf(RULE, files)[0]!.vars.gitNote).toContain("couldn't check git");
    expect(findingsOf(RULE, [env(".env.example", realKeys()), ignore(".gitignore", ".env*\n")])).toEqual([]);
    expectNoValues(untracked, pem.split("\n")[1]!);
  });

  it("stays quiet about placeholders, demo keys, short made-up passwords and example hosts in templates", () => {
    const content = `OPENAI_API_KEY=sk-proj-your-key-here
SUPABASE_SERVICE_ROLE_KEY=
LOCAL_SERVICE_ROLE_KEY=${localSupabaseDemoKey()}
DATABASE_URL=postgresql://postgres:s3cr3tP4ss@db.abcdefghijklmnopqrst.supabase.co:5432/postgres
DIRECT_URL=postgresql://admin:${fake.random(24)}@db.example.com:5432/app
SESSION_SECRET=${fake.random(40)}
`;
    expect(findingsOf(RULE, [env(".env.example", content)], tracked(".env.example"))).toEqual([]);
    const strong = `DATABASE_URL=postgresql://postgres.abcdefghijklmnopqrst:${fake.random(24)}@aws-0-eu-central-1.pooler.supabase.com:6543/postgres\n`;
    expect(findingsOf(RULE, [env(".env.example", strong)], tracked(".env.example")).map((f) => f.vars.names)).toEqual(["DATABASE_URL"]);
  });
});

describe("env-file-exposed: special cases", () => {
  it("builds the .gitignore line from the file name for files like config/production.env", () => {
    const content = `STRIPE_SECRET_KEY=${fake.stripe()}\n`;
    const finding = findingsOf(RULE, [env("config/production.env", content)], tracked("config/production.env"))[0]!;
    expect(finding.vars.ignoreLines).toBe("config/production.env");
    const rule = ruleById(RULE)!;
    for (const lang of ["en", "pl"] as const) {
      const r = resolveFinding(rule, finding, lang);
      expect(r.fix[0]).toContain("config/production.env");
      expect(r.fix[0]).not.toContain(".env.*");
      expect(r.prompts.generic).toContain("config/production.env");
      expect(r.prompts.agent).not.toContain("!.env.example");
      expect(r.prompts.builder).not.toContain("config/production.env");
    }
    const dotenv = findingsOf(RULE, [env("apps/web/.env.production.local", content)], tracked("apps/web/.env.production.local"))[0]!;
    expect(dotenv.vars.ignoreLinesPl).toBe(".env, .env.* i !.env.example");
  });

  it("warns, hedged, about an ignored file with real key formats when git can't be checked", () => {
    const openai = fake.openai();
    const content = `OPENAI_API_KEY=${openai}\nSESSION_SECRET=${fake.random(40)}\n`;
    const files = [env(".env", content), ignore(".gitignore", ".env\n")];
    const findings = findingsOf(RULE, files);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "ignored-unknown", vars: { names: "OPENAI_API_KEY", count: "1" } });
    expect(resolveFinding(ruleById(RULE)!, findings[0]!, "en").what).toContain("Download ZIP");
    expectNoValues(findings, openai, openai.slice(8, 40));
    // With git information, an ignored and untracked file is fine.
    expect(findingsOf(RULE, files, tracked(".gitignore"))).toEqual([]);
  });

  it("doesn't report the defaults of a local Supabase stack", () => {
    const hex = "abcdef0123456789";
    const local = `API_URL=http://127.0.0.1:54321
DB_URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres
STUDIO_URL=http://127.0.0.1:54323
JWT_SECRET=super-secret-jwt-token-with-at-least-32-characters-long
SERVICE_ROLE_KEY=${localSupabaseDemoKey()}
S3_PROTOCOL_ACCESS_KEY_ID=${fake.random(32, hex)}
S3_PROTOCOL_ACCESS_KEY_SECRET=${fake.random(64, hex)}
`;
    expect(findingsOf(RULE, [env(".env.development", local)], tracked(".env.development"))).toEqual([]);
    // A remote URL means it isn't (only) the local stack: names count again.
    const mixed = `${local}PROD_API=https://api.tasknest.app\n`;
    expect(findingsOf(RULE, [env(".env.development", mixed)], tracked(".env.development")).map((f) => f.vars.names)).toEqual(["S3_PROTOCOL_ACCESS_KEY_SECRET"]);
  });

  it("only softly mentions the Docker docs' default passwords, and only in committed files", () => {
    const docker = "POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=mysecretpassword\nMYSQL_ROOT_PASSWORD=my-secret-pw\n";
    const committed = findingsOf(RULE, [env("docker/db.env", docker)], tracked("docker/db.env"));
    expect(committed).toHaveLength(1);
    expect(committed[0]).toMatchObject({ severity: "warning", variant: "default-password", vars: { names: "POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD" } });
    expect(findingsOf(RULE, [env("docker/db.env", docker)], tracked())).toEqual([]);
    expect(findingsOf(RULE, [env("docker/db.env", docker)])).toEqual([]);
    // Next to a real secret, the default passwords aren't listed.
    const mixed = findingsOf(RULE, [env(".env", `${docker}STRIPE_SECRET_KEY=${fake.stripe()}\n`)], tracked(".env"));
    expect(mixed.map((f) => [f.variant, f.vars.names])).toEqual([["tracked", "STRIPE_SECRET_KEY"]]);
  });
});

describe("env-file-exposed: texts", () => {
  const rule = ruleById(RULE)!;
  const trackedFinding = findingsOf(RULE, [env(".env")], tracked(".env"))[0]!;
  const noGitFinding = findingsOf(RULE, [env(".env")])[0]!;
  const untrackedFinding = findingsOf(RULE, [env(".env")], tracked())[0]!;

  const exampleKeys = `OPENAI_API_KEY=${fake.openai()}\nSUPABASE_DB_PASSWORD=${password}\nRESEND_API_KEY=${fake.resend()}\n`;
  const templateFinding = findingsOf(RULE, [env(".env.example", exampleKeys)], tracked(".env.example"))[0]!;
  const templateNoGit = findingsOf(RULE, [env(".env.example", exampleKeys)])[0]!;
  const ignoredFinding = findingsOf(RULE, [env(".env", exampleKeys), ignore(".gitignore", ".env\n")])[0]!;
  const defaultFinding = findingsOf(RULE, [env("db.env", "POSTGRES_PASSWORD=mysecretpassword\n")], tracked("db.env"))[0]!;
  const starFinding = findingsOf(RULE, [env("config/prod.env")], tracked("config/prod.env"))[0]!;

  it("has findings for every variant", () => {
    expect([trackedFinding, untrackedFinding, templateFinding, templateNoGit, ignoredFinding, defaultFinding, starFinding].map((f) => f.variant)).toEqual([
      "tracked",
      "not-ignored",
      "template",
      "template",
      "ignored-unknown",
      "default-password",
      "tracked",
    ]);
  });

  for (const [label, finding] of [
    ["tracked", trackedFinding],
    ["not-ignored, no git", noGitFinding],
    ["not-ignored, untracked", untrackedFinding],
    ["template", templateFinding],
    ["template, no git", templateNoGit],
    ["ignored, no git", ignoredFinding],
    ["default password", defaultFinding],
    ["name.env", starFinding],
  ] as const) {
    for (const lang of ["en", "pl"] as const) {
      it(`fills every placeholder (${label}, ${lang})`, () => {
        const r = resolveFinding(rule, finding, lang);
        const all = [r.title, r.what, r.impact, ...r.fix, r.rotate ?? "", r.prompts.generic, r.prompts.builder, r.prompts.agent];
        for (const text of all) {
          expect(text).not.toMatch(/\{[a-zA-Z]+\}/);
          expect(text).not.toContain("TODO");
        }
        expect(r.rotate).toBeTruthy();
        expect(r.what).toContain(finding.vars.names);
        expect(JSON.stringify(r)).not.toContain(password);
        const noPrint = lang === "en" ? /never print|don't show|do not print/i : /nie wypisuj|nie pokazuj/i;
        for (const prompt of Object.values(r.prompts)) expect(prompt).toMatch(noPrint);
        // The builder prompt is for chat builders: no file paths (".env" alone is the generic name).
        if (finding.file !== ".env") expect(r.prompts.builder).not.toContain(finding.file);
      });
    }
  }

  it("opens the Polish builder prompts naturally", () => {
    expect(resolveFinding(rule, untrackedFinding, "pl").prompts.builder).toMatch(/^Sprawdzenie bezpieczeństwa:/);
  });

  it("says in the no-git case that git couldn't be checked", () => {
    expect(resolveFinding(rule, noGitFinding, "en").what).toContain("shipbelt couldn't check git");
    expect(resolveFinding(rule, noGitFinding, "pl").what).toContain("shipbelt nie miał tu dostępu do informacji z git");
    expect(resolveFinding(rule, untrackedFinding, "en").what).not.toContain("couldn't check git");
  });

  it("uses the tracked wording with git rm --cached", () => {
    const r = resolveFinding(rule, trackedFinding, "en");
    expect(r.title).toContain("committed");
    expect(r.fix.join(" ")).toContain("git rm --cached .env");
    expect(rule.references.map((x) => x.url)).toContain(
      "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
    );
  });
});

describe("env-file-exposed: sample project", () => {
  it("flags the sample .env, and only this rule fires on it", () => {
    const sample = sampleProject();
    const all = scan(sample).findings.filter((f) => f.file === ".env");
    expect(all.map((f) => f.ruleId)).toEqual([RULE]);
    expect(all[0]).toMatchObject({ severity: "warning", variant: "not-ignored", vars: { names: "SUPABASE_DB_PASSWORD, RESEND_API_KEY" } });
    const committed = scan(sample, { gitTracked: new Set(sample.map((f) => f.path)), rules: [RULE] }).findings;
    expect(committed).toHaveLength(1);
    expect(committed[0]).toMatchObject({ severity: "critical", variant: "tracked", file: ".env" });
  });
});
