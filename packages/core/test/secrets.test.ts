import { describe, expect, it } from "vitest";
import { k } from "../src/sample/fake.js";
import { findProviderSecrets, findSupabaseKeys, knownPrefix, maskSecret, maskSensitive, PROVIDERS, providerVars, sensitiveSpans } from "../src/secrets.js";
import { fake } from "./helpers.js";

describe("findProviderSecrets", () => {
  it.each([
    ["openai", fake.openai()],
    ["anthropic", fake.anthropic()],
    ["stripe", fake.stripe()],
    ["github", fake.github()],
    ["aws", fake.aws()],
    ["groq", fake.groq()],
    ["resend", fake.resend()],
    ["replicate", fake.replicate()],
    ["perplexity", fake.perplexity()],
  ])("detects %s keys", (provider, key) => {
    const found = findProviderSecrets(`const key = "${key}";`);
    expect(found.map((s) => s.provider)).toEqual([provider]);
    expect(found[0]!.value).toBe(key);
  });

  it.each([
    ["sk", "_org_live_"],
    ["rk", "_org_live_"],
    ["rk", "_live_"],
  ])("detects Stripe %s%s keys", (a, b) => {
    const key = k(a, b, fake.random(60));
    expect(findProviderSecrets(`stripe = "${key}"`).map((s) => [s.provider, s.value])).toEqual([["stripe", key]]);
  });

  // fn-evasion-11: short prefixes need a random-looking body, or identifiers match.
  it("ignores look-alikes of the Resend, Replicate and Perplexity formats", () => {
    const text = [
      // Identifiers and slugs with the same prefixes.
      "r8_register_save_area_for_the_caller_frame",
      k("r8", "_", "a".repeat(37)),
      k("r8", "_", fake.random(30)),
      k("re", "_", "abcdefgh", "_", "abcdefghijklmnopqrstuvwx"),
      k("re", "_", "validate", "_", "emailaddressandthenretry"),
      k("re", "_", fake.random(8), "_", fake.random(20)),
      // The short example of Perplexity's docs, and lower-case-only bodies.
      k("pplx", "-", "1234567890abcdef"),
      k("pplx", "-", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnop"),
    ].join("\n");
    expect(findProviderSecrets(text)).toEqual([]);
  });

  it("detects a Gemini key only next to Gemini code", () => {
    const key = fake.gemini();
    expect(findProviderSecrets(`const genAI = new GoogleGenerativeAI("${key}");`)).toHaveLength(1);
    expect(findProviderSecrets(`const firebaseConfig = { apiKey: "${key}", authDomain: "x.firebaseapp.com" };`)).toHaveLength(0);
  });

  // fp-secrets-6: Maps and Firebase web keys are public by design.
  it("keeps a Maps key in a minified bundle that also calls Gemini", () => {
    const key = fake.gemini();
    const bundle = `${"var a=1;".repeat(400)}const googleMapsApiKey="${key}";fetch("/api/chat",{body:JSON.stringify({model:"gemini-2.5-flash"})});${"x".repeat(500)}`;
    expect(findProviderSecrets(bundle)).toEqual([]);
  });

  it("keeps a Firebase config next to firebase/ai", () => {
    const key = fake.firebaseWebKey();
    const code = `import { getAI, GoogleAIBackend } from "firebase/ai";\nconst app = initializeApp({\n  apiKey: "${key}",\n  projectId: "tasknest",\n});\nconst model = getGenerativeModel(getAI(app, { backend: new GoogleAIBackend() }), { model: "gemini-2.5-flash" });\n`;
    expect(findProviderSecrets(code)).toEqual([]);
  });

  it("still detects a Gemini key named for Gemini or passed to GoogleGenAI", () => {
    const key = fake.gemini();
    expect(findProviderSecrets(`const ai = new GoogleGenAI({ apiKey: "${key}" });`)).toHaveLength(1);
    expect(findProviderSecrets(`${"var a=1;".repeat(400)}const GEMINI_KEY="${key}";${"x".repeat(500)}`)).toHaveLength(1);
  });

  it("ignores public keys, placeholders and documentation examples", () => {
    const text = [
      "pk_live_" + fake.random(30),
      "sk_test_" + fake.random(30),
      "sk-proj-your-key-here-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      "AKIAIOSFODNN7EXAMPLE",
      "sk-proj-" + "a".repeat(50),
      k("sk", "_live_", "changeme", fake.random(30)),
      k("sk", "-proj-", "django-insecure-", fake.random(40)),
    ].join("\n");
    expect(findProviderSecrets(text)).toEqual([]);
  });

  it("detects random keys that happen to contain a word from the docs", () => {
    const splice = (key: string, word: string) => key.slice(0, 20) + word + key.slice(20 + word.length);
    const keys = [splice(fake.stripe(), "Todo"), splice(fake.openai(), "YOUR"), splice(fake.github(), "Fake"), splice(fake.anthropic(), "sample")];
    for (const key of keys) expect(findProviderSecrets(`const key = "${key}";`).map((s) => s.value)).toEqual([key]);
    expect(findProviderSecrets(k("sk", "_live_", "YOURSECRETKEYGOESHEREPLEASE"))).toEqual([]);
    expect(findProviderSecrets(k("sk", "_live_", "51Hxxx", "REPLACEWITHYOURKEY", "Here42"))).toEqual([]);
    expect(findProviderSecrets(k("sk", "_live_", fake.random(12), "_example"))).toEqual([]);
  });

  it("detects private keys", () => {
    expect(findProviderSecrets(fake.privateKey()).map((s) => s.provider)).toEqual(["private-key"]);
  });

  it("ignores shortened private keys from documentation", () => {
    const begin = k("-----BEGIN RSA ", "PRIVATE KEY-----");
    const end = k("-----END RSA ", "PRIVATE KEY-----");
    expect(findProviderSecrets(`/** For example, \`${begin} ${fake.random(65)}. ${end}\` */`)).toEqual([]);
    expect(findProviderSecrets(`${begin}\n${fake.random(64)}\n...\n${end}`)).toEqual([]);
    expect(findProviderSecrets(`${begin}\n${fake.random(64)}\n${fake.random(40)}\n${end}`)).toHaveLength(1);
  });
});

describe("findSupabaseKeys", () => {
  it("tells secret keys from public ones", () => {
    const text = [fake.supabaseJwt("service_role"), fake.supabaseJwt("anon"), fake.supabaseSecret(), fake.supabasePublishable()].join("\n");
    expect(findSupabaseKeys(text).map((k) => `${k.type}:${k.format}`)).toEqual([
      "secret:service_role_jwt",
      "public:anon_jwt",
      "secret:sb_secret",
      "public:sb_publishable",
    ]);
  });

  it("counts the published demo keys of local development as public", () => {
    const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    const demo = [b64({ alg: "HS256", typ: "JWT" }), b64({ iss: "supabase-demo", role: "service_role", exp: 1983812996 }), fake.random(43)].join(".");
    expect(findSupabaseKeys(demo).map((k) => `${k.type}:${k.format}`)).toEqual(["public:service_role_jwt"]);
  });
});

describe("maskSecret", () => {
  it("keeps the prefix and the last four characters", () => {
    const key = fake.openai();
    const masked = maskSecret(key);
    expect(masked.startsWith("sk-proj-")).toBe(true);
    expect(masked.endsWith(key.slice(-4))).toBe(true);
    expect(masked.length).toBeLessThan(25);
  });

  it("keeps the organization prefix of Stripe keys", () => {
    const key = k("sk", "_org_live_", fake.random(60));
    expect(maskSecret(key).startsWith("sk_org_live_")).toBe(true);
    expect(knownPrefix(key)).toBe("sk_org_live_");
  });

  // fp-secrets-10: never more than a quarter of the random part.
  it.each(["hunter2!", "Tr0ub4dor&3xyz", "correct-horse-battery", fake.random(24), fake.random(40)])("shows at most a quarter of %s", (value) => {
    const shown = maskSecret(value).replace(/…/g, "");
    expect(shown.length).toBeLessThanOrEqual(Math.floor(value.length / 4));
  });

  it("shows only the header of a private key", () => {
    expect(maskSecret(fake.privateKey())).toBe(k("-----BEGIN ", "PRIVATE KEY----- …"));
  });
});

describe("PROVIDERS", () => {
  // copy-facts-5 and copy-facts-2: rule texts put these in parentheses.
  it.each(Object.entries(PROVIDERS))("%s has rotate texts in both languages without parentheses", (_id, info) => {
    for (const text of [info.rotateWhere, info.rotateWherePl]) {
      expect(text).toBeTruthy();
      expect(text).not.toMatch(/[()]/);
    }
    expect(info.rotateWherePl).not.toMatch(/\b(?:or|your|for|in the)\b/);
  });

  it("tells Stripe users to expire the old key now", () => {
    expect(PROVIDERS.stripe!.rotateWhere).toContain("Rotate key");
    expect(PROVIDERS.stripe!.rotateWhere).toContain("Now");
    expect(PROVIDERS.stripe!.rotateWherePl).toContain("Now");
  });

  it("gives the Polish text to rule templates", () => {
    expect(providerVars("gemini").rotateWherePl).toBe(PROVIDERS.gemini!.rotateWherePl);
    expect(providerVars("unknown").rotateWherePl).toBe("panel dostawcy");
  });
});

describe("sensitiveSpans and maskSensitive", () => {
  // fp-secrets-2: the AWS secret access key has no prefix of its own.
  it("masks an AWS secret access key next to its access key id", () => {
    const id = fake.aws();
    const secret = fake.random(40, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    const text = `new S3Client({ credentials: { accessKeyId: "${id}", secretAccessKey: "${secret}" } })`;
    const masked = maskSensitive(text);
    expect(masked).not.toContain(id);
    expect(masked).not.toContain(secret);
    expect(masked).not.toContain(secret.slice(0, 12));
    expect(masked).toContain("secretAccessKey:");
  });

  it("masks webhook secrets, URL passwords and secret-named values", () => {
    const whsec = k("wh", "sec_", fake.random(32));
    const password = fake.random(16);
    const text = [
      `const endpointSecret = "${whsec}";`,
      `const db = "postgres://app:${password}@db.example.com:5432/app";`,
      `const config = { password: "${password}x", clientSecret: 'hunter2hunter2' };`,
    ].join("\n");
    const masked = maskSensitive(text);
    expect(masked).not.toContain(whsec.slice(6));
    expect(masked).not.toContain(password);
    expect(masked).not.toContain("hunter2hunter2");
    expect(masked).toContain("postgres://app:");
    expect(masked).toContain("@db.example.com");
  });

  it("masks bare values only in config files", () => {
    const password = fake.random(18);
    expect(maskSensitive(`DB_PASSWORD=${password}\n`, { config: true })).not.toContain(password);
    expect(maskSensitive(`database:\n  password: ${password}\n`, { config: true })).not.toContain(password);
    // In code, `password: input` is a variable, not a value.
    expect(maskSensitive("login({ password: passwordInput })")).toBe("login({ password: passwordInput })");
  });

  it("leaves ordinary code readable", () => {
    const code = [
      'const model = "gemini-2.5-flash"; fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent");',
      "const key = import.meta.env.VITE_OPENAI_API_KEY;",
      "export default function ChatWindowWithSidebarAndHistory() {}",
      'const apiKey = process.env.OPENAI_API_KEY ?? "";',
      "const url = `${SUPABASE_URL}/rest/v1/profiles?select=*`;",
      "create policy \"Users can update own profile\" on public.profiles for update using (auth.uid() = id);",
    ].join("\n");
    expect(maskSensitive(code)).toBe(code);
    expect(sensitiveSpans(code)).toEqual([]);
  });

  it("masks every occurrence of a given value and is idempotent", () => {
    const value = "plain-words-but-secret";
    const text = `a=${value}; b=${value};`;
    const once = maskSensitive(text, { value });
    expect(once).not.toContain(value);
    expect(maskSensitive(once, { config: true })).toBe(once);
  });
});

/** Every 5-character piece of a secret: more than the masked form ever shows (at most 4 + 4, not in a row). */
function expectNoPiece(text: string, secret: string) {
  for (let i = 0; i + 5 <= secret.length; i++) expect(text, `piece ${i} of ${secret.length}`).not.toContain(secret.slice(i, i + 5));
}

// core-leak-url-password: the password of a connection URL, whatever it contains.
describe("maskSensitive: URL passwords", () => {
  const passwords = [
    ["a raw @", k("Kx9", "@vT2qLm", "!8rWz")],
    ["a raw #", k("Qw8#", "zR4tYp", "2Lk")],
    ["a raw / and ?", k("Mn5/", "Hj7?Gf3", "Dd")],
    ["a raw :", k("Zx1:", "Cv2:Bn3", "Mq")],
    ["a word from the docs", k("Summer", "1234567", "Zq!")],
    ["the words of a placeholder", k("your", "DummyFake", "Todo9")],
    ["angle brackets inside", k("ab<", "cd>ef", "Gh12")],
    ["random characters", fake.random(18)],
  ] as const;
  const schemes = ["postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss", "amqp", "https", "ftp"];

  it.each(passwords)("masks a password with %s in every scheme", (_what, password) => {
    for (const scheme of schemes) {
      for (const text of [
        `const db = "${scheme}://app:${password}@db.abcdefghijklmnopqrst.supabase.co:5432/app";`,
        `const db = process.env.DATABASE_URL || '${scheme}://app:${password}@db.example.com/app?sslmode=require';`,
        `DATABASE_URL=${scheme}://app:${password}@db.example.com:5432/app # prod`,
      ]) {
        for (const config of [false, true]) {
          const masked = maskSensitive(text, { config });
          expectNoPiece(masked, password);
          expect(masked).toContain(`${scheme}://app:****@db.`);
        }
      }
    }
  });

  it("masks a password next to an email-style user name and in a JDBC query string", () => {
    const password = fake.random(14);
    expect(maskSensitive(`postgres://me@corp.com:${password}@db.example.com/app`)).toBe("postgres://me@corp.com:****@db.example.com/app");
    expectNoPiece(maskSensitive(`jdbc:postgresql://db.example.com:5432/app?user=app&password=${password}&ssl=true`), password);
  });

  it.each(["${DB_PASSWORD}", "$DB_PASSWORD", "<password>", "[YOUR-PASSWORD]", "***", "{{ .Values.db.password }}"])(
    "leaves the template %s as it is",
    (template) => {
      const text = `postgresql://postgres:${template}@db.abcdefghijklmnopqrst.supabase.co:5432/postgres`;
      expect(maskSensitive(text)).toBe(text);
    },
  );

  it("leaves URLs without a password readable", () => {
    const text = 'fetch("https://api.example.com/v1/users/@me"); const u = "https://user@host.example.com/path";';
    expect(maskSensitive(text)).toBe(text);
  });

  it("is idempotent", () => {
    const once = maskSensitive(`postgres://app:${k("Kx9", "@vT2qLm")}@db.example.com/app`);
    expect(maskSensitive(once, { config: true })).toBe(once);
  });
});

// core-leak-bare-values-non-config: secret-named values in Dockerfiles, shell scripts, Compose,
// GitHub Actions, .npmrc and package.json scripts, also several on one line.
describe("maskSensitive: secret-named values in every kind of file", () => {
  const pw = fake.random(16);
  const jwt = fake.random(18);
  const key = fake.openai();
  type Syntax = "code" | "config" | "shell";
  const options = (syntax: Syntax) => ({ config: syntax === "config", shell: syntax === "shell" });
  const cases: [Syntax, string][] = [
    ["shell", `ENV NODE_ENV=production OPENAI_API_KEY=${key} DB_PASSWORD=${pw} JWT_SECRET=${jwt}`],
    ["shell", `ENV DB_PASSWORD ${pw}`],
    ["shell", `env JWT_SECRET ${jwt} and more words`],
    ["shell", `ARG DB_PASSWORD=${pw}`],
    ["shell", `export OPENAI_API_KEY=${key} DB_PASSWORD=${pw} JWT_SECRET=${jwt}`],
    ["shell", `DB_PASSWORD=${pw} JWT_SECRET=${jwt} node server.js`],
    ["shell", `PGPASSWORD=${pw} psql -h db.example.com && JWT_SECRET=${jwt};node x`],
    ["shell", `set DB_PASSWORD=${pw}`],
    ["config", `      - DB_PASSWORD=${pw}`],
    ["config", `      - "JWT_SECRET=${jwt}"`],
    ["config", `      DB_PASSWORD: ${pw}`],
    ["config", `    env: { DB_PASSWORD: ${pw}, NODE_ENV: production }`],
    ["config", `      run: OPENAI_API_KEY=${key} DB_PASSWORD=${pw} npm test`],
    ["config", `//registry.npmjs.org/:_authToken=${pw}`],
    ["config", `_auth=${pw}`],
    ["config", `password: correct horse ${pw} # rotated`],
    ["config", `export A_TOKEN=x DB_PASSWORD=${pw}`],
    ["config", `DB_PASSWORD=\${DB_PASSWORD:-${pw}}`],
    ["config", `DB_PASSWORD = ${pw}`],
    ["code", `"start": "OPENAI_API_KEY=${key} DB_PASSWORD=${pw} node server.js",`],
    ["code", `execSync(\`JWT_SECRET=${jwt} node migrate.js\`)`],
    ["code", `fetch("https://api.example.com/login?user=a&password=${pw}&next=/")`],
    ["code", `spawn("mysqldump", ["--password=${pw}", "app"])`],
    ["code", `const c={password:"${pw}",clientSecret:'${jwt}'};`],
    ["code", `<server><id>repo</id><password>${pw}</password><privateKey> ${jwt} </privateKey></server>`],
    ["code", `<add name="db" connectionString="Server=db;User Id=sa;Password=${pw};" />`],
  ];

  // Titles name the case only: the lines hold fake keys.
  it.each(cases.map(([syntax, line], i) => [i, syntax, line] as const))("case %i (%s)", (_i, syntax, line) => {
    const masked = maskSensitive(line, options(syntax));
    for (const secret of [pw, jwt, key.slice(8)]) if (line.includes(secret)) expectNoPiece(masked, secret);
  });

  it("keeps names, the key's masked form and the rest of the line readable", () => {
    const line = `ENV NODE_ENV=production OPENAI_API_KEY=${key} DB_PASSWORD=${pw}`;
    const masked = maskSensitive(line, { shell: true });
    expect(masked).toBe(`ENV NODE_ENV=production OPENAI_API_KEY=${maskSecret(key)} DB_PASSWORD=${maskSecret(pw)}`);
    expect(maskSensitive(`DB_PASSWORD=\${DB_PASSWORD:-${pw}}`, { config: true })).toBe(`DB_PASSWORD=\${DB_PASSWORD:-${maskSecret(pw)}}`);
  });

  it.each([
    ["config", "DB_PASSWORD: ${{ secrets.DB_PASSWORD }}"],
    ["config", "DB_PASSWORD=${DB_PASSWORD}"],
    ["config", "enabled: true\nauth: false\ntoken: null\nsecret: |"],
    ["shell", "export DB_PASSWORD=$DB_PASSWORD_FROM_VAULT TOKEN=$(cat /run/secrets/token)"],
    ["code", "const apiKey = import.meta.env.VITE_OPENAI_API_KEY; if (env.DB_PASSWORD===input) login({ password: passwordInput });"],
    ["code", "const NODE_ENV=process.env.NODE_ENV, MODE=production;"],
  ] as [Syntax, string][])("leaves references and settings as they are (%s: %s)", (syntax, text) => {
    expect(maskSensitive(text, options(syntax))).toBe(text);
  });
});

// Final review of round 2: shapes of the same leaks that the first fixes missed.
describe("maskSensitive: remaining URL password shapes", () => {
  const r = (n: number) => fake.random(n);
  const passwords = [
    ["a leading $ and word characters", k("$", "uper", r(10))],
    ["a raw '", k(r(5), "'", r(6))],
    ['a raw "', k(r(5), '"', r(6))],
    ["a space", k(r(5), " ", r(6))],
    ["an ellipsis and a bullet", k(r(4), "…", r(4), "•", r(4))],
    ["angle brackets around it", k("<", r(9), ">")],
    ["square brackets around it", k("[", r(6).toUpperCase().replace(/\d/g, "Q"), "]")],
  ] as const;
  const schemes = ["postgresql", "oracle+cx_oracle", "ibm_db_sa", "mssql+pyodbc"];

  it.each(passwords)("masks a password with %s in code, config and shell files", (_what, password) => {
    for (const scheme of schemes) {
      const url = `${scheme}://app:${password}@db.example.com:5432/app`;
      const quote = password.includes('"') ? "'" : '"';
      for (const [text, syntax] of [
        [`const u = postgres(process.env.NEXT_PUBLIC_DATABASE_URL || ${quote}${url}${quote});`, {}],
        [`// connect: ${url}`, {}],
        [`<project><url>${url}</url></project>`, {}],
        [`db:\n  url: ${url}\n  list: [${url}]`, { config: true }],
        [`RUN psql ${url} -c 'select 1'`, { shell: true }],
        [`export DATABASE_URL=${url}`, { shell: true }],
      ] as const) {
        expectNoPiece(maskSensitive(text, syntax), password.replace(/\s/g, ""));
        expectNoPiece(maskSensitive(text, syntax), password);
      }
    }
  });

  it("keeps ports and paths readable: they are not passwords", () => {
    for (const text of [
      'fetch("http://localhost:3000/@vite/client")',
      '"docker://registry:5000/app@sha256:abcdef"',
      "`https://${host}:${port}/x?e=a@b.com`",
      "Open http://localhost:3000 or write to admin@example.com",
    ]) {
      expect(maskSensitive(text)).toBe(text);
    }
  });
});

// Typed declarations and the credential syntaxes of SQL, PHP, .netrc and Kubernetes: values
// with two kinds of characters (hex) or words, which the backup layer leaves alone.
describe("maskSensitive: typed declarations and other credential syntaxes", () => {
  const hex = fake.random(16, "0123456789abcdef");
  const words = k("Correct", fake.random(4, "0123456789"), "Horse", "Battery");
  type Syntax = "code" | "config";
  const cases: [Syntax, string][] = [
    ["code", `export const STRIPE_SECRET: string = '${hex}';`],
    ["code", `  private readonly apiKey: string = "${hex}";`],
    ["code", `apiKey?: string | undefined = "${words}";`],
    ["code", `const API_KEY: &str = "${hex}";`],
    ["code", `static API_KEY: &'static str = "${hex}";`],
    ["code", `static let apiKey: String = "${words}"`],
    ["code", `const val API_KEY: String = "${hex}"`],
    ["code", `API_TOKEN: str = "${hex}"`],
    ["code", `api_token: Optional[str] = "${words}"`],
    ["code", `var apiKey string = "${hex}"`],
    ["code", `var (\n\tdbPassword string = "${words}"\n)`],
    ["code", `public string ClientSecret { get; set; } = "${hex}";`],
    ["code", `define( 'DB_PASSWORD', '${words}' );`],
    ["code", `define("AUTH_KEY", "${hex}");`],
    ["code", `ALTER USER 'app'@'%' IDENTIFIED BY '${hex}';`],
    ["code", `CREATE USER app IDENTIFIED WITH mysql_native_password BY '${words}';`],
    ["code", `CREATE ROLE app WITH LOGIN PASSWORD '${hex}';`],
    ["code", `create role app with login password '${words}';`],
    ["config", `machine api.example.com login deploy password ${hex}`],
    ["config", `machine api.example.com\n  login deploy\n  password ${words}\n`],
    ["config", `        env:\n          - name: DB_PASSWORD\n            value: ${hex}`],
    ["config", `        env:\n          - name: "API_TOKEN"\n            value: "${words}"`],
  ];
  it.each(cases.map(([syntax, line], i) => [i, syntax, line] as const))("case %i (%s)", (_i, syntax, line) => {
    const masked = maskSensitive(line, { config: syntax === "config" });
    expectNoPiece(masked, line.includes(hex) ? hex : words);
  });

  it.each([
    'const label: string = "Hello world";',
    'case "dev": mode = "development";',
    "throw new Error('Invalid password ' + x + ' here');",
    "type Props = { apiKey: string; onSave: (value: string) => void };",
    "        env:\n          - name: NODE_ENV\n            value: production",
    "machine api.example.com login deploy",
  ])("keeps other declarations readable: %s", (line) => {
    expect(maskSensitive(line)).toBe(line);
  });
});

describe("maskSensitive: remaining secret-named value shapes", () => {
  const pw = fake.random(16);
  const phrase = k("correct ", fake.random(6), " horse ", fake.random(6));
  type Syntax = "code" | "config" | "shell";
  const options = (syntax: Syntax) => ({ config: syntax === "config", shell: syntax === "shell" });
  const cases: [Syntax, string, string][] = [
    // A fallback written into the code for a secret-named variable.
    ["code", `const adminPassword = process.env.NEXT_PUBLIC_ADMIN_PASSWORD || "${pw}";`, pw],
    ["code", `export const secret = process.env.NEXT_PUBLIC_JWT_SECRET ?? '${pw}';`, pw],
    ["code", `const cfg = { password: import.meta.env.VITE_ADMIN_PASSWORD || "${pw}" };`, pw],
    ["code", `const p = process.env["DB_PASSWORD"] || \`${pw}\`;`, pw],
    ["code", `const p = Deno.env.get("DB_PASSWORD") ?? "${pw}";`, pw],
    ["code", `password = os.environ.get("DB_PASSWORD") or "${pw}"`, pw],
    ["code", `password = os.getenv("DB_PASSWORD", "${pw}"); os.environ.setdefault("JWT_SECRET", "${pw}")`, pw],
    ["code", `$password = getenv('DB_PASSWORD') ?: '${pw}';`, pw],
    ["code", `password = ENV.fetch("DB_PASSWORD", "${pw}")`, pw],
    // Credentials passed as command-line flags.
    ["shell", `curl -u admin:${pw} -H "Accept: application/json" https://api.example.com/deploy`, pw],
    ["shell", `curl --user=admin:${pw} https://api.example.com`, pw],
    ["shell", `mysql -uroot -p${pw} -e "select 1"`, pw],
    ["shell", `docker login -u me --password ${pw} && echo done`, pw],
    ["shell", `node x.js --db-password=${pw} --jwt-secret ${pw}`, pw],
    ["config", `      run: mysqldump -uroot -p${pw} app > dump.sql`, pw],
    ["code", `"deploy": "curl -u admin:${pw} https://x && node y --api-key '${pw}'"`, pw],
    // Values with spaces.
    ["config", `env: { OPENAI_API_KEY: x, DB_PASSWORD: ${phrase} }`, phrase],
    ["shell", `set "DB_PASSWORD=${phrase}"`, phrase],
    ["config", `      - "DB_PASSWORD=${phrase}"`, phrase],
    // A byte order mark before the first line.
    ["config", `\uFEFFpassword: ${phrase} # note`, phrase],
    ["config", `\uFEFFDB_PASSWORD: ${phrase}`, phrase],
    ["shell", `\uFEFFENV DB_PASSWORD ${phrase}`, phrase],
    ["config", `\uFEFFpassword = ${phrase}`, phrase],
    // Other ways to assign a value.
    ["code", `func main() { apiKey := "x"; dbPassword := "${pw}" }`, pw],
    ["config", `DB_PASS ?= ${pw}`, pw],
    ["config", `DB_PASS := ${pw}`, pw],
    ["code", `cs = "Password=${pw};Server=db"`, pw],
    ["code", `cs = "Server=db; Password=${pw};"`, pw],
    ["code", `<add key="DbPassword" value="${pw}" />`, pw],
    ["shell", `export API_TOKEN=$'${pw}'`, pw],
    ["code", `{"db":{"pwd":"${pw}"},"auth":"${pw}"}`, pw],
    ["code", `u = "https://acct.blob.core.windows.net/c?sv=2022-11-02&sp=r&sig=${pw}%3D"`, pw],
  ];

  // Titles name the case only: the lines hold fake values.
  it.each(cases.map(([syntax, line, secret], i) => [i, syntax, line, secret] as const))("case %i (%s)", (_i, syntax, line, secret) => {
    const masked = maskSensitive(line, options(syntax));
    for (const word of secret.split(" ")) if (word.length >= 5) expectNoPiece(masked, word);
  });

  it.each([
    ["code", "const API_KEY=getKey(),TOKEN=t;", "const API_KEY=…(),TOKEN=…;"],
    ["config", '- run: echo "TOKEN=${{ secrets.NPM_TOKEN }}" >> $GITHUB_ENV', null],
    ["shell", "docker run -u 1000:1000 -p 8080:80 image && git push -u origin main && cp -pr a b", null],
    ["shell", "docker login -u me --password-stdin < pw.txt && psql --no-password -h db", null],
    ["code", 'const url = process.env.NEXT_PUBLIC_SITE_URL || "https://example.com"; foo(process.env.API_KEY, "gpt-4o");', null],
    ["code", "postgresql://postgres:[YOUR-PASSWORD]@db.abc.supabase.co:5432/postgres", null],
    ["code", "postgresql://postgres:$DB_PASSWORD@db.abc.supabase.co:5432/postgres", null],
  ] as [Syntax, string, string | null][])("keeps code and references readable (%s: %s)", (syntax, text, expected) => {
    expect(maskSensitive(text, options(syntax))).toBe(expected ?? text);
  });
});
