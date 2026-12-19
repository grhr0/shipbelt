import { performance } from "node:perf_hooks";
import { describe, expect, it } from "vitest";
import { maskSql, supabaseRls } from "../src/rules/supabase-rls.js";
import { scan } from "../src/scan.js";
import { sampleProject } from "../src/sample/index.js";
import { resolveFinding } from "../src/text.js";
import type { SourceFile } from "../src/types.js";
import { findingsOf, VITE_PKG } from "./helpers.js";

const RULE = "supabase-rls";

/** A file in supabase/migrations (always read as Supabase SQL). */
const migration = (name: string, content: string): SourceFile => ({ path: `supabase/migrations/${name}.sql`, content });

const TASKS = `create table public.tasks (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  title text not null
);
`;

/** Findings about tables without RLS, certain (critical) or not (warning). */
const noRls = (files: SourceFile[]) => findingsOf(RULE, files).filter((f) => f.variant?.startsWith("no-rls"));
const permissive = (files: SourceFile[]) => findingsOf(RULE, files).filter((f) => f.variant === "permissive");

describe("supabase-rls: tables without Row Level Security", () => {
  it("flags a public table that the API can reach and that never gets RLS, at its CREATE TABLE", () => {
    const sql = `-- tasks\n\n${TASKS}grant select, insert, update, delete on table public.tasks to anon, authenticated;\n`;
    const findings = findingsOf(RULE, [migration("20260101000000_init", sql)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: RULE,
      severity: "critical",
      variant: "no-rls",
      file: "supabase/migrations/20260101000000_init.sql",
      line: 3,
      column: 1,
      vars: { table: "tasks", tableSql: "public.tasks", evidence: "your SQL gives an API role (anon or authenticated) access to it" },
    });
    expect(findings[0]!.excerpt).toBe("create table public.tasks (");
  });

  it("only warns, with hedged wording, when nothing shows that the API can reach the table", () => {
    // Since 2026 Supabase doesn't grant the API roles access to new tables by itself.
    const findings = findingsOf(RULE, [migration("20260101000000_init", TASKS)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "no-rls-no-grant", vars: { table: "tasks" } });
    expect(findings[0]!.vars.evidence).toBeUndefined();
  });

  it("is critical when browser code queries the table through the Supabase API", () => {
    const page: SourceFile = {
      path: "src/pages/Tasks.tsx",
      content: `import { supabase } from "@/integrations/supabase/client";\nconst { data } = await supabase\n  .from("tasks")\n  .select("*");\n`,
    };
    const findings = findingsOf(RULE, [VITE_PKG, migration("20260101000000_init", TASKS), page]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "no-rls" });
    expect(findings[0]!.vars.evidence).toBe('your browser code reads it through the Supabase API (.from("tasks") in src/pages/Tasks.tsx)');
  });

  it("does not take Array.from, server code or other tables as proof of API access", () => {
    const files: SourceFile[] = [
      VITE_PKG,
      migration("20260101000000_init", TASKS),
      { path: "src/lib/util.ts", content: `// supabase helpers\nexport const letters = Array.from("tasks");\nsupabase.from("notes").select();\n` },
      { path: "supabase/functions/cleanup/index.ts", content: `const supabase = createClient(url, key);\nawait supabase.from("tasks").delete();\n` },
    ];
    expect(findingsOf(RULE, files).map((f) => f.variant)).toEqual(["no-rls-no-grant"]);
  });

  it("counts GRANT ON ALL TABLES only for tables that exist by then, and default privileges for later ones", () => {
    const before = `grant all on all tables in schema public to anon;\n${TASKS}`;
    expect(findingsOf(RULE, [migration("20260101000000_init", before)]).map((f) => f.variant)).toEqual(["no-rls-no-grant"]);
    const after = `${TASKS}grant all privileges on all tables in schema public to authenticated;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", after)]).map((f) => f.variant)).toEqual(["no-rls"]);
    const defaults = `alter default privileges in schema public grant all on tables to anon, authenticated;\n${TASKS}`;
    expect(findingsOf(RULE, [migration("20260101000000_init", defaults)]).map((f) => f.variant)).toEqual(["no-rls"]);
    const elsewhere = `alter default privileges in schema private grant all on tables to anon;\ngrant usage on schema public to anon;\ngrant select on public.notes to service_role;\n${TASKS}`;
    expect(findingsOf(RULE, [migration("20260101000000_init", elsewhere)]).map((f) => f.variant)).toEqual(["no-rls-no-grant"]);
    const inFunction = `${TASKS}create function public.open_up() returns void language sql as $$ grant all on public.tasks to anon; $$;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", inFunction)]).map((f) => f.variant)).toEqual(["no-rls-no-grant"]);
  });

  it("reports only the tables that lack RLS", () => {
    const sql = `${TASKS}alter table public.tasks enable row level security;\n\ncreate table if not exists notes (id bigint primary key);\n`;
    const findings = noRls([migration("20260101000000_init", sql)]);
    expect(findings.map((f) => f.vars.table)).toEqual(["notes"]);
    expect(findings[0]!.line).toBe(8);
  });

  it("handles unqualified, unlogged, IF NOT EXISTS and quoted mixed-case names", () => {
    const sql = [
      `CREATE UNLOGGED TABLE IF NOT EXISTS "public"."UserProfiles" (id uuid primary key);`,
      `create table Orders (id bigint);`,
      `create table "Order Items" (id bigint);`,
    ].join("\n");
    const findings = noRls([migration("20260101000000_init", sql)]);
    expect(findings.map((f) => [f.vars.table, f.vars.tableSql])).toEqual([
      ["UserProfiles", 'public."UserProfiles"'],
      ["orders", "public.orders"],
      ["Order Items", 'public."Order Items"'],
    ]);
  });

  it("does not report a table whose RLS is turned on in a later migration", () => {
    const findings = findingsOf(RULE, [
      migration("20260101000000_init", TASKS),
      migration("20260102000000_rls", "ALTER TABLE ONLY public.tasks ENABLE ROW LEVEL SECURITY;\n"),
    ]);
    expect(findings).toEqual([]);
  });

  it("accepts every spelling of ALTER TABLE … ENABLE ROW LEVEL SECURITY", () => {
    const sql = [
      `create table public.a (id int); create table b (id int); create table "C" (id int); create table public.d (id int); create table e (id int);`,
      `alter table if exists only "public"."a" enable row level security;`,
      `ALTER TABLE b ADD COLUMN note text, ENABLE ROW LEVEL SECURITY;`,
      `alter table public."C"\n  enable\n  row level security;`,
      `alter table D enable row level security;`,
      `do $$ begin alter table public.e enable row level security; end $$;`,
    ].join("\n");
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("matches quoted and unquoted names case-insensitively", () => {
    const sql = `create table "public"."UserProfiles" (id uuid);\nalter table public."UserProfiles" enable row level security;\ncreate table Tasks (id int);\nalter table "tasks" enable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("ignores tables in other schemas, temporary tables and partitions", () => {
    const sql = [
      `create schema if not exists private;`,
      `create table private.secrets (id int);`,
      `create table auth.extra (id int);`,
      `create temporary table scratch (id int);`,
      `create global temp table scratch2 (id int);`,
      `create table public.events (id int, at date) partition by range (at);`,
      `alter table public.events enable row level security;`,
      `create table public.events_2026 partition of public.events for values from ('2026-01-01') to ('2027-01-01');`,
      `set search_path to private, public;`,
      `create table hidden (id int);`,
    ].join("\n");
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("does not see CREATE TABLE in comments or strings", () => {
    const sql = [
      `-- create table public.old_tasks (id int);`,
      `/* Old schema:`,
      `   create table public.legacy (id int);`,
      `   /* nested */ create table public.nested (id int);`,
      `*/`,
      `comment on schema public is 'create table public.fake (id int)';`,
      `select E'it\\'s create table public.escaped (id int)';`,
    ].join("\n");
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("does not count RLS that is only mentioned in a comment", () => {
    const sql = `${TASKS}-- alter table public.tasks enable row level security;\n`;
    expect(noRls([migration("20260101000000_init", sql)])).toHaveLength(1);
  });

  it("forgets a table that is dropped later, but not one that is created again", () => {
    expect(
      findingsOf(RULE, [migration("20260101000000_init", TASKS), migration("20260102000000_cleanup", "drop table if exists public.notes, public.tasks cascade;\n")]),
    ).toEqual([]);
    const recreated = noRls([migration("20260101000000_init", `drop table if exists tasks;\n${TASKS}`)]);
    expect(recreated.map((f) => f.vars.table)).toEqual(["tasks"]);
  });

  it("follows renames and schema moves", () => {
    const renamed = `create table public.todo (id int);\nalter table public.todo rename to tasks;\nalter table public.tasks enable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", renamed)])).toEqual([]);
    const moved = `create table public.audit_log (id int);\nalter table public.audit_log set schema private;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", moved)])).toEqual([]);
  });

  it("stays quiet when RLS is turned on with dynamic SQL", () => {
    const sql = `${TASKS}
do $$
declare t record;
begin
  for t in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', t.tablename);
  end loop;
end $$;
`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("stays quiet when the API roles lost their grants", () => {
    const table = `${TASKS}revoke all on table public.tasks from anon, authenticated;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", table)])).toEqual([]);
    const schema = `${TASKS}revoke all on all tables in schema public from anon;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", schema)])).toEqual([]);
  });

  it("ignores tables created inside function bodies, but not inside DO blocks", () => {
    const fn = `create or replace function public.make_log() returns void language plpgsql set search_path = '' as $fn$
begin
  create table if not exists public.logs (id bigint);
end;
$fn$;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", fn)])).toEqual([]);
    const block = `do $$ begin create table if not exists public.logs (id bigint); end $$;\n`;
    expect(noRls([migration("20260101000000_init", block)]).map((f) => f.vars.table)).toEqual(["logs"]);
  });

  it("a function's SET search_path option doesn't hide later tables", () => {
    const sql = `create function public.f() returns trigger language plpgsql security definer set search_path = '' as $$ begin return new; end $$;\ncreate table todos (id int);\n`;
    expect(noRls([migration("20260101000000_init", sql)]).map((f) => f.vars.table)).toEqual(["todos"]);
  });

  it("only reads SQL outside supabase/ when the project uses Supabase", () => {
    const schema: SourceFile = { path: "db/schema.sql", content: TASKS.replace("references auth.users (id)", "") };
    // A plain PostgreSQL app: its database is reached only by its own server.
    expect(findingsOf(RULE, [VITE_PKG, schema])).toEqual([]);
    // A Supabase app (v0, for example, writes scripts/*.sql).
    const supabasePkg: SourceFile = { path: "package.json", content: JSON.stringify({ dependencies: { "@supabase/supabase-js": "^2.58.0" } }) };
    expect(findingsOf(RULE, [supabasePkg, { ...schema, path: "scripts/001_create_tables.sql" }])).toHaveLength(1);
    // SQL that mentions Supabase's auth schema is Supabase SQL wherever it is.
    expect(findingsOf(RULE, [{ path: "schema.sql", content: TASKS }])).toHaveLength(1);
  });

  it("ignores migrations of other tools, other SQL dialects, tests and down migrations", () => {
    const supabasePkg: SourceFile = { path: "package.json", content: JSON.stringify({ dependencies: { "@supabase/supabase-js": "^2.58.0" } }) };
    const plain = `CREATE TABLE "User" (id TEXT NOT NULL, CONSTRAINT "User_pkey" PRIMARY KEY (id));\n`;
    const files: SourceFile[] = [
      supabasePkg,
      { path: "prisma/migrations/20260101000000_init/migration.sql", content: plain },
      { path: "drizzle/0000_init.sql", content: plain },
      { path: "db/migrations/0000_init.sql", content: plain },
      { path: "db/migrations/meta/_journal.json", content: "{}" },
      { path: "legacy/mysql.sql", content: "CREATE TABLE `users` (id INT AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;\n" },
      { path: "supabase/tests/database/rls.test.sql", content: TASKS },
      { path: "migrations/000001_init.down.sql", content: TASKS },
    ];
    expect(findingsOf(RULE, files)).toEqual([]);
  });

  it("respects shipbelt-ignore", () => {
    const sql = `-- shipbelt-ignore-next-line\n${TASKS}`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });
});

describe("supabase-rls: policies that let anyone change rows", () => {
  const withRls = `${TASKS}alter table public.tasks enable row level security;\n`;

  it("warns about an UPDATE policy with using (true), at the using clause", () => {
    const sql = `${withRls}create policy "Anyone can update tasks"\n  on public.tasks for update\n  using (true);\n`;
    const findings = findingsOf(RULE, [migration("20260101000000_init", sql)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "warning",
      variant: "permissive",
      line: 9,
      column: 3,
      excerpt: "using (true);",
      vars: { table: "tasks", tableSql: "public.tasks", policy: "Anyone can update tasks", command: "UPDATE" },
    });
    expect(findings[0]!.vars.access).toBe("anyone who opens the app, even without an account, can change every row");
  });

  it("treats a policy without FOR as ALL, and accepts extra parentheses and spacing", () => {
    const sql = `${withRls}CREATE POLICY "open" ON tasks AS PERMISSIVE TO public USING ( ( TRUE ) ) WITH CHECK (true);\n`;
    const findings = permissive([migration("20260101000000_init", sql)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars).toMatchObject({ command: "ALL", policy: "open" });
    expect(findings[0]!.vars.access).toContain("read, change and delete every row");
  });

  it("warns about INSERT and DELETE policies, and words the audience of authenticated-only policies", () => {
    const sql = `${withRls}create policy p_insert on public.tasks for insert to anon with check (true);
create policy p_delete on public.tasks for delete to authenticated using (true);
`;
    const findings = permissive([migration("20260101000000_init", sql)]);
    expect(findings.map((f) => [f.vars.policy, f.vars.command])).toEqual([
      ["p_insert", "INSERT"],
      ["p_delete", "DELETE"],
    ]);
    expect(findings[0]!.vars.access).toContain("save rows with any content");
    expect(findings[1]!.vars.access).toBe("any logged-in user (and usually anyone can sign up) can delete every row");
    expect(findings[1]!.vars.accessPl).toBe("każdy zalogowany użytkownik (a zwykle każdy może założyć konto) może usuwać wszystkie wiersze");
  });

  it("warns about an UPDATE policy whose using is fine but whose with check is true", () => {
    const sql = `${withRls}create policy "own rows" on public.tasks for update to authenticated using ((select auth.uid()) = user_id) with check (true);\n`;
    const findings = permissive([migration("20260101000000_init", sql)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.excerpt).toContain("with check (true)");
  });

  it("does not report SELECT … using (true): public read access can be intentional", () => {
    const sql = `${withRls}create policy "Public tasks are visible" on public.tasks for select to anon, authenticated using (true);\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("does not report policies for service_role or other roles the public key can't use", () => {
    const sql = `${withRls}create policy "Service role does everything" on public.tasks for all to service_role using (true) with check (true);
create policy "Admins" on public.tasks for update to postgres, dashboard_user using (true);
`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("does not report restrictive policies, real conditions, or comparisons with true", () => {
    const sql = `${withRls}create policy r on public.tasks as restrictive for update using (true);
create policy own on public.tasks for update using ((select auth.uid()) = user_id);
create policy flag on public.tasks for update using (is_public = true);
create policy both on public.tasks for delete using (true and (select auth.uid()) = user_id);
`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("forgets a policy that is dropped or changed later", () => {
    const first = `${withRls}create policy "Anyone can update tasks" on public.tasks for update using (true);\n`;
    const dropped = `drop policy if exists "Anyone can update tasks" on public.tasks;\ncreate policy "Owners can update tasks" on public.tasks for update using ((select auth.uid()) = user_id);\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", first), migration("20260102000000_fix", dropped)])).toEqual([]);
    const altered = `alter policy "Anyone can update tasks" on public.tasks using ((select auth.uid()) = user_id);\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", first), migration("20260102000000_fix", altered)])).toEqual([]);
  });

  it("does not report policies on tables outside the public schema (Storage aside)", () => {
    const sql = `create policy p on private.notes for all using (true);\ncreate policy q on auth.users for update using (true);\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("warns about policies that only check that the user is logged in, in every common spelling", () => {
    const spellings = [
      "auth.uid() is not null",
      "(select auth.uid()) is not null",
      "( SELECT \"auth\".\"uid\"() ) IS NOT NULL",
      "auth.role() = 'authenticated'",
      "'authenticated' = (select auth.role())",
      "auth.role() = 'authenticated'::text",
      "true and auth.uid() is not null",
    ];
    const sql = withRls + spellings.map((c, i) => `create policy p${i} on public.tasks for update to authenticated using (${c});\n`).join("");
    const findings = permissive([migration("20260101000000_init", sql)]);
    expect(findings.map((f) => f.vars.policy)).toEqual(spellings.map((_, i) => `p${i}`));
    expect(findings[0]!.vars.access).toBe("any logged-in user (and usually anyone can sign up) can change every row");
    expect(findings[0]!.vars.conditionWhat).toContain("only checks that the user is logged in, not whether the row belongs to them");
    expect(findings[0]!.vars.conditionWhatPl).toContain("sprawdza tylko, czy użytkownik jest zalogowany");
    const all = permissive([migration("20260101000000_init", `${withRls}create policy "Logged in users" on public.tasks using (auth.role() = 'authenticated');\n`)]);
    expect(all.map((f) => [f.vars.command, f.vars.access])).toEqual([["ALL", "any logged-in user (and usually anyone can sign up) can read, change and delete every row"]]);
  });

  it("stays quiet about login checks that come with an owner check, on SELECT, on new rows, or for anon", () => {
    const sql = `${withRls}create policy a on public.tasks for update using (auth.uid() is not null and (select auth.uid()) = user_id);
create policy b on public.tasks for select using (auth.role() = 'authenticated');
create policy c on public.tasks for insert to authenticated with check (auth.uid() is not null);
create policy d on public.tasks for delete to anon using (auth.uid() is not null);
create policy e on public.tasks for update using (auth.uid() is not null or is_public);
create policy f on public.tasks for update using (auth.role() = 'service_role');
`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });

  it("follows ALTER POLICY: a new open condition is reported there, a rename keeps the finding", () => {
    const owner = `${withRls}create policy "Owners update" on public.tasks for update using ((select auth.uid()) = user_id);\n`;
    const opened = `alter policy "Owners update" on public.tasks using (true);\n`;
    const findings = permissive([migration("20260101000000_init", owner), migration("20260102000000_open", opened)]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ file: "supabase/migrations/20260102000000_open.sql", line: 1, vars: { policy: "Owners update", command: "UPDATE" } });
    const open = `${withRls}create policy "Anyone can update tasks" on public.tasks for update using (true);\n`;
    const renamed = `alter policy "Anyone can update tasks" on public.tasks rename to "Everyone updates";\n`;
    const kept = permissive([migration("20260101000000_init", open), migration("20260102000000_rename", renamed)]);
    expect(kept.map((f) => [f.file, f.vars.policy])).toEqual([["supabase/migrations/20260101000000_init.sql", "Everyone updates"]]);
    const droppedLater = `drop policy "Everyone updates" on public.tasks;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", open), migration("20260102000000_rename", renamed), migration("20260103000000_drop", droppedLater)])).toEqual([]);
    const narrowed = `alter policy "Anyone can update tasks" on public.tasks to service_role;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", open), migration("20260102000000_fix", narrowed)])).toEqual([]);
  });

  it("does not see policies in comments", () => {
    const sql = `${withRls}-- create policy "Anyone can update tasks" on public.tasks for update using (true);\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sql)])).toEqual([]);
  });
});

describe("supabase-rls: Storage policies", () => {
  const storage = (files: SourceFile[]) => findingsOf(RULE, files).filter((f) => f.variant === "storage");

  it("warns about policies on storage.objects that let anyone change files with the condition true", () => {
    const sql = `create policy "Anyone can delete" on storage.objects for delete using (true);\ncreate policy "Anyone can upload" on storage.objects for insert with check (true);\n`;
    const findings = storage([migration("20260101000000_storage", sql)]);
    expect(findings.map((f) => [f.vars.policy, f.vars.command, f.severity])).toEqual([
      ["Anyone can delete", "DELETE", "warning"],
      ["Anyone can upload", "INSERT", "warning"],
    ]);
    expect(findings[0]!.vars.access).toBe("anyone who opens the app, even without an account, can delete every file in every bucket, private ones included");
    expect(findings[1]!.vars.accessPl).toBe("każdy, kto otworzy aplikację, nawet bez konta, może przesyłać dowolne pliki we wszystkich bucketach, także prywatnych");
    expect(findings[0]!.vars.table).toBeUndefined();
  });

  it("warns when changing or deleting files checks only the bucket (and maybe the login)", () => {
    const sql = `create policy "Avatars" on storage.objects for all using (bucket_id = 'avatars');
create policy "Docs" on storage.objects for update to authenticated using ('docs' = storage.objects.bucket_id and auth.role() = 'authenticated');
`;
    const findings = storage([migration("20260101000000_storage", sql)]);
    expect(findings.map((f) => [f.vars.policy, f.vars.bucketSql, f.vars.conditionWhat])).toEqual([
      ["Avatars", "'avatars'", "only checks the bucket, not who owns the file"],
      ["Docs", "'docs'", "only checks the bucket and that the user is logged in, not who owns the file"],
    ]);
    expect(findings[0]!.vars.access).toBe('anyone who opens the app, even without an account, can download, upload, overwrite and delete every file in the bucket "avatars"');
    expect(findings[1]!.vars.accessPl).toBe("każdy zalogowany użytkownik (a zwykle każdy może założyć konto) może nadpisywać i przenosić wszystkie pliki w buckecie „docs”");
  });

  it("stays quiet about Supabase's avatar starter: bucket-only reads and uploads, owner checks", () => {
    const sql = `create policy "Avatar images are publicly accessible." on storage.objects for select using (bucket_id = 'avatars');
create policy "Anyone can upload an avatar." on storage.objects for insert with check (bucket_id = 'avatars');
create policy "Anyone can update their own avatar." on storage.objects for update using ((select auth.uid()) = owner_id::uuid) with check (bucket_id = 'avatars');
create policy "Own folder" on storage.objects for delete to authenticated using (bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid()::text));
create policy "Logged in uploads" on storage.objects for insert to authenticated with check (bucket_id = 'docs' and auth.role() = 'authenticated');
`;
    expect(findingsOf(RULE, [migration("20260101000000_storage", sql)])).toEqual([]);
  });
});

describe("supabase-rls: Row Level Security turned off", () => {
  const withRls = `${TASKS}alter table public.tasks enable row level security;\n`;
  const page: SourceFile = { path: "src/pages/Tasks.tsx", content: `import { supabase } from "@/lib/supabase";\nawait supabase.from("tasks").select();\n` };

  it("reports RLS turned off by a later migration, at the DISABLE", () => {
    const off = `-- the insert kept failing\nalter table public.tasks disable row level security;\n`;
    const findings = findingsOf(RULE, [VITE_PKG, migration("20260101000000_init", withRls), migration("20260102000000_off", off), page]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "critical",
      variant: "rls-off",
      file: "supabase/migrations/20260102000000_off.sql",
      line: 2,
      column: 26,
      excerpt: "alter table public.tasks disable row level security;",
      vars: { table: "tasks", tableSql: "public.tasks", origin: "" },
    });
    // Without evidence of API access it is a warning.
    const unsure = findingsOf(RULE, [migration("20260101000000_init", withRls), migration("20260102000000_off", off)]);
    expect(unsure.map((f) => [f.variant, f.severity])).toEqual([["rls-off-no-grant", "warning"]]);
  });

  it("lets the last switch win", () => {
    const offThenOn = `alter table public.tasks disable row level security;\nalter table public.tasks enable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", withRls), migration("20260102000000_fix", offThenOn)])).toEqual([]);
    const sameStatement = `${TASKS}alter table public.tasks enable row level security, disable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", sameStatement)]).map((f) => f.variant)).toEqual(["rls-off-no-grant"]);
  });

  it("reports RLS turned off for a table created in the dashboard, and says so", () => {
    const off = `alter table public.tasks disable row level security;\n`;
    const findings = findingsOf(RULE, [VITE_PKG, migration("20260102000000_off", off), page]);
    expect(findings.map((f) => [f.variant, f.severity])).toEqual([["rls-off", "critical"]]);
    expect(findings[0]!.vars.origin).toContain("probably created in the Supabase dashboard");
    expect(findings[0]!.vars.originPl).toContain("pewnie powstała w panelu Supabase");
    expect(resolveFinding(supabaseRls, findings[0]!, "en").what).toContain("None of your SQL files creates this table");
    const later = `alter table public.tasks enable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260102000000_off", off), migration("20260103000000_on", later)])).toEqual([]);
    const dropped = `drop table public.tasks;\n`;
    expect(findingsOf(RULE, [migration("20260102000000_off", off), migration("20260103000000_drop", dropped)])).toEqual([]);
  });

  it("does not blame the dashboard for a table that another tool's SQL creates", () => {
    const off = `alter table public.tasks disable row level security;\n`;
    const prisma: SourceFile = { path: "prisma/migrations/1_init/migration.sql", content: `CREATE TABLE "tasks" ("id" TEXT NOT NULL, "title" TEXT NOT NULL);\n` };
    const findings = findingsOf(RULE, [VITE_PKG, prisma, migration("20260102000000_off", off), page]);
    expect(findings.map((f) => [f.variant, f.severity, f.vars.origin, f.vars.originPl])).toEqual([["rls-off", "critical", "", ""]]);
  });

  it("ignores RLS turned off in seed files, function bodies, other schemas and other tools' SQL", () => {
    const off = `alter table public.tasks disable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", withRls), { path: "supabase/seed.sql", content: off }])).toEqual([]);
    const fn = `create function public.unlock() returns void language sql as $$ alter table public.tasks disable row level security; $$;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_init", withRls + fn)])).toEqual([]);
    expect(findingsOf(RULE, [migration("20260101000000_init", "alter table private.jobs disable row level security;\n")])).toEqual([]);
    const supabasePkg: SourceFile = { path: "package.json", content: JSON.stringify({ dependencies: { "@supabase/supabase-js": "^2.58.0" } }) };
    expect(findingsOf(RULE, [supabasePkg, migration("20260101000000_init", withRls), { path: "prisma/migrations/1_x/migration.sql", content: off }])).toEqual([]);
  });

  it("still counts RLS turned on in a file read before the one that creates the table", () => {
    const supabasePkg: SourceFile = { path: "package.json", content: JSON.stringify({ dependencies: { "@supabase/supabase-js": "^2.58.0" } }) };
    const rls: SourceFile = { path: "db/rls.sql", content: "alter table public.tasks enable row level security;\n" };
    expect(findingsOf(RULE, [supabasePkg, rls, migration("20260101000000_init", TASKS)])).toEqual([]);
  });
});

describe("supabase-rls: crafted and dumped SQL", () => {
  /** Scan one migration; fails the test if the rule throws or takes longer than `ms`. */
  const timed = (sql: string, ms = 2500) => {
    const started = performance.now();
    const result = scan([migration("20260101000000_big", sql)], { rules: [RULE] });
    expect(result.errors).toEqual([]);
    expect(performance.now() - started).toBeLessThan(ms);
    return result.findings;
  };

  it("ignores the data rows of COPY … FROM stdin", () => {
    const dump = `${TASKS}copy public.notes (id, body) from stdin;\n1\tgrant all on public.tasks to anon;\n2\tcreate table public.evil (id int);\n\\.\nalter table public.tasks enable row level security;\n`;
    expect(findingsOf(RULE, [migration("20260101000000_dump", dump)])).toEqual([]);
  });

  // Each of these took the old reader minutes, or overflowed its stack; now each takes well under a second.
  it("stays fast and doesn't crash on deeply nested or endless statements", { timeout: 60_000 }, () => {
    const n = 50_000;
    timed(Array.from({ length: 5_000 }, (_, i) => `$t${i}$`).join(" "));
    timed("alter table a ".repeat(n));
    timed("grant select on a ".repeat(n));
    timed("revoke select on a ".repeat(n));
    timed("alter default privileges in schema a ".repeat(n));
    timed("create policy p on t ".repeat(3 * n));
    timed(`copy t from stdin;\n${"1\tgrant select on t to anon revoke all on t from anon\n".repeat(n / 4)}\\.\n`);
    timed(`grant${" ".repeat(10 * n)}`);
  });
});

describe("supabase-rls: texts and sample", () => {
  it("fills every placeholder in both languages for every variant", () => {
    const result = scan(sampleProject(), { rules: [RULE] });
    expect(result.findings.map((f) => [f.variant, f.vars.table, f.severity])).toEqual([
      ["no-rls", "profiles", "critical"],
      ["permissive", "tasks", "warning"],
    ]);
    // The sample's migration triggers this rule and nothing else.
    const sql = scan(sampleProject()).findings.filter((f) => f.file.endsWith(".sql"));
    expect(new Set(sql.map((f) => f.ruleId))).toEqual(new Set([RULE]));
    const unsure = findingsOf(RULE, [migration("20260101000000_init", TASKS)]);
    expect(unsure.map((f) => f.variant)).toEqual(["no-rls-no-grant"]);
    const more = findingsOf(RULE, [
      migration("20260101000000_init", `${TASKS}grant all on public.tasks to anon;\n`),
      migration("20260102000000_more", `alter table public.tasks disable row level security;
alter table public.notes disable row level security;
create policy "Logged in" on public.tasks for delete using (auth.uid() is not null);
create policy "Files" on storage.objects for update using (bucket_id = 'docs');
`),
    ]);
    expect(more.map((f) => f.variant)).toEqual(["rls-off", "rls-off-no-grant", "permissive", "storage"]);
    for (const finding of [...result.findings, ...unsure, ...more]) {
      for (const lang of ["en", "pl"] as const) {
        const r = resolveFinding(supabaseRls, finding, lang);
        const texts = [r.title, r.what, r.impact, ...r.fix, r.prompts.generic, r.prompts.builder, r.prompts.agent];
        for (const text of texts) {
          expect(text, text).not.toMatch(/\{[a-zA-Z]+\}/);
          expect(text).not.toMatch(/TODO/);
        }
        expect(r.rotate).toBeUndefined();
        // Every prompt warns against printing keys.
        for (const prompt of Object.values(r.prompts)) expect(prompt).toMatch(lang === "en" ? /never (print|show me) (any )?keys/i : /nigdy nie (wypisuj|pokazuj mi) (żadnych )?kluczy/i);
        // The builder prompt is for chat builders: no file paths.
        expect(r.prompts.builder).not.toContain(finding.file);
      }
    }
    const en = resolveFinding(supabaseRls, result.findings[1]!, "en");
    expect(en.what).toContain('the policy "Anyone can update tasks" (UPDATE) on table tasks');
    expect(resolveFinding(supabaseRls, result.findings[1]!, "pl").what).toContain("może zmieniać wszystkie wiersze");
  });

  it("never calls a warning critical in its prompts, in either language", () => {
    const warnings = findingsOf(RULE, [
      migration("20260101000000_init", `${TASKS}create table public.b (id int);\n`),
      migration("20260102000000_more", `alter table public.notes disable row level security;
create policy "Logged in" on public.tasks for delete using (auth.uid() is not null);
create policy "Files" on storage.objects for update using (bucket_id = 'docs');
`),
    ]);
    expect(new Set(warnings.map((f) => `${f.severity} ${f.variant}`))).toEqual(
      new Set(["warning no-rls-no-grant", "warning rls-off-no-grant", "warning permissive", "warning storage"]),
    );
    for (const finding of warnings) {
      for (const lang of ["en", "pl"] as const) {
        const r = resolveFinding(supabaseRls, finding, lang);
        for (const prompt of Object.values(r.prompts)) expect(prompt, `${finding.variant}/${lang}`).not.toMatch(/critical|krytyczn/i);
      }
    }
    const agent = resolveFinding(supabaseRls, warnings.find((f) => f.variant === "no-rls-no-grant")!, "en").prompts.agent;
    expect(agent).toMatch(/^Fix a security issue: supabase\/migrations\/20260101000000_init\.sql:\d+ creates public\.(tasks|b) without Row Level Security\. 1\) Add a new migration/);
    // The critical variant keeps its wording.
    const critical = findingsOf(RULE, [migration("20260101000000_init", `${TASKS}grant all on public.tasks to anon;\n`)]);
    expect(resolveFinding(supabaseRls, critical[0]!, "pl").prompts.agent).toMatch(/^Napraw krytyczny problem bezpieczeństwa: /);
  });

  it("mentions the limit of reading only SQL files", () => {
    expect(supabaseRls.text.what.en).toMatch(/dashboard/);
    expect(supabaseRls.text.variants!.permissive!.what!.pl).toMatch(/panelu Supabase/);
    expect(supabaseRls.text.variants!["no-rls-no-grant"]!.what!.en).toMatch(/October 30/);
  });
});

describe("maskSql", () => {
  it("keeps offsets and masks comments and strings but not quoted identifiers", () => {
    const src = `select 'a;b' as "x--y", $$ body -- c\n $$ /* n /* m */ */ -- end`;
    const { code } = maskSql(src);
    expect(code).toHaveLength(src.length);
    expect(code).toContain('"x--y"');
    expect(code).not.toContain("a;b");
    expect(code).not.toContain("end");
    expect(code).not.toContain("/*");
    expect(code).toContain("$$ body");
  });
});
