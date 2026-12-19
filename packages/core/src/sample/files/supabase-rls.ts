import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * The first migration of TaskNest. Tasks are protected by Row Level Security, but a
 * "quick fix" policy lets anyone update every task. The profiles table added at the
 * end gets API access (the GRANT Supabase asks for since 2026) but never gets RLS.
 */
export function files(_f: Fake): SourceFile[] {
  return [
    {
      path: "supabase/migrations/20261201120000_init.sql",
      content: `-- TaskNest: initial schema

create table if not exists public.tasks (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null,
  done boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.tasks enable row level security;
grant select, insert, update, delete on public.tasks to anon, authenticated;

create policy "Users can read their own tasks"
  on public.tasks for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "Users can add their own tasks"
  on public.tasks for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

-- Added so the "mark as done" checkbox works.
create policy "Anyone can update tasks"
  on public.tasks for update
  using (true);

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text,
  avatar_url text,
  updated_at timestamptz not null default now()
);

grant select, insert, update, delete on public.profiles to anon, authenticated;
`,
    },
  ];
}
