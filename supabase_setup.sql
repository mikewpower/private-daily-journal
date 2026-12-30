-- Run this in Supabase Dashboard > SQL Editor.
create table if not exists public.journal_entries (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  entry_date date not null,
  salt text not null,
  iv text not null,
  ciphertext text not null,
  version integer not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, entry_date)
);

alter table public.journal_entries enable row level security;

drop policy if exists "Users can read their own encrypted journal entries" on public.journal_entries;
create policy "Users can read their own encrypted journal entries"
on public.journal_entries for select to authenticated
using (auth.uid() = user_id);

drop policy if exists "Users can insert their own encrypted journal entries" on public.journal_entries;
create policy "Users can insert their own encrypted journal entries"
on public.journal_entries for insert to authenticated
with check (auth.uid() = user_id);

drop policy if exists "Users can update their own encrypted journal entries" on public.journal_entries;
create policy "Users can update their own encrypted journal entries"
on public.journal_entries for update to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

drop policy if exists "Users can delete their own encrypted journal entries" on public.journal_entries;
create policy "Users can delete their own encrypted journal entries"
on public.journal_entries for delete to authenticated
using (auth.uid() = user_id);

-- Important: Never put a Supabase service_role key in this app.


-- Stores only an encrypted password-check value, never the vault password.
create table if not exists public.journal_vaults (
  user_id uuid primary key references auth.users(id) on delete cascade,
  salt text not null,
  iv text not null,
  verifier text not null,
  created_at timestamptz not null default now()
);
alter table public.journal_vaults enable row level security;

drop policy if exists "Users can read their own vault verifier" on public.journal_vaults;
create policy "Users can read their own vault verifier"
on public.journal_vaults for select to authenticated
using (auth.uid() = user_id);

drop policy if exists "Users can create their own vault verifier" on public.journal_vaults;
create policy "Users can create their own vault verifier"
on public.journal_vaults for insert to authenticated
with check (auth.uid() = user_id);
