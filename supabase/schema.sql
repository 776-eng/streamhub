-- MANUELFLIX database foundation for Supabase
-- Run this entire file in Supabase Dashboard -> SQL Editor -> New query.
-- Do not put the service_role key in the website or GitHub repository.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Admin privileges are kept separate so users cannot promote themselves
-- by editing their public profile.
create table if not exists public.admin_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.content (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('movie', 'music')),
  title text not null,
  genre text not null default '',
  description text not null default '',
  official_url text,
  is_published boolean not null default false,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint content_title_not_blank check (length(trim(title)) > 0),
  constraint content_url_protocol check (
    official_url is null or official_url ~* '^https?://'
  )
);

create table if not exists public.favourites (
  user_id uuid not null references auth.users(id) on delete cascade,
  content_id uuid not null references public.content(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, content_id)
);

create index if not exists content_kind_published_idx
  on public.content(kind, is_published);
create index if not exists favourites_user_idx
  on public.favourites(user_id);

-- Create a profile automatically when someone registers.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (
    new.id,
    coalesce(
      nullif(trim(new.raw_user_meta_data ->> 'display_name'), ''),
      split_part(coalesce(new.email, 'member'), '@', 1)
    )
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

create or replace function public.is_man uelflix_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.admin_roles
    where user_id = (select auth.uid()) and role = 'admin'
  );
$$;

-- Correct the function name in a migration-safe way.
drop function if exists public.is_man uelflix_admin();
create or replace function public.is_man uelflix_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.admin_roles
    where user_id = (select auth.uid()) and role = 'admin'
  );
$$;

alter table public.profiles enable row level security;
alter table public.admin_roles enable row level security;
alter table public.content enable row level security;
alter table public.favourites enable row level security;

-- Profiles: users can view and edit their own profile only.
drop policy if exists "Users read own profile" on public.profiles;
create policy "Users read own profile" on public.profiles
  for select to authenticated using (id = (select auth.uid()));
drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles
  for update to authenticated using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- Admin-role table: only an administrator can inspect role assignments.
drop policy if exists "Admins read admin roles" on public.admin_roles;
create policy "Admins read admin roles" on public.admin_roles
  for select to authenticated using (public.is_man uelflix_admin());

-- Published catalogue is public; only admins can manage it.
drop policy if exists "Anyone reads published content" on public.content;
create policy "Anyone reads published content" on public.content
  for select to anon, authenticated using (is_published or public.is_man uelflix_admin());
drop policy if exists "Admins insert content" on public.content;
create policy "Admins insert content" on public.content
  for insert to authenticated with check (public.is_man uelflix_admin());
drop policy if exists "Admins update content" on public.content;
create policy "Admins update content" on public.content
  for update to authenticated using (public.is_man uelflix_admin())
  with check (public.is_man uelflix_admin());
drop policy if exists "Admins delete content" on public.content;
create policy "Admins delete content" on public.content
  for delete to authenticated using (public.is_man uelflix_admin());

-- Members can manage only their own favourites.
drop policy if exists "Users read own favourites" on public.favourites;
create policy "Users read own favourites" on public.favourites
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "Users add own favourites" on public.favourites;
create policy "Users add own favourites" on public.favourites
  for insert to authenticated with check (user_id = (select auth.uid()));
drop policy if exists "Users remove own favourites" on public.favourites;
create policy "Users remove own favourites" on public.favourites
  for delete to authenticated using (user_id = (select auth.uid()));

-- Do not grant client-side writes to admin_roles.
revoke all on public.admin_roles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;
grant select on public.content to anon, authenticated;
grant insert, update, delete on public.content to authenticated;
grant select, insert, delete on public.favourites to authenticated;

-- After registering your own account, promote it manually from the SQL Editor:
-- insert into public.admin_roles (user_id, role)
-- select id, 'admin' from auth.users where email = 'YOUR_EMAIL_ADDRESS'
-- on conflict (user_id) do update set role = 'admin';
