alter table public.profiles
  add column if not exists account_type text not null default 'student';

alter table public.profiles
  drop constraint if exists profiles_account_type_check;

alter table public.profiles
  add constraint profiles_account_type_check
  check (account_type in ('student','guardian'));

create table if not exists public.guardian_contacts (
  guardian_id uuid primary key references public.profiles(id) on delete cascade,
  email text not null,
  email_verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint guardian_contacts_email_format check (email = lower(trim(email)) and email like '%_@_%._%')
);

alter table public.guardian_contacts enable row level security;
revoke all on table public.guardian_contacts from public, anon, authenticated;
grant select on table public.guardian_contacts to authenticated;
create policy "Guardians read own contact email"
  on public.guardian_contacts for select to authenticated
  using (guardian_id = (select auth.uid()));

create table if not exists public.guardian_invites (
  id uuid primary key default gen_random_uuid(),
  guardian_id uuid not null references public.profiles(id) on delete cascade,
  code_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  student_id uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists guardian_invites_guardian_id_idx on public.guardian_invites(guardian_id);
alter table public.guardian_invites enable row level security;
revoke all on table public.guardian_invites from public, anon, authenticated;

create unique index if not exists guardian_student_links_pair_unique
  on public.guardian_student_links(guardian_id, student_id);

create or replace function public.create_guardian_invite(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_guardian uuid := auth.uid();
  v_expiry timestamptz := now() + interval '30 minutes';
begin
  if v_guardian is null then raise exception 'Authentication required'; end if;
  if length(coalesce(p_code,'')) < 32 or length(p_code) > 128 then raise exception 'Invalid invitation code'; end if;
  if not exists (select 1 from public.profiles p where p.id = v_guardian and p.account_type = 'guardian') then
    raise exception 'Guardian account required';
  end if;
  insert into public.guardian_invites(guardian_id, code_hash, expires_at)
  values (v_guardian, encode(extensions.digest(p_code, 'sha256'), 'hex'), v_expiry);
  return jsonb_build_object('expires_at', v_expiry);
end;
$$;

create or replace function public.accept_guardian_invite(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_student uuid := auth.uid();
  v_invite public.guardian_invites%rowtype;
begin
  if v_student is null then raise exception 'Authentication required'; end if;
  if length(coalesce(p_code,'')) < 32 or length(p_code) > 128 then raise exception 'Invalid invitation code'; end if;
  if not exists (select 1 from public.profiles p where p.id = v_student and p.account_type = 'student') then
    raise exception 'Student account required';
  end if;
  select * into v_invite from public.guardian_invites
  where code_hash = encode(extensions.digest(p_code, 'sha256'), 'hex')
    and used_at is null and expires_at > now()
  for update;
  if not found then raise exception 'Invitation invalid or expired'; end if;
  if v_invite.guardian_id = v_student then raise exception 'Invalid invitation'; end if;
  insert into public.guardian_student_links(guardian_id, student_id, status)
  values (v_invite.guardian_id, v_student, 'active')
  on conflict (guardian_id, student_id) do update set status = 'active';
  update public.guardian_invites set used_at = now(), student_id = v_student where id = v_invite.id;
  return jsonb_build_object('linked', true);
end;
$$;

revoke all on function public.create_guardian_invite(text) from public, anon;
revoke all on function public.accept_guardian_invite(text) from public, anon;
grant execute on function public.create_guardian_invite(text) to authenticated;
grant execute on function public.accept_guardian_invite(text) to authenticated;
