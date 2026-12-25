revoke insert on table public.profiles from public, anon, authenticated;
grant insert (id, display_name, school_year, student_data, username, created_at, updated_at)
  on table public.profiles to authenticated;

drop policy if exists "No direct client access to guardian invitations" on public.guardian_invites;
create policy "No direct client access to guardian invitations"
  on public.guardian_invites for all to anon, authenticated
  using (false) with check (false);

drop policy if exists "No direct client access to authentication rate limits" on public.username_auth_rate_limits;
create policy "No direct client access to authentication rate limits"
  on public.username_auth_rate_limits for all to anon, authenticated
  using (false) with check (false);

create or replace function public.consume_guardian_invite(
  p_code_hash text,
  p_student_id uuid
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_invite public.guardian_invites%rowtype;
begin
  if p_code_hash is null or length(p_code_hash) <> 64 or p_student_id is null then
    raise exception 'Invalid invitation';
  end if;
  select * into v_invite from public.guardian_invites
  where code_hash = p_code_hash and used_at is null and expires_at > now()
  for update;
  if not found then raise exception 'Invitation invalid or expired'; end if;
  if v_invite.guardian_id = p_student_id then raise exception 'Invalid invitation'; end if;
  if not exists (select 1 from public.profiles where id = v_invite.guardian_id and account_type = 'guardian') then
    raise exception 'Guardian account unavailable';
  end if;
  if not exists (select 1 from public.profiles where id = p_student_id and account_type = 'student') then
    raise exception 'Student account unavailable';
  end if;
  insert into public.guardian_student_links(guardian_id, student_id, status)
  values (v_invite.guardian_id, p_student_id, 'active')
  on conflict (guardian_id, student_id) do update set status = 'active';
  update public.guardian_invites set used_at = now(), student_id = p_student_id where id = v_invite.id;
  return jsonb_build_object('linked', true);
end;
$$;
revoke all on function public.consume_guardian_invite(text, uuid) from public, anon, authenticated;
grant execute on function public.consume_guardian_invite(text, uuid) to service_role;
