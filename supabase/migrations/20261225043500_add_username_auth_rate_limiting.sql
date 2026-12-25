create table if not exists public.username_auth_rate_limits (
  bucket_key text primary key check (char_length(bucket_key) between 16 and 128),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.username_auth_rate_limits enable row level security;
revoke all on table public.username_auth_rate_limits from anon, authenticated;
grant all on table public.username_auth_rate_limits to service_role;

create or replace function public.consume_username_auth_attempt(
  p_bucket_key text,
  p_limit integer,
  p_window_seconds integer
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := clock_timestamp();
  v_attempts integer;
  v_window timestamptz;
  v_blocked timestamptz;
  v_retry integer;
begin
  if p_bucket_key is null or char_length(p_bucket_key) < 16 or char_length(p_bucket_key) > 128
     or p_limit < 1 or p_window_seconds < 1 or p_window_seconds > 86400 then
    raise exception 'Invalid rate limit arguments';
  end if;

  insert into public.username_auth_rate_limits
    (bucket_key, window_started_at, attempts, updated_at)
  values (p_bucket_key, v_now, 1, v_now)
  on conflict (bucket_key) do update
  set window_started_at = case
        when public.username_auth_rate_limits.window_started_at <= v_now - make_interval(secs => p_window_seconds)
        then v_now else public.username_auth_rate_limits.window_started_at end,
      attempts = case
        when public.username_auth_rate_limits.window_started_at <= v_now - make_interval(secs => p_window_seconds)
        then 1 else public.username_auth_rate_limits.attempts + 1 end,
      blocked_until = case
        when public.username_auth_rate_limits.blocked_until > v_now
        then public.username_auth_rate_limits.blocked_until else null end,
      updated_at = v_now
  returning attempts, window_started_at, blocked_until
  into v_attempts, v_window, v_blocked;

  if v_blocked is not null and v_blocked > v_now then
    v_retry := greatest(1, ceil(extract(epoch from (v_blocked - v_now)))::integer);
    return jsonb_build_object('allowed', false, 'retry_after_seconds', v_retry);
  end if;

  if v_attempts > p_limit then
    v_blocked := v_now + make_interval(secs => p_window_seconds);
    update public.username_auth_rate_limits
       set blocked_until = v_blocked, updated_at = v_now
     where bucket_key = p_bucket_key;
    return jsonb_build_object('allowed', false, 'retry_after_seconds', p_window_seconds);
  end if;

  return jsonb_build_object('allowed', true, 'retry_after_seconds', 0);
end;
$$;

revoke all on function public.consume_username_auth_attempt(text, integer, integer) from public, anon, authenticated;
grant execute on function public.consume_username_auth_attempt(text, integer, integer) to service_role;
