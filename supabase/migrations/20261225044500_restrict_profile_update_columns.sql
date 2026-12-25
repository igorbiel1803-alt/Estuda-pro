-- Prevent authenticated clients from changing account identifiers.
revoke update on table public.profiles from public, anon, authenticated;
grant update (display_name, school_year, student_data, updated_at)
  on table public.profiles to authenticated;
