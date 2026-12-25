import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

async function rateLimitKey(secret: string, scope: string, value: string) {
  const input = new TextEncoder().encode(`${secret}:${scope}:${value}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}

async function checkRateLimit(admin: ReturnType<typeof createClient>, req: Request, username: string, serviceKey: string) {
  const forwarded = req.headers.get("cf-connecting-ip")
    || req.headers.get("x-real-ip")
    || req.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
    || "unknown";
  const ip = forwarded.slice(0, 128);
  const buckets = [
    { scope: "username", value: username, limit: 10 },
    { scope: "ip", value: ip, limit: 30 },
  ];
  let retryAfter = 0;
  for (const bucket of buckets) {
    const key = await rateLimitKey(serviceKey, bucket.scope, bucket.value);
    const { data, error } = await admin.rpc("consume_username_auth_attempt", {
      p_bucket_key: key,
      p_limit: bucket.limit,
      p_window_seconds: 900,
    });
    if (error) throw error;
    if (!data?.allowed) retryAfter = Math.max(retryAfter, Number(data?.retry_after_seconds) || 900);
  }
  return { allowed: retryAfter === 0, retryAfter };
}

async function internalEmail(username: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(username));
  const hash = [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
  return `student-${hash}@login.estudapro.invalid`;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Método não permitido." }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!url || !serviceKey || !anonKey) return json({ error: "Autenticação não configurada no servidor." }, 500);

  const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const auth = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });

  try {
    const body = await req.json();
    const action = String(body.action || "");
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");
    const displayName = String(body.displayName || "").trim();
    const year = Number.parseInt(String(body.year || "1"), 10);

    if (!/^[a-z0-9._-]{3,24}$/.test(username)) return json({ error: "O nome de usuário deve ter de 3 a 24 caracteres: letras, números, ponto, hífen ou underline." }, 400);
    if (password.length < 8 || password.length > 72) return json({ error: "A senha deve ter entre 8 e 72 caracteres." }, 400);

    const limit = await checkRateLimit(admin, req, username, serviceKey);
    if (!limit.allowed) {
      return new Response(JSON.stringify({ error: "Muitas tentativas. Aguarde antes de tentar novamente." }), {
        status: 429,
        headers: { ...cors, "Content-Type": "application/json", "Retry-After": String(limit.retryAfter) },
      });
    }

    if (action === "register") {
      if (displayName.length < 2 || displayName.length > 80) return json({ error: "Informe o nome completo do aluno." }, 400);
      if (year < 1 || year > 9) return json({ error: "Selecione um ano escolar válido." }, 400);

      const { data: existing, error: lookupError } = await admin.from("profiles").select("id").eq("username", username).maybeSingle();
      if (lookupError) throw lookupError;
      if (existing) return json({ error: "Esse nome de usuário já está em uso. Escolha outro." }, 409);

      const email = await internalEmail(username);
      const { data: created, error: createError } = await admin.auth.admin.createUser({
        email, password, email_confirm: true,
        user_metadata: { display_name: displayName, school_year: year, username },
      });
      if (createError) {
        const { data: racedProfile } = await admin.from("profiles").select("id").eq("username", username).maybeSingle();
        if (racedProfile || /already|exists/i.test(createError.message || "")) {
          return json({ error: "Esse nome de usuário já está em uso. Escolha outro." }, 409);
        }
        return json({ error: createError.message }, 400);
      }

      const { error: profileError } = await admin.from("profiles").upsert({
        id: created.user.id, username, display_name: displayName, school_year: year, student_data: {},
      }, { onConflict: "id" });
      if (profileError) {
        await admin.auth.admin.deleteUser(created.user.id);
        if (profileError.code === "23505") {
          return json({ error: "Esse nome de usuário já está em uso. Escolha outro." }, 409);
        }
        throw profileError;
      }
    } else if (action !== "login") {
      return json({ error: "Ação inválida." }, 400);
    }

    const { data: profile, error: profileLookupError } = await admin
      .from("profiles").select("id,username,display_name,school_year")
      .eq("username", username).maybeSingle();
    if (profileLookupError) throw profileLookupError;
    if (!profile) return json({ error: "Nome de usuário ou senha inválidos. Confira os dados ou crie uma conta de aluno." }, 401);

    const { data: userData, error: userError } = await admin.auth.admin.getUserById(profile.id);
    if (userError || !userData.user?.email) return json({ error: "Nome de usuário ou senha inválidos. Confira os dados ou crie uma conta de aluno." }, 401);

    const { data: signed, error: signError } = await auth.auth.signInWithPassword({
      email: userData.user.email, password,
    });
    if (signError || !signed.session) return json({ error: "Nome de usuário ou senha inválidos. Confira os dados ou crie uma conta de aluno." }, 401);

    return json({ session: signed.session, user: { id: profile.id, username, display_name: profile.display_name, school_year: profile.school_year } });
  } catch (error) {
    console.error("username-auth:", error);
    return json({ error: "Não foi possível concluir a autenticação. Tente novamente." }, 500);
  }
});