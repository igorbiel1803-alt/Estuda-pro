import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "https://igorbiel1803-alt.github.io",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function base64url(bytes: Uint8Array) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function hashCode(code: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") || "";
  if (origin && origin !== "https://igorbiel1803-alt.github.io") return json({ error: "Origem não permitida." }, 403);
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Método não permitido." }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!url || !serviceKey || !anonKey) return json({ error: "Serviço não configurado." }, 500);

  const bearer = req.headers.get("Authorization") || "";
  const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
  if (!token) return json({ error: "Sessão obrigatória." }, 401);

  const auth = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });

  try {
    const { data: authData, error: authError } = await auth.auth.getUser(token);
    const user = authData?.user;
    if (authError || !user) return json({ error: "Sessão inválida ou expirada." }, 401);

    const { data: profile, error: profileError } = await admin
      .from("profiles").select("id,account_type,display_name").eq("id", user.id).maybeSingle();
    if (profileError) throw profileError;
    if (!profile) return json({ error: "Perfil não encontrado." }, 403);

    const body = await req.json();
    const action = String(body.action || "");

    if (action === "create_invite") {
      if (profile.account_type !== "guardian") return json({ error: "Apenas responsáveis podem criar convites." }, 403);
      const bytes = crypto.getRandomValues(new Uint8Array(32));
      const code = base64url(bytes);
      const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
      const { error } = await admin.from("guardian_invites").insert({
        guardian_id: user.id,
        code_hash: await hashCode(code),
        expires_at: expiresAt,
      });
      if (error) throw error;
      return json({ code, expires_at: expiresAt });
    }

    if (action === "accept_invite") {
      if (profile.account_type !== "student") return json({ error: "Apenas uma conta de aluno pode aceitar o convite." }, 403);
      const code = String(body.code || "").trim();
      if (!/^[A-Za-z0-9_-]{40,60}$/.test(code)) return json({ error: "Código inválido." }, 400);
      const { data, error } = await admin.rpc("consume_guardian_invite", {
        p_code_hash: await hashCode(code),
        p_student_id: user.id,
      });
      if (error) return json({ error: "Convite inválido, expirado ou já utilizado." }, 400);
      return json({ linked: Boolean(data?.linked) });
    }

    if (action === "list_children") {
      if (profile.account_type !== "guardian") return json({ error: "Apenas responsáveis podem consultar alunos vinculados." }, 403);
      const { data, error } = await admin
        .from("guardian_student_links")
        .select("student_id,status,created_at,profiles!guardian_student_links_student_id_fkey(id,display_name,school_year,student_data,updated_at)")
        .eq("guardian_id", user.id)
        .eq("status", "active");
      if (error) throw error;
      return json({ children: data || [] });
    }

    if (action === "reset_student_password") {
      if (profile.account_type !== "guardian") return json({ error: "Apenas responsáveis podem redefinir a senha de alunos." }, 403);
      const studentId = String(body.student_id || "");
      const newPassword = String(body.password || "");
      if (!/^[0-9a-f-]{36}$/i.test(studentId)) return json({ error: "Aluno inválido." }, 400);
      if (newPassword.length < 8 || newPassword.length > 72) return json({ error: "A nova senha deve ter entre 8 e 72 caracteres." }, 400);
      const { data: contact, error: contactError } = await admin.from("guardian_contacts")
        .select("email_verified_at").eq("guardian_id", user.id).maybeSingle();
      if (contactError) throw contactError;
      if (!contact?.email_verified_at) return json({ error: "Confirme o e-mail do responsável antes de redefinir senhas." }, 403);
      const { data: link, error: linkError } = await admin.from("guardian_student_links").select("id")
        .eq("guardian_id", user.id).eq("student_id", studentId).eq("status", "active").maybeSingle();
      if (linkError) throw linkError;
      if (!link) return json({ error: "Este aluno não está vinculado à sua conta." }, 403);
      const { error: updateError } = await admin.auth.admin.updateUserById(studentId, { password: newPassword });
      if (updateError) throw updateError;
      return json({ password_updated: true });
    }

    if (action === "revoke_link") {
      if (profile.account_type !== "guardian") return json({ error: "Apenas responsáveis podem remover vínculos." }, 403);
      const studentId = String(body.student_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(studentId)) return json({ error: "Aluno inválido." }, 400);
      const { data, error } = await admin.from("guardian_student_links")
        .update({ status: "revoked" })
        .eq("guardian_id", user.id)
        .eq("student_id", studentId)
        .eq("status", "active")
        .select("id");
      if (error) throw error;
      return json({ revoked: Boolean(data?.length) });
    }

    return json({ error: "Ação inválida." }, 400);
  } catch (error) {
    console.error("guardian-link:", error);
    return json({ error: "Não foi possível concluir a operação." }, 500);
  }
});
