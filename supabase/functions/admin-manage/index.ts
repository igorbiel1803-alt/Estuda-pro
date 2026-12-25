import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "https://igorbiel1803-alt.github.io",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" } });

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") || "";
  if (origin && origin !== "https://igorbiel1803-alt.github.io") return json({ error: "Origem não permitida." }, 403);
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Método não permitido." }, 405);
  const url = Deno.env.get("SUPABASE_URL"), serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"), anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!url || !serviceKey || !anonKey) return json({ error: "Serviço não configurado." }, 500);
  const header = req.headers.get("Authorization") || "", token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return json({ error: "Sessão obrigatória." }, 401);
  const auth = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  try {
    const { data: authData, error: authError } = await auth.auth.getUser(token), user = authData?.user;
    if (authError || !user) return json({ error: "Sessão inválida ou expirada." }, 401);
    const { data: role, error: roleError } = await admin.from("estudapro_admins").select("user_id,active").eq("user_id", user.id).eq("active", true).maybeSingle();
    if (roleError) throw roleError;
    if (!role) return json({ error: "Acesso administrativo não autorizado." }, 403);
    const body = await req.json(), action = String(body.action || "");
    if (action === "list_students") {
      const { data, error } = await admin.from("profiles").select("id,username,display_name,school_year,is_blocked,created_at,updated_at").eq("account_type", "student").order("created_at", { ascending: false }).limit(250);
      if (error) throw error;
      return json({ students: data || [] });
    }
    if (action === "block_student" || action === "unblock_student") {
      const id = String(body.student_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: "Aluno inválido." }, 400);
      const { data: student, error } = await admin.from("profiles").select("id,account_type,display_name").eq("id", id).maybeSingle();
      if (error) throw error;
      if (!student || student.account_type !== "student") return json({ error: "Conta de aluno não encontrada." }, 404);
      const blocked = action === "block_student";
      const { error: updateError } = await admin.from("profiles").update({ is_blocked: blocked }).eq("id", id);
      if (updateError) throw updateError;
      const { error: auditError } = await admin.from("admin_audit_log").insert({ admin_id: user.id, action, target_user_id: id, details: { display_name: student.display_name } });
      if (auditError) throw auditError;
      return json({ updated: true, is_blocked: blocked });
    }
    if (action === "delete_student") {
      const id = String(body.student_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: "Aluno inválido." }, 400);
      const { data: student, error } = await admin.from("profiles").select("id,account_type,display_name,username").eq("id", id).maybeSingle();
      if (error) throw error;
      if (!student || student.account_type !== "student") return json({ error: "Conta de aluno não encontrada." }, 404);
      const { error: auditError } = await admin.from("admin_audit_log").insert({ admin_id: user.id, action: "delete_student", target_user_id: id, details: { display_name: student.display_name, username: student.username } });
      if (auditError) throw auditError;
      for (const table of ["activity_attempts", "student_progress"]) {
        const { error: deleteError } = await admin.from(table).delete().eq("student_id", id);
        if (deleteError) throw deleteError;
      }
      const { error: linksError } = await admin.from("guardian_student_links").delete().eq("student_id", id);
      if (linksError) throw linksError;
      const { error: invitesError } = await admin.from("guardian_invites").delete().eq("student_id", id);
      if (invitesError) throw invitesError;
      const { error: authDeleteError } = await admin.auth.admin.deleteUser(id);
      if (authDeleteError) throw authDeleteError;
      return json({ deleted: true });
    }
    if (action === "list_audit") {
      const { data, error } = await admin.from("admin_audit_log").select("id,action,target_user_id,details,created_at").order("created_at", { ascending: false }).limit(100);
      if (error) throw error;
      return json({ audit: data || [] });
    }
    return json({ error: "Ação inválida." }, 400);
  } catch (error) {
    console.error("admin-manage:", error);
    return json({ error: "Não foi possível concluir a operação administrativa." }, 500);
  }
});
