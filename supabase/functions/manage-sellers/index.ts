import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "");
  if (!token || !serviceKey) return reply({ error: "Unauthorized" }, 401);

  const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: authData, error: authError } = await admin.auth.getUser(token);
  if (authError || authData.user?.app_metadata?.role !== "owner") {
    return reply({ error: "Только владелец может управлять продавцами." }, 403);
  }

  let body: any;
  try { body = await req.json(); } catch { return reply({ error: "Некорректный запрос." }, 400); }

  if (body.action === "list") {
    const { data, error } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
    if (error) return reply({ error: error.message }, 400);
    const users = data.users
      .filter((u) => u.app_metadata?.role === "admin")
      .map((u) => ({ id: u.id, email: u.email, banned: !!u.banned_until && new Date(u.banned_until) > new Date() }));
    return reply({ users });
  }

  if (body.action === "create") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!email || password.length < 8) return reply({ error: "Укажите email и пароль не короче 8 символов." }, 400);
    const { data, error } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, app_metadata: { role: "admin" },
    });
    if (error) return reply({ error: error.message }, 400);
    return reply({ user: { id: data.user.id, email: data.user.email } }, 201);
  }

  if (body.action === "ban") {
    const id = String(body.user_id || "");
    const { data: target, error: lookupError } = await admin.auth.admin.getUserById(id);
    if (lookupError || !target.user || target.user.app_metadata?.role !== "admin") {
      return reply({ error: "Продавец не найден." }, 404);
    }
    const { error } = await admin.auth.admin.updateUserById(id, {
      ban_duration: body.banned ? "876000h" : "none",
    });
    if (error) return reply({ error: error.message }, 400);
    return reply({ success: true });
  }

  return reply({ error: "Неизвестное действие." }, 400);
});
