import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
const sellerEmail = (username: string) => username.toLowerCase() + "@seller-login.smartmarket.invalid";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.match(/^Bearer\\s+(.+)$/i)?.[1]?.trim() || "";
  if (!url || !serviceKey || !token) return reply({ error: "Unauthorized" }, 401);

  const admin = createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: authData, error: authError } = await admin.auth.getUser(token);
  if (authError || authData.user?.app_metadata?.role !== "owner") {
    return reply({ error: "Только владелец может управлять продавцами." }, 403);
  }

  let body: Record<string, unknown>;
  try {
    const parsed = await req.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return reply({ error: "Некорректный запрос." }, 400);
    body = parsed as Record<string, unknown>;
  } catch {
    return reply({ error: "Некорректный запрос." }, 400);
  }

  if (body.action === "list") {
    const { data, error } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
    if (error) return reply({ error: error.message }, 400);
    const users = data.users.filter((u) => u.app_metadata?.role === "admin").map((u) => ({
      id: u.id,
      username: u.user_metadata?.seller_username || null,
      display_name: u.user_metadata?.full_name || null,
      email: u.user_metadata?.seller_username ? null : u.email,
      banned: !!u.banned_until && new Date(u.banned_until) > new Date(),
    }));
    return reply({ users });
  }

  if (body.action === "create") {
    const username = String(body.username || "").trim().toLowerCase();
    const displayName = String(body.display_name || "").trim();
    const password = String(body.password || "");
    if (!/^[a-z0-9._-]{3,30}$/.test(username)) return reply({ error: "Ник: 3–30 символов, только латинские буквы, цифры, точка, дефис и _." }, 400);
    if (!displayName || displayName.length > 80) return reply({ error: "Укажите имя продавца (до 80 символов)." }, 400);
    if (password.length < 8) return reply({ error: "Пароль должен быть не короче 8 символов." }, 400);
    const email = sellerEmail(username);
    const { data: existing, error: listError } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
    if (listError) return reply({ error: listError.message }, 400);
    if (existing.users.some((u) => u.user_metadata?.seller_username === username || u.email?.toLowerCase() === email)) {
      return reply({ error: "Этот ник уже занят. Выберите другой." }, 409);
    }
    const { data, error } = await admin.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: { seller_username: username, full_name: displayName },
      app_metadata: { role: "admin" },
    });
    if (error) return reply({ error: error.message }, 400);
    return reply({ user: { id: data.user.id, username, display_name: displayName } }, 201);
  }

  if (body.action === "reset_password") {
    const id = String(body.user_id || "");
    const password = String(body.password || "");
    if (!id) return reply({ error: "Не указан продавец." }, 400);
    if (password.length < 8 || password.length > 72) return reply({ error: "Пароль должен содержать от 8 до 72 символов." }, 400);
    const { data: target, error: lookupError } = await admin.auth.admin.getUserById(id);
    if (lookupError || !target.user || target.user.app_metadata?.role !== "admin") return reply({ error: "Продавец не найден." }, 404);
    const { error } = await admin.auth.admin.updateUserById(id, { password });
    if (error) return reply({ error: error.message }, 400);
    return reply({ success: true });
  }

  if (body.action === "ban") {
    const id = String(body.user_id || "");
    if (!id) return reply({ error: "Не указан продавец." }, 400);
    const { data: target, error: lookupError } = await admin.auth.admin.getUserById(id);
    if (lookupError || !target.user || target.user.app_metadata?.role !== "admin") return reply({ error: "Продавец не найден." }, 404);
    const { error } = await admin.auth.admin.updateUserById(id, { ban_duration: body.banned ? "876000h" : "none" });
    if (error) return reply({ error: error.message }, 400);
    return reply({ success: true });
  }

  return reply({ error: "Неизвестное действие." }, 400);
});