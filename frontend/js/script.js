// Shared helpers used by every page.
async function api(path, method = "GET", body = null) {
  const opts = { method, headers: { "Content-Type": "application/json" }, credentials: "same-origin" };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty body */ }
  return { ok: res.ok, status: res.status, data };
}
function show(el, text, kind) { el.textContent = text; el.className = "msg " + kind; }
function esc(s) { const d = document.createElement("div"); d.textContent = s; return d.innerHTML; }
async function requireLogin(role) {
  const r = await api("/api/me");
  if (!r.ok || (role && r.data.role !== role)) { window.location.href = "/"; return null; }
  const who = document.getElementById("who");
  if (who) who.textContent = r.data.username + " (" + r.data.role + ")";
  return r.data;
}
async function logout() { await api("/api/logout", "POST"); window.location.href = "/"; }
