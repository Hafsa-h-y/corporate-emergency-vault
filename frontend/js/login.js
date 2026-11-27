const msg = document.getElementById("msg");
async function doLogin() {
  const r = await api("/api/login", "POST", {
    username: document.getElementById("u").value.trim(),
    password: document.getElementById("p").value });
  if (!r.ok) return show(msg, r.data.error || "Login failed", "err");
  window.location.href = r.data.role === "admin" ? "admin.html" : "access.html";
}
document.getElementById("go").addEventListener("click", doLogin);
document.getElementById("p").addEventListener("keydown", e => { if (e.key === "Enter") doLogin(); });
