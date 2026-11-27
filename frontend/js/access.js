requireLogin();
document.getElementById("logout").addEventListener("click", logout);
const msg = document.getElementById("msg");

function drawStatus(s) {
  const dots = document.getElementById("dots"); dots.textContent = "";
  for (let n = 1; n <= 5; n++) {
    const d = document.createElement("div");
    d.className = "dot" + (s.members.includes(n) ? " on" : ""); d.textContent = n; dots.appendChild(d);
  }
  document.getElementById("count").textContent =
    s.received + " of " + s.needed + " required shares received.";
}
async function refresh() {
  const v = await api("/api/vault/info");
  document.getElementById("info").textContent = v.data.initialized
    ? "Vault created " + v.data.created_at + " UTC. " + v.data.threshold + " of " + v.data.total + " board members must submit their shares."
    : "The administrator has not created a vault yet.";
  const s = await api("/api/access/status");
  if (s.ok) drawStatus(s.data);
}
document.getElementById("submit").addEventListener("click", async () => {
  const r = await api("/api/access/submit", "POST", { share: document.getElementById("share").value });
  document.getElementById("share").value = "";
  if (r.data.received !== undefined) drawStatus(r.data);
  if (!r.ok) return show(msg, r.data.error || "Rejected", "err");
  if (r.data.unlocked) {
    show(msg, "Threshold reached. Vault unlocked.", "ok");
    document.getElementById("vaulttext").textContent = r.data.document;
    document.getElementById("who-opened").textContent = "Opened by board members: " + r.data.members.join(", ");
    document.getElementById("vaultcard").classList.remove("hidden");
    drawStatus({ members: [], received: 0, needed: 3 });
  } else { show(msg, r.data.message, "warn"); }
});
document.getElementById("reset").addEventListener("click", async () => {
  const r = await api("/api/access/reset", "POST", {});
  drawStatus(r.data); show(msg, "Request cleared.", "warn");
});
refresh(); setInterval(refresh, 5000);
