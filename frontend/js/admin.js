requireLogin("admin");
document.getElementById("logout").addEventListener("click", logout);

function downloadShare(member, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain" }));
  a.download = "board-member-" + member + "-share.txt";
  a.click();
  URL.revokeObjectURL(a.href);
}

document.getElementById("init").addEventListener("click", async () => {
  const msg = document.getElementById("initmsg");
  if (!confirm("This replaces any existing vault and invalidates old shares. Continue?")) return;
  const r = await api("/api/admin/initialize", "POST", { document: document.getElementById("doc").value });
  if (!r.ok) return show(msg, r.data.error || "Failed", "err");
  show(msg, "Vault created. " + r.data.threshold + "-of-" + r.data.total + " shares generated. The master key was discarded.", "ok");
  const box = document.getElementById("shares"); box.textContent = "";
  r.data.shares.forEach(s => {
    const div = document.createElement("div"); div.className = "share";
    const b = document.createElement("b"); b.textContent = "Board member " + s.member;
    const code = document.createElement("div"); code.textContent = s.share;
    const btn = document.createElement("button"); btn.className = "secondary"; btn.textContent = "Download";
    btn.addEventListener("click", () => downloadShare(s.member, s.share));
    div.append(b, code, btn); box.appendChild(div);
  });
  document.getElementById("sharecard").classList.remove("hidden");
});
document.getElementById("clear").addEventListener("click", () => {
  document.getElementById("shares").textContent = "";
  document.getElementById("sharecard").classList.add("hidden");
});

document.getElementById("runtests").addEventListener("click", async () => {
  const r = await api("/api/admin/security-tests", "POST", {});
  const sum = document.getElementById("testsum");
  if (!r.ok) return show(sum, r.data.error || "Failed", "err");
  const res = r.data.results, passed = res.filter(x => x.passed).length;
  show(sum, passed + " of " + res.length + " experiments behaved as expected.", passed === res.length ? "ok" : "err");
  const tb = document.querySelector("#tests tbody"); tb.textContent = "";
  res.forEach(x => {
    const tr = document.createElement("tr");
    [x.name, x.expected, x.actual, x.detail].forEach(t => { const td = document.createElement("td"); td.textContent = t; tr.appendChild(td); });
    const td = document.createElement("td"); td.textContent = x.passed ? "PASS" : "FAIL"; td.className = x.passed ? "pass" : "fail";
    tr.appendChild(td); tb.appendChild(tr);
  });
  document.getElementById("tests").classList.remove("hidden");
});

async function loadLogs() {
  const r = await api("/api/admin/logs");
  if (!r.ok) return;
  const tb = document.querySelector("#logs tbody"); tb.textContent = "";
  r.data.logs.forEach(l => {
    const tr = document.createElement("tr");
    [l.ts, l.username, l.event, l.detail].forEach(t => { const td = document.createElement("td"); td.textContent = t || ""; tr.appendChild(td); });
    tb.appendChild(tr);
  });
  document.getElementById("logs").classList.remove("hidden");
}
document.getElementById("loadlogs").addEventListener("click", loadLogs);
