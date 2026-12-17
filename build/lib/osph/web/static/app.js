"use strict";
const TOKEN = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);
const chat = $("chat");
let since = 0, streaming = null, lastMsg = null;

function esc(s) { return s.replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function md(s) {
  let h = esc(s);
  h = h.replace(/```(\w*)\n([\s\S]*?)```/g, (_, l, c) => `<pre><code>${c}</code></pre>`);
  h = h.replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>");
  return h;
}
function add(who, text, cls) {
  const d = document.createElement("div");
  d.className = "msg " + cls;
  d.innerHTML = `<div class="who">${who}</div><div class="body">${md(text)}</div>`;
  chat.appendChild(d); chat.scrollTop = chat.scrollHeight; return d;
}
function tool(name, detail) {
  const d = document.createElement("div");
  d.className = "tool"; d.innerHTML = `⚙ <b>${esc(name)}</b> ${esc(detail || "")}`;
  chat.appendChild(d); chat.scrollTop = chat.scrollHeight;
}
async function api(path, body) {
  const opt = { headers: { "X-OSPH-Token": TOKEN, "Content-Type": "application/json" } };
  if (body !== undefined) { opt.method = "POST"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  if (r.status === 401) { add("OSPH", "Token inválido: abra o endereço exibido no terminal.", "agent"); throw new Error("401"); }
  return r.json();
}
function render(out) {
  for (const o of out || []) {
    if (o.type === "agent" && o.text) { if (streaming) { streaming.remove(); streaming = null; } add("◆ OSPH", o.text, "agent"); }
  }
}
async function send(text, approve) {
  if (!text.trim()) return;
  if (!approve) add("⬢ Ana", text, "user");
  lastMsg = text;
  const res = await api("/api/chat", { message: text, approve });
  render(res.out);
  if (res.confirm) ask(res.confirm, res.detail);
  refresh();
}
function ask(q, d) {
  $("q").textContent = q; $("qd").textContent = d || ""; $("modal").hidden = false;
  $("yes").onclick = () => { $("modal").hidden = true; send(lastMsg, q); };
  $("no").onclick = () => { $("modal").hidden = true; add("◆ OSPH", "Tudo bem, não vou fazer isso.", "agent"); };
}
async function control(path) { const r = await api(path, {}); render(r.out); refresh(); }
async function refresh() {
  try {
    const s = await api("/api/state");
    $("m-provider").textContent = s.provider; $("m-model").textContent = s.model;
    $("m-session").textContent = s.session;
    const t = s.task;
    $("m-status").textContent = (t ? `tarefa ${t.state}` : "pronto") + ` · sandbox ${s.sandbox} · modo ${s.mode}`;
    if (t) {
      $("task").innerHTML = `<b>${esc(t.state)}</b> · etapa ${Math.min(t.index + 1, t.steps.length)}/${t.steps.length}: ${esc(t.step || "")}<br><span class="dim">${esc(t.current || "")}</span>`;
      $("prog").style.width = Math.round((t.progress || 0) * 100) + "%";
    }
    if (s.investigation) {
      const i = s.investigation;
      $("inv").innerHTML = `${esc(i.project)} · ${i.findings} item(ns)<br><span class="dim">${esc(Object.entries(i.states).map(([k, v]) => v + " " + k).join(", "))}</span>`;
      const f = await api("/api/reports");
      $("files").innerHTML = (f.files || []).map(n => `<li><a href="/api/file?name=${encodeURIComponent(n)}&token=${encodeURIComponent(TOKEN)}" target="_blank" rel="noopener">${esc(n)}</a></li>`).join("");
    }
  } catch (e) {}
}
async function poll() {
  while (true) {
    try {
      const r = await api(`/api/events?since=${since}`);
      for (const ev of r.events) {
        since = Math.max(since, ev.ts);
        if (ev.type === "tool") tool(ev.tool, ev.message);
        else if (ev.type === "token") { if (!streaming) streaming = add("◆ OSPH", "", "agent"); streaming.querySelector(".body").textContent += ev.text; }
        else if (ev.type === "task_end") { refresh(); const sm = await api("/api/summary"); if (sm.text) add("◆ OSPH", sm.text, "agent"); }
        else if (ev.type === "task_state") refresh();
      }
      if (r.events.some(e => e.type === "task_progress")) refresh();
    } catch (e) { await new Promise(r => setTimeout(r, 2000)); }
  }
}
$("send").onclick = () => { const v = $("msg").value; $("msg").value = ""; send(v); };
$("msg").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("send").click(); } });
document.addEventListener("keydown", e => {
  if ((e.ctrlKey && e.key.toLowerCase() === "p") || e.key === "F8") { e.preventDefault(); control("/api/pause"); }
});
$("b-pause").onclick = () => control("/api/pause");
$("b-resume").onclick = () => control("/api/resume");
$("b-stop").onclick = () => control("/api/stop");
$("file").onchange = async (e) => {
  const f = e.target.files[0]; if (!f) return;
  const r = await fetch("/api/upload", { method: "POST", headers: { "X-OSPH-Token": TOKEN, "X-Filename": f.name }, body: f });
  const j = await r.json();
  if (j.path) send(`analisa ${j.path}`); else add("◆ OSPH", j.error || "falha no envio", "agent");
};
(async () => { since = Date.now() / 1000; const w = await api("/api/welcome"); add("◆ OSPH", w.text, "agent"); refresh(); poll(); })();
