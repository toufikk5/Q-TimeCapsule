const list = document.getElementById("capsule-list");
const form = document.getElementById("create-form");
const statusLine = document.getElementById("create-status");

document.getElementById("open-create").addEventListener("click", () => {
  form.hidden = false;
  form.file.focus();
});
document.getElementById("cancel-create").addEventListener("click", () => {
  form.reset();
  form.hidden = true;
  statusLine.hidden = true;
});

async function loadIssuers() {
  const issuers = await (await fetch("/api/issuers")).json();
  const select = document.getElementById("issuer-select");
  select.replaceChildren(...issuers.map((i) =>
    el("option", { value: i.id }, i.type === "self" ? "Myself (self-uploaded)" : `${i.name} (demo institution)`)));
}

function downloadAction(url, fallbackName) {
  return async (e) => {
    e.preventDefault();
    try {
      await downloadAuthenticated(url, fallbackName);
    } catch (err) {
      statusLine.hidden = false;
      statusLine.className = "status error";
      statusLine.textContent = "✗ " + err.message;
    }
  };
}

async function loadCapsules() {
  const endpoint = getToken() ? "/api/my-capsules" : "/api/capsules";
  const res = await authFetch(endpoint);
  const capsules = res.ok ? await res.json() : [];

  document.getElementById("stat-total").textContent = capsules.length;
  document.getElementById("stat-issuers").textContent =
    new Set(capsules.filter((c) => c.issuer_type === "institution").map((c) => c.issuer)).size;
  document.getElementById("stat-review").textContent = capsules.filter((c) => c.status === "review").length;
  document.getElementById("empty").hidden = capsules.length > 0;

  list.replaceChildren(...capsules.map((c) =>
    el("li", { class: "capsule" },
      el("div", { class: "capsule-main" },
        el("strong", {}, c.filename),
        el("span", { class: "meta" },
          c.issuer_type === "self" ? "Self-uploaded: origin not verified" : `Issued by ${c.issuer}`,
          ` · ${formatSize(c.size)} · ${formatDate(c.created_at)}`),
        el("code", { class: "meta", title: c.sha512 }, "SHA-512 " + shortHash(c.sha512))),
      el("div", { class: "capsule-actions" },
        el("a", {
          class: "btn btn-ghost btn-sm",
          href: `/api/capsules/${c.id}/document`,
          onclick: downloadAction(`/api/capsules/${c.id}/document`, c.filename),
        }, "Open"),
        el("a", {
          class: "btn btn-ghost btn-sm",
          href: `/api/capsules/${c.id}/export`,
          onclick: downloadAction(`/api/capsules/${c.id}/export`, `${c.filename}.qtc`),
        }, "Export capsule"),
        el("span", { class: `badge ${c.status}` }, c.status === "verified" ? "Verified" : "Review")),
    )));
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  statusLine.hidden = false;
  statusLine.className = "status";
  statusLine.textContent = "Fingerprinting, signing and encrypting…";
  try {
    const res = await authFetch("/api/capsules", { method: "POST", body: new FormData(form) });
    if (!res.ok) throw new Error(await apiError(res));
    const c = await res.json();
    statusLine.textContent = `✓ ${c.filename} sealed in a new capsule.`;
    form.reset();
    await loadCapsules();
  } catch (err) {
    statusLine.className = "status error";
    statusLine.textContent = "✗ " + err.message;
  } finally {
    button.disabled = false;
  }
});

(async () => {
  await initAuthBar(() => loadCapsules());
  await Promise.all([loadIssuers(), loadCapsules()]);
})();
