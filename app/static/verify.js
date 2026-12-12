// "Verify a document": the file is hashed with SHA-512 in the browser.
// Only the fingerprint (and, optionally, the capsule's evidence) is sent to the server.

const dropzone = document.getElementById("dropzone");
const idle = document.getElementById("drop-idle");
const result = document.getElementById("drop-result");
const docInput = document.getElementById("doc-input");
const capsuleInput = document.getElementById("capsule-input");

let current = null; // { file, sha512 }

document.getElementById("choose-doc").addEventListener("click", () => docInput.click());
docInput.addEventListener("change", () => docInput.files[0] && handleFile(docInput.files[0]));
capsuleInput.addEventListener("change", () => capsuleInput.files[0] && handleCapsule(capsuleInput.files[0]));

["dragenter", "dragover"].forEach((t) =>
  dropzone.addEventListener(t, (e) => { e.preventDefault(); dropzone.classList.add("over"); }));
["dragleave", "drop"].forEach((t) =>
  dropzone.addEventListener(t, (e) => { e.preventDefault(); dropzone.classList.remove("over"); }));
dropzone.addEventListener("drop", (e) => {
  const file = e.dataTransfer.files[0];
  if (!file) return;
  if (file.name.endsWith(".qtc") && current) handleCapsule(file);
  else handleFile(file);
});

function showResult(...nodes) {
  idle.hidden = true;
  result.hidden = false;
  result.replaceChildren(...nodes);
}

function reset() {
  current = null;
  docInput.value = capsuleInput.value = "";
  result.hidden = true;
  idle.hidden = false;
}

const againButton = () =>
  el("button", { type: "button", class: "btn btn-ghost btn-sm", onclick: reset }, "Verify another file");

async function handleFile(file) {
  if (file.name.endsWith(".qtc")) {
    showResult(
      el("p", { class: "drop-title" }, "That's a capsule."),
      el("p", { class: "sub" }, "Drop the document itself first, then its capsule if needed."),
      againButton(),
    );
    return;
  }
  showResult(el("p", { class: "sub" }, `Fingerprinting ${file.name}…`));
  const sha512 = await sha512Hex(file);
  current = { file, sha512 };
  await runVerify(null);
}

async function handleCapsule(file) {
  let capsule;
  try {
    const parsed = JSON.parse(await file.text());
    // Send only the evidence and signature: never the encrypted document.
    capsule = { evidence: parsed.evidence, signature: parsed.signature };
  } catch {
    showResult(el("p", { class: "verdict failed" }, "That file is not a valid capsule."), againButton());
    return;
  }
  await runVerify(capsule);
}

async function runVerify(capsule) {
  showResult(el("p", { class: "sub" }, "Checking evidence…"));
  const res = await fetch("/api/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sha512: current.sha512, capsule }),
  });
  if (!res.ok) {
    showResult(el("p", { class: "verdict failed" }, await apiError(res)), againButton());
    return;
  }
  renderReport(await res.json());
}

function renderReport(r) {
  const fp = el("p", { class: "fingerprint" }, "SHA-512 ", el("code", {}, shortHash(current.sha512)));

  if (r.verdict === "not_found") {
    showResult(
      el("p", { class: "drop-title" }, current.file.name),
      fp,
      el("p", { class: "verdict review" }, "No capsule on this server matches this file."),
      el("p", { class: "sub" }, "Either it was modified, or its capsule lives elsewhere. Have an exported capsule (.qtc)?"),
      el("div", { class: "row center" },
        el("button", { type: "button", class: "btn btn-primary btn-sm", onclick: () => capsuleInput.click() }, "Choose its capsule"),
        againButton()),
    );
    return;
  }

  const titles = {
    verified: `Verified: certified by ${r.issuer.name}`,
    review: "Intact, but self-uploaded: origin not verified",
    failed: r.checks.integrity ? "Signature could not be verified" : "Unauthorized modification detected",
  };
  const check = (ok, label) => el("li", { class: ok ? "ok" : "bad" }, (ok ? "✓ " : "✗ ") + label);

  showResult(
    el("p", { class: "drop-title" }, current.file.name),
    fp,
    el("p", { class: `verdict ${r.verdict}` }, titles[r.verdict]),
    el("ul", { class: "checks" },
      check(r.checks.integrity, "Fingerprint matches the capsule (SHA-512)"),
      check(r.checks.signature, "Evidence signature valid (ML-DSA-65)"),
      check(r.checks.trusted_issuer, `Issuer key trusted (${r.issuer.name || "unknown"})`)),
    r.created_at ? el("p", { class: "sub" }, `Sealed ${formatDate(r.created_at)} · protection v${r.protection.version}`) : null,
    againButton(),
  );
}

initAuthBar();
