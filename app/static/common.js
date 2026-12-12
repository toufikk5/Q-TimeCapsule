// Small helpers shared by both pages.

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "hidden") node.hidden = Boolean(v);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

async function apiError(response) {
  try {
    const body = await response.json();
    if (Array.isArray(body.detail)) {
      return body.detail.map((e) => e.msg || JSON.stringify(e)).join("; ");
    }
    return body.detail || response.statusText;
  } catch {
    return response.statusText;
  }
}

async function sha512Hex(file) {
  const digest = await crypto.subtle.digest("SHA-512", await file.arrayBuffer());
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function shortHash(hex) {
  return hex.slice(0, 12) + "…" + hex.slice(-6);
}

function formatSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / 1024 / 1024).toFixed(1) + " MB";
}

function formatDate(iso) {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// ---- Lightweight Auth Client ----

const TOKEN_KEY = "qtc_auth_token";
let _currentUser = null;
let _authListeners = [];

function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function authFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401 && token && !url.includes("/auth/login") && !url.includes("/auth/register")) {
    setToken(null);
    _currentUser = null;
    _renderAuthBar();
    _notifyAuthListeners();
  }
  return res;
}

async function downloadAuthenticated(url, fallbackName) {
  const res = await authFetch(url);
  if (!res.ok) throw new Error(await apiError(res));
  const blob = await res.blob();
  let filename = fallbackName || "download";
  const disp = res.headers.get("Content-Disposition") || "";
  const utf8Match = disp.match(/filename\*=UTF-8''([^;]+)/i);
  const plainMatch = disp.match(/filename="?([^";]+)"?/i);
  if (utf8Match) filename = decodeURIComponent(utf8Match[1]);
  else if (plainMatch) filename = plainMatch[1];

  const objectUrl = URL.createObjectURL(blob);
  const a = el("a", { href: objectUrl, download: filename, hidden: true });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

async function fetchCurrentUser() {
  const token = getToken();
  if (!token) {
    _currentUser = null;
    return null;
  }
  try {
    const res = await authFetch("/api/auth/me");
    if (!res.ok) {
      setToken(null);
      _currentUser = null;
      return null;
    }
    _currentUser = await res.json();
    return _currentUser;
  } catch {
    return null;
  }
}

function _notifyAuthListeners() {
  for (const fn of _authListeners) fn(_currentUser);
}

function _ensureAuthModal() {
  let backdrop = document.getElementById("qtc-auth-backdrop");
  if (backdrop) return backdrop;

  let mode = "login";
  const titleEl = el("h2", {}, "Log in");
  const statusEl = el("p", { class: "status error", hidden: true });
  const emailWrap = el("label", { hidden: true },
    "Email (optional)",
    el("input", { type: "email", name: "email", placeholder: "you@example.com", autocomplete: "email" }));
  const usernameInput = el("input", {
    type: "text",
    name: "username",
    required: true,
    autocomplete: "username",
    placeholder: "Username or email",
  });
  const passwordInput = el("input", {
    type: "password",
    name: "password",
    required: true,
    autocomplete: "current-password",
    placeholder: "At least 6 characters",
  });
  const submitBtn = el("button", { type: "submit", class: "btn btn-primary" }, "Log in");

  const loginTab = el("button", { type: "button", class: "auth-tab active" }, "Log in");
  const regTab = el("button", { type: "button", class: "auth-tab" }, "Create account");

  function setMode(next) {
    mode = next;
    const isReg = mode === "register";
    loginTab.classList.toggle("active", !isReg);
    regTab.classList.toggle("active", isReg);
    titleEl.textContent = isReg ? "Create your account" : "Log in";
    submitBtn.textContent = isReg ? "Create account" : "Log in";
    emailWrap.hidden = !isReg;
    usernameInput.placeholder = isReg ? "Choose a username" : "Username or email";
    passwordInput.autocomplete = isReg ? "new-password" : "current-password";
    statusEl.hidden = true;
  }

  loginTab.addEventListener("click", () => setMode("login"));
  regTab.addEventListener("click", () => setMode("register"));

  const form = el("form", { class: "auth-form" },
    el("label", {}, "Username", usernameInput),
    emailWrap,
    el("label", {}, "Password", passwordInput),
    statusEl,
    submitBtn,
  );

  const closeModal = () => {
    backdrop.hidden = true;
    form.reset();
    statusEl.hidden = true;
  };

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    submitBtn.disabled = true;
    statusEl.hidden = true;
    const payload = {
      username: usernameInput.value.trim(),
      password: passwordInput.value,
    };
    if (mode === "register") {
      const emailVal = emailWrap.querySelector("input").value.trim();
      if (emailVal) payload.email = emailVal;
    }
    try {
      const url = mode === "register" ? "/api/auth/register" : "/api/auth/login";
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error(await apiError(res));
      const data = await res.json();
      setToken(data.access_token);
      _currentUser = data.user;
      closeModal();
      _renderAuthBar();
      _notifyAuthListeners();
    } catch (err) {
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });

  backdrop = el("div", { id: "qtc-auth-backdrop", class: "auth-backdrop", hidden: true },
    el("div", { class: "auth-modal", role: "dialog", "aria-modal": "true" },
      el("div", { class: "auth-modal-head" },
        titleEl,
        el("button", { type: "button", class: "auth-close", "aria-label": "Close", onclick: closeModal }, "×")),
      el("div", { class: "auth-tabs" }, loginTab, regTab),
      form,
    ));

  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  document.body.appendChild(backdrop);
  backdrop._setMode = setMode;
  return backdrop;
}

function openAuthModal(defaultMode = "login") {
  const backdrop = _ensureAuthModal();
  backdrop._setMode(defaultMode);
  backdrop.hidden = false;
  const input = backdrop.querySelector("input[name=username]");
  if (input) input.focus();
}

function _renderAuthBar() {
  const bar = document.getElementById("auth-bar");
  if (!bar) return;
  const onVault = window.location.pathname.startsWith("/vault");

  if (_currentUser) {
    const children = [el("span", { class: "pill-user" }, `@${_currentUser.username}`)];
    if (!onVault) {
      children.push(el("a", { class: "btn btn-primary btn-sm", href: "/vault" }, "My vault"));
    }
    children.push(el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm",
      onclick: () => {
        setToken(null);
        _currentUser = null;
        _renderAuthBar();
        _notifyAuthListeners();
      },
    }, "Log out"));
    bar.replaceChildren(...children);
  } else {
    const children = [];
    if (onVault) {
      children.push(el("span", { class: "pill-muted" }, "Demo mode"));
    }
    children.push(el("button", {
      type: "button",
      class: "btn btn-primary btn-sm",
      onclick: () => openAuthModal("login"),
    }, "Log in"));
    bar.replaceChildren(...children);
  }
}

async function initAuthBar(onAuthChange) {
  if (onAuthChange) _authListeners.push(onAuthChange);
  await fetchCurrentUser();
  _renderAuthBar();
  return _currentUser;
}
