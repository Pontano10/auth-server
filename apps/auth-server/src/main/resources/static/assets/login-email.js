(() => {
  // Entrar con un código enviado por correo: el servidor decide si está activo
  // (identity.email-login.enabled) y responde igual exista o no la cuenta.
  const section = document.getElementById("emailLogin");
  if (!section) return;
  const start = document.getElementById("emailStartBtn");
  const form = document.getElementById("emailForm");
  const codeForm = document.getElementById("emailCodeForm");
  const identifier = document.getElementById("emailIdentifier");
  const code = document.getElementById("emailCode");
  const error = document.getElementById("emailError");
  const info = document.getElementById("emailInfo");
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const tx = new URLSearchParams(location.search).get("transaction_id") || "";
  const query = "?transaction_id=" + encodeURIComponent(tx);
  const t = (text) => (window.t ? window.t(text) : text);
  const show = (el, text) => {
    el.textContent = t(text);
    el.hidden = false;
    el.focus();
  };
  async function post(path, data) {
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    const response = await fetch(base + path + query, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "X-XSRF-TOKEN": cookie ? decodeURIComponent(cookie[1]) : "",
      },
      body: JSON.stringify(data),
    });
    if (!response.ok) throw new Error(String(response.status));
    return response.json();
  }
  start.addEventListener("click", () => {
    start.hidden = true;
    form.hidden = false;
    identifier.focus();
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    info.hidden = true;
    if (!identifier.value.trim()) return show(error, "Indica tu usuario o tu correo.");
    const button = document.getElementById("emailSendBtn");
    button.disabled = true;
    try {
      await post("/login/email/request", { identifier: identifier.value.trim() });
      codeForm.hidden = false;
      show(info, "Si la cuenta puede entrar con código, te lo hemos enviado por correo. Caduca en 10 minutos.");
      code.focus();
    } catch (e) {
      show(error, e.message === "429"
        ? "Demasiados intentos. Espera un minuto."
        : "No se ha podido enviar el código. Inténtalo de nuevo.");
    } finally {
      button.disabled = false;
    }
  });
  codeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    const button = document.getElementById("emailVerifyBtn");
    button.disabled = true;
    try {
      const done = await post("/login/email/verify", { code: code.value.trim() });
      const target = new URL(done.continue, location.origin);
      if (target.origin !== location.origin || target.pathname !== base + "/authorize")
        throw new Error("continuation");
      location.assign(target.href);
    } catch (e) {
      show(error, "El código no es correcto o ha caducado.");
      button.disabled = false;
    }
  });
  // Sin botones type=submit: el formulario principal sigue teniendo uno solo; Enter envía igualmente.
  document.getElementById("emailSendBtn").addEventListener("click", () => form.requestSubmit());
  document.getElementById("emailVerifyBtn").addEventListener("click", () => codeForm.requestSubmit());
  fetch(base + "/login/email/status" + query, { credentials: "same-origin" })
    .then((r) => (r.ok ? r.json() : { enabled: false }))
    .then((s) => {
      if (s.enabled) section.hidden = false;
    })
    .catch(() => {});
})();
