// Verification pages: "Step X of N" when the application asks for several factors, and a form to
// switch to another accepted method for the current step. The list comes from the server
// (/mfa/options), which only offers the methods the policy accepts and the account has set up;
// the switch is an explicit form submit (POST /mfa/choose with CSRF), never on radio change.
(() => {
  const root = document.getElementById("mfaChoice");
  if (!root) return;
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const tx = new URLSearchParams(location.search).get("transaction_id");
  if (!tx) return;
  const tr = (text) => (typeof window.t === "function" ? window.t(text) : text);
  const NAMES = {
    TOTP: "App autenticadora",
    EMAIL_CODE: "Código por correo",
    COORDINATE_CARD: "Tarjeta de coordenadas",
    WEBAUTHN: "Passkey, biometría o llave de seguridad",
  };
  const LEVELS = { 1: "nivel bajo", 2: "nivel medio", 3: "nivel alto" };

  function hidden(form, name, value) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }

  function render(options) {
    const step = document.getElementById("mfaStep");
    if (step && options.total > 1) {
      step.textContent =
        tr("Paso {paso} de {total}.")
          .replace("{paso}", String(options.step))
          .replace("{total}", String(options.total)) +
        " " +
        tr("Esta aplicación pide varios factores, uno detrás de otro.");
      step.hidden = false;
    }
    const others = (options.methods || []).filter((m) => NAMES[m.id]);
    if (others.length < 2) return;
    const details = document.createElement("details");
    details.className = "section";
    const summary = document.createElement("summary");
    summary.textContent = tr("Usar otro método");
    details.append(summary);
    const form = document.createElement("form");
    form.method = "post";
    form.action = base + "/mfa/choose";
    const fieldset = document.createElement("fieldset");
    fieldset.className = "group-options";
    const legend = document.createElement("legend");
    legend.textContent = tr("Elige cómo verificar este paso");
    fieldset.append(legend);
    for (const m of others) {
      const label = document.createElement("label");
      label.className = "choice";
      const radio = document.createElement("input");
      radio.type = "radio";
      radio.name = "method";
      radio.value = m.id;
      radio.required = true;
      radio.checked = m.current;
      const name = document.createElement("span");
      name.textContent = tr(NAMES[m.id]);
      const level = document.createElement("span");
      level.className = "muted small";
      level.textContent = "(" + tr(LEVELS[m.level] || "") + ")";
      label.append(radio, name, " ", level);
      fieldset.append(label);
    }
    form.append(fieldset);
    hidden(form, "transaction_id", tx);
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    hidden(form, "_csrf", cookie ? decodeURIComponent(cookie[1]) : "");
    const button = document.createElement("button");
    button.className = "btn secondary";
    button.type = "submit";
    button.textContent = tr("Cambiar de método");
    form.append(button);
    details.append(form);
    root.append(details);
  }

  fetch(base + "/mfa/options?transaction_id=" + encodeURIComponent(tx), {
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((options) => options && render(options))
    .catch(() => {
      /* Without the list the page still works with the suggested method. */
    });
})();
