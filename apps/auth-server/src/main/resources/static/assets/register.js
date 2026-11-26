(() => {
  const base = new URL("../", document.currentScript.src);
  const t = (text) => (typeof window.t === "function" ? window.t(text) : text);
  const message = document.getElementById("registerMessage");
  const sub = document.getElementById("registerSub");
  const requestForm = document.getElementById("requestRegistration");
  const confirmForm = document.getElementById("confirmRegistration");
  const params = new URLSearchParams(location.search);
  const transaction = params.get("transaction_id") || "";
  // The secret lives in the fragment, so it never reaches a server log or a Referer header.
  const credential = location.hash.slice(1);
  const linkOk = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/.test(credential);
  const txOk = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(transaction);

  function announce(text, kind) {
    // Role first and the text a moment later: many screen readers stay silent when a node turns
    // into an alert with its content already inside.
    const value = t(text);
    message.setAttribute("role", kind === "error" ? "alert" : "status");
    message.className = kind ? "alert " + kind : "alert";
    message.textContent = "";
    setTimeout(() => {
      message.textContent = value;
    }, 50);
  }
  function fieldError(input, text) {
    const target = document.getElementById(input.id + "Error");
    target.textContent = text ? t(text) : "";
    target.hidden = !text;
    if (text) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
  function csrf(form) {
    try {
      const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
      if (cookie) form.elements._csrf.value = decodeURIComponent(cookie[1]);
    } catch (_) {
      /* A malformed cookie cannot replace the server's CSRF check. */
    }
  }
  function retryText() {
    return t("Demasiados intentos. Vuelve a intentarlo en unos minutos.");
  }

  if (linkOk) {
    // Step 2: the mailbox is proven by the link; choose username and password.
    sub.textContent = t("Elige tu nombre de usuario y una contraseña. Tu correo queda verificado al usar este enlace.");
    confirmForm.hidden = false;
    confirmForm.elements.credential.value = credential;
    csrf(confirmForm);
    history.replaceState(null, "", location.pathname);
    const username = document.getElementById("registerUsername");
    const password = document.getElementById("registerPassword");
    const confirmation = document.getElementById("registerConfirmation");
    const policyList = document.getElementById("registerPolicy");
    const submit = confirmForm.querySelector("button[type=submit]");
    let rules = [];
    function renderPolicy(policy) {
      rules = [
        {
          text: t("Al menos {n} caracteres").replace("{n}", policy.minLength),
          test: (v) => v.length >= policy.minLength && v.length <= policy.maxLength,
        },
      ];
      if (policy.requireUpper) rules.push({ text: t("Una mayúscula"), test: (v) => /\p{Lu}/u.test(v) });
      if (policy.requireLower) rules.push({ text: t("Una minúscula"), test: (v) => /\p{Ll}/u.test(v) });
      if (policy.requireDigit) rules.push({ text: t("Un número"), test: (v) => /\d/.test(v) });
      if (policy.requireSymbol) {
        const allowed = typeof policy.allowedSymbols === "string" ? policy.allowedSymbols : "";
        rules.push({
          text: allowed ? t("Un símbolo") + " (" + allowed + ")" : t("Un símbolo"),
          test: (v) =>
            allowed ? [...v].some((c) => allowed.includes(c)) : /[^\p{L}\p{N}\s]/u.test(v),
        });
      }
      policyList.replaceChildren(
        ...rules.map((rule) => {
          const item = document.createElement("li");
          item.textContent = rule.text + " ";
          rule.state = document.createElement("span");
          rule.state.className = "sr-only";
          item.append(rule.state);
          rule.item = item;
          return item;
        }),
      );
      checkPolicy();
    }
    function checkPolicy() {
      let met = true;
      for (const rule of rules) {
        const ok = rule.test(password.value);
        rule.item.classList.toggle("met", ok);
      rule.state.textContent = ok ? t("cumplido") : t("pendiente");
        met = met && ok;
      }
      return met;
    }
    fetch(new URL("password/recovery/policy", base), { credentials: "same-origin", cache: "no-store" })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((policy) => {
        if (typeof policy.minLength === "number") renderPolicy(policy);
      })
      .catch(() => {
        /* Without the policy the server still decides; its answer is shown on submit. */
      });
    password.addEventListener("input", () => {
      checkPolicy();
      fieldError(password, "");
    });
    confirmation.addEventListener("input", () => fieldError(confirmation, ""));
    username.addEventListener("input", () => fieldError(username, ""));
    document.getElementById("registerReveal").addEventListener("change", (e) => {
      password.type = confirmation.type = e.target.checked ? "text" : "password";
    });
    let busy = false;
    let navigating = false;
    confirmForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (busy) return;
      fieldError(username, "");
      fieldError(password, "");
      fieldError(confirmation, "");
      if (!checkPolicy()) {
        fieldError(password, "La contraseña todavía no cumple todos los requisitos.");
        password.focus();
        return;
      }
      if (password.value !== confirmation.value) {
        fieldError(confirmation, "Las dos contraseñas no coinciden.");
        confirmation.focus();
        return;
      }
      busy = true;
      submit.disabled = true;
      announce("Creando la cuenta…");
      csrf(confirmForm);
      try {
        const response = await fetch(confirmForm.action, {
          method: "POST",
          headers: { Accept: "application/json" },
          body: new URLSearchParams(new FormData(confirmForm)),
          credentials: "same-origin",
          cache: "no-store",
        });
        const result = response.status === 200 || response.status === 422 ? await response.json() : null;
        if (result && result.outcome === "created") {
          password.value = confirmation.value = "";
          confirmForm.hidden = true;
          // P2.19: only the browser that asked for the link gets a continuation, and only to /authorize.
          const next = typeof result.continue === "string" ? new URL(result.continue, location.origin) : null;
          if (next && next.origin === location.origin && next.pathname === base.pathname + "authorize") {
            announce("Cuenta creada. Te llevamos de vuelta a tu aplicación…", "success");
            // A visible way on if the redirect is slow, and a moment for screen readers to read it.
            navigating = true;
            submit.disabled = true;
            setTimeout(() => {
              const link = document.createElement("a");
              link.href = next.href;
              link.textContent = t("Continuar a tu aplicación");
              message.append(" ", link);
              message.focus();
            }, 60);
            setTimeout(() => location.assign(next.href), 1200);
            return;
          }
          announce("Cuenta creada. Vuelve a tu aplicación e inicia sesión con tu usuario y contraseña.", "success");
          message.focus();
        } else if (result && result.outcome === "username") {
          announce("Revisa el nombre de usuario.", "error");
          fieldError(username, "Ese usuario no es válido o ya existe. Prueba con otro.");
          username.focus();
        } else if (result && result.outcome === "password") {
          announce("Revisa la contraseña.", "error");
          fieldError(password, "La contraseña no cumple los requisitos o aparece en filtraciones públicas. Elige otra.");
          password.focus();
        } else if (result) {
          confirmForm.hidden = true;
          announce("El enlace no es válido, ya se usó o ha caducado. Pide uno nuevo desde el inicio de sesión.", "error");
        } else if (response.status === 429) {
          announce(retryText(), "error");
        } else {
          announce("No se pudo enviar el formulario. Inténtalo de nuevo.", "error");
        }
      } catch (_) {
        announce("No hay conexión con el servidor. Comprueba la red e inténtalo de nuevo.", "error");
      } finally {
        busy = navigating;
        submit.disabled = navigating;
      }
    });
    return;
  }

  if (!txOk) {
    announce("Para crear una cuenta, empieza desde la aplicación a la que quieres entrar.", "error");
    return;
  }

  // Step 1: ask for the link. The answer is the same whether or not the address has an account.
  sub.textContent = t("Te enviaremos un enlace para confirmar tu correo. Después elegirás usuario y contraseña.");
  const termsField = document.getElementById("registerTermsField");
  const terms = document.getElementById("registerTerms");
  const email = document.getElementById("registerEmail");
  const submit = requestForm.querySelector("button[type=submit]");
  let termsVersion = null;
  announce("Cargando…");
  fetch(new URL("register/options?transaction_id=" + encodeURIComponent(transaction), base), {
    credentials: "same-origin",
    cache: "no-store",
  })
    .then((r) => (r.ok ? r.json() : Promise.reject()))
    .then((options) => {
      announce("");
      requestForm.hidden = false;
      requestForm.elements.transaction_id.value = transaction;
      csrf(requestForm);
      if (typeof options.termsVersion === "string" && options.termsVersion) {
        termsVersion = options.termsVersion;
        termsField.hidden = false;
        if (typeof options.termsUrl === "string" && /^https:\/\//.test(options.termsUrl)) {
          const link = document.getElementById("registerTermsLink");
          link.href = options.termsUrl;
          link.hidden = false;
        }
      }
    })
    .catch(() => announce("El registro no está disponible para esta aplicación.", "error"));
  email.addEventListener("input", () => fieldError(email, ""));
  terms.addEventListener("change", () => fieldError(terms, ""));
  let busy = false;
  requestForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    fieldError(email, "");
    fieldError(terms, "");
    if (termsVersion && !terms.checked) {
      fieldError(terms, "Debes aceptar los términos para continuar.");
      terms.focus();
      return;
    }
    busy = true;
    submit.disabled = true;
    announce("Enviando…");
    csrf(requestForm);
    const body = new URLSearchParams(new FormData(requestForm));
    if (termsVersion) body.set("terms", termsVersion);
    try {
      const response = await fetch(requestForm.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body,
        credentials: "same-origin",
        cache: "no-store",
      });
      if (response.status === 202) {
        requestForm.hidden = true;
        announce(
          "Si el correo es válido, te hemos enviado un enlace. Caduca en 24 horas. Revisa también el correo no deseado.",
          "success",
        );
        message.focus();
      } else if (response.status === 422) {
        const result = await response.json().catch(() => ({}));
        announce("Revisa el formulario.", "error");
        if (result.outcome === "terms") {
          fieldError(terms, "Debes aceptar los términos para continuar.");
          terms.focus();
        } else {
          fieldError(email, "Introduce un correo electrónico válido.");
          email.focus();
        }
      } else if (response.status === 429) {
        announce(retryText(), "error");
      } else {
        announce("No se pudo enviar el formulario. Inténtalo de nuevo.", "error");
      }
    } catch (_) {
      announce("No hay conexión con el servidor. Comprueba la red e inténtalo de nuevo.", "error");
    } finally {
      busy = false;
      submit.disabled = false;
    }
  });
})();
