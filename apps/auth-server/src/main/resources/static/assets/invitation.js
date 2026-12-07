(() => {
  const base = new URL("../", document.currentScript.src);
  const t = (text) => (typeof window.t === "function" ? window.t(text) : text);
  const message = document.getElementById("invitationMessage");
  const form = document.getElementById("acceptInvitation");
  const username = document.getElementById("invitationUsername");
  const displayName = document.getElementById("invitationDisplayName");
  const password = document.getElementById("invitationPassword");
  const confirmation = document.getElementById("invitationConfirmation");
  const policyList = document.getElementById("invitationPolicy");
  const submit = form.querySelector("button[type=submit]");
  const joinForm = document.getElementById("joinInvitation");
  const joinSubmit = joinForm.querySelector("button[type=submit]");
  const title = document.getElementById("invitationTitle");
  const intro = document.getElementById("invitationIntro");
  const continueLink = document.getElementById("invitationContinue");
  const params = new URLSearchParams(location.search);
  let applicationUrl = applicationHome(history.state?.applicationUrl);
  // The secret lives in the fragment, so it never reaches a server log or a Referer header.
  // It is kept in this page's memory: a rejected username or password is corrected here,
  // without opening the e-mail link again.
  const credential = location.hash.slice(1);
  const valid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/.test(
    credential,
  );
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
  const errors = {
    credential:
      "El enlace no es válido, ya se usó o ha caducado. Pide una invitación nueva.",
    username: "Ese usuario no es válido o ya existe. Prueba con otro.",
    password:
      "La contraseña no cumple los requisitos o aparece en filtraciones públicas. Elige otra.",
  };
  function applicationHome(value) {
    if (typeof value !== "string") return null;
    try {
      const url = new URL(value);
      return url.protocol === "https:" && url.pathname === "/" && !url.search && !url.hash
        && !url.username && !url.password ? url.href : null;
    } catch (_) {
      return null;
    }
  }

  function finished(outcome) {
    history.replaceState({ applicationUrl }, "", location.pathname + "?" + outcome);
    form.hidden = true;
    joinForm.hidden = true;
    intro.hidden = true;
    const created = outcome === "created";
    const outcomeTitle = t(created ? "Cuenta creada" : "Acceso aceptado");
    title.textContent = outcomeTitle;
    document.title = outcomeTitle;
    announce(
      created
        ? "Vuelve a tu aplicación e inicia sesión con la cuenta que acabas de crear."
        : "Vuelve a tu aplicación e inicia sesión con tu cuenta habitual.",
      "success",
    );
    if (applicationUrl) {
      continueLink.href = applicationUrl;
      continueLink.textContent = t("Volver a la aplicación");
    }
    continueLink.hidden = false;
    title.tabIndex = -1;
    title.focus();
  }
  if (params.has("created") || params.has("joined")) {
    finished(params.has("created") ? "created" : "joined");
    return;
  }
  if (!valid) {
    form.hidden = true;
    // Without script support the server redirects here; the link has to be opened again.
    announce(
      params.get("error") === "username" || params.get("error") === "password"
        ? "No se pudo crear la cuenta. Abre de nuevo el enlace del correo e inténtalo otra vez."
        : errors.credential,
      "error",
    );
    return;
  }
  form.elements.credential.value = credential;
  function csrf() {
    try {
      const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
      if (cookie) form.elements._csrf.value = decodeURIComponent(cookie[1]);
    } catch (_) {
      /* A malformed cookie cannot replace the server's CSRF check. */
    }
  }
  csrf();
  // Remove the secret from the address bar once it is in the page.
  history.replaceState(null, "", location.pathname);

  // Defaults require the link proof in a POST body; never put it in a query string.
  let defaultsLoaded = false;
  const defaults = new URLSearchParams({ credential });
  if (form.elements._csrf.value) defaults.set("_csrf", form.elements._csrf.value);
  fetch(new URL("invitation/options", base), {
    method: "POST", body: defaults, credentials: "same-origin", cache: "no-store",
  })
    .then((response) => (response.ok ? response.json() : Promise.reject()))
    .then((details) => {
      defaultsLoaded = true;
      applicationUrl = applicationHome(details.applicationUrl);
      if (details.existing === true) {
        offerJoin();
        return;
      }
      if (!username.value && typeof details.username === "string") username.value = details.username;
      if (!displayName.value && typeof details.displayName === "string") displayName.value = details.displayName;
    })
    .catch(() => { /* The accept endpoint still validates the link and uses its saved personal name. */ });

  // The address already has an account: the link adds the access to it instead of creating one.
  function offerJoin() {
    form.hidden = true;
    joinForm.hidden = false;
    joinForm.elements.credential.value = credential;
    document.title = t("Aceptar el acceso");
    title.textContent = t("Aceptar el acceso");
    intro.textContent = t(
      "Ya tienes una cuenta con este correo. Acepta el acceso y entra después con tu usuario y tu contraseña de siempre.",
    );
    joinSubmit.focus();
  }
  let joining = false;
  joinForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (joining) return;
    joining = true;
    joinSubmit.disabled = true;
    joinForm.setAttribute("aria-busy", "true");
    announce("Aceptando el acceso…");
    csrf();
    joinForm.elements._csrf.value = form.elements._csrf.value;
    try {
      const response = await fetch(joinForm.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body: new URLSearchParams(new FormData(joinForm)),
        credentials: "same-origin",
        cache: "no-store",
      });
      if (response.status === 200) {
        finished("joined");
      } else if (response.status === 422) {
        joinForm.hidden = true;
        announce(errors.credential, "error");
        message.focus();
      } else if (response.status === 429) {
        announce("Demasiados intentos. Espera un minuto y vuelve a pulsar «Aceptar el acceso».", "error");
      } else {
        announce(
          "No se pudo aceptar el acceso. Vuelve a pulsar «Aceptar el acceso»; si sigue fallando, abre de nuevo el enlace del correo.",
          "error",
        );
      }
    } catch (_) {
      announce(
        "No hay conexión con el servidor. Comprueba la red y vuelve a pulsar «Aceptar el acceso».",
        "error",
      );
    } finally {
      joining = false;
      joinSubmit.disabled = false;
      joinForm.setAttribute("aria-busy", "false");
    }
  });

  // Password requirements, ticked off while typing. The server checks again on submit.
  let rules = [];
  function renderPolicy(policy) {
    rules = [
      {
        text: t("Al menos {n} caracteres").replace("{n}", policy.minLength),
        test: (value) => value.length >= policy.minLength && value.length <= policy.maxLength,
      },
    ];
    if (policy.requireUpper)
      rules.push({ text: t("Una mayúscula"), test: (value) => /\p{Lu}/u.test(value) });
    if (policy.requireLower)
      rules.push({ text: t("Una minúscula"), test: (value) => /\p{Ll}/u.test(value) });
    if (policy.requireDigit)
      rules.push({ text: t("Un número"), test: (value) => /\d/.test(value) });
    if (policy.requireSymbol) {
      const allowed = typeof policy.allowedSymbols === "string" ? policy.allowedSymbols : "";
      rules.push({
        text: allowed ? t("Un símbolo") + " (" + allowed + ")" : t("Un símbolo"),
        test: (value) =>
          allowed
            ? [...value].some((character) => allowed.includes(character))
            : /[^\p{L}\p{N}\s]/u.test(value),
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
    .then((response) => (response.ok ? response.json() : Promise.reject()))
    .then((policy) => {
      if (typeof policy.minLength === "number") renderPolicy(policy);
    })
    .catch(() => {
      /* Without the policy the server still decides; its answer is shown on submit. */
    });
  password.addEventListener("input", () => {
    checkPolicy();
    fieldError(password, "");
    if (confirmation.value && confirmation.value === password.value) fieldError(confirmation, "");
  });
  confirmation.addEventListener("input", () => fieldError(confirmation, ""));
  username.addEventListener("input", () => fieldError(username, ""));
  displayName.addEventListener("input", () => fieldError(displayName, ""));
  document.getElementById("invitationReveal").addEventListener("change", (event) => {
    password.type = confirmation.type = event.target.checked ? "text" : "password";
  });

  let busy = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    fieldError(username, "");
    fieldError(displayName, "");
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
    form.setAttribute("aria-busy", "true");
    announce("Creando la cuenta…");
    csrf();
    try {
      const body = new URLSearchParams(new FormData(form));
      // An unavailable defaults endpoint must not clear a name the person never saw.
      if (!defaultsLoaded && !displayName.value) body.delete("displayName");
      const response = await fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body,
        credentials: "same-origin",
        cache: "no-store",
      });
      const result =
        response.status === 200 || response.status === 422 ? await response.json() : null;
      if (result && result.outcome === "created") {
        password.value = confirmation.value = "";
        finished("created");
      } else if (result && result.outcome === "username") {
        announce("Revisa el nombre de usuario.", "error");
        fieldError(username, errors.username);
        username.focus();
        username.select();
      } else if (result && result.outcome === "profile") {
        fieldError(displayName, "El nombre y apellidos no puede superar los 100 caracteres ni contener caracteres de control.");
        displayName.focus();
      } else if (result && result.outcome === "password") {
        announce("Revisa la contraseña.", "error");
        fieldError(password, errors.password);
        password.focus();
        password.select();
      } else if (result) {
        form.hidden = true;
        announce(errors.credential, "error");
      } else if (response.status === 429) {
        announce(
          "Demasiados intentos. Espera un minuto y vuelve a pulsar «Crear cuenta».",
          "error",
        );
      } else {
        announce(
          "No se pudo enviar el formulario. Vuelve a pulsar «Crear cuenta»; si sigue fallando, abre de nuevo el enlace del correo.",
          "error",
        );
      }
    } catch (_) {
      announce(
        "No hay conexión con el servidor. Comprueba la red y vuelve a pulsar «Crear cuenta».",
        "error",
      );
    } finally {
      busy = false;
      submit.disabled = false;
      form.setAttribute("aria-busy", "false");
    }
  });
})();
