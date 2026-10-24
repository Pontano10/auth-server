(() => {
  const base = new URL("..", document.currentScript.src).pathname.replace(
    /\/$/,
    "",
  );
  const mode = document.querySelector("[data-passkey-mode]").dataset
    .passkeyMode;
  const login = mode === "login",
    recovery = mode === "recovery";
  const tx = new URLSearchParams(location.search).get("transaction_id");
  const query =
    login || recovery ? "?transaction_id=" + encodeURIComponent(tx || "") : "";
  const error = document.getElementById("error"),
    result = document.getElementById("result");
  let busy = false,
    closed = false,
    abort;
  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
      c.charCodeAt(0),
    );
  const encode = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b)))
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
  const message = (text, failed = false) => {
    const p = failed ? error : result;
    p.textContent = text;
    p.hidden = false;
    p.focus();
  };
  async function request(path, data) {
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    const response = await fetch(base + path + query, {
      method: data === undefined ? "GET" : "POST",
      credentials: "same-origin",
      redirect: "error",
      headers:
        data === undefined
          ? {}
          : {
              "Content-Type": "application/json",
              "X-XSRF-TOKEN": cookie ? decodeURIComponent(cookie[1]) : "",
            },
      body: data === undefined ? undefined : JSON.stringify(data),
    });
    if (!response.ok)
      throw new Error(
        response.status === 404
          ? "Las passkeys no están habilitadas en este servidor."
          : response.status === 409 && path.endsWith("/remove")
            ? "Inscribe otra passkey antes de retirar la última requerida."
            : response.status === 429
              ? "Espera unos segundos antes de solicitar otro reto."
              : response.status === 403 || response.status === 401
                ? "Vuelve al portal y autentícate de nuevo antes de continuar."
                : "No se ha podido completar la operación. Actualiza el estado antes de repetir un cambio.",
      );
    return response.json();
  }
  function options(value) {
    const p = value.publicKey;
    p.challenge = decode(p.challenge);
    if (p.user) p.user.id = decode(p.user.id);
    for (const name of ["allowCredentials", "excludeCredentials"])
      if (p[name]) p[name] = p[name].map((c) => ({ ...c, id: decode(c.id) }));
    return p;
  }
  function serialized(c) {
    const r = c.response;
    const response = { clientDataJSON: encode(r.clientDataJSON) };
    for (const name of [
      "attestationObject",
      "authenticatorData",
      "signature",
      "userHandle",
    ])
      if (r[name]) response[name] = encode(r[name]);
    if (r.getTransports) response.transports = r.getTransports();
    return JSON.stringify({
      id: c.id,
      rawId: encode(c.rawId),
      type: c.type,
      response,
      clientExtensionResults: c.getClientExtensionResults(),
    });
  }
  async function action(work) {
    if (busy || closed) return;
    busy = true;
    error.hidden = true;
    document.querySelectorAll("button").forEach((b) => (b.disabled = true));
    try {
      await work();
    } catch (e) {
      if (!closed)
        message(
          e.name === "NotAllowedError" || e.name === "AbortError"
            ? "La ceremonia se ha cancelado o ha caducado. Puedes iniciar otra."
            : e.name === "InvalidStateError"
              ? "Este autenticador ya tiene una passkey inscrita. Usa otra llave o dispositivo."
              : e.message || "No se ha podido verificar la passkey.",
          true,
        );
    } finally {
      busy = false;
      if (!closed)
        document
          .querySelectorAll("button")
          .forEach((b) => (b.disabled = false));
    }
  }
  function available() {
    if (!window.PublicKeyCredential || !navigator.credentials)
      throw new Error(
        "Este navegador no dispone de WebAuthn en un contexto seguro.",
      );
  }
  async function authenticate() {
    available();
    const path = login ? "/mfa/passkey" : "/passkeys/authenticate";
    const challenge = await request(path + "/options", {});
    abort = new AbortController();
    const credential = await navigator.credentials.get({
      publicKey: options(challenge),
      signal: abort.signal,
    });
    if (closed || !credential) return;
    const completed = await request(path + "/verify", {
      ceremonyId: challenge.ceremonyId,
      credential: serialized(credential),
    });
    if (login) {
      const target = new URL(completed.continue, location.origin);
      if (
        target.origin !== location.origin ||
        target.pathname !== base + "/authorize"
      )
        throw new Error("Continuación no válida");
      location.assign(target.href);
    } else message("Passkey verificada. Ya puedes gestionar tus credenciales.");
  }
  async function registered() {
    available();
    const challenge = await request("/passkeys/register/options", {
      label: document.getElementById("label").value,
      enforce: !recovery && document.getElementById("enforce").checked,
    });
    abort = new AbortController();
    const credential = await navigator.credentials.create({
      publicKey: options(challenge),
      signal: abort.signal,
    });
    if (closed || !credential) return;
    await request("/passkeys/register/verify", {
      ceremonyId: challenge.ceremonyId,
      credential: serialized(credential),
    });
    document.getElementById("label").value = "";
    ended(
      "Passkey inscrita. Tus sesiones y tokens se han revocado. Vuelve al portal para autenticarte de nuevo.",
    );
  }
  function ended(text) {
    closed = true;
    message(text);
    document.querySelectorAll("button").forEach((b) => (b.disabled = true));
    document.getElementById("credentials")?.replaceChildren();
  }
  async function load() {
    const values = await request("/passkeys/list");
    if (closed) return;
    const list = document.getElementById("credentials");
    list.replaceChildren();
    for (const value of values) {
      const li = document.createElement("li"),
        text = document.createElement("span"),
        button = document.createElement("button");
      text.textContent =
        value.label +
        " — " +
        (value.backupEligible
          ? "admite sincronización"
          : "sin backup declarado");
      button.type = "button";
      button.textContent = "Retirar " + value.label;
      button.addEventListener("click", () =>
        action(async () => {
          if (!confirm("¿Retirar esta passkey y cerrar tus sesiones?")) return;
          await request(
            "/passkeys/" + encodeURIComponent(value.id) + "/remove",
            {},
          );
          ended(
            "Passkey retirada. Vuelve al portal para autenticarte de nuevo.",
          );
        }),
      );
      li.append(text, button);
      list.append(li);
    }
    if (!values.length)
      list.textContent = "Todavía no tienes passkeys inscritas.";
  }
  document
    .getElementById("authenticate")
    ?.addEventListener("click", () => action(authenticate));
  document.getElementById("recover")?.addEventListener("submit", (event) => {
    event.preventDefault();
    action(async () => {
      const input = document.getElementById("backupCode");
      let completed;
      try {
        completed = await request("/mfa/passkey/recovery", {
          code: input.value,
        });
      } finally {
        input.value = "";
      }
      const target = new URL(completed.continue, location.origin);
      if (
        target.origin !== location.origin ||
        target.pathname !== base + "/passkey-recovery.html"
      )
        throw new Error("Continuación no válida");
      location.assign(target.href);
    });
  });
  if (login) {
    const cancel = document.getElementById("cancel");
    cancel.href = base + "/mfa" + query;
    cancel.addEventListener("click", (e) => {
      e.preventDefault();
      abort?.abort();
      const form = document.createElement("form");
      form.method = "POST";
      form.action = base + "/mfa/cancel";
      const cookie = document.cookie.match(/(?:^|\s*)XSRF-TOKEN=([^;]+)/);
      for (const [name, value] of [
        ["transaction_id", tx || ""],
        ["_csrf", cookie ? decodeURIComponent(cookie[1]) : ""],
      ]) {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = value;
        form.append(input);
      }
      document.body.append(form);
      form.submit();
    });
  } else {
    document
      .getElementById("register")
      .addEventListener("click", () => action(registered));
    document
      .getElementById("reload")
      ?.addEventListener("click", () => action(load));
    if (!recovery) action(load);
  }
  addEventListener("pagehide", () => {
    closed = true;
    abort?.abort();
    for (const id of ["label", "backupCode"]) {
      const input = document.getElementById(id);
      if (input) input.value = "";
    }
  });
})();
