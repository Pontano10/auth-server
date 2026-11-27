(() => {
  // Entrar solo con passkey: el servidor decide si está activo (identity.passkeys.passwordless).
  const section = document.getElementById("passkeyLogin");
  const button = document.getElementById("passkeyBtn");
  const error = document.getElementById("passkeyError");
  if (!section || !button || !window.PublicKeyCredential || !navigator.credentials)
    return;
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const tx = new URLSearchParams(location.search).get("transaction_id") || "";
  const query = "?transaction_id=" + encodeURIComponent(tx);
  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b)))
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
  const fail = (text) => {
    error.textContent = text;
    error.hidden = false;
    error.focus();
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
  function serialized(c) {
    const r = c.response;
    const response = { clientDataJSON: encode(r.clientDataJSON) };
    for (const name of ["authenticatorData", "signature", "userHandle"])
      if (r[name]) response[name] = encode(r[name]);
    return JSON.stringify({
      id: c.id,
      rawId: encode(c.rawId),
      type: c.type,
      response,
      clientExtensionResults: c.getClientExtensionResults(),
    });
  }
  async function signIn() {
    button.disabled = true;
    error.hidden = true;
    try {
      const options = (await post("/login/passkey/options", {})).publicKey;
      options.challenge = decode(options.challenge);
      const credential = await navigator.credentials.get({ publicKey: options });
      if (!credential) return;
      const done = await post("/login/passkey/verify", {
        credential: serialized(credential),
      });
      const target = new URL(done.continue, location.origin);
      if (target.origin !== location.origin || target.pathname !== base + "/authorize")
        throw new Error("continuation");
      location.assign(target.href);
    } catch (e) {
      fail(
        e.name === "NotAllowedError" || e.name === "AbortError"
          ? "Se ha cancelado la verificación con la passkey."
          : "No se ha podido entrar con la passkey. Usa tu contraseña o inténtalo de nuevo.",
      );
    } finally {
      button.disabled = false;
    }
  }
  fetch(base + "/login/passkey/status" + query, { credentials: "same-origin" })
    .then((r) => (r.ok ? r.json() : { enabled: false }))
    .then((s) => {
      if (s.enabled) section.hidden = false;
    })
    .catch(() => {});
  button.addEventListener("click", signIn);
})();
