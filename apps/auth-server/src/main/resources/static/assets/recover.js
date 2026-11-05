(() => {
  const base = new URL("../", document.currentScript.src);
  const params = new URLSearchParams(location.search);
  const message = document.getElementById("recoveryMessage");
  const flow = params.get("transaction_id");
  const validFlow = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(
    flow || "",
  );
  let csrfValue = "";
  try {
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    if (cookie) csrfValue = decodeURIComponent(cookie[1]);
  } catch (_) {
    /* A malformed cookie cannot replace the server's CSRF check. */
  }
  // The e-mail link carries the credential in the fragment: browsers never send it to the
  // server. It only fills the field (nothing is submitted or consumed on load) and is removed
  // from the address bar so it does not stay in the history entry or get shared by copy/paste.
  const linked = new URLSearchParams(location.hash.replace(/^#/, "")).get(
    "credential",
  );
  let linkedCredential = "";
  if (linked !== null) {
    if (
      /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/.test(linked)
    )
      linkedCredential = linked;
    history.replaceState(null, "", location.pathname + location.search);
  }
  const forms = [...document.querySelectorAll("form")];
  let busy = false;
  let generation = 0;
  let pendingRequest = null;
  let interrupted = false;
  const uncertainMessage =
    "No se pudo confirmar el resultado. No se reenviará automáticamente. Antes de repetir, comprueba si ya puedes iniciar sesión o solicita una credencial nueva.";
  function clearSecrets() {
    for (const id of [
      "recoveryCredential",
      "recoveryPassword",
      "recoveryConfirmation",
    ])
      document.getElementById(id).value = "";
  }
  function announce(text, failure = false) {
    message.textContent = text;
    message.className = failure ? "alert error" : "alert";
    message.setAttribute("role", failure ? "alert" : "status");
    message.focus();
  }
  document
    .getElementById("recoveryReload")
    .addEventListener("click", () => location.reload());
  for (const form of forms) {
    if (csrfValue) form.elements._csrf.value = csrfValue;
    if (validFlow) {
      const field = document.createElement("input");
      field.type = "hidden";
      field.name = "transaction_id";
      field.value = flow;
      form.appendChild(field);
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (busy) return;
      busy = true;
      const currentGeneration = generation;
      const controller = new AbortController();
      pendingRequest = controller;
      const body = new URLSearchParams(new FormData(form));
      clearSecrets();
      forms.forEach((current) => {
        current.setAttribute("aria-busy", "true");
        current.querySelector("button[type=submit]").disabled = true;
      });
      announce("Procesando la solicitud…");
      let leaving = false;
      try {
        const response = await fetch(form.action, {
          method: "POST",
          body,
          credentials: "same-origin",
          cache: "no-store",
          signal: controller.signal,
        });
        if (currentGeneration !== generation) return;
        if (response.status === 403) {
          announce(
            "La página ha caducado o no se pudo validar su protección. Recarga la página antes de volver a enviar.",
            true,
          );
          document.getElementById("recoveryReload").hidden = false;
        } else if (response.status === 429) {
          announce(
            "Demasiadas solicitudes. Espera al menos un minuto antes de volver a intentarlo.",
            true,
          );
        } else {
          const destination = new URL(response.url);
          if (
            !response.ok ||
            destination.origin !== base.origin ||
            destination.pathname !== base.pathname + "recover.html"
          )
            throw new Error("Resultado no confirmado");
          leaving = true;
          location.assign(destination.href);
        }
      } catch (_) {
        if (currentGeneration === generation) announce(uncertainMessage, true);
      } finally {
        if (currentGeneration === generation && !leaving) {
          pendingRequest = null;
          busy = false;
          forms.forEach((current) => {
            current.setAttribute("aria-busy", "false");
            current.querySelector("button[type=submit]").disabled = false;
          });
        }
      }
    });
  }
  if (validFlow) {
    const login = new URL("login.html", base);
    login.searchParams.set("transaction_id", flow);
    if (params.has("changed")) login.searchParams.set("changed", "");
    document.getElementById("recoveryLogin").href = login.href;
  } else {
    const login = document.getElementById("recoveryLogin");
    login.textContent = "Abre tu aplicación para iniciar sesión.";
    login.removeAttribute("href");
  }
  if (params.has("changed")) {
    message.className = "alert success";
    message.textContent =
      "Contraseña restablecida. Vuelve a iniciar sesión y completa tus factores habituales.";
    document.querySelectorAll("form").forEach((form) => {
      form.hidden = true;
    });
  } else if (params.has("requested")) {
    message.className = "alert";
    message.textContent =
      "Si la cuenta permite recuperación, recibirás instrucciones en su correo verificado. Revisa también correo no deseado. Solicitarlo no cambia tu contraseña.";
  } else if (params.has("error")) {
    message.className = "alert error";
    message.textContent =
      params.get("error") === "policy"
        ? "La contraseña no cumple la política, se ha utilizado antes o las dos copias no coinciden. La credencial correcta sigue disponible hasta su caducidad."
        : params.get("error") === "input"
          ? "Introduce un nombre de usuario válido."
          : "La credencial no es válida o ya no está disponible. Solicita otra si ha caducado.";
  }
  if (params.has("error")) message.setAttribute("role", "alert");
  window.addEventListener("pagehide", () => {
    generation++;
    interrupted = busy;
    pendingRequest?.abort();
    pendingRequest = null;
    clearSecrets();
  });
  window.addEventListener("pageshow", (event) => {
    busy = false;
    clearSecrets();
    if (linkedCredential && !event.persisted) {
      document.getElementById("recoveryCredential").value = linkedCredential;
      linkedCredential = "";
      message.className = "alert";
      message.textContent =
        "Código rellenado desde el correo. Elige tu contraseña nueva y confirma con «Restablecer contraseña».";
    }
    forms.forEach((form) => form.setAttribute("aria-busy", "false"));
    if (interrupted) {
      announce(uncertainMessage, true);
      interrupted = false;
    } else if (message.textContent) message.focus();
    document.querySelectorAll("button[type=submit]").forEach((button) => {
      button.disabled = false;
    });
  });
  fetch(new URL("password/recovery/policy", base), {
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  })
    .then((response) => (response.ok ? response.json() : null))
    .then((policy) => {
      if (!policy) return;
      const parts = [
        `Entre ${policy.minLength} y ${policy.maxLength} caracteres`,
      ];
      if (policy.requireUpper) parts.push("mayúscula");
      if (policy.requireLower) parts.push("minúscula");
      if (policy.requireDigit) parts.push("número");
      if (policy.requireSymbol) parts.push("símbolo");
      document.getElementById("recoveryPolicy").textContent =
        "Requisitos: " + parts.join(" · ");
    })
    .catch(() => {
      /* The server enforces its current policy even when this hint is unavailable. */
    });
})();
