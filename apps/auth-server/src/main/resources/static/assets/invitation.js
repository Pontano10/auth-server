(() => {
  const message = document.getElementById("invitationMessage");
  const form = document.getElementById("acceptInvitation");
  const params = new URLSearchParams(location.search);
  // The secret lives in the fragment, so it never reaches a server log or a Referer header.
  const credential = location.hash.slice(1);
  const valid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/.test(
    credential,
  );
  function announce(text, failure) {
    message.textContent = text;
    message.className = failure ? "alert error" : "alert";
    message.setAttribute("role", failure ? "alert" : "status");
  }
  const errors = {
    credential:
      "El enlace no es válido, ya se usó o ha caducado. Pide una invitación nueva.",
    username:
      "Ese usuario no es válido o ya existe. Abre de nuevo el enlace del correo y prueba con otro.",
    password:
      "La contraseña no cumple la política o las dos no coinciden. Abre de nuevo el enlace del correo e inténtalo otra vez.",
  };
  if (params.has("created")) {
    form.hidden = true;
    announce("Cuenta creada. Ya puedes iniciar sesión.", false);
    return;
  }
  if (params.has("error"))
    announce(errors[params.get("error")] || errors.credential, true);
  if (!valid) {
    form.hidden = true;
    if (!params.has("error")) announce(errors.credential, true);
    return;
  }
  form.elements.credential.value = credential;
  try {
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    if (cookie) form.elements._csrf.value = decodeURIComponent(cookie[1]);
  } catch (_) {
    /* A malformed cookie cannot replace the server's CSRF check. */
  }
  // Remove the secret from the address bar once it is in the form.
  history.replaceState(null, "", location.pathname);
})();
