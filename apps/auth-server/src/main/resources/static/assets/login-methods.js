(() => {
  // Sign-in methods the application allows (client > application > global), the default first.
  // The server enforces them; this only hides the password form when it is not allowed and
  // moves the default method to the top. Sections are moved in the DOM (not with CSS order) so
  // the keyboard and screen-reader order follow what is seen.
  const card = document.querySelector("main.card");
  const form = document.querySelector("form[action='login']");
  if (!card || !form) return;
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const tx = new URLSearchParams(location.search).get("transaction_id") || "";
  if (!tx) return;
  const t = (text) => (window.t ? window.t(text) : text);
  const sectionOf = (id) => {
    if (id === "PASSWORD") return form;
    if (id === "PASSKEY") return document.getElementById("passkeyLogin");
    if (id === "EMAIL_CODE") return document.getElementById("emailLogin");
    if (id && id.startsWith("IDP:")) return document.getElementById("federatedLogin");
    return null;
  };
  fetch(base + "/login/methods?transaction_id=" + encodeURIComponent(tx), {
    credentials: "same-origin",
    cache: "no-store",
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((offer) => {
      if (!offer || !Array.isArray(offer.methods) || !offer.methods.length) return;
      const methods = offer.methods;
      if (!methods.includes("PASSWORD")) {
        form.hidden = true;
        form.dataset.passwordOff = "true";
        card.classList.remove("choosing");
        for (const id of ["recoverLink", "accountChooser", "switchAccount"]) {
          const el = document.getElementById(id);
          if (el) el.hidden = true;
        }
      }
      const first = sectionOf(offer.defaultMethod);
      if (!first || first === form) return;
      // The default method goes first and looks like the main action; the password form, if
      // still allowed, follows under «Otras formas de entrar».
      const anchor = document.getElementById("accountChooser") || form;
      anchor.parentNode.insertBefore(first, anchor);
      for (const button of first.querySelectorAll(".btn.secondary")) button.classList.remove("secondary");
      first.dataset.defaultMethod = "true";
      if (methods.length > 1) {
        const other = document.createElement("h2");
        other.className = "other-methods";
        other.textContent = t("Otras formas de entrar");
        first.after(other);
      }
    })
    .catch(() => {});
})();
