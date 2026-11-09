(() => {
  // Botones de proveedores externos (OIDC) que la aplicación de origen permite.
  const section = document.getElementById("federatedLogin");
  const holder = document.getElementById("federatedButtons");
  const error = document.getElementById("federatedError");
  if (!section || !holder) return;
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const tx = new URLSearchParams(location.search).get("transaction_id") || "";
  if (!tx) return;
  const query = "?transaction_id=" + encodeURIComponent(tx);
  const t = (text) => (window.t ? window.t(text) : text);
  async function start(slug, button) {
    button.disabled = true;
    error.hidden = true;
    try {
      const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
      const response = await fetch(base + "/login/federated/" + encodeURIComponent(slug) + "/start" + query, {
        method: "POST",
        credentials: "same-origin",
        redirect: "error",
        headers: { "X-XSRF-TOKEN": cookie ? decodeURIComponent(cookie[1]) : "" },
      });
      if (!response.ok) throw new Error(String(response.status));
      const target = new URL((await response.json()).redirect);
      if (target.protocol !== "https:") throw new Error("redirect");
      location.assign(target.href);
    } catch (e) {
      error.textContent = t("No se ha podido iniciar el acceso con ese proveedor.");
      error.hidden = false;
      button.disabled = false;
    }
  }
  fetch(base + "/login/federated/providers" + query, { credentials: "same-origin" })
    .then((r) => (r.ok ? r.json() : []))
    .then((list) => {
      if (!Array.isArray(list) || !list.length) return;
      for (const provider of list) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "btn secondary";
        button.textContent = t("Entrar con") + " " + provider.name;
        button.addEventListener("click", () => start(provider.slug, button));
        holder.appendChild(button);
      }
      section.hidden = false;
    })
    .catch(() => {});
})();
