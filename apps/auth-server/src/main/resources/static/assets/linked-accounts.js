(() => {
  const base = new URL("..", document.currentScript.src).pathname.replace(/\/$/, "");
  const t = (text) => (window.t ? window.t(text) : text);
  const result = document.getElementById("result");
  const error = document.getElementById("error");
  const linked = document.getElementById("linked");
  const available = document.getElementById("available");
  const params = new URLSearchParams(location.search);
  const xsrf = () => {
    const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    return cookie ? decodeURIComponent(cookie[1]) : "";
  };
  const say = (el, text) => {
    el.textContent = t(text);
    el.hidden = false;
    el.focus();
  };
  async function call(method, path) {
    const response = await fetch(base + path, {
      method,
      credentials: "same-origin",
      redirect: "error",
      headers: { "X-XSRF-TOKEN": xsrf() },
    });
    if (!response.ok) throw new Error(String(response.status));
    return response.status === 204 ? null : response.json();
  }
  function item(list, label, actionLabel, action) {
    const li = document.createElement("li");
    li.append(document.createTextNode(label + " "));
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = t(actionLabel);
    button.addEventListener("click", async () => {
      button.disabled = true;
      error.hidden = true;
      try {
        await action();
      } catch (e) {
        say(
          error,
          e.message === "403"
            ? "Vuelve a iniciar sesión para vincular una cuenta."
            : "No se ha podido completar la operación.",
        );
        button.disabled = false;
      }
    });
    li.appendChild(button);
    list.appendChild(li);
  }
  async function load() {
    linked.replaceChildren();
    available.replaceChildren();
    let data;
    try {
      data = await call("GET", "/federation/identities");
    } catch (e) {
      return say(error, "Inicia sesión para ver tus cuentas vinculadas.");
    }
    if (!data.identities.length) {
      const li = document.createElement("li");
      li.textContent = t("Todavía no tienes cuentas vinculadas.");
      linked.appendChild(li);
    }
    for (const id of data.identities)
      item(linked, id.provider, "Desvincular", async () => {
        await call("DELETE", "/federation/identities/" + encodeURIComponent(id.id));
        say(result, "Cuenta desvinculada.");
        await load();
      });
    for (const provider of data.available)
      item(available, provider.name, "Vincular", async () => {
        const out = await call("POST", "/federation/link/" + encodeURIComponent(provider.slug));
        const target = new URL(out.redirect);
        if (target.protocol !== "https:") throw new Error("redirect");
        location.assign(target.href);
      });
  }
  if (params.has("linked")) say(result, "Cuenta vinculada.");
  if (params.has("error")) say(error, "No se ha podido vincular esa cuenta.");
  load();
})();
