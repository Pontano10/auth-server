const authBase = new URL(".", document.currentScript.src).pathname.replace(
  /\/assets\/$/,
  "",
);
const mfaParameters = new URLSearchParams(location.search);
const transactionId = mfaParameters.get("transaction_id");
const transactionQuery =
  "?transaction_id=" + encodeURIComponent(transactionId || "");
const error = document.getElementById("err");
let countdownTimer;

function showError(message) {
  error.textContent = message;
  error.style.display = "";
  error.focus();
}

document.querySelectorAll("form").forEach((form) => {
  form.action =
    authBase + new URL(form.action).pathname.replace(/^.*\/mfa\//, "/mfa/");
  const field = document.createElement("input");
  field.type = "hidden";
  field.name = "transaction_id";
  field.value = transactionId || "";
  form.appendChild(field);
});
try {
  const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
  if (cookie) {
    const token = decodeURIComponent(cookie[1]);
    document.getElementById("csrfToken").value = token;
    document.getElementById("cancelCsrfToken").value = token;
    document.getElementById("recoveryCsrfToken").value = token;
  }
} catch (_) {
  /* The server rejects a missing or invalid CSRF token. */
}
if (mfaParameters.has("error")) {
  if (mfaParameters.get("error") === "invalid_recovery_code") {
    document.getElementById("backupRecovery").open = true;
    document
      .getElementById("recoveryCode")
      .setAttribute("aria-invalid", "true");
    showError(
      "El respaldo no es válido, ya se utilizó, ha caducado o su uso está bloqueado. Usa otro respaldo vigente o solicita recuperación al administrador por un canal conocido.",
    );
  } else showError(error.textContent);
}
// No usable second factor: the application does not accept the mailed code (ASVS 6.3.6) and the
// account has neither an authenticator app nor a passkey yet.
const noFactor = mfaParameters.has("nofactor");
const blocked = mfaParameters.has("locked") || noFactor;
if (noFactor) {
  showError(
    "Esta aplicación no acepta el código por correo como segundo paso y tu cuenta aún no tiene app autenticadora ni llave de acceso. Pide al administrador de la aplicación que te dé un código de recuperación o que te permita entrar con el correo una vez; después configura una app autenticadora o una llave de acceso desde tu cuenta.",
  );
} else if (mfaParameters.has("locked")) {
  const contact = mfaParameters.get("locked");
  showError(
    (mfaParameters.get("scope") === "all"
      ? "Se han detectado demasiados intentos fallidos en tus aplicaciones. Tu cuenta está bloqueada temporalmente en todas ellas."
      : "Tu cuenta ha sido bloqueada temporalmente.") +
      (contact ? " Contacta con " + contact + "." : ""),
  );
}
if (blocked) {
  document
    .querySelectorAll(
      'form[action$="/mfa/verify"] input[name="code"], form[action$="/mfa/verify"] button[type="submit"], form[action$="/mfa/recovery/verify"] input[name="code"], form[action$="/mfa/recovery/verify"] button[type="submit"]',
    )
    .forEach((control) => {
      control.disabled = true;
    });
  document.getElementById("resend").disabled = true;
}

function renderChallenge(data) {
  const email = data.method === "EMAIL_CODE";
  const totp = data.method === "TOTP";
  if (!email && !totp && (data.method !== "COORDINATE_CARD" || !data.cell)) {
    throw new Error("Reto no disponible");
  }
  if (!Number.isFinite(data.expEpoch)) throw new Error("Caducidad no válida");
  document.getElementById("msg-email").style.display = email ? "" : "none";
  document.getElementById("msg-totp").style.display = totp ? "" : "none";
  document.getElementById("msg-card").style.display =
    email || totp ? "none" : "";
  document.getElementById("mask").textContent =
    data.maskedDestination || "****";
  document.getElementById("cell").textContent = data.cell || "";
  document.getElementById("label").textContent =
    email || totp ? "Código (6 dígitos)" : "Valor de la casilla";
  document
    .getElementById("code")
    .setAttribute("inputmode", email || totp ? "numeric" : "text");
  clearTimeout(countdownTimer);
  const countdown = document.getElementById("countdown");
  countdown.style.display = "";
  function tick() {
    const seconds = Math.max(0, Math.floor(data.expEpoch - Date.now() / 1000));
    countdown.textContent = "Caduca en " + seconds + "s";
    document.querySelector(
      'form[action$="/mfa/verify"] button[type="submit"]',
    ).disabled = seconds === 0;
    if (seconds > 0) countdownTimer = setTimeout(tick, 1000);
    else
      countdown.textContent =
        "Reto caducado. Solicita un reto nuevo o usa un respaldo vigente.";
  }
  tick();
}

async function loadChallenge(resend = false) {
  const button = document.getElementById("resend");
  button.disabled = true;
  try {
    if (!transactionId) throw new Error("Solicitud no válida");
    const response = await fetch(
      authBase + (resend ? "/mfa/resend" : "/mfa/status") + transactionQuery,
      {
        method: resend ? "POST" : "GET",
        headers: resend
          ? { "X-XSRF-TOKEN": document.getElementById("csrfToken").value }
          : {},
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      },
    );
    if (response.status === 429) {
      showError(
        "Demasiadas solicitudes. Espera antes de solicitar otro reto; no se reenvía automáticamente.",
      );
      return;
    }
    if (!response.ok || response.status === 204)
      throw new Error("Reto no disponible");
    renderChallenge(await response.json());
    if (resend) {
      history.replaceState(null, "", location.pathname + transactionQuery);
      error.style.display = "none";
    }
  } catch (_) {
    showError(
      "No se pudo obtener el reto. Reintenta o inicia el acceso desde tu aplicación.",
    );
  } finally {
    button.disabled = !transactionId || blocked;
  }
}
document
  .getElementById("resend")
  .addEventListener("click", () => void loadChallenge(true));
if (!blocked) void loadChallenge();

function clearMfaSecrets() {
  document.getElementById("recoveryCode").value = "";
  document.getElementById("code").value = "";
}
window.addEventListener("pageshow", clearMfaSecrets);
window.addEventListener("pagehide", clearMfaSecrets);
