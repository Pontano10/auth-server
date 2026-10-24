const { fork } = require("node:child_process");
const path = require("node:path");
const { once } = require("node:events");
async function consumer(issuer) {
  const repositoryRoot = path.resolve(__dirname, "../../../..");
  const child = fork(
    path.resolve(
      repositoryRoot,
      "apps/auth-server/e2e/consumer/resource-server.mjs",
    ),
    [],
    {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: {
        ...process.env,
        AUTH_CONSUMER_FIXTURE: JSON.stringify({
          issuer,
          secret: "ConsumerFixture!2026",
        }),
      },
    },
  );
  let diagnostics = "";
  child.stdout.on("data", (chunk) => {
    diagnostics += chunk;
  });
  child.stderr.on("data", (chunk) => {
    diagnostics += chunk;
  });
  let number = 0;
  function message(operation, id) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () =>
          finish(new Error("Consumer startup/control timeout: " + diagnostics)),
        10000,
      );
      const received = (data) => {
        if (
          data.operation === operation &&
          (id === undefined || data.id === id)
        )
          finish(null, data);
      };
      const failed = (code) =>
        finish(new Error("Consumer exited: " + code + " " + diagnostics));
      function finish(error, data) {
        clearTimeout(timer);
        child.off("message", received);
        child.off("exit", failed);
        error ? reject(error) : resolve(data);
      }
      child.on("message", received);
      child.once("exit", failed);
    });
  }
  try {
    const ready = await message("ready");
    return {
      ...ready,
      configure: async (settings = {}) => {
        const id = ++number;
        const reply = message("configured", id);
        child.send({ operation: "configure", id, ...settings });
        await reply;
      },
      close: async () => {
        if (child.exitCode === null) {
          const exited = once(child, "exit");
          child.kill();
          await exited;
        }
      },
    };
  } catch (error) {
    child.kill();
    throw error;
  }
}
module.exports = { consumer };
