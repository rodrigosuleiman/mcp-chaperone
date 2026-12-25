#!/usr/bin/env node
import { main } from "./main.js";
import { FLUSH_TIMEOUT_MS } from "./pipes.js";

const code = await main(process.argv.slice(2), {
  env: process.env,
  cwd: process.cwd(),
  stdin: process.stdin,
  stdout: process.stdout,
  stderr: process.stderr,
  onSignal: (signal, handler) => {
    process.on(signal, handler);
    return () => {
      process.removeListener(signal, handler);
    };
  },
  onFatal: (handler) => {
    process.on("uncaughtException", handler);
    process.on("unhandledRejection", handler);
    return () => {
      process.removeListener("uncaughtException", handler);
      process.removeListener("unhandledRejection", handler);
    };
  },
  exit: (exitCode) => {
    process.exit(exitCode);
  },
});

// Everything written so far is handed to the operating system before the
// process ends, and nothing left open can keep it running. A reader that has
// stopped reading without closing its end would hold that up forever, so the
// wait is bounded.
process.exitCode = code;
const giveUp = setTimeout(() => {
  process.exit(code);
}, FLUSH_TIMEOUT_MS);
process.stdout.write("", () => {
  process.stderr.write("", () => {
    clearTimeout(giveUp);
    process.exit(code);
  });
});
