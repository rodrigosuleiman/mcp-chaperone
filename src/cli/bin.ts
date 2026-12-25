#!/usr/bin/env node
import { main } from "./main.js";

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
// process ends, and nothing left open can keep it running.
process.exitCode = code;
process.stdout.write("", () => {
  process.stderr.write("", () => {
    process.exit(code);
  });
});
