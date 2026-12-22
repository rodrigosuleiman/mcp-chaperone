#!/usr/bin/env node
import { main } from "./main.js";
import { exitOnBrokenPipe } from "./pipes.js";

const exit = (code: number): void => {
  process.exit(code);
};
exitOnBrokenPipe(process.stdout, exit);
exitOnBrokenPipe(process.stderr, exit);

process.exitCode = main(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
});
