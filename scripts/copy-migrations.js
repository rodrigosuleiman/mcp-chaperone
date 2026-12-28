// The compiler only emits what it compiles. The SQL migrations are data the
// built store reads at run time, so they are copied next to it.
import { cpSync } from "node:fs";

cpSync(
  new URL("../src/store/migrations/", import.meta.url),
  new URL("../dist/store/migrations/", import.meta.url),
  { recursive: true },
);
