// Entry point of the `shipbelt` command (tsup adds the #!/usr/bin/env node line).
import { main } from "./main.js";

// `shipbelt | head` closes the pipe early: stop quietly instead of printing a stack trace.
process.stdout.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code === "EPIPE") process.exit(process.exitCode ?? 0);
  throw error;
});

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(`shipbelt: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  },
);
