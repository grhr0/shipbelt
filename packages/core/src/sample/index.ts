import type { SourceFile } from "../types.js";
import { createFake, type Fake } from "./fake.js";
import { files as envFileExposed } from "./files/env-file-exposed.js";
import { files as firebaseOpenRules } from "./files/firebase-open-rules.js";
import { files as hardcodedSecret } from "./files/hardcoded-secret.js";
import { files as llmKeyInBrowser } from "./files/llm-key-in-browser.js";
import { files as publicEnvSecret } from "./files/public-env-secret.js";
import { files as supabaseRls } from "./files/supabase-rls.js";
import { files as supabaseSecretKey } from "./files/supabase-secret-key.js";

export { createFake, k, type Fake } from "./fake.js";

/** Name of the sample app, shown in demos. */
export const SAMPLE_NAME = "tasknest";

/**
 * The safe part of the sample: a Vite + React + Supabase to-do app, as an AI app
 * builder would generate it. It uses the public anon key correctly and must not
 * trigger any rule on its own.
 */
function baseFiles(f: Fake): SourceFile[] {
  return [
    {
      path: "package.json",
      content: JSON.stringify(
        {
          name: SAMPLE_NAME,
          private: true,
          version: "0.0.0",
          type: "module",
          scripts: { dev: "vite", build: "tsc -b && vite build", preview: "vite preview" },
          dependencies: {
            "@supabase/supabase-js": "^2.58.0",
            openai: "^6.9.0",
            react: "^19.2.0",
            "react-dom": "^19.2.0",
            stripe: "^20.0.0",
          },
          devDependencies: { "@vitejs/plugin-react": "^5.1.0", typescript: "^5.9.3", vite: "^7.2.0" },
        },
        null,
        2,
      ),
    },
    {
      path: "index.html",
      content: `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>TaskNest</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
`,
    },
    {
      path: "src/main.tsx",
      content: `import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
`,
    },
    {
      path: "src/lib/supabase.ts",
      content: `import { createClient } from "@supabase/supabase-js";

// The publishable (anon) key is meant to be public; Row Level Security protects the data.
export const supabase = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  "${f.supabaseJwt("anon")}",
);
`,
    },
    {
      path: "src/App.tsx",
      content: `import { useEffect, useState } from "react";
import { supabase } from "./lib/supabase";

type Task = { id: string; title: string; done: boolean };

export default function App() {
  const [tasks, setTasks] = useState<Task[]>([]);
  useEffect(() => {
    supabase.from("tasks").select("*").then(({ data }) => setTasks(data ?? []));
  }, []);
  return (
    <main>
      <h1>TaskNest</h1>
      <ul>{tasks.map((t) => <li key={t.id}>{t.title}</li>)}</ul>
    </main>
  );
}
`,
    },
    {
      // The usual AI-generated .gitignore: dependencies and build output, but no .env.
      path: ".gitignore",
      content: "node_modules\ndist\n*.log\n",
    },
    {
      path: "README.md",
      content: `# TaskNest

A to-do app generated with an AI app builder. It is the sample project of shipbelt
and contains deliberate security mistakes. None of its keys is real.
`,
    },
  ];
}

/**
 * The same app without any of the mistakes: shipbelt must report nothing for it.
 * Used by tests and by the CLI's self-check.
 */
export function cleanSampleProject(seed = 2026): SourceFile[] {
  const f = createFake(seed);
  return baseFiles(f).map((file) =>
    file.path === ".gitignore" ? { ...file, content: "node_modules\ndist\n*.log\n.env\n.env.*\n!.env.example\n" } : file,
  );
}

/**
 * The sample project: a small app with one deliberate example of every problem
 * shipbelt detects. Keys are fake and generated at run time (see `fake.ts`).
 */
export function sampleProject(seed = 2026): SourceFile[] {
  const f = createFake(seed);
  return [
    ...baseFiles(f),
    ...supabaseSecretKey(f),
    ...hardcodedSecret(f),
    ...publicEnvSecret(f),
    ...llmKeyInBrowser(f),
    ...supabaseRls(f),
    ...firebaseOpenRules(f),
    ...envFileExposed(f),
  ];
}
