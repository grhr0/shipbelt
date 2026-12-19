import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * "Suggest a better title" for a task, wired straight to OpenAI from the browser: the AI tool
 * switched on the SDK's browser mode to make the error go away, so the key ships to every visitor.
 */
export function files(_f: Fake): SourceFile[] {
  return [
    {
      path: "src/lib/ai.ts",
      content: `import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

// Turns a rough note into a short, clear task title.
export async function suggestTaskTitle(draft: string): Promise<string> {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: "Rewrite the user's note as a short to-do title. Reply with the title only." },
      { role: "user", content: draft },
    ],
  });
  return completion.choices[0]?.message.content?.trim() ?? draft;
}
`,
    },
  ];
}
