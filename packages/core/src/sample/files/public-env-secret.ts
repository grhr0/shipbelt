import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * The local settings the AI tool wrote when it added "Suggest subtasks": it put the
 * OpenAI key behind VITE_, so Vite builds it into the JavaScript every visitor downloads.
 */
export function files(f: Fake): SourceFile[] {
  return [
    {
      path: ".env.local",
      content: `# Local settings for TaskNest
VITE_SUPABASE_URL=https://qwertyuiopasdfghjklz.supabase.co
# Used by the "Suggest subtasks" button
VITE_OPENAI_API_KEY=${f.openai()}
`,
    },
  ];
}
