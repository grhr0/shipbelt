import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * The local .env of TaskNest. Next to the public Supabase URL it holds two server-side
 * secrets (the database password for the seed script and the key of the email service
 * that sends reminders), and the AI-generated .gitignore doesn't exclude it.
 */
export function files(f: Fake): SourceFile[] {
  return [
    {
      path: ".env",
      content: `# Supabase (used by the app in the browser)
VITE_SUPABASE_URL=https://qwertyuiopasdfghjklz.supabase.co

# Server-side only: database seed script and the reminder emails
SUPABASE_DB_PASSWORD=${f.random(24)}
RESEND_API_KEY=${f.resend()}
`,
    },
  ];
}
