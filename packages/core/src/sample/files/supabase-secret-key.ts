import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/** The admin client an AI tool "helpfully" created next to the normal one. */
export function files(f: Fake): SourceFile[] {
  return [
    {
      path: "src/lib/supabaseAdmin.ts",
      content: `import { createClient } from "@supabase/supabase-js";

// Admin client used by the dashboard to list all users.
export const supabaseAdmin = createClient(
  "https://qwertyuiopasdfghjklz.supabase.co",
  "${f.supabaseJwt("service_role")}",
);
`,
    },
  ];
}
