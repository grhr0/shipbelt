import type { Rule } from "../types.js";
import { envFileExposed } from "./env-file-exposed.js";
import { firebaseOpenRules } from "./firebase-open-rules.js";
import { hardcodedSecret } from "./hardcoded-secret.js";
import { llmKeyInBrowser } from "./llm-key-in-browser.js";
import { publicEnvSecret } from "./public-env-secret.js";
import { supabaseRls } from "./supabase-rls.js";
import { supabaseSecretKey } from "./supabase-secret-key.js";

/** All rules, in the order findings are reported (after severity). */
export const RULES: Rule[] = [
  supabaseSecretKey,
  hardcodedSecret,
  publicEnvSecret,
  llmKeyInBrowser,
  supabaseRls,
  firebaseOpenRules,
  envFileExposed,
];

export function ruleById(id: string): Rule | undefined {
  return RULES.find((r) => r.id === id);
}
