import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * Leftovers of TaskNest's first version, which kept task attachments in Firebase before
 * the move to Supabase: Cloud Firestore rules still in test mode, with the date moved
 * forward so the old attachment links keep working. The date is far in the future on
 * purpose: shipbelt reports expired test-mode rules only as a warning.
 */
export function files(_f: Fake): SourceFile[] {
  return [
    {
      path: "firebase.json",
      content: JSON.stringify({ firestore: { rules: "firestore.rules" } }, null, 2) + "\n",
    },
    {
      path: "firestore.rules",
      content: `rules_version = '2';

// Legacy attachments from the Firebase version of TaskNest.
// Test mode ran out, so the date was moved forward to keep old links working.
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if request.time < timestamp.date(2030, 1, 15);
    }
  }
}
`,
    },
  ];
}
