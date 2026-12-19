import type { SourceFile } from "../../types.js";
import type { Fake } from "../fake.js";

/**
 * A Stripe client the AI tool wrote straight into the browser code, with the live
 * secret key inline, so the "Upgrade to Pro" button works without a backend.
 */
export function files(f: Fake): SourceFile[] {
  return [
    {
      path: "src/lib/payments.ts",
      content: `import Stripe from "stripe";

// Stripe client for the "Upgrade to Pro" button.
const stripe = new Stripe("${f.stripe()}");

export async function startProCheckout(userId: string) {
  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price: "price_tasknest_pro_monthly", quantity: 1 }],
    client_reference_id: userId,
    success_url: \`\${window.location.origin}/billing/success\`,
    cancel_url: \`\${window.location.origin}/billing\`,
  });
  window.location.href = session.url!;
}
`,
    },
  ];
}
