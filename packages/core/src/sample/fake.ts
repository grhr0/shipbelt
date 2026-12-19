/**
 * Fake secrets for tests and for the built-in sample project.
 *
 * They are generated at run time from a seed, so no file in this repository
 * contains a complete key-shaped string: secret scanners (GitHub push protection,
 * shipbelt itself) stay quiet about our own source, and nobody can mistake a
 * fixture for a real leaked key. None of these values is valid anywhere.
 */

const BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER_NUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function base64url(text: string): string {
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Join parts at run time (a bundler can't fold this into one literal). */
export function k(...parts: string[]): string {
  return parts.join("");
}

export interface Fake {
  random(length: number, alphabet?: string): string;
  openai(): string;
  anthropic(): string;
  stripe(): string;
  github(): string;
  aws(): string;
  gemini(): string;
  firebaseWebKey(): string;
  groq(): string;
  supabaseSecret(): string;
  supabasePublishable(): string;
  supabaseJwt(role: "service_role" | "anon"): string;
  privateKey(): string;
  resend(): string;
  replicate(): string;
  perplexity(): string;
}

export function createFake(seed = 2026): Fake {
  const rand = mulberry32(seed);
  const random = (length: number, alphabet = BASE62) => {
    let out = "";
    for (let i = 0; i < length; i++) out += alphabet[Math.floor(rand() * alphabet.length)];
    return out;
  };
  return {
    random,
    openai: () => k("sk-", "proj-", random(48), "_", random(20)),
    anthropic: () => k("sk-", "ant-", "api03-", random(93), "AA"),
    stripe: () => k("sk", "_live_", random(99)),
    github: () => k("gh", "p_", random(36)),
    aws: () => k("AK", "IA", random(16, UPPER_NUM)),
    gemini: () => k("AI", "za", random(35)),
    firebaseWebKey: () => k("AI", "za", random(35)),
    groq: () => k("gs", "k_", random(52)),
    supabaseSecret: () => k("sb", "_secret_", random(31)),
    supabasePublishable: () => k("sb", "_publishable_", random(31)),
    supabaseJwt: (role) =>
      [
        base64url(JSON.stringify({ alg: "HS256", typ: "JWT" })),
        base64url(JSON.stringify({ iss: "supabase", ref: random(20, "abcdefghijklmnopqrstuvwxyz"), role, iat: 1766016000, exp: 2081592000 })),
        random(43, BASE62 + "-_"),
      ].join("."),
    privateKey: () =>
      k("-----BEGIN ", "PRIVATE KEY-----\n", random(64, BASE62 + "+/"), "\n", random(64, BASE62 + "+/"), "\n-----END ", "PRIVATE KEY-----\n"),
    resend: () => k("re", "_", random(8), "_", random(24)),
    replicate: () => k("r8", "_", random(37)),
    perplexity: () => k("pplx", "-", random(48)),
  };
}

