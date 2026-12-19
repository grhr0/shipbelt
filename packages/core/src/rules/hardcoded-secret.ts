import { isLocalOnly, placementOf, type Placement } from "../classify.js";
import { findProviderSecrets, providerVars, searchPrefix } from "../secrets.js";
import type { Finding, Rule, ScanContext, ScannedFile, Severity } from "../types.js";

/** Fields of a Firebase web config. Its `apiKey` is public by design, even in an app that also uses Gemini. */
const FIREBASE_CONFIG_FIELD = /\b(authDomain|messagingSenderId|storageBucket|measurementId|appId)\b/g;

/** Firebase config files of mobile apps: their API keys are public by design too. */
const FIREBASE_CONFIG_FILE = new Set(["google-services.json", "googleservice-info.plist"]);

/** The variable or property a value is assigned to: `name = "`, `name: "`, `"name": "`. */
const ASSIGNED_NAME = /([A-Za-z_$][\w$-]*)["'`]?\s*[:=]\s*["'`]?$/;
/** Names that say a Google key is for Gemini: GEMINI_API_KEY, geminiKey, GOOGLE_GENAI_KEY … */
const GEMINI_NAME = /gemini|genai|generativelanguage|generativeai/i;
/** The key passed straight to a Gemini client: `new GoogleGenAI({ apiKey: "`, `new GoogleGenerativeAI("`. */
const GEMINI_CLIENT = /\b(?:GoogleGenAI|GoogleGenerativeAI|createGoogleGenerativeAI)\s*\(\s*(?:\{[^{}()]*)?["'`]$/;

/** The key as a call's first argument: `new Gx("`, `f("`. A Firebase config key is an object property. */
const CALL_ARGUMENT = /\(\s*["'`]$/;
/** The key as the value of an object property: `apiKey: "`, `"apiKey":"`. */
const PROPERTY_VALUE = /[\w$]["'`]?\s*:\s*["'`]$/;

/** How far to look for the braces of the object literal around a key. */
const OBJECT_REACH = 600;

/** The object literal around `index` (from `{` to `}`), or undefined if there is none nearby. */
function enclosingObject(content: string, index: number): string | undefined {
  let start = -1;
  for (let i = index - 1, depth = 0; i >= Math.max(0, index - OBJECT_REACH); i--) {
    if (content[i] === "}") depth++;
    else if (content[i] === "{" && depth-- === 0) {
      start = i;
      break;
    }
  }
  if (start < 0) return undefined;
  for (let i = index, depth = 0; i < Math.min(content.length, index + OBJECT_REACH); i++) {
    if (content[i] === "{") depth++;
    else if (content[i] === "}" && depth-- === 0) return content.slice(start, i + 1);
  }
  return undefined;
}

const firebaseFields = (text: string): number => new Set(text.match(FIREBASE_CONFIG_FIELD) ?? []).size;

/**
 * True for a Google API key that belongs to a Firebase config (public), not to Gemini code.
 * A key named for Gemini, passed straight to a client (`new GoogleGenAI(…)`, or a minified
 * `new Gx("…")`), or set in an object without Firebase config fields stays a Gemini key, even
 * next to a Firebase config: Firebase + Gemini apps often keep both in one constants file or
 * bundle. A key in an object with those fields is a Firebase config; any other key (say, a
 * constant that the config reads) counts as Firebase when such fields are nearby.
 */
function isFirebaseKey(file: ScannedFile, index: number): boolean {
  if (FIREBASE_CONFIG_FILE.has(file.name)) return true;
  const before = file.content.slice(Math.max(0, index - 200), index);
  const name = ASSIGNED_NAME.exec(before.slice(-80))?.[1];
  if ((name && GEMINI_NAME.test(name)) || GEMINI_CLIENT.test(before) || CALL_ARGUMENT.test(before)) return false;
  const object = PROPERTY_VALUE.test(before) ? enclosingObject(file.content, index) : undefined;
  if (object !== undefined) return firebaseFields(object) >= 2;
  return firebaseFields(file.content.slice(Math.max(0, index - 400), index + 400)) >= 2;
}

/** Suggested server-only variable name per provider (never with a public prefix). */
const ENV_NAME: Record<string, string> = {
  openai: "OPENAI_API_KEY",
  anthropic: "ANTHROPIC_API_KEY",
  openrouter: "OPENROUTER_API_KEY",
  groq: "GROQ_API_KEY",
  xai: "XAI_API_KEY",
  huggingface: "HF_TOKEN",
  gemini: "GEMINI_API_KEY",
  stripe: "STRIPE_SECRET_KEY",
  github: "GH_TOKEN",
  aws: "AWS_ACCESS_KEY_ID",
  sendgrid: "SENDGRID_API_KEY",
  slack: "SLACK_TOKEN",
  replicate: "REPLICATE_API_TOKEN",
  perplexity: "PERPLEXITY_API_KEY",
  resend: "RESEND_API_KEY",
  "private-key": "PRIVATE_KEY",
};

/**
 * A sentence added after the one that names {envName}, for credentials that come in two
 * parts: an AWS access key ID is useless without the secret access key stored next to it.
 */
const ENV_NOTE: Record<string, { en: string; pl: string }> = {
  aws: {
    en: "Put the secret access key that belongs to it in AWS_SECRET_ACCESS_KEY the same way.",
    pl: "Klucz tajny (secret access key), który do niego należy, zapisz tak samo w AWS_SECRET_ACCESS_KEY.",
  },
};

const LLM = {
  en: "send requests to the AI service that you pay for",
  pl: "wysyłać do usługi AI zapytania, za które płacisz Ty",
};

/**
 * What someone holding the key can do, as an infinitive phrase after "use it as you:" /
 * "korzystać z niego w Twoim imieniu:". Each one starts with the action itself, so the
 * sentence doesn't say "use" twice.
 */
const ABUSE: Record<string, { en: string; pl: string }> = {
  openai: LLM,
  anthropic: LLM,
  openrouter: LLM,
  groq: LLM,
  xai: LLM,
  gemini: LLM,
  perplexity: LLM,
  replicate: {
    en: "run AI models that you pay for",
    pl: "uruchamiać modele AI, za które płacisz Ty",
  },
  huggingface: {
    en: "run paid inference or read your private models and datasets, depending on the token's permissions",
    pl: "uruchamiać płatne modele albo czytać Twoje prywatne modele i zbiory danych, zależnie od uprawnień tokenu",
  },
  stripe: {
    en: "within the key's permissions, read your customers' and payments' data or issue refunds. Stripe warns that if a full-access key (sk_live_) is exposed, your entire account is at risk",
    pl: "w granicach uprawnień klucza czytać dane Twoich klientów i płatności albo robić zwroty. Stripe ostrzega, że ujawnienie klucza z pełnym dostępem (sk_live_) naraża całe konto",
  },
  github: {
    en: "read or change your code and repositories, depending on the token's permissions",
    pl: "czytać lub zmieniać Twój kod i repozytoria, zależnie od uprawnień tokenu",
  },
  aws: {
    en: "together with the secret access key that is usually stored next to it, start servers that you pay for or read files from S3, within the key's permissions",
    pl: "razem z kluczem tajnym (secret access key), który zwykle jest zapisany obok, uruchamiać serwery na Twój koszt albo czytać pliki z S3, w granicach uprawnień klucza",
  },
  sendgrid: {
    en: "send emails from your account, for example phishing that seems to come from you",
    pl: "wysyłać e-maile z Twojego konta, np. phishing, który wygląda, jakby pochodził od Ciebie",
  },
  resend: {
    en: "send emails from your domain, for example phishing that seems to come from you",
    pl: "wysyłać e-maile z Twojej domeny, np. phishing, który wygląda, jakby pochodził od Ciebie",
  },
  slack: {
    en: "read and post messages in your Slack workspace, depending on the token's permissions",
    pl: "czytać i wysyłać wiadomości w Twoim Slacku, zależnie od uprawnień tokenu",
  },
  "private-key": {
    en: "act as your server or service account. For example, with a Firebase or Google Cloud service account key, server libraries skip all your Cloud Firestore Security Rules",
    pl: "podszywać się pod Twój serwer albo konto usługi. Na przykład z kluczem konta usługi Firebase lub Google Cloud biblioteki serwerowe pomijają wszystkie Twoje reguły bezpieczeństwa Cloud Firestore (Security Rules)",
  },
};

const ABUSE_FALLBACK = {
  en: "run up costs on your account",
  pl: "generować koszty na Twoim koncie",
};

function vars(provider: string, value: string): Record<string, string> {
  const abuse = ABUSE[provider] ?? ABUSE_FALLBACK;
  const note = ENV_NOTE[provider];
  return {
    ...providerVars(provider),
    envName: ENV_NAME[provider] ?? "API_SECRET_KEY",
    envNote: note ? ` ${note.en}` : "",
    envNotePl: note ? ` ${note.pl}` : "",
    keyPrefix: searchPrefix(provider, value),
    abuse: abuse.en,
    abusePl: abuse.pl,
  };
}

const SEVERITY: Record<Placement, Severity> = { build: "critical", browser: "critical", source: "critical", test: "warning", server: "warning" };

/**
 * Secrets with a recognisable provider format (OpenAI, Stripe, GitHub, AWS, private
 * keys …) written directly into code. Supabase keys have their own rule, and .env
 * files are covered by the env rules. Public keys (Stripe `pk_`, Firebase web keys),
 * test keys (Stripe `sk_test_`), placeholders and git-ignored local files that don't
 * reach browsers are never flagged.
 *
 * Severity follows where the file ends up: browser code and build output are
 * critical; files shipbelt can't place (and build configs that can inline values
 * into the bundle) are critical with hedged wording ("source"); server code and
 * test files only get a warning.
 */
export const hardcodedSecret: Rule = {
  id: "hardcoded-secret",
  severity: "critical",
  summary: {
    title: {
      en: "Secret written into code",
      pl: "Sekret wpisany w kod",
    },
    description: {
      en: "Finds API keys and other secrets with a recognisable format (OpenAI, Anthropic, Google Gemini, Stripe, GitHub, AWS, private keys and more) written directly into code or config files. In code that reaches the browser, or may reach it, and in build output for the browser it's critical, because every visitor can read the key; in server code and tests it's a warning, because the key still sits in your source code and its git history.",
      pl: "Wyszukuje klucze API i inne sekrety w rozpoznawalnym formacie (OpenAI, Anthropic, Google Gemini, Stripe, GitHub, AWS, klucze prywatne i inne) wpisane bezpośrednio w kod albo pliki konfiguracyjne. W kodzie, który trafia (albo może trafić) do przeglądarki, i w wyniku builda dla przeglądarki to problem krytyczny, bo każdy odwiedzający może odczytać klucz; w kodzie serwera i w testach to ostrzeżenie, bo klucz i tak jest w kodzie źródłowym i w historii git.",
    },
  },
  text: {
    title: {
      en: "Secret in browser code: {provider}",
      pl: "Sekret w kodzie przeglądarki: {providerPl}",
    },
    what: {
      en: "{file} has your {provider} written directly in its code. This file is part of the app that every visitor downloads, so anyone can read the key in their browser, even though it's never shown on the page.",
      pl: "W pliku {file} jest wpisany na sztywno {providerPl}. Ten plik jest częścią aplikacji, którą pobiera każdy odwiedzający, więc każdy może odczytać klucz w swojej przeglądarce, nawet jeśli nie widać go na stronie.",
    },
    impact: {
      en: "Anyone can copy the key and use it as you: {abuse}. No hacking skills are needed: the browser's built-in developer tools show it. When Wiz Research examined vibe-coded apps in 2025, it frequently found third-party API keys and service account credentials hardcoded in client-side JavaScript.",
      pl: "Każdy może skopiować klucz i korzystać z niego w Twoim imieniu: {abusePl}. Nie trzeba do tego umiejętności hakerskich: klucz widać w narzędziach deweloperskich wbudowanych w przeglądarkę. Gdy Wiz Research badał w 2025 roku aplikacje tworzone z AI, często znajdował klucze API zewnętrznych usług i dane logowania kont usług wpisane na sztywno w kod JavaScript działający w przeglądarce.",
    },
    fix: {
      en: [
        "Remove the key from {file}. Don't just move it to a variable with a public prefix (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …): those end up in the browser too.",
        "Move the code that uses the key to the server: an API route, a serverless function or a Supabase Edge Function. Keep the key there as a secret, for example {envName}.{envNote}",
        "Have the browser call your own function instead of the service, and check in that function that the user is logged in and allowed to do what they ask.",
        "If the service has a separate key meant for browsers (like Stripe's publishable pk_ key), use only that one in the browser.",
        "Rebuild and redeploy the app, so the old version with the key stops being served.",
      ],
      pl: [
        "Usuń klucz z pliku {file}. Nie przenoś go po prostu do zmiennej z publicznym prefiksem (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …): takie zmienne też trafiają do przeglądarki.",
        "Przenieś kod, który używa klucza, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function. Trzymaj tam klucz jako sekret, np. {envName}.{envNotePl}",
        "Niech przeglądarka wywołuje Twoją funkcję zamiast bezpośrednio usługi, a ta funkcja niech sprawdza, czy użytkownik jest zalogowany i czy wolno mu zrobić to, o co prosi.",
        "Jeśli usługa ma osobny klucz przeznaczony dla przeglądarki (jak klucz publishable pk_ w Stripe), w przeglądarce używaj tylko jego.",
        "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
      ],
    },
    rotate: {
      en: "Treat this key as leaked: anyone who opened your app could have copied it. Deleting it from the code is not enough, because it stays in your git history, in old deployments and in every copy someone already made. Revoke it and create a new one ({rotateWhere}), and keep the new key only in server-side secrets. Leaked keys that nobody revokes keep working for years: of the leaked secrets GitGuardian confirmed as valid in 2022, more than 64% still worked in January 2026.",
      pl: "Traktuj ten klucz jak wyciek: każdy, kto otworzył aplikację, mógł go skopiować. Usunięcie go z kodu nie wystarczy, bo zostaje w historii git, w starych wdrożeniach i w każdej kopii, którą ktoś już zrobił. Unieważnij go i utwórz nowy ({rotateWherePl}), a nowy klucz trzymaj tylko w sekretach po stronie serwera. Klucze, których nikt nie unieważnił, działają latami: z ujawnionych sekretów, które GitGuardian potwierdził jako aktywne w 2022 roku, ponad 64% wciąż działało w styczniu 2026.",
    },
    variants: {
      build: {
        what: {
          en: "{file} is build output that browsers download, and it contains your {provider}, so anyone who opens your app can read the key. It most likely got there from your source code, or from an environment variable with a public prefix (VITE_, NEXT_PUBLIC_ …), when the app was built.",
          pl: "Plik {file} to wynik builda, który pobiera przeglądarka, i jest w nim {providerPl}, więc każdy, kto otworzy aplikację, może odczytać klucz. Najpewniej trafił tam podczas budowania z kodu źródłowego albo ze zmiennej środowiskowej z publicznym prefiksem (VITE_, NEXT_PUBLIC_ …).",
        },
        fix: {
          en: [
            "Find where the key comes from: search your source code and .env files for its beginning ({keyPrefix}). Editing {file} itself won't help, because it's generated again on every build.",
            "Move the code that uses the key to the server: an API route, a serverless function or a Supabase Edge Function. Keep the key there as a secret, for example {envName}, without a public prefix.{envNote}",
            "Have the browser call your own function instead of the service, and check in that function that the user is logged in and allowed to do what they ask.",
            "If the service has a separate key meant for browsers (like Stripe's publishable pk_ key), use only that one in the browser.",
            "Rebuild and redeploy the app, and delete old builds that still contain the key.",
          ],
          pl: [
            "Znajdź, skąd pochodzi klucz: przeszukaj kod źródłowy i pliki .env pod kątem jego początku ({keyPrefix}). Poprawianie samego pliku {file} nic nie da, bo powstaje od nowa przy każdym buildzie.",
            "Przenieś kod, który używa klucza, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function. Trzymaj tam klucz jako sekret, np. {envName}, bez publicznego prefiksu.{envNotePl}",
            "Niech przeglądarka wywołuje Twoją funkcję zamiast bezpośrednio usługi, a ta funkcja niech sprawdza, czy użytkownik jest zalogowany i czy wolno mu zrobić to, o co prosi.",
            "Jeśli usługa ma osobny klucz przeznaczony dla przeglądarki (jak klucz publishable pk_ w Stripe), w przeglądarce używaj tylko jego.",
            "Zbuduj i wdróż aplikację ponownie, a stare buildy, w których nadal jest klucz, usuń.",
          ],
        },
      },
      source: {
        title: {
          en: "Secret written into source code: {provider}",
          pl: "Sekret wpisany w kod: {providerPl}",
        },
        what: {
          en: "{file} has your {provider} written directly in its code. shipbelt can't tell for sure whether this file ends up in the browser; if it does, every visitor can read the key. Either way, the key is now in your source code and its git history.",
          pl: "W pliku {file} jest wpisany na sztywno {providerPl}. shipbelt nie potrafi z całą pewnością ustalić, czy ten plik trafia do przeglądarki; jeśli tak, każdy odwiedzający może odczytać klucz. Tak czy inaczej klucz jest teraz w kodzie źródłowym i w historii git.",
        },
        impact: {
          en: "If the file reaches the browser, anyone can copy the key and use it as you: {abuse}. If it doesn't, anyone who gets access to the code (a public repository, a shared ZIP, a contractor, an AI tool's logs) can do the same.",
          pl: "Jeśli plik trafia do przeglądarki, każdy może skopiować klucz i korzystać z niego w Twoim imieniu: {abusePl}. Jeśli nie, to samo może zrobić każdy, kto dostanie kod (publiczne repozytorium, przesłany ZIP, podwykonawca, logi narzędzia AI).",
        },
        fix: {
          en: [
            "Remove the key from {file} and keep it in a server-only environment variable, for example {envName} (no VITE_, NEXT_PUBLIC_ or other public prefix).{envNote}",
            "If code that runs in the browser needs this service, move that call to the server (an API route, a server action or a serverless function) and have the browser call your function.",
            "Make sure the .env file that holds the key is listed in .gitignore, and set the variable in your hosting provider's settings for production.",
          ],
          pl: [
            "Usuń klucz z pliku {file} i trzymaj go w zmiennej środowiskowej dostępnej tylko na serwerze, np. {envName} (bez VITE_, NEXT_PUBLIC_ ani innego publicznego prefiksu).{envNotePl}",
            "Jeśli kod działający w przeglądarce potrzebuje tej usługi, przenieś to wywołanie na serwer (endpoint API, server action albo funkcja serverless), a przeglądarka niech wywołuje Twoją funkcję.",
            "Upewnij się, że plik .env z kluczem jest w .gitignore, a na produkcji ustaw zmienną w ustawieniach hostingu.",
          ],
        },
        rotate: {
          en: "To be safe, treat this key as leaked. Deleting it from the code is not enough: it stays in your git history, in old deployments and in every copy of the code. Revoke it and create a new one ({rotateWhere}), then keep the new key only in server-side settings.",
          pl: "Dla bezpieczeństwa traktuj ten klucz jak wyciek. Usunięcie go z kodu nie wystarczy: zostaje w historii git, w starych wdrożeniach i w każdej kopii kodu. Unieważnij go i utwórz nowy ({rotateWherePl}), a nowy klucz trzymaj tylko w ustawieniach po stronie serwera.",
        },
      },
      server: {
        title: {
          en: "Secret written into source code: {provider}",
          pl: "Sekret wpisany w kod: {providerPl}",
        },
        what: {
          en: "{file} has your {provider} written directly in its code. The file seems to run only on a server, so browsers don't get it, but the key now lives in your source code and in its git history.",
          pl: "W pliku {file} jest wpisany na sztywno {providerPl}. Plik wygląda na kod serwera, więc przeglądarka go nie dostaje, ale klucz jest teraz w kodzie źródłowym i w historii git.",
        },
        impact: {
          en: "Anyone who gets access to the code (a public repository, a shared ZIP, a contractor, an AI tool's logs) can use the key as you: {abuse}. GitGuardian counted 28.65 million new hardcoded secrets in public GitHub commits in 2025, 34% more than a year earlier.",
          pl: "Każdy, kto dostanie kod (publiczne repozytorium, przesłany ZIP, podwykonawca, logi narzędzia AI), może korzystać z klucza w Twoim imieniu: {abusePl}. GitGuardian naliczył w 2025 roku 28,65 mln nowych sekretów wpisanych na sztywno w publicznych commitach na GitHubie, o 34% więcej niż rok wcześniej.",
        },
        fix: {
          en: [
            "Move the key to a server-only environment variable, for example {envName}, and read it from the environment in {file}.{envNote}",
            "Make sure the .env file that holds it is listed in .gitignore; in production, set the variable in your hosting provider's (or Supabase's) secret settings.",
          ],
          pl: [
            "Przenieś klucz do zmiennej środowiskowej dostępnej tylko na serwerze, np. {envName}, i odczytuj ją w pliku {file}.{envNotePl}",
            "Upewnij się, że plik .env z kluczem jest w .gitignore; na produkcji ustaw zmienną w sekretach hostingu (albo Supabase).",
          ],
        },
        rotate: {
          en: "If this code was ever pushed to a shared or public repository, or sent to anyone, revoke the key and create a new one ({rotateWhere}). Deleting it from the code is not enough: it stays in git history and in every copy of the code.",
          pl: "Jeśli ten kod trafił kiedykolwiek do współdzielonego lub publicznego repozytorium albo został komuś wysłany, unieważnij klucz i utwórz nowy ({rotateWherePl}). Usunięcie go z kodu nie wystarczy: zostaje w historii git i w każdej kopii kodu.",
        },
      },
      test: {
        title: {
          en: "Secret in a test file: {provider}",
          pl: "Sekret w pliku testowym: {providerPl}",
        },
        what: {
          en: "{file} looks like a test, mock or fixture file, and it contains a value in the {provider} format. Test files don't usually reach the browser, but if the key is real, it now lives in your source code and git history. If it's a made-up value, you can ignore this.",
          pl: "Plik {file} wygląda na test, mock albo dane testowe, a jest w nim wartość, która wygląda jak {providerPl}. Pliki testowe zwykle nie trafiają do przeglądarki, ale jeśli klucz jest prawdziwy, jest teraz w kodzie źródłowym i w historii git. Jeśli to zmyślona wartość, możesz to zignorować.",
        },
        impact: {
          en: "If the key is real, anyone who gets access to the code can use it as you: {abuse}.",
          pl: "Jeśli klucz jest prawdziwy, każdy, kto dostanie kod, może korzystać z niego w Twoim imieniu: {abusePl}.",
        },
        fix: {
          en: [
            "If the key is real: in the test, read it from an environment variable (for example {envName}) or replace the call with a mock.{envNote}",
            "If it's a made-up test value: add a shipbelt-ignore comment on that line, so shipbelt stops reporting it.",
          ],
          pl: [
            "Jeśli klucz jest prawdziwy: w teście odczytuj go ze zmiennej środowiskowej (np. {envName}) albo zastąp wywołanie mockiem.{envNotePl}",
            "Jeśli to zmyślona wartość testowa: dodaj w tej linii komentarz shipbelt-ignore, żeby shipbelt przestał ją zgłaszać.",
          ],
        },
        rotate: {
          en: "If the key is real, revoke it and create a new one ({rotateWhere}). Deleting it from the test is not enough: it stays in git history and in every copy of the code.",
          pl: "Jeśli klucz jest prawdziwy, unieważnij go i utwórz nowy ({rotateWherePl}). Usunięcie go z testu nie wystarczy: zostaje w historii git i w każdej kopii kodu.",
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My {provider} is written directly in {file} (line {line}), and that code is shipped to the browser. Remove the key from all client-side code. Don't move it to a VITE_, NEXT_PUBLIC_ or other public environment variable, because those are shipped to the browser too. Move every call that needs the key to server-side code (an API route, a serverless function or a Supabase Edge Function) that reads it from a server-only environment variable named {envName}, and make the frontend call that code instead.{envNote} There, check that the user is logged in and allowed to make the request. Never print the key, not even partly. When you're done, list every file you changed and remind me that I still have to revoke the old key and create a new one.",
      pl: "W pliku {file} (linia {line}) jest wpisany na sztywno mój {providerPl}, a ten kod trafia do przeglądarki. Usuń klucz z całego kodu klienta. Nie przenoś go do zmiennej z prefiksem VITE_, NEXT_PUBLIC_ ani innym publicznym, bo takie zmienne też trafiają do przeglądarki. Każde wywołanie, które potrzebuje klucza, przenieś do kodu po stronie serwera (endpoint API, funkcja serverless albo Supabase Edge Function), który odczytuje go ze zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie {envName}, a frontend niech wywołuje ten kod.{envNotePl} Sprawdzaj tam, czy użytkownik jest zalogowany i czy może wykonać to zapytanie. Nigdy nie wypisuj klucza, nawet części. Na koniec wymień wszystkie zmienione pliki i przypomnij mi, że muszę jeszcze unieważnić stary klucz i utworzyć nowy.",
    },
    builder: {
      en: "Security fix: my {provider} is written directly in the frontend code, so every visitor can read it. Remove it from the frontend. Create a backend function (for example a Supabase Edge Function) that does the work that needs this key, have it read the key from the project's secrets as {envName}, and make the frontend call that function.{envNote} The function must check that the user is logged in. Don't copy the old key anywhere: I'll create a new one and add it to the secrets. Don't show me the key. Then tell me what you changed.",
      pl: "Poprawka bezpieczeństwa: mój {providerPl} jest wpisany na sztywno w kodzie frontendu, więc każdy odwiedzający może go odczytać. Usuń go z frontendu. Utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego potrzebny jest ten klucz, niech odczytuje klucz z sekretów projektu jako {envName}, a frontend niech wywołuje tę funkcję.{envNotePl} Funkcja musi sprawdzać, czy użytkownik jest zalogowany. Nie kopiuj nigdzie starego klucza: utworzę nowy i dodam go do sekretów. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
    },
    agent: {
      en: "Fix a critical security issue: {file}:{line} hardcodes my {provider} in code that ends up in the client bundle. 1) Remove it, and find every other copy in the repo by searching for {keyPrefix} with a command that prints only file names (e.g. grep -rl), so the key never appears in your output. 2) Move every call that needs the key to server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that reads it from a server-only env variable {envName}; the client calls that endpoint, and the endpoint checks the user's session.{envNote} 3) Don't give the variable a public prefix (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …). 4) Add {envName} without a value to .env.example and check that .env files are in .gitignore. 5) Build the app and search the build output for {keyPrefix} the same way to confirm the key is gone. Do not print the key. Remind me to revoke it and create a new one ({rotateWhere}).",
      pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} zawiera wpisany na sztywno mój {providerPl}, który trafia do paczki dla przeglądarki. 1) Usuń go i znajdź wszystkie inne kopie w repozytorium, szukając {keyPrefix} poleceniem, które wypisuje tylko nazwy plików (np. grep -rl), żeby klucz nigdy nie pojawił się w wyniku. 2) Każde wywołanie, które potrzebuje klucza, przenieś do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który odczytuje go ze zmiennej środowiskowej {envName} dostępnej tylko na serwerze; klient wywołuje ten endpoint, a endpoint sprawdza sesję użytkownika.{envNotePl} 3) Nie dawaj tej zmiennej publicznego prefiksu (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …). 4) Dopisz {envName} bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. 5) Zbuduj aplikację i w ten sam sposób przeszukaj wynik builda pod kątem {keyPrefix}, żeby potwierdzić, że klucza już nie ma. Nie wypisuj klucza. Przypomnij mi, żeby go unieważnić i utworzyć nowy ({rotateWherePl}).",
    },
  },
  promptVariants: {
    build: {
      generic: {
        en: "The build output of my app ({file}) contains my {provider}, so it's shipped to every visitor's browser. Find where it comes from: the source code, or an environment variable with a public prefix (VITE_, NEXT_PUBLIC_ …). Remove it from everything that reaches the browser. Move every call that needs the key to server-side code (an API route, a serverless function or a Supabase Edge Function) that reads it from a server-only environment variable named {envName}, and make the frontend call that code instead.{envNote} Never print the key, not even partly. List every file you changed and remind me that I still have to revoke the old key and create a new one.",
        pl: "Wynik builda mojej aplikacji ({file}) zawiera mój {providerPl}, więc trafia on do przeglądarki każdego odwiedzającego. Znajdź, skąd pochodzi: z kodu źródłowego albo ze zmiennej środowiskowej z publicznym prefiksem (VITE_, NEXT_PUBLIC_ …). Usuń go ze wszystkiego, co trafia do przeglądarki. Każde wywołanie, które potrzebuje klucza, przenieś do kodu po stronie serwera (endpoint API, funkcja serverless albo Supabase Edge Function), który odczytuje go ze zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie {envName}, a frontend niech wywołuje ten kod.{envNotePl} Nigdy nie wypisuj klucza, nawet części. Wymień wszystkie zmienione pliki i przypomnij mi, że muszę jeszcze unieważnić stary klucz i utworzyć nowy.",
      },
      builder: {
        en: "Security fix: the published version of my app contains my {provider}, and every visitor can read it. Find it in the frontend code or in variables exposed to the frontend, and remove it. Create a backend function (for example a Supabase Edge Function) that does the work that needs this key, have it read the key from the project's secrets as {envName}, and make the frontend call that function.{envNote} The function must check that the user is logged in. Don't copy the old key anywhere: I'll create a new one and add it to the secrets. Don't show me the key. Then publish the app again and tell me what you changed.",
        pl: "Poprawka bezpieczeństwa: opublikowana wersja mojej aplikacji zawiera mój {providerPl} i każdy odwiedzający może go odczytać. Znajdź go w kodzie frontendu albo w zmiennych udostępnianych frontendowi i usuń. Utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego potrzebny jest ten klucz, niech odczytuje klucz z sekretów projektu jako {envName}, a frontend niech wywołuje tę funkcję.{envNotePl} Funkcja musi sprawdzać, czy użytkownik jest zalogowany. Nie kopiuj nigdzie starego klucza: utworzę nowy i dodam go do sekretów. Nie pokazuj mi klucza. Potem opublikuj aplikację ponownie i napisz, co zmieniłeś.",
      },
      agent: {
        en: "Fix a critical security issue: the build output {file} contains my {provider}. 1) Find its source by searching the repo, build folders excluded, for {keyPrefix} with a command that prints only file names (e.g. grep -rl), so the key never appears in your output; check .env files for public-prefixed variables (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …) too. 2) Move every call that needs the key to server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that reads it from a server-only env variable {envName}; the client calls that endpoint, and the endpoint checks the user's session.{envNote} 3) Add {envName} without a value to .env.example and check that .env files are in .gitignore. 4) Rebuild and search the new build output for {keyPrefix} the same way to confirm the key is gone. Do not print the key. Remind me to revoke it and create a new one ({rotateWhere}).",
        pl: "Napraw krytyczny problem bezpieczeństwa: wynik builda {file} zawiera mój {providerPl}. 1) Znajdź jego źródło, przeszukując repozytorium (bez folderów z buildem) pod kątem {keyPrefix} poleceniem, które wypisuje tylko nazwy plików (np. grep -rl), żeby klucz nigdy nie pojawił się w wyniku; sprawdź też pliki .env pod kątem zmiennych z publicznym prefiksem (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_ …). 2) Każde wywołanie, które potrzebuje klucza, przenieś do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który odczytuje go ze zmiennej środowiskowej {envName} dostępnej tylko na serwerze; klient wywołuje ten endpoint, a endpoint sprawdza sesję użytkownika.{envNotePl} 3) Dopisz {envName} bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. 4) Zbuduj aplikację ponownie i w ten sam sposób przeszukaj nowy wynik builda pod kątem {keyPrefix}, żeby potwierdzić, że klucza już nie ma. Nie wypisuj klucza. Przypomnij mi, żeby go unieważnić i utworzyć nowy ({rotateWherePl}).",
      },
    },
    source: {
      generic: {
        en: "My {provider} is written directly in {file} (line {line}), and I'm not sure whether that file ends up in the browser. Remove the key from the code and read it from a server-only environment variable named {envName}.{envNote} If any code that runs in the browser uses it, move that call to server-side code (an API route, a server action or a serverless function) and make the frontend call it. Make sure .env files are in .gitignore. Never print the key, not even partly. Tell me which files you changed and whether {file} was shipped to the browser.",
        pl: "W pliku {file} (linia {line}) jest wpisany na sztywno mój {providerPl} i nie wiem, czy ten plik trafia do przeglądarki. Usuń klucz z kodu i odczytuj go ze zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie {envName}.{envNotePl} Jeśli używa go kod działający w przeglądarce, przenieś to wywołanie do kodu po stronie serwera (endpoint API, server action albo funkcja serverless), a frontend niech go wywołuje. Upewnij się, że pliki .env są w .gitignore. Nigdy nie wypisuj klucza, nawet części. Napisz, które pliki zmieniłeś i czy {file} trafiał do przeglądarki.",
      },
      builder: {
        en: "Security fix: my {provider} is written directly in the code. Remove it from the code and use it only in backend code (for example a Supabase Edge Function) that reads it from the project's secrets as {envName}; if the frontend needs it, make the frontend call that function.{envNote} Don't copy the old key anywhere: I'll create a new one and add it to the secrets. Don't show me the key. Then tell me what you changed.",
        pl: "Poprawka bezpieczeństwa: mój {providerPl} jest wpisany na sztywno w kodzie. Usuń go z kodu i używaj go tylko w kodzie backendu (np. w Supabase Edge Function), który odczytuje go z sekretów projektu jako {envName}; jeśli frontend go potrzebuje, niech wywołuje tę funkcję.{envNotePl} Nie kopiuj nigdzie starego klucza: utworzę nowy i dodam go do sekretów. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} hardcodes my {provider}. 1) Work out whether {file} ends up in the client bundle: check what imports it, directives such as 'use client', and config options that copy values into the bundle (Vite's define, Next.js's env, Expo's extra). 2) Replace the key with a read from a server-only env variable {envName}; if client code uses it, move those calls to a server route or function that checks the user's session.{envNote} 3) Add {envName} without a value to .env.example and check that .env files are in .gitignore. 4) Search the repo for other copies of {keyPrefix} with a command that prints only file names (e.g. grep -rl), so the key never appears in your output. Do not print the key. Tell me whether the file was bundled for the client, and remind me to revoke the key and create a new one ({rotateWhere}).",
        pl: "{file}:{line} zawiera wpisany na sztywno mój {providerPl}. 1) Ustal, czy {file} trafia do paczki dla przeglądarki: sprawdź, co go importuje, dyrektywy takie jak 'use client' i opcje konfiguracji, które kopiują wartości do paczki (define w Vite, env w Next.js, extra w Expo). 2) Zastąp klucz odczytem zmiennej środowiskowej {envName} dostępnej tylko na serwerze; jeśli używa go kod klienta, przenieś te wywołania do endpointu lub funkcji na serwerze, która sprawdza sesję użytkownika.{envNotePl} 3) Dopisz {envName} bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. 4) Przeszukaj repozytorium pod kątem innych kopii {keyPrefix} poleceniem, które wypisuje tylko nazwy plików (np. grep -rl), żeby klucz nigdy nie pojawił się w wyniku. Nie wypisuj klucza. Napisz, czy plik trafiał do paczki dla przeglądarki, i przypomnij mi, żeby unieważnić klucz i utworzyć nowy ({rotateWherePl}).",
      },
    },
    server: {
      generic: {
        en: "{file} (line {line}) contains my {provider} written directly in the code. Move it to a server-only environment variable named {envName}, read it from the environment instead, and make sure .env files are in .gitignore.{envNote} Never print the key and don't expose it to client code.",
        pl: "Plik {file} (linia {line}) zawiera mój {providerPl} wpisany na sztywno w kod. Przenieś go do zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie {envName}, odczytuj go ze środowiska i upewnij się, że pliki .env są w .gitignore.{envNotePl} Nigdy nie wypisuj klucza i nie udostępniaj go kodowi klienta.",
      },
      builder: {
        en: "Security fix: my {provider} is written directly in the backend code. Read it from the project's secrets as {envName} instead (for Edge Functions: Supabase secrets).{envNote} Don't copy the old key anywhere: I'll create a new one and add it to the secrets. Don't show me the key.",
        pl: "Poprawka bezpieczeństwa: mój {providerPl} jest wpisany bezpośrednio w kod backendu. Odczytuj go zamiast tego z sekretów projektu jako {envName} (dla Edge Functions: sekrety Supabase).{envNotePl} Nie kopiuj nigdzie starego klucza: utworzę nowy i dodam go do sekretów. Nie pokazuj mi klucza.",
      },
      agent: {
        en: "{file}:{line} hardcodes my {provider}. Replace it with a read from a server-only env variable ({envName}), add the variable name to .env.example without a value, confirm .env is in .gitignore, and search the repo for other copies of {keyPrefix} with a command that prints only file names (e.g. grep -rl).{envNote} Do not print the key.",
        pl: "{file}:{line} zawiera wpisany na sztywno mój {providerPl}. Zastąp go odczytem zmiennej środowiskowej dostępnej tylko na serwerze ({envName}), dopisz nazwę zmiennej bez wartości do .env.example, sprawdź, czy .env jest w .gitignore, i przeszukaj repozytorium pod kątem innych kopii {keyPrefix} poleceniem, które wypisuje tylko nazwy plików (np. grep -rl).{envNotePl} Nie wypisuj klucza.",
      },
    },
    test: {
      generic: {
        en: "The test file {file} (line {line}) contains a value in the {provider} format. Replace it with a read from an environment variable named {envName} or with a mock of the call.{envNote} If it's clearly a made-up value, you may instead add a shipbelt-ignore comment on that line. Never print the value, and tell me if it looked like a real key, so I can revoke it.",
        pl: "Plik testowy {file} (linia {line}) zawiera wartość, która wygląda jak {providerPl}. Zastąp ją odczytem zmiennej środowiskowej o nazwie {envName} albo mockiem wywołania.{envNotePl} Jeśli to na pewno zmyślona wartość, możesz zamiast tego dodać w tej linii komentarz shipbelt-ignore. Nigdy nie wypisuj tej wartości i napisz mi, czy wyglądała na prawdziwy klucz: wtedy go unieważnię.",
      },
      builder: {
        en: "A test file contains a value in the {provider} format. Replace it with a mock or with a value read from the project's secrets ({envName}).{envNote} If it's clearly made up, add a shipbelt-ignore comment on that line instead. Don't show me the value.",
        pl: "Plik testowy zawiera wartość, która wygląda jak {providerPl}. Zastąp ją mockiem albo wartością odczytywaną z sekretów projektu ({envName}).{envNotePl} Jeśli to na pewno zmyślona wartość, dodaj zamiast tego w tej linii komentarz shipbelt-ignore. Nie pokazuj mi tej wartości.",
      },
      agent: {
        en: "{file}:{line} (a test file) contains a value in the {provider} format. Replace it with a read from env ({envName}) or mock the call.{envNote} If it's an obviously made-up fixture, build it at run time instead so it doesn't look like a real key, or add a shipbelt-ignore comment on that line. Do not print the value. If it could be a real key, remind me to revoke it ({rotateWhere}).",
        pl: "{file}:{line} (plik testowy) zawiera wartość, która wygląda jak {providerPl}. Zastąp ją odczytem zmiennej środowiskowej ({envName}) albo zamockuj wywołanie.{envNotePl} Jeśli to oczywiście zmyślone dane testowe, generuj je zamiast tego w czasie działania testu, żeby nie wyglądały jak prawdziwy klucz, albo dodaj w tej linii komentarz shipbelt-ignore. Nie wypisuj tej wartości. Jeśli to może być prawdziwy klucz, przypomnij mi, żeby go unieważnić ({rotateWherePl}).",
      },
    },
  },
  references: [
    { label: "Wiz Research: common security risks in vibe-coded apps (2025)", url: "https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps" },
    { label: "GitGuardian: The State of Secrets Sprawl 2026", url: "https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/" },
    { label: "GitHub Docs: removing sensitive data from a repository", url: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    for (const file of ctx.files) {
      // .env files belong to the env rules (public-env-secret, env-file-exposed).
      if (file.kind === "env") continue;
      const secrets = findProviderSecrets(file.content).filter((s) => !(s.provider === "gemini" && isFirebaseKey(file, s.index)));
      if (secrets.length === 0 || isLocalOnly(ctx, file)) continue;
      const placement = placementOf(file);
      for (const secret of secrets) {
        out.push(
          ctx.findingAt(file, secret.index, {
            ruleId: "hardcoded-secret",
            severity: SEVERITY[placement],
            ...(placement === "browser" ? {} : { variant: placement }),
            length: secret.value.length,
            maskValue: secret.value,
            vars: vars(secret.provider, secret.value),
          }),
        );
      }
    }
    return out;
  },
};
