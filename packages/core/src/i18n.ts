import type { FileKind, Lang, LocalizedText, Reference, Severity } from "./types.js";

/** Interface texts shared by the CLI, the reports and the web app. */
export const UI = {
  severity: {
    critical: { en: "Critical", pl: "Krytyczne" },
    warning: { en: "Warning", pl: "Ostrzeżenie" },
  } satisfies Record<Severity, LocalizedText>,
  kind: {
    build: { en: "build output", pl: "wynik builda" },
    client: { en: "browser code", pl: "kod przeglądarki" },
    server: { en: "server code", pl: "kod serwera" },
    env: { en: "environment file", pl: "plik środowiskowy" },
    unknown: { en: "other files", pl: "pozostałe pliki" },
  } satisfies Record<FileKind, LocalizedText>,
  reportTitle: { en: "shipbelt security report", pl: "Raport bezpieczeństwa shipbelt" },
  tagline: {
    en: "A seatbelt for shipping vibecoded apps",
    pl: "Pas bezpieczeństwa dla aplikacji tworzonych z AI",
  },
  scannedKinds: { en: "Scanned", pl: "Sprawdzone" },
  noGitInfo: {
    en: "No git information: shipbelt could not tell whether .env files are committed, only whether .gitignore covers them.",
    pl: "Brak informacji z git: shipbelt nie sprawdził, czy pliki .env są w repozytorium, tylko czy obejmuje je .gitignore.",
  },
  whatItMeans: { en: "What it means", pl: "Co to znaczy" },
  whatCouldHappen: { en: "What could happen", pl: "Co może się stać" },
  howToFix: { en: "How to fix it", pl: "Jak to naprawić" },
  rotateTitle: { en: "Replace the key", pl: "Wymień klucz" },
  promptTitle: { en: "Prompt for your AI tool", pl: "Prompt dla Twojego narzędzia AI" },
  promptGeneric: { en: "Any AI tool", pl: "Dowolne narzędzie AI" },
  promptBuilder: { en: "Lovable, Bolt, v0, Replit", pl: "Lovable, Bolt, v0, Replit" },
  promptAgent: { en: "Cursor, Claude Code, Copilot", pl: "Cursor, Claude Code, Copilot" },
  copy: { en: "Copy", pl: "Kopiuj" },
  copied: { en: "Copied", pl: "Skopiowano" },
  learnMore: { en: "Learn more", pl: "Więcej informacji" },
  source: { en: "Source", pl: "Źródło" },
  location: { en: "Location", pl: "Miejsce" },
  line: { en: "line", pl: "linia" },
  manualTitle: { en: "Check these by hand", pl: "Sprawdź to ręcznie" },
  manualIntro: {
    en: "Some problems can't be found reliably by reading files. These are the most common ones in apps built with AI tools:",
    pl: "Części problemów nie da się wiarygodnie wykryć, czytając pliki. Oto najczęstsze z nich w aplikacjach budowanych z AI:",
  },
  privacy: {
    en: "shipbelt reads files only on your machine. Nothing is uploaded and no network requests are made.",
    pl: "shipbelt czyta pliki tylko na Twoim komputerze. Nic nie jest wysyłane i nie są wykonywane żadne zapytania sieciowe.",
  },
} as const;

export interface ManualCheck {
  id: string;
  title: LocalizedText;
  body: LocalizedText;
  /** Where the facts in `body` come from. */
  sources?: Reference[];
}

/** Problems that need a human (or a running app) to judge. Shown in every report. */
export const MANUAL_CHECKS: ManualCheck[] = [
  {
    id: "authorization",
    title: { en: "Can users see each other's data?", pl: "Czy użytkownicy widzą swoje dane nawzajem?" },
    body: {
      en: "Log in as two different test users and try opening the other user's records by changing an id in the URL or in a request. In a December 2025 test by Tenzai of apps built by five AI coding agents, broken authorization was one of the most common issues, and business-logic flaws came up often.",
      pl: "Zaloguj się jako dwóch różnych testowych użytkowników i spróbuj otworzyć dane drugiego, zmieniając identyfikator w adresie lub w zapytaniu. W teście firmy Tenzai z grudnia 2025 roku, w którym pięć agentów AI budowało te same aplikacje, błędy autoryzacji należały do najczęstszych problemów, a błędy logiki biznesowej pojawiały się często.",
    },
    sources: [
      {
        label: "Tenzai: Bad Vibes",
        url: "https://tenzai.com/blog/bad-vibes-comparing-the-secure-coding-capabilities-of-popular-coding-agents",
      },
    ],
  },
  {
    id: "server-routes",
    title: { en: "Do your API routes check who is calling?", pl: "Czy Twoje endpointy API sprawdzają, kto je wywołuje?" },
    body: {
      en: "Every API route, server action and edge function that reads or changes data should verify the user's session on the server. Hiding a button in the interface is not protection.",
      pl: "Każdy endpoint API, server action i edge function, które czytają lub zmieniają dane, powinny sprawdzać sesję użytkownika na serwerze. Ukrycie przycisku w interfejsie nie jest zabezpieczeniem.",
    },
  },
  {
    id: "supabase-advisor",
    title: { en: "Run the Supabase Security Advisor", pl: "Uruchom Supabase Security Advisor" },
    body: {
      en: "Tables created in the Supabase dashboard don't appear in migration files, so shipbelt can't see them. Open Advisors → Security Advisor in the dashboard (or run `supabase db advisors`) to list tables without Row Level Security. Then check which tables the API can reach: in 2026 Supabase stopped exposing new tables in the public schema to the Data API automatically, so a new table needs an explicit GRANT (existing tables keep the grants they had). Grant access only to tables with Row Level Security turned on.",
      pl: "Tabele utworzone w panelu Supabase nie pojawiają się w plikach migracji, więc shipbelt ich nie widzi. Otwórz w panelu Advisors → Security Advisor (albo uruchom `supabase db advisors`), żeby zobaczyć tabele bez Row Level Security. Potem sprawdź, do których tabel ma dostęp API: w 2026 roku Supabase przestał automatycznie udostępniać przez Data API nowe tabele ze schematu public, więc nowa tabela potrzebuje jawnego GRANT (istniejące tabele zachowują dotychczasowe uprawnienia). Nadawaj dostęp tylko tabelom z włączonym Row Level Security.",
    },
    sources: [
      {
        label: "Supabase: tables not exposed to the Data API automatically",
        url: "https://supabase.com/changelog/45329-breaking-change-tables-not-exposed-to-data-and-graphql-api-automatically",
      },
    ],
  },
  {
    id: "dependencies",
    title: { en: "Update vulnerable dependencies", pl: "Zaktualizuj podatne zależności" },
    body: {
      en: "Run `npm audit` (or your package manager's equivalent) and update frameworks with known critical flaws, for example Next.js middleware bypass CVE-2025-29927 and React Server Components CVE-2025-55182.",
      pl: "Uruchom `npm audit` (lub odpowiednik w Twoim menedżerze pakietów) i zaktualizuj frameworki ze znanymi krytycznymi lukami, np. obejście middleware w Next.js (CVE-2025-29927) i lukę w React Server Components (CVE-2025-55182).",
    },
  },
  {
    id: "prompt-injection",
    title: { en: "Treat AI output as untrusted", pl: "Traktuj odpowiedzi AI jako niezaufane" },
    body: {
      en: "If your app sends user content to an LLM, that content can contain instructions (prompt injection). Don't let the model's answer decide on its own what data to read, which tools to run or what to send to whom.",
      pl: "Jeśli aplikacja wysyła treści użytkowników do modelu językowego, mogą one zawierać instrukcje (prompt injection). Nie pozwalaj, żeby odpowiedź modelu sama decydowała, jakie dane odczytać, jakie narzędzia uruchomić albo co i komu wysłać.",
    },
  },
  {
    id: "headers",
    title: { en: "Check security headers and CORS", pl: "Sprawdź nagłówki bezpieczeństwa i CORS" },
    body: {
      en: "Set a Content Security Policy, and allow cross-origin requests (CORS) only from your own domains on endpoints that use cookies or tokens.",
      pl: "Ustaw Content Security Policy i zezwalaj na zapytania z innych domen (CORS) tylko z Twoich własnych domen na endpointach, które używają ciasteczek lub tokenów.",
    },
  },
];

export function t(text: LocalizedText, lang: Lang): string {
  return text[lang] || text.en;
}
