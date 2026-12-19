import { isLocalOnly, placementOf, type Placement } from "../classify.js";
import { parseEnv, publicPrefixOf } from "../env.js";
import { findSupabaseSecrets } from "../secrets.js";
import type { Finding, Rule, Severity } from "../types.js";

const FORMAT = { sb_secret: "sb_secret_…", service_role_jwt: "service_role" } as const;

/** Severity and text variant per placement (see `placementOf`); build output and browser code use the main texts. */
const BY_PLACEMENT: Record<Placement, { severity: Severity; variant?: string }> = {
  build: { severity: "critical" },
  browser: { severity: "critical" },
  source: { severity: "critical", variant: "source" },
  test: { severity: "warning", variant: "test" },
  server: { severity: "warning", variant: "server" },
};

/**
 * A Supabase key that bypasses Row Level Security (an `sb_secret_…` key or a legacy
 * `service_role` JWT) in code that reaches browsers, in source code, or behind a
 * public env prefix. Anon and publishable keys are public by design and never flagged.
 * Files are placed like hardcoded-secret places them: server code and tests get a warning,
 * and local files that git ignores and that don't reach browsers aren't reported.
 */
export const supabaseSecretKey: Rule = {
  id: "supabase-secret-key",
  severity: "critical",
  summary: {
    title: {
      en: "Supabase secret key in code or a public variable",
      pl: "Klucz sekretny Supabase w kodzie lub w publicznej zmiennej",
    },
    description: {
      en: "Finds Supabase keys with full access (sb_secret_… or a legacy service_role key), which bypass Row Level Security, written into code or kept in an environment variable with a public prefix such as VITE_ or NEXT_PUBLIC_. In code that reaches the browser, or may reach it, and in such variables it's critical; in server code and tests it's a warning. The public anon and publishable keys are never reported.",
      pl: "Wyszukuje klucze Supabase z pełnym dostępem (sb_secret_… albo starszy klucz service_role), które omijają Row Level Security, wpisane w kod albo zapisane w zmiennej środowiskowej z publicznym prefiksem, np. VITE_ lub NEXT_PUBLIC_. W kodzie, który trafia (albo może trafić) do przeglądarki, i w takich zmiennych to problem krytyczny; w kodzie serwera i w testach to ostrzeżenie. Publiczne klucze anon i publishable nigdy nie są zgłaszane.",
    },
  },
  text: {
    title: {
      en: "Supabase secret key in browser code",
      pl: "Klucz sekretny Supabase w kodzie przeglądarki",
    },
    what: {
      en: "{file} contains a Supabase key with full access ({format}). This key bypasses every Row Level Security policy, and this file ends up in the code your visitors download.",
      pl: "W pliku {file} jest klucz Supabase z pełnym dostępem ({format}). Ten klucz omija wszystkie zasady Row Level Security, a ten plik trafia do kodu, który pobiera każdy odwiedzający.",
    },
    impact: {
      en: "Anyone who opens your app can copy the key from the browser and read, change or delete every row in your database, including other users' data. Escape's 2025 study of over 5,600 vibecoded apps found Supabase service keys that were often trivially retrievable from frontend bundles.",
      pl: "Każdy, kto otworzy aplikację, może skopiować klucz z przeglądarki i czytać, zmieniać lub usuwać wszystkie wiersze w bazie, także dane innych użytkowników. Badanie Escape z 2025 roku, obejmujące ponad 5600 aplikacji tworzonych z AI, wykazało, że klucze serwisowe Supabase często dało się bez trudu wyciągnąć z kodu frontendu.",
    },
    fix: {
      en: [
        "Remove the key from {file} and from any other client-side code.",
        "In the browser, use only the publishable (anon) key and protect data with Row Level Security policies on every table.",
        "If an operation really needs full access, move it to server-side code, for example a Supabase Edge Function, and keep the secret key in that function's secrets.",
      ],
      pl: [
        "Usuń klucz z pliku {file} i z każdego innego miejsca w kodzie klienta.",
        "W przeglądarce używaj tylko klucza publicznego (publishable/anon), a dane chroń zasadami Row Level Security na każdej tabeli.",
        "Jeśli jakaś operacja naprawdę potrzebuje pełnego dostępu, przenieś ją na serwer, np. do Supabase Edge Function, a klucz sekretny trzymaj w sekretach tej funkcji.",
      ],
    },
    rotate: {
      en: "Treat this key as leaked: someone may have copied it already. In the Supabase dashboard (Project Settings → API Keys) create a new secret key and delete the exposed one. If it is a legacy service_role key, switch to the new API keys and disable the legacy ones. Then update the key wherever your server code uses it.",
      pl: "Traktuj ten klucz jak wyciek: ktoś mógł go już skopiować. W panelu Supabase (Project Settings → API Keys) utwórz nowy klucz sekretny i usuń ten ujawniony. Jeśli to stary klucz service_role, przejdź na nowe klucze API i wyłącz stare. Potem podmień klucz wszędzie, gdzie używa go kod serwera.",
    },
    variants: {
      server: {
        title: {
          en: "Supabase secret key written into source code",
          pl: "Klucz sekretny Supabase wpisany w kod",
        },
        what: {
          en: "{file} contains a Supabase key with full access ({format}). The file seems to run only on a server, so browsers don't get it, but the key now lives in your source code and in its git history.",
          pl: "W pliku {file} jest klucz Supabase z pełnym dostępem ({format}). Plik wygląda na kod serwera, więc przeglądarka go nie dostaje, ale klucz jest teraz w kodzie źródłowym i w historii git.",
        },
        impact: {
          en: "Anyone who gets access to the code (a public repository, a shared ZIP, a contractor, an AI tool's logs) gets full access to your database.",
          pl: "Każdy, kto dostanie kod (publiczne repozytorium, przesłany ZIP, podwykonawca, logi narzędzia AI), dostaje pełny dostęp do bazy danych.",
        },
        fix: {
          en: [
            "Move the key to an environment variable without a public prefix, e.g. SUPABASE_SECRET_KEY, and read it from the environment in {file}.",
            "Make sure the .env file that holds it is listed in .gitignore.",
          ],
          pl: [
            "Przenieś klucz do zmiennej środowiskowej bez publicznego prefiksu, np. SUPABASE_SECRET_KEY, i odczytuj ją w pliku {file}.",
            "Upewnij się, że plik .env, w którym ją trzymasz, jest w .gitignore.",
          ],
        },
        rotate: {
          en: "If this code was ever pushed to a shared or public repository, rotate the key in the Supabase dashboard (Project Settings → API Keys).",
          pl: "Jeśli ten kod trafił kiedykolwiek do współdzielonego lub publicznego repozytorium, wymień klucz w panelu Supabase (Project Settings → API Keys).",
        },
      },
      source: {
        title: {
          en: "Supabase secret key written into source code",
          pl: "Klucz sekretny Supabase wpisany w kod",
        },
        what: {
          en: "{file} contains a Supabase key with full access ({format}). This key bypasses every Row Level Security policy. shipbelt can't tell for sure whether this file, or the values in it, end up in the browser (build configs such as vite.config or Expo's app.config can copy values into the app); if they do, every visitor can copy the key.",
          pl: "W pliku {file} jest klucz Supabase z pełnym dostępem ({format}). Ten klucz omija wszystkie zasady Row Level Security. shipbelt nie potrafi z całą pewnością ustalić, czy ten plik albo zapisane w nim wartości trafiają do przeglądarki (konfiguracje builda, np. vite.config albo app.config w Expo, potrafią kopiować wartości do aplikacji); jeśli tak, każdy odwiedzający może skopiować klucz.",
        },
        impact: {
          en: "If the key reaches the browser, anyone who opens your app can copy it and read, change or delete every row in your database, including other users' data. If it doesn't, anyone who gets access to the code (a public repository, a shared ZIP, a contractor, an AI tool's logs) gets the same full access.",
          pl: "Jeśli klucz trafia do przeglądarki, każdy, kto otworzy aplikację, może go skopiować i czytać, zmieniać lub usuwać wszystkie wiersze w bazie, także dane innych użytkowników. Jeśli nie, taki sam pełny dostęp dostaje każdy, kto dostanie kod (publiczne repozytorium, przesłany ZIP, podwykonawca, logi narzędzia AI).",
        },
        rotate: {
          en: "To be safe, treat this key as leaked. Deleting it from the code is not enough: it stays in your git history, in old deployments and in every copy of the code. In the Supabase dashboard (Project Settings → API Keys) create a new secret key and delete this one. If it is a legacy service_role key, switch to the new API keys and disable the legacy ones. Then update the key wherever your server code uses it.",
          pl: "Dla bezpieczeństwa traktuj ten klucz jak wyciek. Usunięcie go z kodu nie wystarczy: zostaje w historii git, w starych wdrożeniach i w każdej kopii kodu. W panelu Supabase (Project Settings → API Keys) utwórz nowy klucz sekretny i usuń ten. Jeśli to stary klucz service_role, przejdź na nowe klucze API i wyłącz stare. Potem podmień klucz wszędzie, gdzie używa go kod serwera.",
        },
        fix: {
          en: [
            "Remove the key from {file}. If a build config (Vite's define, Next.js's env, Expo's extra) or browser code uses it, remove it there too.",
            "In the browser, use only the publishable (anon) key and protect data with Row Level Security policies on every table.",
            "If an operation really needs full access, move it to server-side code, for example a Supabase Edge Function, and keep the secret key in that function's secrets.",
          ],
          pl: [
            "Usuń klucz z pliku {file}. Jeśli używa go konfiguracja builda (define w Vite, env w Next.js, extra w Expo) albo kod przeglądarki, usuń go także stamtąd.",
            "W przeglądarce używaj tylko klucza publicznego (publishable/anon), a dane chroń zasadami Row Level Security na każdej tabeli.",
            "Jeśli jakaś operacja naprawdę potrzebuje pełnego dostępu, przenieś ją na serwer, np. do Supabase Edge Function, a klucz sekretny trzymaj w sekretach tej funkcji.",
          ],
        },
      },
      test: {
        title: {
          en: "Supabase secret key in a test file",
          pl: "Klucz sekretny Supabase w pliku testowym",
        },
        what: {
          en: "{file} looks like a test, mock or fixture file, and it contains a Supabase key with full access ({format}). Test files don't usually reach the browser, but if the key belongs to a real project, it now lives in your source code and git history. If it's the local development key or a made-up value, you can ignore this.",
          pl: "Plik {file} wygląda na test, mock albo dane testowe, a jest w nim klucz Supabase z pełnym dostępem ({format}). Pliki testowe zwykle nie trafiają do przeglądarki, ale jeśli klucz należy do prawdziwego projektu, jest teraz w kodzie źródłowym i w historii git. Jeśli to klucz lokalnego środowiska deweloperskiego albo zmyślona wartość, możesz to zignorować.",
        },
        impact: {
          en: "If the key belongs to a real project, anyone who gets access to the code (a public repository, a shared ZIP, a contractor, an AI tool's logs) gets full access to that database.",
          pl: "Jeśli klucz należy do prawdziwego projektu, każdy, kto dostanie kod (publiczne repozytorium, przesłany ZIP, podwykonawca, logi narzędzia AI), dostaje pełny dostęp do tej bazy danych.",
        },
        fix: {
          en: [
            "If the key belongs to a real project: in the test, read it from an environment variable (for example SUPABASE_SECRET_KEY), or run the tests against a local Supabase instance.",
            "If it's a made-up test value: add a shipbelt-ignore comment on that line, so shipbelt stops reporting it.",
          ],
          pl: [
            "Jeśli klucz należy do prawdziwego projektu: w teście odczytuj go ze zmiennej środowiskowej (np. SUPABASE_SECRET_KEY) albo uruchamiaj testy na lokalnej instancji Supabase.",
            "Jeśli to zmyślona wartość testowa: dodaj w tej linii komentarz shipbelt-ignore, żeby shipbelt przestał ją zgłaszać.",
          ],
        },
        rotate: {
          en: "If the key belongs to a real project, rotate it in the Supabase dashboard (Project Settings → API Keys). Deleting it from the test is not enough: it stays in git history and in every copy of the code.",
          pl: "Jeśli klucz należy do prawdziwego projektu, wymień go w panelu Supabase (Project Settings → API Keys). Usunięcie go z testu nie wystarczy: zostaje w historii git i w każdej kopii kodu.",
        },
      },
      "env-public": {
        what: {
          en: "{variable} in {file} holds a Supabase key with full access ({format}). Variables that start with {prefix} are copied into the JavaScript sent to browsers.",
          pl: "Zmienna {variable} w pliku {file} zawiera klucz Supabase z pełnym dostępem ({format}). Zmienne zaczynające się od {prefix} są kopiowane do kodu JavaScript wysyłanego do przeglądarki.",
        },
        fix: {
          en: [
            "Rename the variable so it has no public prefix (e.g. SUPABASE_SECRET_KEY) and use it only in server-side code.",
            "In the browser, use only the publishable (anon) key and protect data with Row Level Security policies on every table.",
            "Rebuild and redeploy, so the old bundle with the key stops being served.",
          ],
          pl: [
            "Zmień nazwę zmiennej tak, żeby nie miała publicznego prefiksu (np. SUPABASE_SECRET_KEY), i używaj jej tylko w kodzie serwera.",
            "W przeglądarce używaj tylko klucza publicznego (publishable/anon), a dane chroń zasadami Row Level Security na każdej tabeli.",
            "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
          ],
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My project has a Supabase secret key ({format}) in {file} (line {line}), and that code is shipped to the browser. Remove the secret key from all client-side code. In the browser use only the publishable/anon key, and make sure every table in the public schema has Row Level Security enabled with policies that limit each user to their own rows. Move any operation that truly needs full database access to a server-side function (for example a Supabase Edge Function) that reads the secret key from its environment. Never print the key. List every file you changed, and remind me that I still have to rotate the key in the Supabase dashboard.",
      pl: "W moim projekcie jest klucz sekretny Supabase ({format}) w pliku {file} (linia {line}), a ten kod trafia do przeglądarki. Usuń klucz sekretny z całego kodu klienta. W przeglądarce używaj tylko klucza publishable/anon i upewnij się, że każda tabela w schemacie public ma włączone Row Level Security z zasadami, które ograniczają każdego użytkownika do jego własnych wierszy. Każdą operację, która naprawdę potrzebuje pełnego dostępu do bazy, przenieś do funkcji po stronie serwera (np. Supabase Edge Function), która odczytuje klucz sekretny ze swojego środowiska. Nigdy nie wypisuj klucza. Wymień wszystkie zmienione pliki i przypomnij mi, że klucz muszę jeszcze wymienić w panelu Supabase.",
    },
    builder: {
      en: "Security fix: a Supabase secret key is in the frontend code. Remove it from the frontend and use only the anon/publishable key in the browser. Move anything that needs admin access into a Supabase Edge Function that reads the key from Supabase secrets. Enable Row Level Security with per-user policies on every table. Don't show me the key. Then tell me which tables and policies you changed.",
      pl: "Poprawka bezpieczeństwa: w kodzie frontendu jest klucz sekretny Supabase. Usuń go z frontendu i w przeglądarce używaj tylko klucza anon/publishable. Wszystko, co potrzebuje uprawnień administratora, przenieś do Supabase Edge Function, która odczytuje klucz z sekretów Supabase. Włącz Row Level Security z zasadami dla każdego użytkownika na każdej tabeli. Nie pokazuj mi klucza. Potem napisz, które tabele i zasady zmieniłeś.",
    },
    agent: {
      en: "Fix a critical security issue: {file}:{line} contains a Supabase secret key ({format}) that ends up in the client bundle. 1) Remove it and every other occurrence (search the repo for sb_secret_ and service_role). 2) Client code must use only the publishable/anon key from env. 3) Move privileged operations to server-side code or a Supabase Edge Function that reads the secret key from server-only env. 4) Check that .env files with secrets are in .gitignore. 5) Build the app and search the build output for sb_secret_ and service_role to confirm the key is gone. Do not print the key. Remind me to rotate it in the Supabase dashboard.",
      pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} zawiera klucz sekretny Supabase ({format}), który trafia do paczki dla przeglądarki. 1) Usuń go i każde inne wystąpienie (przeszukaj repozytorium pod kątem sb_secret_ i service_role). 2) Kod klienta ma używać tylko klucza publishable/anon ze zmiennych środowiskowych. 3) Operacje wymagające uprawnień przenieś do kodu serwera lub Supabase Edge Function, która czyta klucz sekretny ze zmiennych dostępnych tylko na serwerze. 4) Sprawdź, czy pliki .env z sekretami są w .gitignore. 5) Zbuduj aplikację i przeszukaj wynik builda pod kątem sb_secret_ i service_role, żeby potwierdzić, że klucza już nie ma. Nie wypisuj klucza. Przypomnij mi, żeby wymienić go w panelu Supabase.",
    },
  },
  promptVariants: {
    source: {
      generic: {
        en: "{file} (line {line}) contains a Supabase secret key ({format}), and I'm not sure whether that file, or the values in it, end up in the browser. Remove the key from the code and read it from a server-only environment variable named SUPABASE_SECRET_KEY. If browser code or a build config that copies values into the app (Vite's define, Next.js's env, Expo's extra) uses it, switch that code to the publishable/anon key and move operations that need full access to a server-side function, for example a Supabase Edge Function. Never print the key. Tell me which files you changed and whether the key reached the browser.",
        pl: "Plik {file} (linia {line}) zawiera klucz sekretny Supabase ({format}) i nie wiem, czy ten plik albo zapisane w nim wartości trafiają do przeglądarki. Usuń klucz z kodu i odczytuj go ze zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie SUPABASE_SECRET_KEY. Jeśli używa go kod przeglądarki albo konfiguracja builda, która kopiuje wartości do aplikacji (define w Vite, env w Next.js, extra w Expo), przełącz ten kod na klucz publishable/anon, a operacje wymagające pełnego dostępu przenieś do funkcji po stronie serwera, np. Supabase Edge Function. Nigdy nie wypisuj klucza. Napisz, które pliki zmieniłeś i czy klucz trafiał do przeglądarki.",
      },
      builder: {
        en: "Security fix: a Supabase secret key is written directly in the code. Remove it from the code, use only the anon/publishable key in the frontend, and move anything that needs admin access into a Supabase Edge Function that reads the key from Supabase secrets. Make sure Row Level Security is enabled with per-user policies on every table. Don't show me the key. Then tell me what you changed.",
        pl: "Poprawka bezpieczeństwa: klucz sekretny Supabase jest wpisany bezpośrednio w kod. Usuń go z kodu, we frontendzie używaj tylko klucza anon/publishable, a wszystko, co potrzebuje uprawnień administratora, przenieś do Supabase Edge Function, która odczytuje klucz z sekretów Supabase. Upewnij się, że każda tabela ma włączone Row Level Security z zasadami dla każdego użytkownika. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} contains a Supabase secret key ({format}). 1) Work out whether it reaches the client bundle: check what imports {file} and config options that copy values into the bundle (Vite's define, Next.js's env, Expo's extra). 2) Replace the key with a read from a server-only env variable SUPABASE_SECRET_KEY; client code must use only the publishable/anon key, and privileged operations move to server-side code or a Supabase Edge Function. 3) Add the variable name without a value to .env.example and check that .env files are in .gitignore. 4) Search the repo for other occurrences of sb_secret_ and service_role with a command that prints only file names (e.g. grep -rl). Do not print the key. Tell me whether the key reached the client, and remind me to rotate it in the Supabase dashboard.",
        pl: "{file}:{line} zawiera klucz sekretny Supabase ({format}). 1) Ustal, czy trafia do paczki dla przeglądarki: sprawdź, co importuje {file}, i opcje konfiguracji, które kopiują wartości do paczki (define w Vite, env w Next.js, extra w Expo). 2) Zastąp klucz odczytem zmiennej środowiskowej SUPABASE_SECRET_KEY dostępnej tylko na serwerze; kod klienta ma używać tylko klucza publishable/anon, a operacje wymagające uprawnień przenieś do kodu serwera lub Supabase Edge Function. 3) Dopisz nazwę zmiennej bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. 4) Przeszukaj repozytorium pod kątem innych wystąpień sb_secret_ i service_role poleceniem, które wypisuje tylko nazwy plików (np. grep -rl). Nie wypisuj klucza. Napisz, czy klucz trafiał do klienta, i przypomnij mi, żeby wymienić go w panelu Supabase.",
      },
    },
    test: {
      generic: {
        en: "The test file {file} (line {line}) contains a Supabase secret key ({format}). Replace it with a read from an environment variable named SUPABASE_SECRET_KEY, or point the tests at a local Supabase instance. If it's clearly a made-up value, you may instead add a shipbelt-ignore comment on that line. Never print the key, and tell me if it looked like the key of a real project, so I can rotate it.",
        pl: "Plik testowy {file} (linia {line}) zawiera klucz sekretny Supabase ({format}). Zastąp go odczytem zmiennej środowiskowej o nazwie SUPABASE_SECRET_KEY albo skieruj testy na lokalną instancję Supabase. Jeśli to na pewno zmyślona wartość, możesz zamiast tego dodać w tej linii komentarz shipbelt-ignore. Nigdy nie wypisuj klucza i napisz mi, czy wyglądał na klucz prawdziwego projektu: wtedy go wymienię.",
      },
      builder: {
        en: "A test file contains a Supabase secret key. Replace it with a value read from the project's secrets (SUPABASE_SECRET_KEY) or with a mock. If it's clearly made up, add a shipbelt-ignore comment on that line instead. Don't show me the key.",
        pl: "Plik testowy zawiera klucz sekretny Supabase. Zastąp go wartością odczytywaną z sekretów projektu (SUPABASE_SECRET_KEY) albo mockiem. Jeśli to na pewno zmyślona wartość, dodaj zamiast tego w tej linii komentarz shipbelt-ignore. Nie pokazuj mi klucza.",
      },
      agent: {
        en: "{file}:{line} (a test file) contains a Supabase secret key ({format}). Replace it with a read from env (SUPABASE_SECRET_KEY) or run the tests against a local Supabase instance. If it's an obviously made-up fixture, build it at run time instead so it doesn't look like a real key, or add a shipbelt-ignore comment on that line. Do not print the key. If it could belong to a real project, remind me to rotate it in the Supabase dashboard.",
        pl: "{file}:{line} (plik testowy) zawiera klucz sekretny Supabase ({format}). Zastąp go odczytem zmiennej środowiskowej (SUPABASE_SECRET_KEY) albo uruchamiaj testy na lokalnej instancji Supabase. Jeśli to oczywiście zmyślone dane testowe, generuj je zamiast tego w czasie działania testu, żeby nie wyglądały jak prawdziwy klucz, albo dodaj w tej linii komentarz shipbelt-ignore. Nie wypisuj klucza. Jeśli klucz może należeć do prawdziwego projektu, przypomnij mi, żeby wymienić go w panelu Supabase.",
      },
    },
    server: {
      generic: {
        en: "{file} (line {line}) contains a hardcoded Supabase secret key ({format}). Move it to a server-only environment variable named SUPABASE_SECRET_KEY, read it from the environment instead, and make sure .env files are in .gitignore. Never print the key and do not expose it to client code.",
        pl: "Plik {file} (linia {line}) zawiera wpisany na sztywno klucz sekretny Supabase ({format}). Przenieś go do zmiennej środowiskowej dostępnej tylko na serwerze, o nazwie SUPABASE_SECRET_KEY, odczytuj go ze środowiska i upewnij się, że pliki .env są w .gitignore. Nigdy nie wypisuj klucza i nie udostępniaj go kodowi klienta.",
      },
      builder: {
        en: "Security fix: a Supabase secret key is written directly in the backend code. Store it in the project's secrets (for Edge Functions: Supabase secrets) and read it from there instead. Don't show me the key.",
        pl: "Poprawka bezpieczeństwa: klucz sekretny Supabase jest wpisany bezpośrednio w kod backendu. Zapisz go w sekretach projektu (dla Edge Functions: sekrety Supabase) i odczytuj go stamtąd. Nie pokazuj mi klucza.",
      },
      agent: {
        en: "{file}:{line} hardcodes a Supabase secret key ({format}). Replace it with a read from a server-only env variable (SUPABASE_SECRET_KEY), add the variable name to .env.example without a value, confirm .env is in .gitignore, and search the repo for other occurrences of sb_secret_ or service_role. Do not print the key.",
        pl: "{file}:{line} ma wpisany na sztywno klucz sekretny Supabase ({format}). Zastąp go odczytem zmiennej środowiskowej dostępnej tylko na serwerze (SUPABASE_SECRET_KEY), dopisz nazwę zmiennej bez wartości do .env.example, sprawdź, czy .env jest w .gitignore, i przeszukaj repozytorium pod kątem innych wystąpień sb_secret_ lub service_role. Nie wypisuj klucza.",
      },
    },
    "env-public": {
      generic: {
        en: "{variable} in {file} holds a Supabase secret key, and the {prefix} prefix makes my framework copy it into browser code. Rename it to SUPABASE_SECRET_KEY (no public prefix), use it only in server-side code, switch client code to the publishable/anon key, and make sure Row Level Security is enabled with per-user policies on every table. Never print the key.",
        pl: "Zmienna {variable} w pliku {file} zawiera klucz sekretny Supabase, a prefiks {prefix} sprawia, że framework kopiuje ją do kodu przeglądarki. Zmień jej nazwę na SUPABASE_SECRET_KEY (bez publicznego prefiksu), używaj jej tylko w kodzie serwera, w kodzie klienta przejdź na klucz publishable/anon i upewnij się, że każda tabela ma włączone Row Level Security z zasadami dla każdego użytkownika. Nigdy nie wypisuj klucza.",
      },
      agent: {
        en: "{file} defines {variable} with a Supabase secret key; the {prefix} prefix inlines it into the client bundle. 1) Rename it to SUPABASE_SECRET_KEY and update every server-side reference. 2) Remove every client-side reference and use the publishable/anon key there. 3) Rebuild and search the build output for sb_secret_ and service_role. Do not print the key. Remind me to rotate it in the Supabase dashboard.",
        pl: "Plik {file} definiuje {variable} z kluczem sekretnym Supabase; prefiks {prefix} wkleja go do paczki dla przeglądarki. 1) Zmień nazwę na SUPABASE_SECRET_KEY i popraw wszystkie odwołania w kodzie serwera. 2) Usuń wszystkie odwołania w kodzie klienta i użyj tam klucza publishable/anon. 3) Zbuduj aplikację ponownie i przeszukaj wynik pod kątem sb_secret_ i service_role. Nie wypisuj klucza. Przypomnij mi, żeby wymienić go w panelu Supabase.",
      },
    },
  },
  references: [
    { label: "Supabase: API keys", url: "https://supabase.com/docs/guides/api/api-keys" },
    { label: "Escape: vulnerabilities in 5,600+ vibecoded apps (2025)", url: "https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "env") {
        for (const entry of parseEnv(file.content)) {
          const prefix = publicPrefixOf(entry.name);
          if (!prefix) continue;
          for (const key of findSupabaseSecrets(entry.value)) {
            out.push(
              ctx.findingAt(file, entry.index + key.index, {
                ruleId: "supabase-secret-key",
                severity: "critical",
                variant: "env-public",
                length: key.value.length,
                maskValue: key.value,
                vars: { format: FORMAT[key.format as keyof typeof FORMAT], variable: entry.name, prefix },
              }),
            );
          }
        }
        continue;
      }
      const keys = findSupabaseSecrets(file.content);
      // A local file git ignores (a server bundle built from an ignored .env) is fine, as for hardcoded-secret.
      if (keys.length === 0 || isLocalOnly(ctx, file)) continue;
      const { severity, variant } = BY_PLACEMENT[placementOf(file)];
      for (const key of keys) {
        out.push(
          ctx.findingAt(file, key.index, {
            ruleId: "supabase-secret-key",
            severity,
            ...(variant ? { variant } : {}),
            length: key.value.length,
            maskValue: key.value,
            vars: { format: FORMAT[key.format as keyof typeof FORMAT] },
          }),
        );
      }
    }
    return out;
  },
};
