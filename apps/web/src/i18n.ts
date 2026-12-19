/**
 * Texts that belong to the web app only. Finding texts, severities, the manual checks
 * and other shared strings come from @shipbelt/core (`UI`, `MANUAL_CHECKS`, `resolveFinding`).
 * Polish uses the informal "ty" form, like the reports.
 */
import type { Lang, LocalizedText } from "@shipbelt/core";
import type { Plural } from "./lib/format";

type PluralText = Record<Lang, Plural>;

export const APP = {
  meta: {
    title: {
      en: "shipbelt: a seatbelt for shipping vibecoded apps",
      pl: "shipbelt: pas bezpieczeństwa dla aplikacji tworzonych z AI",
    },
  },
  skipLink: { en: "Skip to content", pl: "Przejdź do treści" },
  homeLabel: { en: "shipbelt, start page", pl: "shipbelt, strona główna" },
  language: { en: "Language", pl: "Język" },
  languageNames: {
    en: { en: "English", pl: "angielski" },
    pl: { en: "Polish", pl: "polski" },
  },

  hero: {
    eyebrow: {
      en: "Free and open source · runs in your browser",
      pl: "Darmowy i open source · działa w przeglądarce",
    },
    lead: {
      en: "Drop in your project and shipbelt finds the security mistakes AI app builders make most often: leaked keys, Supabase tables without Row Level Security, open Firebase rules and AI keys exposed in the browser.",
      pl: "Wrzuć swój projekt, a shipbelt znajdzie błędy bezpieczeństwa, które narzędzia AI popełniają najczęściej: ujawnione klucze, tabele Supabase bez Row Level Security, otwarte reguły Firebase i klucze AI dostępne w przeglądarce.",
    },
    tools: {
      en: "For projects made with Lovable, Bolt, v0, Replit, Cursor or Claude Code.",
      pl: "Dla projektów zrobionych w Lovable, Bolt, v0, Replit, Cursorze albo Claude Code.",
    },
  },

  drop: {
    label: { en: "Scan your project", pl: "Sprawdź swój projekt" },
    title: { en: "Drop your project folder or ZIP here", pl: "Upuść tutaj folder projektu albo plik ZIP" },
    titleTouch: { en: "Choose your project folder or ZIP", pl: "Wybierz folder projektu albo plik ZIP" },
    active: { en: "Drop it to start the check", pl: "Upuść, żeby zacząć sprawdzanie" },
    or: { en: "or", pl: "albo" },
    chooseFolder: { en: "Choose a folder", pl: "Wybierz folder" },
    chooseZip: { en: "Choose a ZIP", pl: "Wybierz plik ZIP" },
    browserUpload: {
      en: "If your browser asks to “upload” them, that only lets this page read the files.",
      pl: "Jeśli przeglądarka zapyta o „przesłanie” plików, to tylko pozwala tej stronie je przeczytać.",
    },
    hint: {
      en: "Works with a ZIP from Lovable, Bolt, v0, Replit or GitHub’s “Download ZIP”. node_modules, .git and images are skipped.",
      pl: "Działa z ZIP-em z Lovable, Bolt, v0, Replit albo z GitHuba („Download ZIP”). Foldery node_modules i .git oraz obrazki są pomijane.",
    },
  },

  sample: {
    button: { en: "Try it on a sample project", pl: "Wypróbuj na przykładowym projekcie" },
    note: {
      en: "A small to-do app with deliberate mistakes. All its keys are fake.",
      pl: "Mała aplikacja z listą zadań, z celowo wprowadzonymi błędami. Wszystkie jej klucze są fałszywe.",
    },
  },

  privacy: {
    title: { en: "Your code stays on your device", pl: "Twój kod zostaje na Twoim urządzeniu" },
    proof: {
      en: "This page's security policy blocks every network connection (connect-src 'none'), and the code is open source, so you can check.",
      pl: "Polityka bezpieczeństwa tej strony blokuje wszystkie połączenia sieciowe (connect-src 'none'), a kod jest otwarty, więc możesz to sprawdzić.",
    },
  },

  how: {
    title: { en: "How it works", pl: "Jak to działa" },
    steps: [
      {
        title: { en: "Drop your project", pl: "Wrzuć projekt" },
        body: {
          en: "A folder or a ZIP. Before reading anything, shipbelt skips node_modules, .git, images and lock files.",
          pl: "Folder albo ZIP. Zanim cokolwiek przeczyta, shipbelt pomija node_modules, .git, obrazki i pliki takie jak package-lock.json.",
        },
      },
      {
        title: { en: "It checks the files on your device", pl: "Sprawdza pliki na Twoim urządzeniu" },
        body: {
          en: "The checks look for mistakes that have exposed real apps' data. When a check isn't sure, it stays quiet or says so.",
          pl: "Sprawdzenia szukają błędów, przez które wyciekały dane prawdziwych aplikacji. Gdy sprawdzenie nie ma pewności, milczy albo mówi o tym wprost.",
        },
      },
      {
        title: { en: "Fix it with your AI tool", pl: "Napraw z pomocą AI" },
        body: {
          en: "Every finding explains the risk in plain words and gives you a prompt to paste into Lovable, Bolt, v0, Replit, Cursor, Claude Code or Copilot.",
          pl: "Każdy wynik wyjaśnia ryzyko prostymi słowami i daje prompt do wklejenia w Lovable, Bolt, v0, Replit, Cursorze, Claude Code albo Copilocie.",
        },
      },
    ],
  },

  checks: {
    title: { en: "What it checks", pl: "Co sprawdza" },
    items: {
      "supabase-secret-key": {
        en: "Supabase keys with full access (sb_secret_ or service_role) in code that reaches the browser.",
        pl: "Klucze Supabase z pełnym dostępem (sb_secret_ albo service_role) w kodzie, który trafia do przeglądarki.",
      },
      "hardcoded-secret": {
        en: "API keys written into code: OpenAI, Anthropic, Stripe, GitHub, AWS and more.",
        pl: "Klucze API wpisane w kod: OpenAI, Anthropic, Stripe, GitHub, AWS i inne.",
      },
      "public-env-secret": {
        en: "Secrets in variables that get copied into browser code, like NEXT_PUBLIC_ or VITE_.",
        pl: "Sekrety w zmiennych kopiowanych do kodu przeglądarki, np. NEXT_PUBLIC_ albo VITE_.",
      },
      "llm-key-in-browser": {
        en: "AI APIs called straight from the browser, which hands your key to every visitor.",
        pl: "API modeli AI wywoływane prosto z przeglądarki, co daje Twój klucz każdemu odwiedzającemu.",
      },
      "supabase-rls": {
        en: "Supabase tables without Row Level Security, and policies that let anyone change every row.",
        pl: "Tabele Supabase bez Row Level Security i zasady, które pozwalają każdemu zmieniać wszystkie wiersze.",
      },
      "firebase-open-rules": {
        en: "Firebase rules that let everyone read or write, such as test mode.",
        pl: "Reguły Firebase, które pozwalają każdemu czytać lub zapisywać, np. tryb testowy.",
      },
      "env-file-exposed": {
        en: ".env files with secrets that could end up in your repository.",
        pl: "Pliki .env z sekretami, które mogą trafić do repozytorium.",
      },
    } as Record<string, LocalizedText>,
    intro: {
      en: "The list is short on purpose: only problems that have hurt real apps and can be found reliably, so you aren't buried in false alarms.",
      pl: "Lista jest krótka celowo: tylko problemy, które zaszkodziły prawdziwym aplikacjom i które da się wiarygodnie wykryć, żeby nie zasypywać Cię fałszywymi alarmami.",
    },
  },

  tools: {
    title: { en: "Also in your terminal and CI", pl: "Także w terminalu i w CI" },
    cliBody: {
      en: "Run the same checks in your project folder, or try them on the sample project first. Add --lang pl for a report in Polish.",
      pl: "Uruchom te same sprawdzenia w folderze projektu albo najpierw wypróbuj je na przykładowym projekcie. Dodaj --lang pl, żeby dostać raport po polsku.",
    },
    actionBody: {
      en: "Save this as .github/workflows/shipbelt.yml. The job fails on critical problems and the report appears in the job summary. Findings also show up in Security → Code scanning, which on private repositories needs GitHub Code Security: without it, set sarif: \"false\".",
      pl: "Zapisz to jako .github/workflows/shipbelt.yml. Zadanie kończy się błędem przy krytycznych problemach, a raport pojawia się w podsumowaniu zadania. Wyniki trafiają też do zakładki Security → Code scanning, która w prywatnych repozytoriach wymaga GitHub Code Security: bez niego ustaw sarif: \"false\".",
    },
    copyCommand: { en: "Copy command", pl: "Kopiuj polecenie" },
    copySnippet: { en: "Copy snippet", pl: "Kopiuj fragment" },
  },

  status: {
    collecting: { en: "Looking through the folder…", pl: "Przeglądam folder…" },
    found: {
      en: { one: "{count} file found", other: "{count} files found" },
      pl: { other: "Znalezione pliki: {count}" },
    } satisfies PluralText,
    sample: { en: "Loading the sample project…", pl: "Wczytuję przykładowy projekt…" },
    reading: { en: "Reading files…", pl: "Czytam pliki…" },
    unzipping: { en: "Unpacking the ZIP…", pl: "Rozpakowuję ZIP…" },
    scanning: { en: "Checking the files…", pl: "Sprawdzam pliki…" },
    progress: { en: "{done} of {total}", pl: "{done} z {total}" },
    cancel: { en: "Cancel", pl: "Anuluj" },
    local: { en: "Working only in this tab. Nothing is uploaded.", pl: "Wszystko dzieje się w tej karcie. Nic nie jest wysyłane." },
    /** `{summary}` is the report's own summary sentence, with correct plural forms. */
    done: { en: "Check finished. {summary}", pl: "Sprawdzanie zakończone. {summary}" },
    cancelled: { en: "Check cancelled.", pl: "Sprawdzanie anulowane." },
  },

  errors: {
    title: { en: "That didn't work", pl: "Nie udało się" },
    "not-zip": {
      en: "This file doesn't look like a ZIP archive, or the archive is damaged. Try choosing the project folder instead.",
      pl: "Ten plik nie wygląda na archiwum ZIP albo archiwum jest uszkodzone. Spróbuj wybrać folder projektu.",
    },
    "zip-too-large": {
      en: "This ZIP is {size} MB. In the browser, shipbelt opens ZIPs up to {max} MB. Unpack it and choose the folder, or run npx shipbelt in the project folder.",
      pl: "Ten ZIP ma {size} MB. W przeglądarce shipbelt otwiera pliki ZIP do {max} MB. Rozpakuj go i wybierz folder albo uruchom npx shipbelt w folderze projektu.",
    },
    empty: {
      en: "No files to check were found. shipbelt reads source code, configuration and build output; images, node_modules and .git are skipped.",
      pl: "Nie znaleziono plików do sprawdzenia. shipbelt czyta kod źródłowy, konfigurację i wynik builda; obrazki, node_modules i .git są pomijane.",
    },
    archive: {
      en: "shipbelt can only open ZIP archives here. Unpack this archive and choose the project folder, or make a ZIP of it.",
      pl: "shipbelt otwiera tutaj tylko archiwa ZIP. Rozpakuj to archiwum i wybierz folder projektu albo spakuj go do ZIP-a.",
    },
    "nested-zip": {
      en: "This ZIP only holds another archive. Unpack it and choose the project folder, or choose the inner ZIP.",
      pl: "Ten ZIP zawiera tylko inne archiwum. Rozpakuj go i wybierz folder projektu albo wybierz wewnętrzny ZIP.",
    },
    failed: {
      en: "Something went wrong during the check. Your files didn't leave this tab. Try again, or run npx shipbelt in the project folder.",
      pl: "Coś poszło nie tak podczas sprawdzania. Twoje pliki nie opuściły tej karty. Spróbuj ponownie albo uruchom npx shipbelt w folderze projektu.",
    },
  },

  results: {
    project: { en: "Project", pl: "Projekt" },
    sampleName: {
      en: "Sample project “{name}” (all keys are fake)",
      pl: "Przykładowy projekt „{name}” (wszystkie klucze są fałszywe)",
    },
    unnamed: { en: "Your project", pl: "Twój projekt" },
    scanAnother: { en: "Check another project", pl: "Sprawdź inny projekt" },
    critical: { en: "Critical", pl: "Krytyczne" },
    warnings: { en: "Warnings", pl: "Ostrzeżenia" },
    files: { en: "Files checked", pl: "Sprawdzone pliki" },
    checksRun: {
      en: { one: "{count} check ran", other: "{count} checks ran" },
      pl: { one: "{count} sprawdzenie", few: "{count} sprawdzenia", many: "{count} sprawdzeń", other: "{count} sprawdzenia" },
    } satisfies PluralText,
    criticalHint: {
      en: "Fix these before you launch or share the link.",
      pl: "Napraw to, zanim opublikujesz aplikację albo udostępnisz link.",
    },
    warningHint: {
      en: "Worth a look: shipbelt isn't sure these are a problem.",
      pl: "Warto sprawdzić: shipbelt nie ma pewności, czy to problem.",
    },
    toFix: { en: "To fix", pl: "Do naprawienia" },
    backToList: { en: "Back to the list", pl: "Wróć do listy" },
    cleanTitle: { en: "No problems found", pl: "Nie znaleziono problemów" },
    downloads: { en: "Download the report", pl: "Pobierz raport" },
    downloadsHint: {
      en: "The file is created in this tab. Keys stay masked.",
      pl: "Plik powstaje w tej karcie. Klucze pozostają zamaskowane.",
    },
    notesTitle: { en: "Not everything was read", pl: "Nie wszystko zostało przeczytane" },
    truncated: {
      en: "The project has more than {max} files worth reading, so shipbelt checked the first {max}. To check everything, choose a smaller folder, such as just your app's folder (npx shipbelt has the same limit).",
      pl: "Projekt ma ponad {max} plików do przeczytania, więc shipbelt sprawdził pierwsze {max}. Żeby sprawdzić wszystko, wybierz mniejszy folder, np. sam folder aplikacji (npx shipbelt ma ten sam limit).",
    },
    tooLarge: {
      en: { one: "{count} file larger than {mb} MB was skipped.", other: "{count} files larger than {mb} MB were skipped." },
      pl: {
        one: "Pominięto {count} plik większy niż {mb} MB.",
        few: "Pominięto {count} pliki większe niż {mb} MB.",
        many: "Pominięto {count} plików większych niż {mb} MB.",
        other: "Pominięto {count} pliku większego niż {mb} MB.",
      },
    } satisfies PluralText,
    capped: {
      en: "shipbelt stopped reading after {mb} MB of files; the rest was skipped.",
      pl: "shipbelt przestał czytać po {mb} MB plików; resztę pominął.",
    },
    zipSkipped: {
      en: {
        one: "{count} file in the ZIP couldn't be unpacked safely (encrypted, unusual compression or a size that didn't match) and was skipped.",
        other: "{count} files in the ZIP couldn't be unpacked safely (encrypted, unusual compression or a size that didn't match) and were skipped.",
      },
      pl: {
        one: "Pominięto {count} plik z ZIP-a, którego nie dało się bezpiecznie rozpakować (szyfrowanie, nietypowa kompresja albo niezgodny rozmiar).",
        few: "Pominięto {count} pliki z ZIP-a, których nie dało się bezpiecznie rozpakować (szyfrowanie, nietypowa kompresja albo niezgodny rozmiar).",
        many: "Pominięto {count} plików z ZIP-a, których nie dało się bezpiecznie rozpakować (szyfrowanie, nietypowa kompresja albo niezgodny rozmiar).",
        other: "Pominięto {count} pliku z ZIP-a, którego nie dało się bezpiecznie rozpakować.",
      },
    } satisfies PluralText,
    unreadable: {
      en: { one: "{count} file couldn't be read.", other: "{count} files couldn't be read." },
      pl: {
        one: "Nie udało się przeczytać {count} pliku.",
        few: "Nie udało się przeczytać {count} plików.",
        many: "Nie udało się przeczytać {count} plików.",
        other: "Nie udało się przeczytać {count} pliku.",
      },
    } satisfies PluralText,
    code: { en: "Code", pl: "Kod" },
    masked: { en: "The key is masked here.", pl: "Klucz jest tu zamaskowany." },
    promptHint: {
      en: "Paste it into your AI tool. It never includes your key.",
      pl: "Wklej go do swojego narzędzia AI. Nigdy nie zawiera Twojego klucza.",
    },
    copyFailed: { en: "Select the text and copy it", pl: "Zaznacz tekst i skopiuj go" },
  },

  footer: {
    disclaimer: {
      en: "shipbelt is a pre-launch checklist that reads files, not a penetration test. A clean report means these mistakes weren't found, not that the app is secure.",
      pl: "shipbelt to lista kontrolna przed startem, która czyta pliki, a nie test penetracyjny. Czysty raport oznacza, że tych błędów nie znaleziono, a nie że aplikacja jest bezpieczna.",
    },
    github: { en: "Source on GitHub", pl: "Kod na GitHubie" },
    npm: { en: "npm package", pl: "Pakiet npm" },
    madeBy: { en: "Made by Jakub Nowak", pl: "Autor: Jakub Nowak" },
    license: { en: "MIT license", pl: "Licencja MIT" },
    noTracking: { en: "No cookies, no analytics.", pl: "Bez ciasteczek i analityki." },
  },
};

export const LINKS = {
  github: "https://github.com/grhr0/shipbelt",
  npm: "https://www.npmjs.com/package/shipbelt",
  author: "https://www.jakubnowak.eu",
  license: "https://github.com/grhr0/shipbelt/blob/main/LICENSE",
} as const;

/** Shown with a copy button each: scan the current folder, and try the sample project. */
export const CLI_COMMANDS = ["npx shipbelt", "npx shipbelt --demo"] as const;

export const ACTION_FILE = ".github/workflows/shipbelt.yml";

/** The workflow behind "Copy snippet", in the page's language (the report language follows it). */
export function actionSnippet(lang: Lang): string {
  const comments =
    lang === "pl"
      ? { security: "do wyników w zakładce Security", private: "tylko w prywatnych repozytoriach", lang: "albo en", failOn: "critical | warning | none" }
      : { security: "to show findings in the Security tab", private: "only needed in private repositories", lang: "or pl", failOn: "critical | warning | none" };
  return `name: shipbelt
on: [push, pull_request]
permissions:
  contents: read
  security-events: write # ${comments.security}
  actions: read # ${comments.private}
jobs:
  shipbelt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: grhr0/shipbelt@v0
        with:
          lang: ${lang} # ${comments.lang}
          fail-on: critical # ${comments.failOn}
`;
}

/** Pick the text in the current language. */
export function tr(text: LocalizedText, lang: Lang): string {
  return text[lang] || text.en;
}
