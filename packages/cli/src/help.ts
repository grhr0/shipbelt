import { VERSION, type Lang } from "@shipbelt/core";

const HELP: Record<Lang, string> = {
  en: `shipbelt {version}
Finds leaked keys, open databases and other launch-day security mistakes in apps
built with AI tools (Lovable, Bolt, v0, Replit, Cursor, Claude Code …).

Usage
  shipbelt [folder] [options]      Scan a folder (default: the current one)
                                   or a single file
  shipbelt --demo                  Try it on a built-in sample app with fake keys

Options
  --lang en|pl          Report language (default: from your system, else English)
  --format <format>     text | markdown | html | json | sarif (default: text)
  --out <file>          Save the report to a file and print only a summary
  --fail-on <level>     Exit with code 1 on: critical | warning | none
                        (default: critical; with --demo: none)
  --rules <ids>         Run only these checks, comma-separated (see --list-rules)
  --list-rules          List the checks, with what each looks for, and exit
  --no-color            Plain output (also when NO_COLOR is set or the output isn't
                        a terminal)
  --quiet               Print only the summary line
  --version             Print the version
  --help                Show this help

Examples
  shipbelt
  shipbelt ./my-app --format html --out shipbelt-report.html
  shipbelt --format sarif --out shipbelt.sarif

Exit codes: 0 nothing at or above --fail-on, 1 problems found, 2 the check could not
run (bad option, missing or unreadable folder, unwritable --out or an internal error).
To silence a finding, add a "shipbelt-ignore" comment on its line.

shipbelt reads files only on your machine. Nothing is uploaded.
https://github.com/grhr0/shipbelt
`,
  pl: `shipbelt {version}
Znajduje wycieki kluczy, otwarte bazy danych i inne błędy bezpieczeństwa, które łatwo
przeoczyć przed publikacją aplikacji zbudowanej z AI (Lovable, Bolt, v0, Replit, Cursor,
Claude Code …).

Użycie
  shipbelt [folder] [opcje]        Sprawdź folder (domyślnie bieżący)
                                   albo pojedynczy plik
  shipbelt --demo                  Wypróbuj na przykładowej aplikacji (klucze są fałszywe)

Opcje
  --lang en|pl          Język raportu (domyślnie polski, jeśli system jest po polsku,
                        w przeciwnym razie angielski)
  --format <format>     text | markdown | html | json | sarif (domyślnie: text)
  --out <plik>          Zapisz raport do pliku i wypisz tylko podsumowanie
  --fail-on <poziom>    Zakończ z kodem 1 przy: critical | warning | none
                        (domyślnie: critical; z --demo: none)
  --rules <id>          Uruchom tylko te sprawdzenia, po przecinku (zobacz --list-rules)
  --list-rules          Wypisz sprawdzenia z opisem tego, czego szukają, i zakończ
  --no-color            Bez kolorów (także gdy ustawiono NO_COLOR albo wynik nie trafia
                        do terminala)
  --quiet               Wypisz tylko linię podsumowania
  --version             Wypisz wersję
  --help                Pokaż tę pomoc

Przykłady
  shipbelt
  shipbelt ./moja-aplikacja --format html --out raport-shipbelt.html
  shipbelt --format sarif --out shipbelt.sarif

Kody wyjścia: 0 brak problemów na poziomie --fail-on lub wyższym, 1 znaleziono problemy,
2 sprawdzenie się nie odbyło (błędna opcja, brak folderu lub brak dostępu do niego,
nie da się zapisać --out albo błąd wewnętrzny).
Żeby wyciszyć znalezisko, dodaj w jego linii komentarz "shipbelt-ignore".

shipbelt czyta pliki tylko na Twoim komputerze. Nic nie jest wysyłane.
https://github.com/grhr0/shipbelt
`,
};

export function helpText(lang: Lang): string {
  return HELP[lang].replace("{version}", VERSION);
}
