<p align="center">
  <img src="apps/web/public/favicon.svg" width="72" height="72" alt="">
</p>

<h1 align="center">shipbelt</h1>

<p align="center">
  <strong>Pas bezpieczeństwa dla aplikacji tworzonych z AI.</strong><br>
  Wyłapuje wycieki kluczy, otwarte bazy danych i inne błędy bezpieczeństwa w aplikacjach
  zbudowanych w Lovable, Bolt, v0, Replit, Cursorze czy Claude Code. Każdy problem tłumaczy
  prostym językiem i daje gotowy prompt, który wklejasz do swojego narzędzia AI, żeby go naprawić.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/shipbelt"><img src="https://img.shields.io/npm/v/shipbelt" alt="wersja w npm"></a>
  <a href="https://github.com/grhr0/shipbelt/actions/workflows/ci.yml"><img src="https://github.com/grhr0/shipbelt/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencja-MIT-blue" alt="licencja MIT"></a>
</p>

<p align="center">
  <a href="https://shipbelt.jakubnowak.eu/?lang=pl">Wypróbuj w przeglądarce</a> ·
  <a href="#szybki-start">Szybki start</a> ·
  <a href="#co-sprawdza">Co sprawdza</a> ·
  <a href="README.md">English</a>
</p>

---

Narzędzia AI pozwalają zbudować aplikację w jedno popołudnie. Popełniają też w kółko te same
błędy bezpieczeństwa: klucz sekretny w kodzie, który pobiera każdy odwiedzający, tabela w bazie,
którą może przeczytać każdy, reguły Firebase zostawione w trybie testowym. Takie błędy
ujawniły już dane prawdziwych użytkowników (zobacz [źródła](#źródła)).

shipbelt sprawdza projekt właśnie pod kątem tych błędów, zanim go opublikujesz. Jest celowo
mały: siedem sprawdzeń, które szukają problemów, które naprawdę zaszkodziły aplikacjom i które da
się wiarygodnie wykryć. Dzięki temu nie zasypuje Cię fałszywymi alarmami.

- **Prosty język, po polsku lub po angielsku.** Każde znalezisko mówi, co oznacza, co może się
  stać i jak to naprawić.
- **Napraw to swoim narzędziem AI.** Do każdego znaleziska są gotowe prompty dla Lovable, Bolt,
  v0 i Replit oraz dla Cursora, Claude Code i Copilota.
- **Wymień klucz.** Przy wyciekach shipbelt przypomina o kroku, który wszyscy pomijają: usunięcie
  klucza z kodu nie sprawia, że znów jest bezpieczny.
- **Prywatność od początku.** Twój kod nie opuszcza Twojego komputera. Żadnej telemetrii,
  żadnych zapytań sieciowych, żadnego konta.

## Szybki start

W folderze projektu:

```bash
npx shipbelt --lang pl
```

```text
✖ KRYTYCZNE  Klucz sekretny Supabase w kodzie przeglądarki
    src/lib/supabaseAdmin.ts:6
    │ "eyJhbGc…DZX6",

    Co to znaczy
    W pliku src/lib/supabaseAdmin.ts jest klucz Supabase z pełnym dostępem (service_role). …

    Co może się stać · Jak to naprawić · Wymień klucz · Prompt dla Twojego narzędzia AI
    …

✖ Znaleziono 6 problemów krytycznych i 2 ostrzeżenia w 15 sprawdzonych plikach.
  Napraw problemy krytyczne, zanim opublikujesz aplikację albo komuś wyślesz link.
```

Najpierw możesz wypróbować go na wbudowanym projekcie przykładowym (mała aplikacja z listą zadań,
z jednym przykładem każdego problemu; wszystkie klucze są fałszywe):

```bash
npx shipbelt --demo --lang pl
```

Pełny raport z promptami dla wszystkich narzędzi, jako strona HTML:

```bash
npx shipbelt --lang pl --format html --out raport-shipbelt.html
```

shipbelt sprawdza kod źródłowy **i wynik builda** (`dist/`, `build/`, `.next/static/` itp.),
bo to właśnie pobierają odwiedzający. Najpierw uruchom `npm run build`, żeby sprawdzić to,
co naprawdę trafi do ludzi. Paczki serwerowe w tych folderach shipbelt traktuje jak kod
serwera, więc klucz w nich jest zgłaszany najwyżej jako ostrzeżenie, a nie jako problem
krytyczny: `build/server/` i `dist/server/` (SvelteKit, React Router, Astro, Vite SSR),
folder `build/` w SvelteKit z `adapter-node`, w Remiksie i w React Routerze (poza tym, co
trafia do przeglądarek, np. `build/client/`), pliki, które skrypt z `package.json` uruchamia
w Node (`node dist/index.js`, `node build`), reszta folderu builda, w którym jest folder
`client/` albo `browser/` ze skryptami lub stylami, jeśli obok jest też folder `server/` albo
projekt korzysta z SvelteKit, Astro, Angular SSR, Remiksu lub React Routera (albo folderu
builda, który trzyma pliki dla przeglądarki w `public/`, w aplikacji na Expressie, Fastify
czy Hono), i wynik builda pakietu, który jest wyłącznie serwerem. Pliki, które strona
z builda wczytuje przez `<script src>` albo `<link rel="modulepreload">`, zawsze są
traktowane jak kod przeglądarki.

Pliki większe niż 5 MB nie są czytane, a jedno sprawdzenie czyta najwyżej 20 000 plików
(zależności, cache i obrazy się nie liczą). Każdy raport wymienia pominięte pliki
i informuje, jeśli shipbelt przerwał czytanie wcześniej, więc czysty wynik nigdy nie udaje
pełnego; przy większym projekcie sprawdź sam folder aplikacji. Ani jedno, ani drugie nie
zmienia kodu wyjścia.

### Bez terminala? Użyj wersji w przeglądarce

Otwórz **[shipbelt.jakubnowak.eu](https://shipbelt.jakubnowak.eu/?lang=pl)** i przeciągnij folder
projektu albo plik ZIP (np. z GitHuba: „Download ZIP”). Analiza działa w całości w Twojej
przeglądarce: strona nie może nawiązać żadnego połączenia sieciowego, więc nic nie jest wysyłane.

### GitHub Action

```yaml
# .github/workflows/shipbelt.yml
name: shipbelt
on: [push, pull_request]
permissions:
  contents: read
  security-events: write # żeby wyniki pojawiły się w zakładce Security
  actions: read # potrzebne tylko w prywatnych repozytoriach
jobs:
  shipbelt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: grhr0/shipbelt@v0
        with:
          lang: pl
          fail-on: critical # critical | warning | none
```

Zadanie kończy się błędem, gdy shipbelt znajdzie problem krytyczny. Raport pojawia się
w podsumowaniu zadania, a znaleziska w **Security → Code scanning**. Code scanning
w **prywatnym** repozytorium wymaga GitHub Code Security (część GitHub Advanced Security)
i uprawnienia `actions: read`; bez tego ustaw `sarif: "false"` (inaczej wysyłka skończy się
tylko ostrzeżeniem, a raport i tak jest w podsumowaniu zadania).

`@v0` zawsze wskazuje najnowsze wydanie `0.x` (przesuwa go każde wydanie poza wersjami
przedpremierowymi), a akcja uruchamia wersję shipbelt, z którą została wydana. Żeby przypiąć wszystko na stałe, użyj tagu wydania,
np. `grhr0/shipbelt@v0.1.0`.

| Wejście | Domyślnie | Znaczenie |
| --- | --- | --- |
| `path` | `.` | Folder do sprawdzenia, względem katalogu głównego repozytorium |
| `lang` | `en` | Język raportu: `en` albo `pl` |
| `fail-on` | `critical` | Od jakiego poziomu zadanie kończy się błędem: `critical`, `warning` albo `none` |
| `sarif` | `"true"` | Wysyłka wyników do code scanning (wymaga `security-events: write`; prywatne repozytoria także `actions: read` i GitHub Code Security) |
| `version` | wersja akcji | Wersja shipbelt z npm, np. `0.1.0`, albo `latest` |

Wyjścia: `exit-code` (`0` brak problemów na poziomie `fail-on` lub wyższym, `1` znaleziono
problemy, `2` sprawdzenie się nie odbyło, np. nie udało się pobrać shipbelt) i `sarif-file`.

## Co sprawdza

| Sprawdzenie | Waga | Czego szuka |
| --- | --- | --- |
| `supabase-secret-key` | krytyczne / ostrzeżenie | Klucza Supabase z pełnym dostępem (`sb_secret_…` lub `service_role`) w kodzie, który trafia do przeglądarki. Taki klucz omija Row Level Security. Publiczny klucz anon/publishable jest w porządku i nigdy nie jest zgłaszany. |
| `hardcoded-secret` | krytyczne / ostrzeżenie | Kluczy o rozpoznawalnym formacie wpisanych w kod albo konfigurację: OpenAI, Anthropic, OpenRouter, Groq, xAI, Google Gemini, klucze sekretne Stripe, tokeny GitHub, klucze AWS, SendGrid, Slack, Hugging Face, Replicate, Perplexity, Resend, klucze prywatne. |
| `public-env-secret` | krytyczne / ostrzeżenie | Sekretów w zmiennych, które frameworki kopiują do kodu przeglądarki (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` i innych), oraz ustawień builda, które kopiują tam zmienne wyglądające na sekrety (`define` i `envPrefix` w Vite, `env` w Next.js, `runtimeConfig.public` w Nuxt, `extra` w Expo). |
| `llm-key-in-browser` | krytyczne / ostrzeżenie | Wywołań API modeli językowych prosto z przeglądarki (`dangerouslyAllowBrowser: true`, klient SDK tworzony z kluczem, np. `new GoogleGenAI({ apiKey })`, bezpośrednie zapytania z kluczem), przez które klucz dostaje każdy odwiedzający. Klient SDK jest zgłaszany, gdy jego klucz jest wpisany w kod albo pochodzi z publicznej zmiennej; przy fladze i bezpośrednich zapytaniach, gdy nie widać, skąd pochodzi klucz (może to być klucz, który wpisuje każdy użytkownik), zgłasza tylko ostrzeżenie. |
| `supabase-rls` | krytyczne / ostrzeżenie | Tabel utworzonych w migracjach bez Row Level Security (albo z RLS wyłączonym później) oraz zasad, które pozwalają każdemu albo każdemu zalogowanemu zmienić każdy wiersz (`using (true)`, `auth.uid() is not null`), także zasad dla Storage. |
| `firebase-open-rules` | krytyczne / ostrzeżenie | Reguł Firestore, Storage i Realtime Database, które wpuszczają wszystkich (`if true`, brak warunku lub tryb testowy), także w plikach reguł wskazanych w `firebase.json`. |
| `env-file-exposed` | krytyczne / ostrzeżenie | Plików `.env` z sekretami, które są w repozytorium git albo nie są objęte `.gitignore`, oraz plików przykładowych (`.env.example`) z prawdziwymi kluczami. |

Sprawdzenie zgłasza problem jako **krytyczny**, gdy dotyczy on użytkowników (kod
przeglądarki, plik w repozytorium), a jako **ostrzeżenie**, gdy jest mniej pewny albo mniej
widoczny (kod tylko po stronie serwera, testy, plik, którego git jeszcze nie śledzi). Gdy
shipbelt nie potrafi ustalić, gdzie działa kod pliku (strona Next.js w routerze pages albo
wspólny moduł może działać i w przeglądarce, i na serwerze), klucz wpisany w ten plik i tak
jest problemem krytycznym, a raport zaznacza, że nie wiadomo, czy klucz trafia do
przeglądarki.

Każdy raport zawiera też listę **rzeczy do sprawdzenia ręcznie**, których nie da się wiarygodnie
ocenić, czytając pliki: czy użytkownicy widzą swoje dane nawzajem, czy endpointy API sprawdzają,
kto je wywołuje, Supabase Security Advisor, podatne zależności, prompt injection, nagłówki i CORS.

## Czym shipbelt nie jest

shipbelt to lista kontrolna przed startem, która czyta pliki, a nie test penetracyjny. Nie
uruchamia aplikacji, nie widzi tabel, zasad dostępu ani reguł utworzonych w panelu Supabase
lub Firebase i nie oceni, czy logika uprawnień jest poprawna. Czysty raport oznacza, że tych
siedmiu błędów nie znaleziono, a nie że aplikacja jest bezpieczna.

Żeby fałszywych alarmów było jak najmniej, shipbelt milczy tam, gdzie musiałby zgadywać:

- Czyta każdy plik osobno. Adres API AI w jednym pliku i klucz wysyłany do niego z innego
  (np. plik ze stałymi i moduł z wywołaniami API) mogą umknąć; `public-env-secret` i tak
  ostrzeże o publicznej zmiennej z kluczem.
- Bezpośrednie zapytania z przeglądarki rozpoznaje dla OpenAI, Anthropic, Google Gemini,
  Azure OpenAI, Groq, OpenRouter, Mistral, DeepSeek, xAI i Perplexity. Inne API AI wykryje
  tylko wtedy, gdy klucz ma znany format albo zmienna ma nazwę wyglądającą na sekret.
- Ustawienia, które kopiują zmienne do kodu przeglądarki, czyta w `vite.config`,
  `next.config`, `nuxt.config` i `app.config` Expo, ale nie w innych narzędziach (np.
  `DefinePlugin` w webpacku albo własne skrypty builda).
- Zna wiele nazw zmiennych z sekretami i formatów kluczy, ale nie wszystkie. W plikach
  przykładowych (`.env.example`) liczą się tylko wartości w formacie prawdziwych kluczy, a nie
  same nazwy.
- Rozpoznaje otwarty dostęp w typowych postaciach: `true` albo samo sprawdzenie logowania
  w zasadach Supabase oraz `if true`, brak warunku albo tryb testowy w regułach Firebase.
  Reguła Firebase, która wymaga tylko zalogowania (`request.auth != null`), nie jest
  zgłaszana, choć przechodzi ją każdy, kto może założyć konto, a warunków w rodzaju `1 = 1`
  ani funkcji pomocniczych w regułach Firestore, takich jak `isSignedIn()`, shipbelt nie
  ocenia.
- Bezpośrednie zapytania do API AI i tworzenie klienta SDK z kluczem (np.
  `new GoogleGenAI({ apiKey })`) sprawdza tylko w kodzie, o którym wie, że działa
  w przeglądarce. W pliku, który może działać też na serwerze, np. na stronie Next.js
  w routerze pages, ich nie zgłasza; klucz wpisany w taki plik i tak jest problemem
  krytycznym (`hardcoded-secret`), a `public-env-secret` i tak ostrzeże o publicznej
  zmiennej z kluczem.

Bez informacji z git (w wersji przeglądarkowej albo w folderze, który nie jest repozytorium
git) shipbelt nie widzi, co jest w repozytorium. Pliki `.env` ocenia wtedy tylko na
podstawie plików `.gitignore`: tych w sprawdzanym folderze (albo obok sprawdzanego pliku)
i w folderach nad nim, aż do folderu, w którym uruchamiasz shipbelt. Wersja przeglądarkowa
widzi tylko folder, który jej wskażesz, więc wskaż jej główny folder projektu. Gdy
`.gitignore` wyklucza plik `.env` z kluczami w prawdziwym formacie, shipbelt prosi, żeby
sprawdzić, czy plik nie trafił do repozytorium, zanim dodano tę regułę. CLI korzysta z gita
tylko wewnątrz repozytorium i tylko z tego, który znajdzie w `PATH`, nigdy z takiego, który
leży w sprawdzanym repozytorium albo w folderze `node_modules`.

## Opcje

```
shipbelt [folder] [opcje]

  folder                Folder (albo pojedynczy plik) do sprawdzenia (domyślnie bieżący)
  --demo                Wypróbuj na przykładowej aplikacji z fałszywymi kluczami
                        (oznacza też --fail-on none)
  --lang en|pl          Język raportu (domyślnie polski, jeśli system jest po polsku,
                        w przeciwnym razie angielski)
  --format <format>     text | markdown | html | json | sarif (domyślnie: text)
  --out <plik>          Zapisz raport do pliku i wypisz tylko podsumowanie
  --fail-on <poziom>    Zakończ z kodem 1 przy: critical | warning | none (domyślnie: critical)
  --rules <id>          Uruchom tylko te sprawdzenia, po przecinku (zobacz --list-rules)
  --list-rules          Wypisz sprawdzenia z opisem tego, czego szukają, i zakończ
  --no-color            Bez kolorów (także gdy ustawiono NO_COLOR albo wynik nie trafia do terminala)
  --quiet               Wypisz tylko linię podsumowania
  --version, --help
```

Kody wyjścia: `0` brak problemów na poziomie `--fail-on` lub wyższym, `1` znaleziono problemy,
`2` sprawdzenie się nie odbyło (błędna opcja, brak folderu lub brak dostępu do niego, nie da się
zapisać `--out` albo błąd wewnętrzny).

Raport JSON ma stały kształt, oznaczony identyfikatorem formatu
`"schema": "https://github.com/grhr0/shipbelt/schema/report-v1"` (to nazwa, a nie plik do
pobrania; kształt opisuje typ `JsonReport` w
[`packages/core/src/report/json.ts`](packages/core/src/report/json.ts)). Raport SARIF to SARIF
2.1.0, gotowy dla GitHub code scanning. Gdy shipbelt przerwie czytanie, raport JSON ma pole
`"truncated": true`, a raport SARIF powiadomienie z ostrzeżeniem. Każdy raport jest oznaczony
jako raport shipbelt (w raporcie tekstowym oznaczeniem jest tytuł w pierwszej linii), więc
zapisanie go w projekcie nie zmienia wyniku następnego sprawdzenia.

## Wyciszanie fałszywego alarmu

shipbelt bardzo stara się nie podnosić fałszywych alarmów, ale Ty znasz swój projekt lepiej.
Żeby wyciszyć znalezisko:

```js
const demoKey = "…"; // shipbelt-ignore

// shipbelt-ignore-next-line
const anotherOne = "…";
```

W HTML-u i w szablonach komponentów Vue, Svelte i Astro wpisz `<!-- shipbelt-ignore -->`,
a w JSX, w treści elementu (między jego znacznikiem otwierającym i zamykającym),
`{/* shipbelt-ignore */}`: zadziała każdy komentarz ze słowem `shipbelt-ignore` w linii
znaleziska. W linii, która ma 2000 lub więcej znaków (w zminifikowanym kodzie), liczy się
tylko komentarz na samym jej końcu albo `shipbelt-ignore-next-line` w linii powyżej.

Całe pliki i foldery pominiesz plikiem `.shipbeltignore` (składnia jak w `.gitignore`).
Pliki, które wyklucza, nie są sprawdzane, nie są wymieniane jako niesprawdzone i nie liczą
się do limitu 20 000 plików.

[Zgłoś problem](https://github.com/grhr0/shipbelt/issues), jeśli fałszywy alarm może trafić się
też innym, z wymyślonym kluczem, nigdy z prawdziwym.

## Prywatność

- CLI czyta pliki na Twoim komputerze i nie wykonuje żadnych zapytań sieciowych.
- Aplikacja webowa działa w przeglądarce z Content Security Policy `connect-src 'none'`:
  strona nie może niczego nigdzie wysłać.
- Klucze i hasła są w raportach zamaskowane (`sk-proj-AbCd…WxYz`,
  `postgresql://postgres:****@…`): klucze w znanym formacie, długie losowe tokeny, hasła
  w adresach URL i wartości ustawień o nazwach wskazujących na sekret, także zapisane jako
  wartość domyślna (`process.env.ADMIN_PASSWORD || "…"`) albo opcja wiersza poleceń
  (`--password …`, `curl -u user:…`). Po tych regułach maskowane jest też wszystko inne
  we fragmencie kodu, co samo w sobie wygląda na losowe: co najmniej 12 znaków, w których
  mieszają się trzy rodzaje spośród małych liter, wielkich liter, cyfr i symboli (także hasło
  z `.` albo `:` w środku), albo co najmniej 20 liter i cyfr o wysokiej entropii. Maskowane
  są więc też skróty kryptograficzne, identyfikatory UUID i dane w base64, a czasem także
  nazwa z cyframi (`SignRSAPKCS1v15`, częściej w Go). Tak samo maskowana jest treść reguł,
  którą cytują znaleziska dotyczące Firebase. Tego, co wygląda jak zwykły tekst, nadal nie da
  się od niego odróżnić: hasło złożone ze słów, wartość ze spacjami, wartość krótsza niż
  12 znaków (albo krótsza niż 20, jeśli ma tylko dwa rodzaje znaków, jak zapis szesnastkowy)
  i wartość podzielona na kawałki (`"…" + "…"`) albo zakodowana (`\u0041…`, hex) mogą się
  pokazać we fragmencie kodu obok znaleziska, np. w stałej o zmienionej nazwie
  w zminifikowanej paczce (`const Ye="…"`).
- Bez telemetrii, analityki i kont.

## Źródła

Sprawdzenia skupiają się na błędach opisanych w prawdziwych incydentach i badaniach:

- [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757): niewystarczające Row Level
  Security w projektach wygenerowanych w Lovable (Lovable je kwestionuje).
- [Wiz: ujawniona baza Moltbook](https://wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys):
  klucz Supabase w kodzie JavaScript przeglądarki w połączeniu z brakiem Row Level Security.
- [Wiz: najczęstsze zagrożenia w aplikacjach vibecodowanych](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps).
- [Escape: podatności w ponad 5600 aplikacjach tworzonych z AI](https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/).
- [GitGuardian: The State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/).
- [Supabase: klucze API](https://supabase.com/docs/guides/api/api-keys) i
  [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security).
- [Firebase: niebezpieczne reguły](https://firebase.google.com/docs/rules/insecure-rules).
- [Vite](https://vite.dev/guide/env-and-mode) i [Next.js](https://nextjs.org/docs/app/guides/environment-variables)
  o publicznych zmiennych środowiskowych.

## Współtworzenie

Zgłoszenia błędów, fałszywych alarmów i propozycje nowych sprawdzeń są mile widziane. Zobacz
[CONTRIBUTING.md](CONTRIBUTING.md) (po angielsku). Lukę bezpieczeństwa w samym shipbelt zgłoś
zgodnie z [SECURITY.md](SECURITY.md).

## Licencja

[MIT](LICENSE) © [Jakub Nowak](https://www.jakubnowak.eu)
