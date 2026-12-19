import type { Lang } from "@shipbelt/core";

const STORAGE_KEY = "shipbelt-lang";

export function isLang(value: unknown): value is Lang {
  return value === "en" || value === "pl";
}

/** `?lang=` first, then the last choice on this device, then the browser's language. */
export function initialLang(): Lang {
  const param = new URLSearchParams(window.location.search).get("lang");
  if (isLang(param)) return param;
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (isLang(stored)) return stored;
  } catch {
    // Storage can be blocked; the browser language decides then.
  }
  return (navigator.language || "").toLowerCase().startsWith("pl") ? "pl" : "en";
}

/** Remember the choice, and keep a `?lang=` in the address in step with it. */
export function rememberLang(lang: Lang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // Not fatal: the choice just won't be remembered.
  }
  const url = new URL(window.location.href);
  if (url.searchParams.has("lang")) {
    url.searchParams.set("lang", lang);
    window.history.replaceState(window.history.state, "", url);
  }
}
