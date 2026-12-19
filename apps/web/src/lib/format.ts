import { fill, type Lang } from "@shipbelt/core";

const numberFormats: Record<Lang, Intl.NumberFormat> = {
  en: new Intl.NumberFormat("en"),
  pl: new Intl.NumberFormat("pl"),
};

export function formatNumber(value: number, lang: Lang): string {
  return numberFormats[lang].format(value);
}

/** Text in plural forms: English uses one/other, Polish one/few/many. */
export type Plural = Partial<Record<Intl.LDMLPluralRule, string>> & { other: string };

const pluralRules: Record<Lang, Intl.PluralRules> = {
  en: new Intl.PluralRules("en"),
  pl: new Intl.PluralRules("pl"),
};

/** Pick the plural form for `count` and fill `{count}` and other placeholders. */
export function plural(forms: Plural, count: number, lang: Lang, vars: Record<string, string> = {}): string {
  const form = forms[pluralRules[lang].select(count)] ?? forms.other;
  return fill(form, { count: formatNumber(count, lang), ...vars });
}

export function megabytes(bytes: number): string {
  return String(Math.round(bytes / (1024 * 1024)));
}
