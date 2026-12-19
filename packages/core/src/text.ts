import type { Finding, FixPrompts, Lang, LocalizedText, Rule } from "./types.js";

/** Replace `{name}` placeholders. Unknown names are left as they are. */
export function fill(template: string, vars: Record<string, string>): string {
  return template.replace(/\{([a-zA-Z]+)\}/g, (whole, name: string) => (name in vars ? vars[name]! : whole));
}

export interface ResolvedFinding {
  finding: Finding;
  rule: Rule;
  title: string;
  what: string;
  impact: string;
  fix: string[];
  rotate?: string;
  prompts: { generic: string; builder: string; agent: string };
}

function pick(text: LocalizedText, lang: Lang): string {
  return text[lang] || text.en;
}

/** All texts of a finding in one language, with placeholders filled. */
export function resolveFinding(rule: Rule, finding: Finding, lang: Lang): ResolvedFinding {
  const variant = finding.variant ? rule.text.variants?.[finding.variant] : undefined;
  const promptVariant = finding.variant ? rule.promptVariants?.[finding.variant] : undefined;
  const vars = { file: finding.file, line: String(finding.line), secret: finding.secret ?? "", ...finding.vars };
  const text = { ...rule.text, ...variant };
  const prompts: FixPrompts = { ...rule.prompts, ...promptVariant };
  const rotate = text.rotate ? fill(pick(text.rotate, lang), vars) : undefined;
  return {
    finding,
    rule,
    title: fill(pick(text.title, lang), vars),
    what: fill(pick(text.what, lang), vars),
    impact: fill(pick(text.impact, lang), vars),
    fix: (text.fix[lang] ?? text.fix.en).map((step) => fill(step, vars)),
    ...(rotate ? { rotate } : {}),
    prompts: {
      generic: fill(pick(prompts.generic, lang), vars),
      builder: fill(pick(prompts.builder, lang), vars),
      agent: fill(pick(prompts.agent, lang), vars),
    },
  };
}
