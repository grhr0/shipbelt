export * from "./types.js";
export { scan, hasFindingsAtLeast, lineColumn, excerptAt } from "./scan.js";
export { ignoreMatcher } from "./ignore-files.js";
export { RULES, ruleById } from "./rules/index.js";
export { resolveFinding, fill, type ResolvedFinding } from "./text.js";
export { UI, MANUAL_CHECKS, t, type ManualCheck } from "./i18n.js";
export {
  classifyFile,
  findProjectRoots,
  projectLayout,
  isShipbeltReport,
  shouldSkipPath,
  looksBinary,
  isEnvFile,
  isEnvTemplate,
  normalizePath,
  MAX_FILE_BYTES,
  SKIPPED_DIRS,
} from "./classify.js";
export {
  findProviderSecrets,
  findSupabaseKeys,
  findSupabaseSecrets,
  decodeJwtPayload,
  maskSecret,
  providerVars,
  PROVIDERS,
  entropy,
  isPlaceholder,
  knownPrefix,
  maskSensitive,
} from "./secrets.js";
export { parseEnv, publicPrefixOf, withoutPublicPrefix, looksSecretName, PUBLIC_ENV_PREFIXES } from "./env.js";
export { sampleProject, cleanSampleProject, createFake, k, SAMPLE_NAME, type Fake } from "./sample/index.js";

/** Version of the shipbelt engine. */
export { VERSION } from "./version.js";

// Report renderers (text, Markdown, HTML, JSON, SARIF).
export {
  renderText,
  renderMarkdown,
  renderHtml,
  renderJson,
  renderSarif,
  jsonReport,
  sarifReport,
  genericRuleTitle,
  ruleSummary,
  summaryLine,
  summarySentence,
  failedCheckLine,
  groupFindings,
  sanitize,
  countBySeverity,
  JSON_SCHEMA,
  MARKDOWN_MARKER,
  type FindingGroup,
  type Gaps,
  type UnreadFile,
  type TextOptions,
  type MarkdownOptions,
  type HtmlOptions,
  type JsonOptions,
  type JsonReport,
  type JsonFinding,
  type SarifOptions,
  type Counts,
} from "./report/index.js";
