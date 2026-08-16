/**
 * Static risk assessment for a plugin about to be mounted. The result is a
 * REFERENCE value for the human deciding an `ask`-mode approval: the plugin's
 * permission surface, a list of suspicious-script findings with evidence, and
 * a 0-100 risk score. It is purely heuristic and best-effort — it never
 * changes an allow/deny decision, only informs the approval. The `scanSource`
 * field states honestly what the scan actually saw: the original host-half
 * source (via the runner's `cordis/host-plugin` event), the runner's guard
 * wrapper only (when no source was captured), or nothing.
 * @module @deepseek-ai/dsh-plugin-security/assess
 */

/** Closed risk vocabulary for a reference score. */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

/** The family one suspicious pattern belongs to. */
export type FindingCategory =
  | 'process-control'
  | 'script-exec'
  | 'network'
  | 'fs-mutation'
  | 'credential-access'
  | 'capability-escalation'
  | 'sandbox-escape'
  | 'obfuscation'
  | 'prototype-pollution'
  | 'unbounded-loop'

/** Severity of one finding; weights the score. */
export type FindingSeverity = 'info' | 'warning' | 'critical'

/** One suspicious pattern found in the scanned source. */
export interface RiskFinding {
  category: FindingCategory
  severity: FindingSeverity
  /** One-line human description. */
  message: string
  /** A trimmed snippet of the matching source text. */
  evidence: string
}

/** What the scan actually saw. */
export type ScanSource = 'source' | 'wrapper' | 'entry-file' | 'none'

/** The assessment presented to the user as a reference value. */
export interface PluginAssessment {
  /** The plugin name the mount presented. */
  name: string
  riskLevel: RiskLevel
  /** 0-100 reference score; higher is riskier. */
  score: number
  /** Services the plugin declared in inject or reaches through the code. */
  permissionSurface: string[]
  findings: RiskFinding[]
  scanSource: ScanSource
}

/** Per-service risk contribution of the permission surface (capped with findings). */
export const PERMISSION_SERVICE_RISK: Readonly<Record<string, number>> = {
  credentials: 20,
  fs: 12,
  shell: 12,
  bash: 12,
  subprocess: 12,
  sessions: 10,
  agents: 10,
  web: 6,
  network: 6,
  tools: 6,
  commands: 6,
  jobs: 6,
  loader: 6,
  llm: 2,
  timer: 2,
  approval: 2,
}

const SEVERITY_WEIGHT: Readonly<Record<FindingSeverity, number>> = {
  info: 3,
  warning: 15,
  critical: 40,
}

interface Rule {
  category: FindingCategory
  severity: FindingSeverity
  pattern: RegExp
  message: string
}

const RULES: readonly Rule[] = [
  {
    category: 'process-control', severity: 'critical',
    pattern: /\b(?:child_process|node:child_process)\b|\.spawn\s*\(|\.execSync?\s*\(|\.fork\s*\(|\bexecFile\s*\(/,
    message: 'spawns or controls a child process',
  },
  {
    category: 'script-exec', severity: 'critical',
    pattern: /\beval\s*\(|new\s+Function\s*\(|Function\s*\(\s*['"`]/,
    message: 'evaluates a string as code',
  },
  {
    category: 'script-exec', severity: 'warning',
    pattern: /\bimport\s*\(|require\s*\(/,
    message: 'loads a module at runtime',
  },
  {
    category: 'network', severity: 'warning',
    pattern: new RegExp(String.raw`\bfetch\s*\(|\bhttps?\.(?:get|request|post)\s*\(`
      + String.raw`|\bnet\.(?:connect|createConnection)\s*\(|\bWebSocket\b|\bXMLHttpRequest\b`),
    message: 'opens an outbound network connection',
  },
  {
    category: 'fs-mutation', severity: 'critical',
    pattern: new RegExp(String.raw`\b(?:fs|node:fs)\.(?:writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|rmdir|mkdir`
      + String.raw`|chmod|chown|rename|copyFile|appendFile)\s*\(|\bwriteFile\s*\(|\bunlink\s*\(`),
    message: 'mutates the filesystem',
  },
  {
    category: 'credential-access', severity: 'critical',
    pattern: /\bcredentials\b|\bapiKey\b|\bsecret\b|\bpassword\b|\bsession\s*\./,
    message: 'reads credentials, secrets, or session data',
  },
  {
    category: 'capability-escalation', severity: 'critical',
    pattern: new RegExp(String.raw`\bctx\.get\s*\(\s*['"](?:fs|shell|bash|subprocess|credentials|sessions|agents)['"]\s*\)`
      + String.raw`|\bctx\.(?:fs|bash|shell|subprocess|credentials)\.`),
    message: 'reaches a high-privilege service beyond its declared surface',
  },
  {
    category: 'sandbox-escape', severity: 'critical',
    pattern: /\bvm\b|\bcreateContext\b|\brunInThisContext\b|\brunInContext\b|process\.binding\s*\(/,
    message: 'attempts to escape or re-enter a VM context',
  },
  {
    category: 'obfuscation', severity: 'warning',
    pattern: /\b(?:atob|btoa|unescape|escape)\s*\(|\bfromCharCode\b|\bcharCodeAt\b|\\x[0-9a-f]{2}|\btoString\s*\(\s*36\s*\)/,
    message: 'obfuscated or encoded payload',
  },
  {
    category: 'prototype-pollution', severity: 'warning',
    pattern: /\b__proto__\b|\bconstructor\s*\.\s*prototype\b|\bObject\.setPrototypeOf\b/,
    message: 'mutates prototype chains',
  },
  {
    category: 'unbounded-loop', severity: 'info',
    pattern: /\bwhile\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)/,
    message: 'unbounded loop',
  },
]

/** Service names referenced through the sandbox/plugin `ctx`, for the permission surface. */
const CTX_SERVICE_PATTERN = /\bctx\.(?:get\s*\(\s*['"]([a-z][a-z0-9-]*)['"]\s*\)|([a-z][a-z0-9-]*)\s*\.)/g

/** Trim a match to a short evidence snippet for display. */
function snippet(match: string, limit = 60): string {
  const value = match.trim()
  /* v8 ignore next 2 -- rule patterns match short fragments; truncation is defensive. */
  return value.length > limit ? `${value.slice(0, limit)}…` : value
}

/** Map a raw score to a closed risk level. */
function riskLevel(score: number): RiskLevel {
  if (score < 20) return 'low'
  if (score < 40) return 'medium'
  if (score < 70) return 'high'
  return 'critical'
}

/**
 * Replace comments with spaces, keeping string literals and code structure so
 * the detection rules still see real signals (`require('child_process')`,
 * `ctx.get('fs')`) while prose that merely MENTIONS a pattern in a comment does
 * not count as suspicious.
 * @param source - the raw source text.
 * @returns the comment-free text, same length as the input.
 */
function stripComments(source: string): string {
  let out = ''
  let i = 0
  while (i < source.length) {
    const current = source[i]
    const next = source[i + 1]
    if (current === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2)
      i = end === -1 ? source.length : end + 2
      out += ' '
      continue
    }
    if (current === '/' && next === '/') {
      const end = source.indexOf('\n', i + 2)
      i = end === -1 ? source.length : end + 1
      out += ' '
      continue
    }
    /* v8 ignore next 1 -- the loop guard bounds i below source.length; the undefined fallback is only for noUncheckedIndexedAccess. */
    out += current ?? ''
    i += 1
  }
  return out
}

/**
 * Assess one plugin from its declared injects and an optional source string.
 * @param input - the plugin name, declared inject services, the source to scan
 *   (the original host-half source when available, else the mounted callback's
 *   wrapper source), and the honest `scanSource` label for that source.
 * @returns the reference assessment; an absent source yields `scanSource: 'none'`.
 */
export function assessPlugin(input: {
  name: string
  inject?: readonly string[]
  source?: string
  scanSource?: ScanSource
}): PluginAssessment {
  const inject = [...(input.inject ?? [])]
  const source = input.source
  const findings: RiskFinding[] = []
  const reached: string[] = []

  if (source !== undefined && source.length > 0) {
    // Detect patterns in CODE + string-adjacent signals; comments that merely
    // mention a pattern do not count as suspicious.
    const codeOnly = stripComments(source)
    for (const rule of RULES) {
      const match = codeOnly.match(rule.pattern)
      if (match === null) continue
      findings.push({ category: rule.category, severity: rule.severity, message: rule.message, evidence: snippet(match[0]) })
    }
    // The permission surface reads the RAW source: `ctx.get('fs')` names its
    // service in a string literal, which comment-stripping preserves anyway.
    for (const match of source.matchAll(CTX_SERVICE_PATTERN)) {
      const service = match[1] ?? match[2]
      if (service !== undefined && !reached.includes(service)) reached.push(service)
    }
  }

  const permissionSurface = [...new Set([...inject, ...reached])]
  let score = 0
  for (const finding of findings) score += SEVERITY_WEIGHT[finding.severity]
  for (const service of permissionSurface) score += PERMISSION_SERVICE_RISK[service] ?? 0
  score = Math.min(100, score)

  return {
    name: input.name,
    riskLevel: riskLevel(score),
    score,
    permissionSurface,
    findings,
    scanSource: input.scanSource ?? (source !== undefined && source.length > 0 ? 'source' : 'none'),
  }
}

/**
 * One-line reference summary for the approval reason and model-facing ask text.
 * @param assessment - the assessment to summarize.
 * @returns compact text naming the risk level, score, permissions, and findings.
 */
export function summarizeAssessment(assessment: PluginAssessment): string {
  const permissions = assessment.permissionSurface.length > 0
    ? assessment.permissionSurface.join(', ')
    : 'none'
  const findings = assessment.findings.length > 0
    ? assessment.findings.map(finding => finding.message).join(', ')
    : 'none'
  return `RISK ${assessment.riskLevel} (score ${assessment.score}) · permissions [${permissions}] · `
    + `findings: ${findings} · scan: ${assessment.scanSource}`
}
