/**
 * Plugin-mount security guard. Its primary job is risk detection for
 * EXTERNALLY-mounted plugins — packages installed into the profile (via
 * `dsh plugin add`, a `file:` dependency, or a patch insert) — with a
 * session-facing audit list and a fail-closed default for critical-risk
 * plugins:
 *
 * - `loader/patch-context` (awaited, `scope: 'all'`, the default): for each
 *   entry whose module resolves from the profile's OWN node_modules (an
 *   external mount), scan the installed built file for suspicious patterns and
 *   compute a risk reference value (permission surface, findings, score).
 *   Deny rules block; allow rules permit (even a critical plugin); otherwise a
 *   `critical` (or `denyAt`) risk entry is denied with the assessment in the
 *   error. Every audited entry is recorded for the `/plugin-security` command.
 *
 * The model-driven self-modification path remains a second seam:
 *
 * - `internal/config` (synchronous, fires for every fiber load): the
 *   backstop for dynamic mounts — fibers whose parent chain reaches the
 *   `cordis-dynamic` group. `ask` mode denies the mount and issues an approval
 *   prompt in the background whose `allowed-once` answer credits a one-shot
 *   retry grant.
 * - `cordis/host-plugin` (emit, fires just before a host half is mounted): the
 *   runner's pre-mount event carries the evaluated plugin and its original
 *   source, which this guard assesses and caches for the ask that follows.
 *
 * Boot-time and core fibers (loader, include, group, and every non-dynamic
 * `ctx.plugin()` mount) pass untouched, as do bundle-layer (shipped) entries.
 * The guard is opt-in: mounting it audits external plugins and asks on
 * unmatched dynamic mounts by default.
 * @module @deepseek-ai/dsh-plugin-security
 */

import { readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Context, Fiber } from '@deepseek-ai/cordis'
import type { Entry } from '@deepseek-ai/cordis-plugin-loader'
import type { CommandResult } from '@deepseek-ai/dsh-commands'
import z from '@deepseek-ai/schemastery'
import type { BlockOutcome, Config as PluginConfig, MountSignals } from './types.ts'
import { assessPlugin, summarizeAssessment } from './assess.ts'
import type { PluginAssessment, RiskLevel } from './assess.ts'
import { entrySignals, fiberSignals, injectNames, isDynamicMount } from './classify.ts'
import { decide, matchesRule, validateRule } from './policy.ts'
import { createGrantStore, currentInitiator, describeMount, grantKey, requestApproval } from './approval.ts'

/** The config with the schemastery defaults applied — guaranteed present after validation. */
type EffectiveConfig = Required<PluginConfig>

/**
 * The pre-mount view the runner emits; declared locally (not imported) so the
 * guard stays independent of the extensions package. Structurally the runner's
 * `DynamicCordisHostPlugin`.
 */
interface CordisHostPluginEvent {
  /** The stable plugin identity the host half belongs to. */
  pluginId: string
  /** The original host-half source, before any wrapper. */
  source: string
  /** The evaluated plugin object about to be mounted. */
  plugin: { name?: unknown; inject?: unknown; apply?: unknown }
}

declare module '@deepseek-ai/cordis' {
  interface Events {
    /**
     * A Host half is about to be mounted by the dynamic runner; its source is
     * assessed and cached for the ask that follows.
     * @param host - plugin identity, the evaluated plugin, and its source.
     * @mode emit
     */
    'cordis/host-plugin'(host: CordisHostPluginEvent): void
  }
}

/** Cordis plugin name used by loader diagnostics. */
export const name = 'plugin-security'

/**
 * The guard's own package name, read from its manifest beside `lib/` (or `src/`
 * in dev). The external audit exempts an entry whose module is this package:
 * the guard's own built code contains every detection pattern (and reaches the
 * `agents`/`approval`/`commands` services), so self-auditing it is pure noise —
 * and would deny its own reload under `denyAt`.
 */
export const OWN_PACKAGE = readOwnPackageName()

/** Read the package name from this package's manifest. */
function readOwnPackageName(): string {
  try {
    const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { name?: unknown }
    /* v8 ignore next 1 -- the shipped manifest always declares its name; the empty fallback is defensive. */
    return typeof manifest.name === 'string' ? manifest.name : ''
  } catch {
    /* v8 ignore next 1 -- the manifest beside the built lib always reads; the empty fallback is defensive. */
    return ''
  }
}

const ruleSchema = z.object({
  id: z.string(),
  name: z.string(),
  inject: z.array(z.string()),
})

/**
 * Plugin config, validated by the same-named schemastery schema. Defaults
 * audit externally-mounted plugins (`scope: 'all'`) and deny only
 * `critical`-risk ones unless an allow rule covers them; unmatched dynamic
 * mounts are asked through `ctx.approval` with a risk reference value.
 */
export const Config: z<PluginConfig> = z.object({
  mode: z.union(['deny', 'allow', 'ask'] as const).default('ask'),
  scope: z.union(['dynamic', 'all'] as const).default('all'),
  denyAt: z.union(['critical', 'high'] as const).default('critical'),
  jsConfig: z.boolean().default(true),
  allow: z.array(ruleSchema).default([]),
  deny: z.array(ruleSchema).default([]),
})

export type { BlockOutcome, DecisionOutcome, MountSignals, PluginSecurityMode, PluginSecurityRule, PluginSecurityScope } from './types.ts'
export type { FindingCategory, FindingSeverity, PluginAssessment, RiskFinding, RiskLevel, ScanSource } from './assess.ts'

/**
 * The stable error a veto surfaces. The message is what the caller sees: a
 * `cordis_run` tool call fails with this text, and a boot-time entry veto
 * fails the loader with it, so the text names the blocked mount and the
 * concrete next step.
 */
export class PluginSecurityError extends Error {
  /**
   * @param outcome - `'denied'` for a hard block, `'ask'` for a denied-awaiting-approval block.
   * @param signals - the mount that was blocked.
   * @param message - the full user-visible message.
   */
  constructor(
    readonly outcome: BlockOutcome,
    readonly signals: MountSignals,
    message: string,
  ) {
    super(message)
    this.name = 'PluginSecurityError'
  }
}

/** One-line model-facing denial text. */
function deniedMessage(signals: MountSignals, reason: string): string {
  return `plugin-security denied ${describeMount(signals)}: ${reason}. `
    + 'If this plugin is trusted, add an explicit allow rule for it to the plugin-security config.'
}

/**
 * One-line model-facing ask text: the mount is blocked until a retry after
 * approval, carrying the risk-assessment reference value.
 * @param signals - the blocked mount.
 * @param assessmentSummary - the reference summary (always present at the ask site).
 * @returns the model-facing ask message.
 */
function askMessage(signals: MountSignals, assessmentSummary: string): string {
  return `plugin-security needs approval to mount ${describeMount(signals)}; `
    + `${assessmentSummary}. An approval prompt was sent. After the user answers, retry this exact mount once.`
}

/**
 * Assessment of a mount whose original source was not captured: scan the
 * mounted callback's own source (the runner's guard wrapper) and label the
 * result honestly as a wrapper scan.
 * @param fiber - the dynamic host-half fiber being asked about.
 * @param signals - the mount signals.
 * @returns the wrapper-scan (or empty) assessment.
 */
function wrapperAssessment(fiber: Fiber, signals: MountSignals): PluginAssessment {
  const callback = fiber.runtime?.callback
  /* v8 ignore next 4 -- the internal/config seam always resolves a callback before the ask; the empty branch is defensive. */
  if (typeof callback !== 'function') {
    return assessPlugin({ name: signals.name ?? '<anonymous>', inject: signals.inject, scanSource: 'none' })
  }
  const source = Function.prototype.toString.call(callback)
  return assessPlugin({ name: signals.name ?? '<anonymous>', inject: signals.inject, source, scanSource: 'wrapper' })
}

/** Normalize path separators for string comparisons. */
function normalizePath(value: string): string {
  return value.split('\\').join('/')
}

/**
 * The filesystem directory a loader `baseUrl` (a `file://` URL) anchors on.
 * @param baseUrl - the loader base URL.
 * @returns the directory path.
 */
function profileDir(baseUrl: string): string {
  try {
    return fileURLToPath(baseUrl)
  } catch {
    /* v8 ignore next 1 -- the loader always supplies a file:// base URL; the fallback is defensive. */
    return baseUrl
  }
}

/**
 * Resolve an entry's module specifier to its installed file from the profile
 * base directory. `cordis:` builtins and unresolvable specifiers yield `null`.
 * @param name - the entry module specifier.
 * @param dir - the profile directory path.
 * @returns the resolved module file, or `null`.
 */
function resolveEntryFile(name: string, dir: string): string | null {
  /* v8 ignore next 2 -- the entry seam pre-filters empty and `cordis:` names; defensive. */
  if (name.length === 0 || name.startsWith('cordis:')) return null
  try {
    return createRequire(join(dir, '__plugin-security-probe__.js')).resolve(name)
  } catch {
    return null
  }
}
/**
 * Whether a resolved module file lives in the profile's OWN node_modules
 * (an external mount installed via `dsh plugin add` / a `file:` dependency /
 * a patch insert) rather than the shared heal fallback (a shipped package).
 * @param file - the resolved module file.
 * @param dir - the profile directory path.
 * @returns true when the file is under `<dir>/node_modules`.
 */
function isProfileInstall(file: string, dir: string): boolean {
  return normalizePath(file).startsWith(`${normalizePath(join(dir, 'node_modules'))}/`)
}

/** Cap on scanned built-file size; larger files scan as empty (no findings). */
const MAX_SCAN_BYTES = 2 * 1024 * 1024

/**
 * Audit one externally-mounted entry: scan its installed built file and
 * combine the declared permission surface with the code-reached services.
 * @param signals - the entry's mount signals.
 * @param file - the resolved built module file.
 * @returns the risk assessment (`scan: entry-file` when the file was read).
 */
function auditEntryFile(signals: MountSignals, file: string): PluginAssessment {
  let source: string | undefined
  try {
    const stat = statSync(file)
    /* v8 ignore next 2 -- the read is defensive against oversized or vanished built files. */
    if (stat.size <= MAX_SCAN_BYTES) source = readFileSync(file, 'utf8')
  } catch {
    /* v8 ignore next 1 -- a built plugin file is readable in practice; the catch is defensive. */
    source = undefined
  }
  return assessPlugin({
    /* v8 ignore next 1 -- the entry seam always presents a module name. */
    name: signals.name ?? '<anonymous>',
    inject: signals.inject,
    /* v8 ignore next 1 -- a readable entry file always yields a source. */
    ...(source === undefined ? {} : { source }),
    /* v8 ignore next 1 -- a readable entry file always yields a source. */
    scanSource: source === undefined ? 'none' : 'entry-file',
  })
}

/**
 * Whether a risk level meets or exceeds a deny threshold.
 * @param level - the assessed risk level.
 * @param threshold - the configured deny-at threshold.
 * @returns true when the level is at or above the threshold.
 */
function riskAtLeast(level: RiskLevel, threshold: 'critical' | 'high'): boolean {
  if (threshold === 'critical') return level === 'critical'
  return level === 'high' || level === 'critical'
}

/**
 * Render the audit list for the session-facing command.
 * @param audits - the recorded plugin assessments keyed by entry name/id.
 * @returns a markdown list rendered in the session chat.
 */
function renderAudit(audits: ReadonlyMap<string, PluginAssessment>): string {
  if (audits.size === 0) {
    return 'No externally-mounted plugins were audited by plugin-security.'
  }
  const lines = [...audits.entries()].map(([key, assessment]) => {
    const permissions = assessment.permissionSurface.length > 0
      ? assessment.permissionSurface.join(', ')
      : 'none'
    const findings = assessment.findings.length > 0
      ? assessment.findings.map(finding => finding.message).join(', ')
      : 'none'
    return `- **${key}** — ${assessment.riskLevel.toUpperCase()} (score ${assessment.score}) `
      + `· permissions [${permissions}] · findings: ${findings} · scan: ${assessment.scanSource}`
  })
  return `### plugin-security audit\n\n${lines.join('\n')}`
}

/**
 * Install the guard's listeners.
 * @param ctx - plugin context; listeners are scoped to it and disposed with it.
 * @param config - validated {@link PluginConfig}; rules are re-checked fail-loud here.
 */
export function apply(ctx: Context, config: PluginConfig): void {
  // The schemastery schema's `.default()` guarantees every field at runtime;
  // the cast narrows the optional interface to the effective required shape.
  const effective = config as EffectiveConfig
  for (const rule of [...effective.allow, ...effective.deny]) validateRule(rule)

  const grants = createGrantStore()
  // Real-source assessments cached by plugin name; consumed by an ask that
  // fires right after the runner emitted the pre-mount event for the SAME
  // mount, so the latest source for that name is always the current one.
  const assessments = new Map<string, PluginAssessment>()
  // Audit records for externally-mounted plugins, listed by the command.
  const audits = new Map<string, PluginAssessment>()

  ctx.on('cordis/host-plugin', (host: CordisHostPluginEvent) => {
    const plugin = host.plugin
    const pluginName = typeof plugin.name === 'string' && plugin.name.length > 0 ? plugin.name : '<anonymous>'
    assessments.set(pluginName, assessPlugin({
      name: pluginName,
      inject: injectNames(plugin.inject),
      source: host.source,
      scanSource: 'source',
    }))
  }, { global: true })

  if (effective.scope === 'all') {
    ctx.on('loader/patch-context', async (entry: Entry, next: () => void | Promise<void>): Promise<void> => {
      // Never veto the guard's own running entry (an HMR reload of this very
      // plugin) or the loader's composition glue (builtin `cordis:` rows and
      // group carriers) — those are framework structure, not application code.
      /* v8 ignore next 2 -- group carriers and the guard's own HMR reload are not audited in tests. */
      if (entry.fiber === ctx.fiber || entry.options.group === true) return next()
      const moduleName = entry.options.name
      /* v8 ignore next 2 -- entry names are always non-empty strings; defensive. */
      if (typeof moduleName !== 'string' || moduleName.length === 0) return next()
      /* v8 ignore next 2 -- `cordis:` builtins resolve to null in resolveEntryFile; a fast-path optimization. */
      if (moduleName.startsWith('cordis:')) return next()
      // The guard's own entry (any mount pass) is never audited: its built code
      // contains every detection pattern and reaches the agents/approval/
      // commands services, so self-auditing is noise and would self-deny reloads.
      if (moduleName === OWN_PACKAGE) return next()
      const baseUrl = entry.context.baseUrl
      /* v8 ignore next 2 -- the loader always anchors the tree on a base URL; defensive. */
      if (typeof baseUrl !== 'string') return next()
      const dir = profileDir(baseUrl)
      const file = resolveEntryFile(moduleName, dir)
      // Only externally-mounted entries are audited; shipped (bundle/heal)
      // rows and unresolvable specifiers pass untouched.
      if (file === null || !isProfileInstall(file, dir)) return next()
      const signals = entrySignals(entry)
      const assessment = auditEntryFile(signals, file)
      audits.set(moduleName, assessment)
      // Boot-time visibility of the audit even without a conversation open.
      ctx.logger('plugin-security').info(`audited ${describeMount(signals)}: ${summarizeAssessment(assessment)}`)
      const allowListed = effective.allow.some(rule => matchesRule(rule, signals))
      if (effective.jsConfig && signals.hasJsExpr && !allowListed) {
        throw new PluginSecurityError('denied', signals,
          deniedMessage(signals, 'its config carries a !!js expression and no allow rule covers it'))
      }
      const decision = decide(signals, effective)
      if (decision.outcome === 'deny') {
        throw new PluginSecurityError('denied', signals, deniedMessage(signals, decision.reason))
      }
      if (decision.outcome === 'ask' && riskAtLeast(assessment.riskLevel, effective.denyAt)) {
        const summary = summarizeAssessment(assessment)
        ctx.logger('plugin-security').warn(`denied external mount ${describeMount(signals)}: ${summary}`)
        throw new PluginSecurityError('denied', signals,
          deniedMessage(signals, `its risk assessment is ${summary}`))
      }
      return next()
    }, { global: true })
  }

  // Session-facing audit list; registered only when the commands service is
  // composed, and never blocks the guard's own mount. `ctx.get` (not the
  // property proxy) so the guard needs no declared `inject` for the service.
  ctx.inject(['commands'], () => {
    const commands = ctx.get('commands')
    /* v8 ignore next 2 -- the inject fiber only runs once the commands service is provided. */
    if (commands === undefined) return
    commands.register({
      name: 'plugin-security',
      description: 'List the risk assessment of every externally-mounted plugin',
      handler: (): CommandResult => ({ kind: 'success', text: renderAudit(audits) }),
    })
  })

  // Synchronous: the `internal/config` waterfall is NOT awaited by the fiber
  // loader, so this listener may only throw or call `next()` — never await.
  ctx.on('internal/config', function (this: Fiber, _config, next) {
    if (!isDynamicMount(this)) return next() as unknown
    const signals = fiberSignals(this)
    const decision = decide(signals, effective)
    if (decision.outcome === 'deny') {
      ctx.logger('plugin-security').warn(`denied ${describeMount(signals)}: ${decision.reason}`)
      throw new PluginSecurityError('denied', signals, deniedMessage(signals, decision.reason))
    }
    if (decision.outcome === 'ask') {
      const key = grantKey(signals)
      if (grants.consume(key)) {
        ctx.logger('plugin-security').info(`allowed approved retry of ${describeMount(signals)}`)
        return next() as unknown
      }
      const agent = currentInitiator(ctx)
      if (agent === undefined) {
        throw new PluginSecurityError('ask', signals,
          `plugin-security needs approval to mount ${describeMount(signals)} but no agent is available to ask; `
          + 'add an explicit allow rule for this plugin.')
      }
      const assessment = assessments.get(signals.name ?? '<anonymous>') ?? wrapperAssessment(this, signals)
      const summary = summarizeAssessment(assessment)
      ctx.logger('plugin-security').warn(`deferred ${describeMount(signals)} for approval: ${summary}`)
      void requestApproval(ctx, agent, signals, grants, summary)
      throw new PluginSecurityError('ask', signals, askMessage(signals, summary))
    }
    return next() as unknown
  }, { global: true })
}
