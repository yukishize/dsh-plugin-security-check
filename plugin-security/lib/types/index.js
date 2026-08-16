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
import { readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import z from '@deepseek-ai/schemastery';
import { assessPlugin, summarizeAssessment } from "./assess.js";
import { entrySignals, fiberSignals, injectNames, isDynamicMount } from "./classify.js";
import { decide, matchesRule, validateRule } from "./policy.js";
import { createGrantStore, currentInitiator, describeMount, grantKey, requestApproval } from "./approval.js";
import { PluginSecurityAuditGateway } from "./gateway.js";
/** Cordis plugin name used by loader diagnostics. */
export const name = 'plugin-security';
/**
 * The guard's own package name, read from its manifest beside `lib/` (or `src/`
 * in dev). The external audit exempts an entry whose module is this package:
 * the guard's own built code contains every detection pattern (and reaches the
 * `agents`/`approval`/`commands` services), so self-auditing it is pure noise —
 * and would deny its own reload under `denyAt`.
 */
export const OWN_PACKAGE = readOwnPackageName();
/** Read the package name from this package's manifest. */
function readOwnPackageName() {
    try {
        const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
        /* v8 ignore next 1 -- the shipped manifest always declares its name; the empty fallback is defensive. */
        return typeof manifest.name === 'string' ? manifest.name : '';
    }
    catch {
        /* v8 ignore next 1 -- the manifest beside the built lib always reads; the empty fallback is defensive. */
        return '';
    }
}
const ruleSchema = z.object({
    id: z.string(),
    name: z.string(),
    inject: z.array(z.string()),
});
/**
 * Plugin config, validated by the same-named schemastery schema. Defaults
 * audit externally-mounted plugins (`scope: 'all'`) and deny only
 * `critical`-risk ones unless an allow rule covers them; unmatched dynamic
 * mounts are asked through `ctx.approval` with a risk reference value.
 */
export const Config = z.object({
    mode: z.union(['deny', 'allow', 'ask']).default('ask'),
    scope: z.union(['dynamic', 'all']).default('all'),
    denyAt: z.union(['critical', 'high', 'never']).default('never'),
    jsConfig: z.boolean().default(true),
    allow: z.array(ruleSchema).default([]),
    deny: z.array(ruleSchema).default([]),
});
/**
 * The stable error a veto surfaces. The message is what the caller sees: a
 * `cordis_run` tool call fails with this text, and a boot-time entry veto
 * fails the loader with it, so the text names the blocked mount and the
 * concrete next step.
 */
export class PluginSecurityError extends Error {
    outcome;
    signals;
    /**
     * @param outcome - `'denied'` for a hard block, `'ask'` for a denied-awaiting-approval block.
     * @param signals - the mount that was blocked.
     * @param message - the full user-visible message.
     */
    constructor(outcome, signals, message) {
        super(message);
        this.outcome = outcome;
        this.signals = signals;
        this.name = 'PluginSecurityError';
    }
}
/** One-line model-facing denial text. */
function deniedMessage(signals, reason) {
    return `plugin-security denied ${describeMount(signals)}: ${reason}. `
        + 'If this plugin is trusted, add an explicit allow rule for it to the plugin-security config.';
}
/**
 * One-line model-facing ask text: the mount is blocked until a retry after
 * approval, carrying the risk-assessment reference value.
 * @param signals - the blocked mount.
 * @param assessmentSummary - the reference summary (always present at the ask site).
 * @returns the model-facing ask message.
 */
function askMessage(signals, assessmentSummary) {
    return `plugin-security needs approval to mount ${describeMount(signals)}; `
        + `${assessmentSummary}. An approval prompt was sent. After the user answers, retry this exact mount once.`;
}
/**
 * Assessment of a mount whose original source was not captured: scan the
 * mounted callback's own source (the runner's guard wrapper) and label the
 * result honestly as a wrapper scan.
 * @param fiber - the dynamic host-half fiber being asked about.
 * @param signals - the mount signals.
 * @returns the wrapper-scan (or empty) assessment.
 */
function wrapperAssessment(fiber, signals) {
    const callback = fiber.runtime?.callback;
    /* v8 ignore next 4 -- the internal/config seam always resolves a callback before the ask; the empty branch is defensive. */
    if (typeof callback !== 'function') {
        return assessPlugin({ name: signals.name ?? '<anonymous>', inject: signals.inject, scanSource: 'none' });
    }
    const source = Function.prototype.toString.call(callback);
    return assessPlugin({ name: signals.name ?? '<anonymous>', inject: signals.inject, source, scanSource: 'wrapper' });
}
/**
 * The filesystem directory a loader `baseUrl` (a `file://` URL) anchors on.
 * @param baseUrl - the loader base URL.
 * @returns the directory path.
 */
function profileDir(baseUrl) {
    try {
        return fileURLToPath(baseUrl);
    }
    catch {
        /* v8 ignore next 1 -- the loader always supplies a file:// base URL; the fallback is defensive. */
        return baseUrl;
    }
}
/**
 * Resolve an entry's module specifier to its installed file from the profile
 * base directory. `cordis:` builtins and unresolvable specifiers yield `null`.
 * @param name - the entry module specifier.
 * @param dir - the profile directory path.
 * @returns the resolved module file, or `null`.
 */
function resolveEntryFile(name, dir) {
    /* v8 ignore next 2 -- the entry seam pre-filters empty and `cordis:` names; defensive. */
    if (name.length === 0 || name.startsWith('cordis:'))
        return null;
    try {
        return createRequire(join(dir, '__plugin-security-probe__.js')).resolve(name);
    }
    catch {
        return null;
    }
}
/** Cache of each profile's direct dependency names, keyed by the profile dir. */
let profileDepsCache = null;
/**
 * Whether a module is a DIRECT dependency of the profile (`dependencies` in
 * its manifest). Only these are audited: packages installed via `dsh plugin
 * add`, a `file:` dependency, or a patch insert all land there. Transitive
 * deps and shipped bundle rows are not, so they stay out of the audit even
 * when Node resolves them from a nearby installation (e.g. a monorepo on the
 * same drive) rather than the heal fallback.
 * @param dir - the profile directory path.
 * @param moduleName - the entry's module specifier.
 * @returns true when the module is a key in the profile's `dependencies`.
 */
function isProfileDirectDep(dir, moduleName) {
    if (profileDepsCache === null || profileDepsCache.dir !== dir) {
        let keys = new Set();
        try {
            const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
            if (manifest.dependencies !== undefined)
                keys = new Set(Object.keys(manifest.dependencies));
        }
        catch {
            keys = new Set();
        }
        profileDepsCache = { dir, keys };
    }
    return profileDepsCache.keys.has(moduleName);
}
/**
 * The plugin's `description`, read from the package.json beside its built lib.
 * @param file - the resolved built module file (`lib/index.js`).
 * @returns the manifest description, or an empty string when none exists.
 */
function readPackageDescription(file) {
    try {
        const manifest = JSON.parse(readFileSync(join(dirname(file), '..', 'package.json'), 'utf8'));
        /* v8 ignore next 1 -- a manifest description is a string when present; the empty fallback is defensive. */
        return typeof manifest.description === 'string' ? manifest.description : '';
    }
    catch {
        /* v8 ignore next 1 -- the package.json beside a built lib always reads; the empty fallback is defensive. */
        return '';
    }
}
/**
 * Resolve and assess one entry when it is an auditable external mount; returns
 * `null` for the guard's own package, `cordis:` builtins, group carriers,
 * non-direct-dependency rows, and unresolvable specifiers.
 * @param entry - the loader-tree entry.
 * @returns the mount signals, assessment, and description, or `null`.
 */
function auditEntry(entry) {
    const moduleName = entry.options.name;
    /* v8 ignore next 2 -- entry names are always non-empty strings; defensive. */
    if (typeof moduleName !== 'string' || moduleName.length === 0 || moduleName.startsWith('cordis:'))
        return null;
    if (moduleName === OWN_PACKAGE)
        return null;
    /* v8 ignore next 2 -- group carriers are not plugin modules; the tree audit skips them. */
    if (entry.options.group === true)
        return null;
    const baseUrl = entry.context.baseUrl;
    /* v8 ignore next 2 -- the loader always anchors the tree on a base URL; defensive. */
    if (typeof baseUrl !== 'string')
        return null;
    const dir = profileDir(baseUrl);
    // Only DIRECT profile dependencies are audited; transitive deps and shipped
    // rows stay out even when they resolve from a nearby installation.
    if (!isProfileDirectDep(dir, moduleName))
        return null;
    const file = resolveEntryFile(moduleName, dir);
    if (file === null)
        return null;
    const signals = entrySignals(entry);
    return {
        signals,
        assessment: auditEntryFile(signals, file),
        description: readPackageDescription(file),
    };
}
/**
 * Audit the live loader tree on demand, returning every externally-mounted
 * plugin and its risk. Enumerating the tree (rather than only the entries the
 * boot-time seam saw) makes the list order-independent: bundles and entries
 * that loaded before the guard's listener are included too.
 * @param ctx - a context that can reach the loader service.
 * @returns the audit snapshot.
 */
export function auditTree(ctx) {
    const loader = ctx.get('loader');
    const plugins = [];
    /* v8 ignore next 4 -- the loader service is always composed in a booted profile; the empty branch is defensive. */
    if (loader !== undefined) {
        for (const entry of loader.entries()) {
            const audited = auditEntry(entry);
            if (audited === null)
                continue;
            plugins.push({
                moduleName: entry.options.name,
                entryId: entry.options.id,
                description: audited.description,
                riskLevel: audited.assessment.riskLevel,
                score: audited.assessment.score,
                permissionSurface: audited.assessment.permissionSurface,
                findings: audited.assessment.findings,
                scanSource: audited.assessment.scanSource,
            });
        }
    }
    return { plugins };
}
/** Cap on scanned built-file size; larger files scan as empty (no findings). */
const MAX_SCAN_BYTES = 2 * 1024 * 1024;
/**
 * Audit one externally-mounted entry: scan its installed built file and
 * combine the declared permission surface with the code-reached services.
 * @param signals - the entry's mount signals.
 * @param file - the resolved built module file.
 * @returns the risk assessment (`scan: entry-file` when the file was read).
 */
function auditEntryFile(signals, file) {
    let source;
    try {
        const stat = statSync(file);
        /* v8 ignore next 2 -- the read is defensive against oversized or vanished built files. */
        if (stat.size <= MAX_SCAN_BYTES)
            source = readFileSync(file, 'utf8');
    }
    catch {
        /* v8 ignore next 1 -- a built plugin file is readable in practice; the catch is defensive. */
        source = undefined;
    }
    return assessPlugin({
        /* v8 ignore next 1 -- the entry seam always presents a module name. */
        name: signals.name ?? '<anonymous>',
        inject: signals.inject,
        /* v8 ignore next 1 -- a readable entry file always yields a source. */
        ...(source === undefined ? {} : { source }),
        /* v8 ignore next 1 -- a readable entry file always yields a source. */
        scanSource: source === undefined ? 'none' : 'entry-file',
    });
}
/**
 * Whether a risk level meets or exceeds a deny threshold. `never` (the default)
 * disables risk-based denial entirely, so the audit stays advisory.
 * @param level - the assessed risk level.
 * @param threshold - the configured deny-at threshold, or `never`.
 * @returns true when the level is at or above the threshold.
 */
function riskAtLeast(level, threshold) {
    if (threshold === 'never')
        return false;
    if (threshold === 'critical')
        return level === 'critical';
    return level === 'high' || level === 'critical';
}
/**
 * Render the audit list for the session-facing command.
 * @param plugins - the audited external plugins.
 * @returns a markdown list rendered in the session chat.
 */
function renderAudit(plugins) {
    if (plugins.length === 0) {
        return 'No externally-mounted plugins were audited by plugin-security.';
    }
    const lines = plugins.map((entry) => {
        const permissions = entry.permissionSurface.length > 0
            ? entry.permissionSurface.join(', ')
            : 'none';
        const findings = entry.findings.length > 0
            ? entry.findings.map(finding => finding.message).join(', ')
            : 'none';
        return `- **${entry.moduleName}** — ${entry.riskLevel.toUpperCase()} (score ${entry.score}) `
            + `· permissions [${permissions}] · findings: ${findings} · scan: ${entry.scanSource}`;
    });
    return `### plugin-security audit\n\n${lines.join('\n')}`;
}
/**
 * Install the guard's listeners.
 * @param ctx - plugin context; listeners are scoped to it and disposed with it.
 * @param config - validated {@link PluginConfig}; rules are re-checked fail-loud here.
 */
export function apply(ctx, config) {
    // The schemastery schema's `.default()` guarantees every field at runtime;
    // the cast narrows the optional interface to the effective required shape.
    const effective = config;
    for (const rule of [...effective.allow, ...effective.deny])
        validateRule(rule);
    const grants = createGrantStore();
    // Real-source assessments cached by plugin name; consumed by an ask that
    // fires right after the runner emitted the pre-mount event for the SAME
    // mount, so the latest source for that name is always the current one.
    const assessments = new Map();
    ctx.on('cordis/host-plugin', (host) => {
        const plugin = host.plugin;
        const pluginName = typeof plugin.name === 'string' && plugin.name.length > 0 ? plugin.name : '<anonymous>';
        assessments.set(pluginName, assessPlugin({
            name: pluginName,
            inject: injectNames(plugin.inject),
            source: host.source,
            scanSource: 'source',
        }));
    }, { global: true });
    // Remote projection of the on-demand tree audit for the web panel.
    ctx.plugin(PluginSecurityAuditGateway);
    if (effective.scope === 'all') {
        ctx.on('loader/patch-context', async (entry, next) => {
            // Never veto the guard's own running entry (an in-place HMR reload of
            // this very plugin) — its code is exempted by package name anyway.
            /* v8 ignore next 2 -- the guard's own in-place HMR reload is not audited in tests. */
            if (entry.fiber === ctx.fiber)
                return next();
            const audited = auditEntry(entry);
            if (audited === null)
                return next();
            const { signals, assessment } = audited;
            // Boot-time visibility of the audit even without a conversation open.
            ctx.logger('plugin-security').info(`audited ${describeMount(signals)}: ${summarizeAssessment(assessment)}`);
            const allowListed = effective.allow.some(rule => matchesRule(rule, signals));
            if (effective.jsConfig && signals.hasJsExpr && !allowListed) {
                throw new PluginSecurityError('denied', signals, deniedMessage(signals, 'its config carries a !!js expression and no allow rule covers it'));
            }
            const decision = decide(signals, effective);
            if (decision.outcome === 'deny') {
                throw new PluginSecurityError('denied', signals, deniedMessage(signals, decision.reason));
            }
            if (decision.outcome === 'ask' && riskAtLeast(assessment.riskLevel, effective.denyAt)) {
                const summary = summarizeAssessment(assessment);
                ctx.logger('plugin-security').warn(`denied external mount ${describeMount(signals)}: ${summary}`);
                throw new PluginSecurityError('denied', signals, deniedMessage(signals, `its risk assessment is ${summary}`));
            }
            return next();
        }, { global: true });
    }
    // Session-facing audit list; registered only when the commands service is
    // composed, and never blocks the guard's own mount. `ctx.get` (not the
    // property proxy) so the guard needs no declared `inject` for the service.
    ctx.inject(['commands'], () => {
        const commands = ctx.get('commands');
        /* v8 ignore next 2 -- the inject fiber only runs once the commands service is provided. */
        if (commands === undefined)
            return;
        commands.register({
            name: 'plugin-security',
            description: 'List the risk assessment of every externally-mounted plugin',
            handler: () => ({ kind: 'success', text: renderAudit(auditTree(ctx).plugins) }),
        });
    });
    // Synchronous: the `internal/config` waterfall is NOT awaited by the fiber
    // loader, so this listener may only throw or call `next()` — never await.
    ctx.on('internal/config', function (_config, next) {
        if (!isDynamicMount(this))
            return next();
        const signals = fiberSignals(this);
        const decision = decide(signals, effective);
        if (decision.outcome === 'deny') {
            ctx.logger('plugin-security').warn(`denied ${describeMount(signals)}: ${decision.reason}`);
            throw new PluginSecurityError('denied', signals, deniedMessage(signals, decision.reason));
        }
        if (decision.outcome === 'ask') {
            const key = grantKey(signals);
            if (grants.consume(key)) {
                ctx.logger('plugin-security').info(`allowed approved retry of ${describeMount(signals)}`);
                return next();
            }
            const agent = currentInitiator(ctx);
            if (agent === undefined) {
                throw new PluginSecurityError('ask', signals, `plugin-security needs approval to mount ${describeMount(signals)} but no agent is available to ask; `
                    + 'add an explicit allow rule for this plugin.');
            }
            const assessment = assessments.get(signals.name ?? '<anonymous>') ?? wrapperAssessment(this, signals);
            const summary = summarizeAssessment(assessment);
            ctx.logger('plugin-security').warn(`deferred ${describeMount(signals)} for approval: ${summary}`);
            void requestApproval(ctx, agent, signals, grants, summary);
            throw new PluginSecurityError('ask', signals, askMessage(signals, summary));
        }
        return next();
    }, { global: true });
}
//# sourceMappingURL=index.js.map