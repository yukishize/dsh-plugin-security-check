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
import type { Context } from '@deepseek-ai/cordis';
import z from '@deepseek-ai/schemastery';
import type { BlockOutcome, Config as PluginConfig, MountSignals, PluginSecurityAuditSnapshot } from './types.ts';
/**
 * The pre-mount view the runner emits; declared locally (not imported) so the
 * guard stays independent of the extensions package. Structurally the runner's
 * `DynamicCordisHostPlugin`.
 */
interface CordisHostPluginEvent {
    /** The stable plugin identity the host half belongs to. */
    pluginId: string;
    /** The original host-half source, before any wrapper. */
    source: string;
    /** The evaluated plugin object about to be mounted. */
    plugin: {
        name?: unknown;
        inject?: unknown;
        apply?: unknown;
    };
}
declare module '@deepseek-ai/cordis' {
    interface Events {
        /**
         * A Host half is about to be mounted by the dynamic runner; its source is
         * assessed and cached for the ask that follows.
         * @param host - plugin identity, the evaluated plugin, and its source.
         * @mode emit
         */
        'cordis/host-plugin'(host: CordisHostPluginEvent): void;
    }
}
/** Cordis plugin name used by loader diagnostics. */
export declare const name = "plugin-security";
/**
 * The guard's own package name, read from its manifest beside `lib/` (or `src/`
 * in dev). The external audit exempts an entry whose module is this package:
 * the guard's own built code contains every detection pattern (and reaches the
 * `agents`/`approval`/`commands` services), so self-auditing it is pure noise —
 * and would deny its own reload under `denyAt`.
 */
export declare const OWN_PACKAGE: string;
/**
 * Plugin config, validated by the same-named schemastery schema. Defaults
 * audit externally-mounted plugins (`scope: 'all'`) and deny only
 * `critical`-risk ones unless an allow rule covers them; unmatched dynamic
 * mounts are asked through `ctx.approval` with a risk reference value.
 */
export declare const Config: z<PluginConfig>;
export type { BlockOutcome, DecisionOutcome, MountSignals, PluginSecurityMode, PluginSecurityRule, PluginSecurityScope } from './types.ts';
export type { FindingCategory, FindingSeverity, PluginAssessment, RiskFinding, RiskLevel, ScanSource } from './assess.ts';
/**
 * The stable error a veto surfaces. The message is what the caller sees: a
 * `cordis_run` tool call fails with this text, and a boot-time entry veto
 * fails the loader with it, so the text names the blocked mount and the
 * concrete next step.
 */
export declare class PluginSecurityError extends Error {
    readonly outcome: BlockOutcome;
    readonly signals: MountSignals;
    /**
     * @param outcome - `'denied'` for a hard block, `'ask'` for a denied-awaiting-approval block.
     * @param signals - the mount that was blocked.
     * @param message - the full user-visible message.
     */
    constructor(outcome: BlockOutcome, signals: MountSignals, message: string);
}
/**
 * Audit the live loader tree on demand, returning every externally-mounted
 * plugin and its risk. Enumerating the tree (rather than only the entries the
 * boot-time seam saw) makes the list order-independent: bundles and entries
 * that loaded before the guard's listener are included too.
 * @param ctx - a context that can reach the loader service.
 * @returns the audit snapshot.
 */
export declare function auditTree(ctx: Context): PluginSecurityAuditSnapshot;
/**
 * Install the guard's listeners.
 * @param ctx - plugin context; listeners are scoped to it and disposed with it.
 * @param config - validated {@link PluginConfig}; rules are re-checked fail-loud here.
 */
export declare function apply(ctx: Context, config: PluginConfig): void;
//# sourceMappingURL=index.d.ts.map