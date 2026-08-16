/**
 * Shared type vocabulary for `@deepseek-ai/dsh-plugin-security`.
 * @module @deepseek-ai/dsh-plugin-security/types
 */
/** What an unmatched mount is: `deny` blocks, `allow` permits, `ask` prompts through approval when an agent is present. */
export type PluginSecurityMode = 'deny' | 'allow' | 'ask';
/** Enforcement scope: `dynamic` guards only `cordis-dynamic` mounts; `all` also vets entry-tree mounts and `!!js` config. */
export type PluginSecurityScope = 'dynamic' | 'all';
/**
 * One allow/deny rule. An empty rule (no field set) is a load-time error; at
 * least one discriminator is required so a typo cannot turn a rule into
 * allow-everything. A rule matches when every present field equals the mount's
 * signal (`inject` requires that every listed service is declared).
 */
export interface PluginSecurityRule {
    /** Match an entry-tree mount by its entry `id`. */
    id?: string;
    /**
     * Match by name: the entry-tree `options.name` module specifier for a tree
     * mount, or the plugin's declared `name` for a dynamic mount.
     */
    name?: string;
    /** Require that every listed service name appears in the mount's `inject` declarations. */
    inject?: string[];
}
/**
 * Plugin config, validated by the same-named schemastery schema in the
 * entrypoint. Every field is optional because the schema supplies defaults;
 * `apply` normalizes them to an effective required shape before judging.
 */
export interface Config {
    /** Default disposition for a mount no allow/deny rule matches (`ask`). */
    mode?: PluginSecurityMode;
    /** Enforcement scope (`all`). */
    scope?: PluginSecurityScope;
    /**
     * The risk level at which an externally-mounted plugin is denied by default
     * (`never`; opt-in `critical` or `high`). Allow rules always override it.
     * The audit is advisory — a warning in the interface — unless an operator
     * explicitly opts into risk-based denial.
     */
    denyAt?: 'critical' | 'high' | 'never';
    /**
     * When `scope: 'all'`, refuse `!!js` config expressions on entry-tree mounts
     * that no explicit allow rule covers (`true`).
     */
    jsConfig?: boolean;
    /** Allow rules, evaluated after `deny` (`[]`). */
    allow?: PluginSecurityRule[];
    /** Deny rules, evaluated first (`[]`). */
    deny?: PluginSecurityRule[];
}
/** The identity/risk signals one mount is judged on. */
export interface MountSignals {
    /** `entry` mounts come from the loader tree; `dynamic` mounts hang under `cordis-dynamic`. */
    kind: 'entry' | 'dynamic';
    /** Entry-tree `id` for tree mounts; absent for dynamic mounts. */
    id?: string;
    /** Entry-tree module specifier or dynamic plugin name. */
    name?: string;
    /** Declared `inject` service names. */
    inject: string[];
    /** Whether the raw config carries any `!!js` expression node. */
    hasJsExpr: boolean;
}
/** Closed decision vocabulary produced by {@link @deepseek-ai/dsh-plugin-security/policy!decide}. */
export type DecisionOutcome = 'allow' | 'deny' | 'ask';
/** What a veto surfaces to the caller: a hard block, or a block awaiting an approval retry. */
export type BlockOutcome = 'denied' | 'ask';
/** One policy decision over a mount. */
export interface Decision {
    outcome: DecisionOutcome;
    /** Why the decision was reached (deny-rule match, allow-rule match, default mode). */
    reason: string;
}
/**
 * One externally-mounted plugin in the audit snapshot, as presented to the
 * web panel and the session command: identity plus the risk assessment.
 */
export interface PluginSecurityAuditEntry {
    /** The entry-tree module specifier. */
    moduleName: string;
    /** The entry-tree row id. */
    entryId: string;
    /** The plugin's package.json `description`, when one exists. */
    description: string;
    riskLevel: 'low' | 'medium' | 'high' | 'critical';
    /** 0-100 reference score; higher is riskier. */
    score: number;
    /** Services the plugin declared in inject or reaches through the code. */
    permissionSurface: string[];
    findings: Array<{
        category: 'process-control' | 'script-exec' | 'network' | 'fs-mutation' | 'credential-access' | 'capability-escalation' | 'sandbox-escape' | 'obfuscation' | 'prototype-pollution' | 'unbounded-loop';
        severity: 'info' | 'warning' | 'critical';
        message: string;
        evidence: string;
    }>;
    scanSource: 'source' | 'wrapper' | 'entry-file' | 'none';
}
/** The on-demand audit of the live loader tree, served to the web panel. */
export interface PluginSecurityAuditSnapshot {
    plugins: PluginSecurityAuditEntry[];
}
//# sourceMappingURL=types.d.ts.map