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
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
/** The family one suspicious pattern belongs to. */
export type FindingCategory = 'process-control' | 'script-exec' | 'network' | 'fs-mutation' | 'credential-access' | 'capability-escalation' | 'sandbox-escape' | 'obfuscation' | 'prototype-pollution' | 'unbounded-loop';
/** Severity of one finding; weights the score. */
export type FindingSeverity = 'info' | 'warning' | 'critical';
/** One suspicious pattern found in the scanned source. */
export interface RiskFinding {
    category: FindingCategory;
    severity: FindingSeverity;
    /** One-line human description. */
    message: string;
    /** A trimmed snippet of the matching source text. */
    evidence: string;
}
/** What the scan actually saw. */
export type ScanSource = 'source' | 'wrapper' | 'entry-file' | 'none';
/** The assessment presented to the user as a reference value. */
export interface PluginAssessment {
    /** The plugin name the mount presented. */
    name: string;
    riskLevel: RiskLevel;
    /** 0-100 reference score; higher is riskier. */
    score: number;
    /** Services the plugin declared in inject or reaches through the code. */
    permissionSurface: string[];
    findings: RiskFinding[];
    scanSource: ScanSource;
}
/** Per-service risk contribution of the permission surface (capped with findings). */
export declare const PERMISSION_SERVICE_RISK: Readonly<Record<string, number>>;
/**
 * Assess one plugin from its declared injects and an optional source string.
 * @param input - the plugin name, declared inject services, the source to scan
 *   (the original host-half source when available, else the mounted callback's
 *   wrapper source), and the honest `scanSource` label for that source.
 * @returns the reference assessment; an absent source yields `scanSource: 'none'`.
 */
export declare function assessPlugin(input: {
    name: string;
    inject?: readonly string[];
    source?: string;
    scanSource?: ScanSource;
}): PluginAssessment;
/**
 * One-line reference summary for the approval reason and model-facing ask text.
 * @param assessment - the assessment to summarize.
 * @returns compact text naming the risk level, score, permissions, and findings.
 */
export declare function summarizeAssessment(assessment: PluginAssessment): string;
//# sourceMappingURL=assess.d.ts.map