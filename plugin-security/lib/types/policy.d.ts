/**
 * Deterministic policy judgement: rule matching and the deny-over-allow-over-
 * default-mode decision. Pure — no context, no effects — so the whole policy
 * surface is unit-testable without a runtime.
 * @module @deepseek-ai/dsh-plugin-security/policy
 */
import type { Config, Decision, MountSignals, PluginSecurityRule } from './types.ts';
/**
 * Whether one rule covers a mount. A rule matches when every present field
 * equals the mount's signal; `inject` requires that every listed service name
 * appears in the mount's declared injections. A rule with no fields matches
 * everything, which is why load-time validation rejects it.
 * @param rule - the allow/deny rule.
 * @param signals - the mount being judged.
 * @returns true when every present rule field matches.
 */
export declare function matchesRule(rule: PluginSecurityRule, signals: MountSignals): boolean;
/**
 * Decide a mount: deny rules first, then allow rules, then the configured
 * default mode. `deny` always wins over `allow`, so a denial cannot be
 * reopened by a broader allow rule. The config is the schemastery-validated
 * shape with defaults applied (every field present).
 * @param signals - the mount being judged.
 * @param config - the effective (defaulted) plugin config.
 * @returns the closed decision and its reason.
 */
export declare function decide(signals: MountSignals, config: Required<Config>): Decision;
/**
 * Fail loud on a rule that cannot match discriminatorily. A rule with no
 * fields would silently allow or deny every mount.
 * @param rule - the rule being validated.
 * @throws when no discriminator field is set.
 */
export declare function validateRule(rule: PluginSecurityRule): void;
//# sourceMappingURL=policy.d.ts.map