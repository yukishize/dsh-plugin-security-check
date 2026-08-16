/**
 * Deterministic policy judgement: rule matching and the deny-over-allow-over-
 * default-mode decision. Pure — no context, no effects — so the whole policy
 * surface is unit-testable without a runtime.
 * @module @deepseek-ai/dsh-plugin-security/policy
 */

import type { Config, Decision, MountSignals, PluginSecurityRule } from './types.ts'

/**
 * Whether one rule covers a mount. A rule matches when every present field
 * equals the mount's signal; `inject` requires that every listed service name
 * appears in the mount's declared injections. A rule with no fields matches
 * everything, which is why load-time validation rejects it.
 * @param rule - the allow/deny rule.
 * @param signals - the mount being judged.
 * @returns true when every present rule field matches.
 */
export function matchesRule(rule: PluginSecurityRule, signals: MountSignals): boolean {
  if (rule.id !== undefined && rule.id !== signals.id) return false
  if (rule.name !== undefined && rule.name !== signals.name) return false
  if (rule.inject !== undefined && rule.inject.length > 0
    && !rule.inject.every(required => signals.inject.includes(required))) return false
  return true
}

/**
 * Decide a mount: deny rules first, then allow rules, then the configured
 * default mode. `deny` always wins over `allow`, so a denial cannot be
 * reopened by a broader allow rule. The config is the schemastery-validated
 * shape with defaults applied (every field present).
 * @param signals - the mount being judged.
 * @param config - the effective (defaulted) plugin config.
 * @returns the closed decision and its reason.
 */
export function decide(signals: MountSignals, config: Required<Config>): Decision {
  if (config.deny.some(rule => matchesRule(rule, signals))) {
    return { outcome: 'deny', reason: 'a configured deny rule matched' }
  }
  if (config.allow.some(rule => matchesRule(rule, signals))) {
    return { outcome: 'allow', reason: 'a configured allow rule matched' }
  }
  switch (config.mode) {
    case 'allow': return { outcome: 'allow', reason: 'no rule matched and the default mode is allow' }
    case 'ask': return { outcome: 'ask', reason: 'no rule matched and the default mode is ask' }
    case 'deny': return { outcome: 'deny', reason: 'no rule matched and the default mode is deny' }
    /* v8 ignore next 2 -- the closed literal union is fully covered above. */
    default: return assertNever(config.mode)
  }
}

/**
 * Fail loud on a rule that cannot match discriminatorily. A rule with no
 * fields would silently allow or deny every mount.
 * @param rule - the rule being validated.
 * @throws when no discriminator field is set.
 */
export function validateRule(rule: PluginSecurityRule): void {
  if (rule.id === undefined && rule.name === undefined
    && (rule.inject === undefined || rule.inject.length === 0)) {
    throw new Error('plugin-security: every allow/deny rule must set at least one of id, name, or inject')
  }
}

/**
 * Exhaustive-mode guard: the literal union is fully covered above, so this
 * only runs when a future edit widens {@link PluginSecurityMode}.
 */
/* v8 ignore next 3 -- reached only when the closed literal union above is widened. */
function assertNever(value: never): never {
  throw new Error(`plugin-security: unreachable decision mode ${String(value)}`)
}
