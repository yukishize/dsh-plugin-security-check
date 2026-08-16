/**
 * Package-owned invariant companion for `@deepseek-ai/dsh-plugin-security`.
 * @module @deepseek-ai/dsh-plugin-security/invariant
 */

/* jscpd:ignore-start */
import type { Context } from '@deepseek-ai/cordis'
import type { InvariantInstaller } from '@deepseek-ai/dsh-invariants'

const PACKAGE_NAME = '@deepseek-ai/dsh-plugin-security'

/** Cordis companion plugin name. */
export const name = 'plugin-security-invariant'
/** Service required before the companion can reserve package ownership. */
export const inject = ['invariants']

/**
 * No runtime invariant: the guard is a stateless listener set over framework
 * lifecycle seams; its only mutable state (one-shot approval grants) is
 * private to the plugin fiber and consumed at the veto site, so no package-
 * owned event or snapshot is independently observable.
 */
const install: InvariantInstaller = () => {}

/**
 * Register this package's invariant companion.
 * @param ctx - Cordis context carrying the invariant service.
 * @returns the installed registration's disposer after setup succeeds.
 */
export const apply = (ctx: Context): Promise<() => void> =>
  Promise.resolve(ctx.invariants.register(PACKAGE_NAME, install))
/* jscpd:ignore-end */
