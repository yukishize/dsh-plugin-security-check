/**
 * Mount classification: how one Cordis fiber or loader entry becomes the
 * {@link MountSignals} a policy rule is judged on, and the dynamic-mount
 * detector that tells the fiber seam which mounts the guard owns.
 * @module @deepseek-ai/dsh-plugin-security/classify
 */

import type { Fiber } from '@deepseek-ai/cordis'
import type { Entry } from '@deepseek-ai/cordis-plugin-loader'
import type { MountSignals } from './types.ts'

/**
 * The group fiber name every dynamic host half hangs under. Owned by
 * `@deepseek-ai/dsh-cordis-host-runner` (`rootCtx.plugin({ name: 'cordis-dynamic', ... })`).
 * This is a protocol constant shared with the extensions toolset, not a
 * deployment knob.
 */
export const DYNAMIC_GROUP_NAME = 'cordis-dynamic'

/** The marker key of one `!!js` config expression node (`{ __jsExpr: string }`). */
const JS_EXPR = '__jsExpr'

/**
 * Whether a fiber is a dynamic host half: walking the fiber-parent chain from
 * the PARENT finds the `cordis-dynamic` group fiber. Starting above the fiber
 * itself keeps the group fiber (whose own name is the group name) from being
 * mistaken for a host half, and detecting the GROUP as an ancestor (not a
 * spoofable own name) is robust against a plugin that names itself
 * `cordis-dynamic`.
 * @param fiber - the fiber being classified.
 * @returns true when an owning parent fiber runs the `cordis-dynamic` group.
 */
export function isDynamicMount(fiber: Fiber): boolean {
  const seen = new Set<Fiber>()
  let node = fiber.parent.fiber
  while (!seen.has(node)) {
    seen.add(node)
    if (node.runtime?.name === DYNAMIC_GROUP_NAME) return true
    node = node.parent.fiber
  }
  return false
}

/**
 * Signals for a dynamic mount, read off its fiber.
 * @param fiber - the dynamic host-half fiber being classified.
 * @returns the mount signals (name from `runtime.name`, injects from the fiber's inject map).
 */
export function fiberSignals(fiber: Fiber): MountSignals {
  const name = typeof fiber.runtime?.name === 'string' && fiber.runtime.name.length > 0
    ? fiber.runtime.name
    : undefined
  return {
    kind: 'dynamic',
    ...(name !== undefined ? { name } : {}),
    inject: Object.keys(fiber.inject),
    hasJsExpr: false,
  }
}

/**
 * Normalize an `EntryOptions.inject` or plugin `inject` value (string array or
 * name-keyed map) to its service names.
 * @param inject - the raw inject declaration.
 * @returns the declared service names.
 */
export function injectNames(inject: unknown): string[] {
  if (Array.isArray(inject)) {
    return inject.filter((value): value is string => typeof value === 'string')
  }
  if (inject !== null && typeof inject === 'object') return Object.keys(inject)
  return []
}

/**
 * Signals for an entry-tree mount, read off its loader entry.
 * @param entry - the loader entry being classified.
 * @returns the mount signals (id, module specifier, injects, `!!js` presence).
 */
export function entrySignals(entry: Entry): MountSignals {
  const options = entry.options
  return {
    kind: 'entry',
    id: options.id,
    name: options.name,
    inject: injectNames(options.inject),
    hasJsExpr: containsJsExpr(options.config),
  }
}

/**
 * Whether a config value (or any descendant) carries a `!!js` expression node.
 * The loader keeps such nodes as `{ __jsExpr: string }` in the raw entry
 * config before interpolation, so the entry seam sees them at vet time.
 * @param value - any JSON-ish config value.
 * @returns true when the value transitively contains a `__jsExpr` marker.
 */
export function containsJsExpr(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsJsExpr)
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    if (Object.hasOwn(record, JS_EXPR)) return true
    for (const child of Object.values(record)) {
      if (containsJsExpr(child)) return true
    }
  }
  return false
}
