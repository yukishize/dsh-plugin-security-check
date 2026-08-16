/**
 * Mount classification: how one Cordis fiber or loader entry becomes the
 * {@link MountSignals} a policy rule is judged on, and the dynamic-mount
 * detector that tells the fiber seam which mounts the guard owns.
 * @module @deepseek-ai/dsh-plugin-security/classify
 */
import type { Fiber } from '@deepseek-ai/cordis';
import type { Entry } from '@deepseek-ai/cordis-plugin-loader';
import type { MountSignals } from './types.ts';
/**
 * The group fiber name every dynamic host half hangs under. Owned by
 * `@deepseek-ai/dsh-cordis-host-runner` (`rootCtx.plugin({ name: 'cordis-dynamic', ... })`).
 * This is a protocol constant shared with the extensions toolset, not a
 * deployment knob.
 */
export declare const DYNAMIC_GROUP_NAME = "cordis-dynamic";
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
export declare function isDynamicMount(fiber: Fiber): boolean;
/**
 * Signals for a dynamic mount, read off its fiber.
 * @param fiber - the dynamic host-half fiber being classified.
 * @returns the mount signals (name from `runtime.name`, injects from the fiber's inject map).
 */
export declare function fiberSignals(fiber: Fiber): MountSignals;
/**
 * Normalize an `EntryOptions.inject` or plugin `inject` value (string array or
 * name-keyed map) to its service names.
 * @param inject - the raw inject declaration.
 * @returns the declared service names.
 */
export declare function injectNames(inject: unknown): string[];
/**
 * Signals for an entry-tree mount, read off its loader entry.
 * @param entry - the loader entry being classified.
 * @returns the mount signals (id, module specifier, injects, `!!js` presence).
 */
export declare function entrySignals(entry: Entry): MountSignals;
/**
 * Whether a config value (or any descendant) carries a `!!js` expression node.
 * The loader keeps such nodes as `{ __jsExpr: string }` in the raw entry
 * config before interpolation, so the entry seam sees them at vet time.
 * @param value - any JSON-ish config value.
 * @returns true when the value transitively contains a `__jsExpr` marker.
 */
export declare function containsJsExpr(value: unknown): boolean;
//# sourceMappingURL=classify.d.ts.map