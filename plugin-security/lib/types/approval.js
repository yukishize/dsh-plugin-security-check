/**
 * The approval-backed `ask` flow for dynamic mounts: the one-shot grant store,
 * the current-initiator lookup, and the fire-and-forget approval request that
 * grants a retry. The fiber seam cannot await (the `internal/config` waterfall
 * is synchronous), so `ask` denies the current mount and issues the approval
 * in the background; an `allowed-once` answer stores a one-shot grant that lets
 * the model's retry of the same mount succeed.
 * @module @deepseek-ai/dsh-plugin-security/approval
 */
/**
 * A fresh empty grant store.
 * @returns an empty {@link GrantStore}.
 */
export function createGrantStore() {
    const granted = new Set();
    return {
        has: key => granted.has(key),
        consume: key => granted.delete(key),
        grant: (key) => { granted.add(key); },
    };
}
/**
 * The stable identity a one-shot approval grant keys on: the plugin name plus
 * its declared injections. Two mounts that present the same name and injection
 * set are the same approval subject.
 * @param signals - the mount being granted or retried.
 * @returns the grant key.
 */
export function grantKey(signals) {
    return JSON.stringify({ name: signals.name ?? null, inject: [...signals.inject].sort() });
}
/**
 * The Agent that initiated the current driver chain, read through the core
 * agents seam. Returns `undefined` outside any initiator boundary (boot, tests,
 * programmatic mounts), which the caller treats as "no one to ask".
 * @param ctx - the guard's plugin context.
 * @returns the initiating Agent, or `undefined`.
 */
export function currentInitiator(ctx) {
    const agents = ctx.get('agents');
    return agents?.currentInitiator();
}
/**
 * Issue the approval ask for one denied-for-approval dynamic mount and grant a
 * one-shot retry on `allowed-once`. Best-effort and never awaited by the mount
 * path: a missing approval service, an absent open turn, or a throwing ask
 * fails closed (no grant) and is logged; the mount stays blocked either way.
 * @param ctx - the guard's plugin context.
 * @param agent - the initiating Agent captured at the veto site.
 * @param signals - the denied mount, for the reason text and grant key.
 * @param grants - the grant store to credit on approval.
 * @param assessmentSummary - optional reference-risk summary appended to the reason.
 */
export async function requestApproval(ctx, agent, signals, grants, assessmentSummary) {
    const approval = ctx.get('approval');
    if (approval === undefined) {
        ctx.logger('plugin-security').warn(`ask failed: no approval service is composed for ${describeMount(signals)}`);
        return;
    }
    try {
        const outcome = await approval.request({
            agent,
            toolName: 'cordis_run',
            reason: `mount dynamic plugin ${JSON.stringify(signals.name ?? '<anonymous>')} `
                + `(inject: ${signals.inject.length > 0 ? signals.inject.join(', ') : 'none'})`
                + (assessmentSummary === undefined ? '' : ` — ${assessmentSummary}`),
        });
        if (outcome === 'allowed-once') {
            grants.grant(grantKey(signals));
            ctx.logger('plugin-security').info(`approval granted a one-shot retry for ${describeMount(signals)}`);
        }
        else {
            ctx.logger('plugin-security').warn(`approval answered ${outcome} for ${describeMount(signals)}; the mount stays blocked`);
        }
    }
    catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        ctx.logger('plugin-security').warn(`ask failed for ${describeMount(signals)}: ${detail}`);
    }
}
/**
 * One-line human description of a mount for logs and error text.
 * @param signals - the mount being described.
 * @returns a compact description naming the mount kind, id, and name.
 */
export function describeMount(signals) {
    const id = signals.id !== undefined ? ` ${JSON.stringify(signals.id)}` : '';
    return `${signals.kind} mount${id} of ${JSON.stringify(signals.name ?? '<anonymous>')}`;
}
//# sourceMappingURL=approval.js.map