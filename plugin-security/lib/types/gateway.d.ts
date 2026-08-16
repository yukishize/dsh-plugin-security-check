/**
 * Remote-only projection of the guard's on-demand external-plugin audit, read
 * by the web "Plugins security" panel via `ctx.remote.pluginSecurityAudit.list()`.
 * @module @deepseek-ai/dsh-plugin-security/gateway
 */
import type { Context } from '@deepseek-ai/cordis';
import { TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol';
import type { PluginSecurityAuditSnapshot } from './types.ts';
/** Remote-only service exposing the live-tree external-plugin audit. */
export declare class PluginSecurityAuditGateway extends TypertRemoteService {
    static inject: string[];
    constructor(ctx: Context);
    /**
     * Recompute the audit from the live loader tree on every call, so the panel
     * always reflects the current composition regardless of mount order.
     * @returns the current external-plugin audit snapshot.
     */
    list(): PluginSecurityAuditSnapshot;
}
//# sourceMappingURL=gateway.d.ts.map