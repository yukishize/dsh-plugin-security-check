/** Read-only externally-mounted plugin security audit registered into Web Settings. */
import type { ClientContext } from '@deepseek-ai/dsh-client-runtime/client';
import { type SecurityAuditLocaleKey } from './locales.ts';
export type { SecurityAuditSettingsTabInjected, SecurityAuditSettingsTabProps } from './SecurityAuditSettingsTab.tsx';
export type { SecurityAuditLocaleKey } from './locales.ts';
declare module '@deepseek-ai/dsh-client-ui-slots' {
    interface LocaleNamespaceMap {
        /** Externally-mounted plugin security audit copy. */
        'settings.pluginSecurity': SecurityAuditLocaleKey;
    }
}
/** Dictionary namespace owned by this plugin. */
export declare const NS = "settings.pluginSecurity";
/** Services required by the Settings registration and the generated Remote face. */
export declare const inject: string[];
/** Contribute the security audit tab to the Plugins settings section. */
export declare function apply(ctx: ClientContext): void;
//# sourceMappingURL=index.d.ts.map