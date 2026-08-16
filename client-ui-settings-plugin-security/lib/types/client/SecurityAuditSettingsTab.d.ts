import { type ReactNode } from 'react';
import type { PluginSecurityAuditSnapshot } from '@deepseek-ai/dsh-plugin-security/types';
import type { InjectFace, PropsLocale, PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots';
/** Registration-side Remote face used by the tab. */
export interface SecurityAuditSettingsTabInjected {
    /** Read a current external-plugin audit snapshot. */
    list: () => Promise<PluginSecurityAuditSnapshot>;
}
/** Full component props assembled by the Settings slot renderer. */
export type SecurityAuditSettingsTabProps = PropsRuntime<'settings.plugins.tab'> & PropsLocale<'settings.pluginSecurity'> & InjectFace<SecurityAuditSettingsTabInjected>;
/** Render the read-only externally-mounted plugin security audit. */
export declare function SecurityAuditSettingsTab({ list, t }: SecurityAuditSettingsTabProps): ReactNode;
//# sourceMappingURL=SecurityAuditSettingsTab.d.ts.map