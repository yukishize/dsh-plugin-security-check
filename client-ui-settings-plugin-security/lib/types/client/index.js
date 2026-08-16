/** Read-only externally-mounted plugin security audit registered into Web Settings. */
import pluginSecurityAuditRemote from '@deepseek-ai/dsh-plugin-security/remote';
import { SecurityAuditSettingsTab } from "./SecurityAuditSettingsTab.js";
import { en, zh } from "./locales.js";
/** Dictionary namespace owned by this plugin. */
export const NS = 'settings.pluginSecurity';
/** Services required by the Settings registration and the generated Remote face. */
export const inject = ['slots', 'locale', 'remote'];
/** Contribute the security audit tab to the Plugins settings section. */
export function apply(ctx) {
    ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'ui-settings-plugin-security: dictionaries');
    // The published api/remotes assembly may not mount the guard's audit remote
    // yet, so this panel brings it itself; the check makes it a no-op when the
    // assembly already provided the namespace.
    /* v8 ignore next 6 -- the self-mount needs the assembled typert/connection stack; the jsdom bench provides the namespace directly. */
    ctx.effect(async () => {
        if (ctx.get('remote.pluginSecurityAudit') !== undefined)
            return () => { };
        const dispose = await ctx.remote.$mount(pluginSecurityAuditRemote);
        return () => dispose();
    }, 'ui-settings-plugin-security: remote');
    const t = ctx.locale.bind(NS);
    const list = async () => {
        const result = await ctx.get("remote.pluginSecurityAudit").list();
        if (!result.ok) {
            throw new Error(`pluginSecurityAudit.list failed: ${result.error.code}: ${result.error.message}`);
        }
        return result.value;
    };
    const injected = () => ({ list });
    ctx.slots.inject('settings.plugins.tab', () => ctx.slots.register({
        name: 'settings.plugins.tab',
        id: 'security',
        order: 20,
        label: () => t('tab'),
        locale: NS,
        inject: injected,
    }, SecurityAuditSettingsTab));
}
//# sourceMappingURL=index.js.map