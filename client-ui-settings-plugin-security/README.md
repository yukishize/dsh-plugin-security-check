# @deepseek-ai/dsh-client-ui-settings-plugin-security

English | [中文](README.zh.md)

A Web Settings tab showing the externally-mounted plugin security audit computed by [`@deepseek-ai/dsh-plugin-security`](../../guard/plugin-security/README.md). It registers a "Security audit" tab in the Plugins settings page, listing each externally-mounted plugin's name, description, risk level and score, permission surface, and top findings — read live from the host's `pluginSecurityAudit` remote.

The panel is **optionally mounted** (it is not part of the shipped web-app bundle): a deployment that wants it adds the package to its profile and mounts it like any plugin, so it works alongside the guard. Without the guard, the tab shows an unavailable state.

## Model Experience

### Settings "Security audit" tab

#### What the model sees

This package adds no prompt or schema and registers no model-facing tool. It is a human-facing Settings tab whose data comes from the host `ctx.remote.pluginSecurityAudit.list()` remote; the model never receives its content.

#### Token effect

Zero tokens. The tab is browser-rendered from a host remote call; nothing enters the model context.

#### KV Cache effect

None — no model-visible input or output is produced.

## Known Limitations and Deferred Work

- **Requires the guard** — the tab calls `ctx.remote.pluginSecurityAudit.list()`, provided by `@deepseek-ai/dsh-plugin-security`; without it the tab shows an unavailable state.
- **Best-effort data** — the audit is the static-scan reference value from the guard; it reflects the installed built file, not runtime behavior.
