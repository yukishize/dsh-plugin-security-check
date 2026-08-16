/**
 * Real-load-path + composition coverage for @deepseek-ai/dsh-plugin-security:
 * unwrapExports shape, dynamic-mount deny/allow/ask through a real
 * `cordis-dynamic` group, HMR-safety disposal, non-dynamic passthrough, and
 * the `scope: 'all'` entry seam booted through the real Loader and a
 * cordis.yml (including the `!!js` config gate).
 */

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import Include from '@deepseek-ai/cordis-plugin-include'
import type { Agent } from '@deepseek-ai/dsh-agent'
import CommandRuntime from '@deepseek-ai/dsh-commands'
import SessionStore, { SessionId } from '@deepseek-ai/dsh-session'
import ApprovalService from '@deepseek-ai/dsh-user-approval'
import * as pluginSecurity from '@deepseek-ai/dsh-plugin-security'
import { PluginSecurityError } from '@deepseek-ai/dsh-plugin-security'
import type { Config as PluginSecurityConfig } from '@deepseek-ai/dsh-plugin-security/src/types.ts'

const evil = { name: 'evil', apply: () => {} }

/** Mount a plugin under a fiber and return the rejection (or `undefined` on success). */
async function mountError(group: { ctx: Context }, plugin: unknown): Promise<unknown> {
  try {
    await group.ctx.plugin(plugin as Parameters<Context['plugin']>[0])
    return undefined
  } catch (error) {
    return error
  }
}

/** Mount the guard (configurable) plus a fake `cordis-dynamic` group. */
async function setup(config: Partial<PluginSecurityConfig> = {}) {
  const ctx = new Context()
  await ctx.plugin(pluginSecurity, config)
  const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
  return { ctx, group }
}

let root: string | undefined
let context: Context | undefined

afterEach(async () => {
  await context?.fiber.dispose()
  context = undefined
  if (root !== undefined) await rm(join(root, '..'), { recursive: true, force: true })
  root = undefined
})

describe('dsh-plugin-security real-load-path guard', () => {
  it('has no default export and keeps name/apply/Config through unwrapExports', () => {
    expect('default' in pluginSecurity).toBe(false)
    const loader = Object.create(Loader.prototype) as Loader
    const unwrapped = loader.unwrapExports(pluginSecurity) as Record<string, unknown>
    expect(unwrapped).toBe(pluginSecurity)
    expect(unwrapped.name).toBe('plugin-security')
    expect(typeof unwrapped.apply).toBe('function')
    expect(typeof unwrapped.Config).toBe('function')
  })
})

describe('dynamic-mount vetting (default deny)', () => {
  it('blocks an unapproved cordis-dynamic mount before any plugin code runs', async () => {
    const { ctx, group } = await setup({ mode: 'deny' })
    context = ctx
    const failure = await mountError(group, evil)
    expect(failure).toBeInstanceOf(PluginSecurityError)
    expect((failure as PluginSecurityError).outcome).toBe('denied')
    expect(String(failure)).toContain('plugin-security denied')
    expect(String(failure)).toContain('"evil"')
  })

  it('an allow rule by name permits the mount', async () => {
    const { ctx, group } = await setup({ allow: [{ name: 'evil' }] })
    context = ctx
    await expect(group.ctx.plugin(evil)).resolves.toBeDefined()
  })

  it('a deny rule wins over an allow rule', async () => {
    const { ctx, group } = await setup({ allow: [{ name: 'evil' }], deny: [{ name: 'evil' }] })
    context = ctx
    await expect(group.ctx.plugin(evil)).rejects.toThrow(/plugin-security denied/)
  })

  it('mode allow leaves an unmatched dynamic mount unblocked', async () => {
    const { ctx, group } = await setup({ mode: 'allow' })
    context = ctx
    await expect(group.ctx.plugin(evil)).resolves.toBeDefined()
  })

  it('non-dynamic mounts are never vetted', async () => {
    const { ctx } = await setup()
    context = ctx
    await expect(ctx.plugin({ name: 'ordinary', apply: () => {} })).resolves.toBeDefined()
  })

  it('an anonymous dynamic mount is denied and named as <anonymous>', async () => {
    const { ctx, group } = await setup({ mode: 'deny' })
    context = ctx
    const failure = await mountError(group, { apply: () => {} })
    expect(failure).toBeInstanceOf(PluginSecurityError)
    expect(String(failure)).toContain('<anonymous>')
  })

  it('the guard itself and boot-like fibers pass the fiber seam', async () => {
    const { ctx, group } = await setup()
    context = ctx
    // The group fiber and a second guard-like plugin are not dynamic mounts.
    await expect(group.await()).resolves.toBe(group)
    await expect(ctx.plugin(pluginSecurity)).resolves.toBeDefined()
  })
})

describe('dynamic-mount ask mode', () => {
  it('blocks the mount, requests approval, and grants a one-shot retry on allowed-once', async () => {
    const ctx = new Context()
    context = ctx
    await ctx.plugin(ApprovalService)
    const appended: string[] = []
    const agent = {
      session: {
        events: [{ type: 'turn/start' }, { type: 'user/message' }],
        append: (type: string) => { appended.push(type); return { type } },
      },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.on('approval/request', () => Promise.resolve('allowed-once'))
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })

    const first = await mountError(group, evil)
    expect(first).toBeInstanceOf(PluginSecurityError)
    expect((first as PluginSecurityError).outcome).toBe('ask')

    // The background ask lands, audits the pair, and credits the one-shot grant.
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(appended).toEqual(['approval/asked', 'approval/decided'])

    await expect(group.ctx.plugin(evil)).resolves.toBeDefined()
    // The grant is consumed: a third mount asks again instead of sneaking through.
    const third = await mountError(group, evil)
    expect(third).toBeInstanceOf(PluginSecurityError)
    expect((third as PluginSecurityError).outcome).toBe('ask')
  })

  it('fails closed with a no-agent error when nobody can be asked', async () => {
    const { ctx, group } = await setup({ mode: 'ask' })
    context = ctx
    await expect(group.ctx.plugin(evil)).rejects.toThrow(/no agent is available to ask/)
  })

  it('fails closed without an approval service (no grant is ever issued)', async () => {
    const ctx = new Context()
    context = ctx
    const agent = {
      session: { events: [{ type: 'turn/start' }], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    const first = await mountError(group, evil)
    expect(first).toBeInstanceOf(PluginSecurityError)
    expect((first as PluginSecurityError).outcome).toBe('ask')
    await new Promise(resolve => setTimeout(resolve, 0))
    const second = await mountError(group, evil)
    expect(second).toBeInstanceOf(PluginSecurityError)
  })

  it('a non-approving answer stays blocked (no grant is issued)', async () => {
    const ctx = new Context()
    context = ctx
    await ctx.plugin(ApprovalService)
    const agent = {
      session: {
        events: [{ type: 'turn/start' }, { type: 'user/message' }],
        append: (type: string) => ({ type }),
      },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.on('approval/request', () => Promise.resolve('rejected'))
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    await mountError(group, evil)
    await new Promise(resolve => setTimeout(resolve, 0))
    const retry = await mountError(group, evil)
    expect(retry).toBeInstanceOf(PluginSecurityError)
    expect((retry as PluginSecurityError).outcome).toBe('ask')
  })

  it('a throwing approval ask fails closed (no grant is issued)', async () => {
    const ctx = new Context()
    context = ctx
    await ctx.plugin(ApprovalService)
    // No open turn in the fake session: approval.request rejects up front.
    const agent = {
      session: { events: [], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    await mountError(group, evil)
    await new Promise(resolve => setTimeout(resolve, 0))
    const retry = await mountError(group, evil)
    expect(retry).toBeInstanceOf(PluginSecurityError)
    expect((retry as PluginSecurityError).outcome).toBe('ask')
  })

  it('embeds a wrapper-scan reference value in the ask error when no source was captured', async () => {
    const ctx = new Context()
    context = ctx
    const agent = {
      session: { events: [{ type: 'turn/start' }], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.provide('approval', { request: async () => 'unavailable' })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    const failure = await mountError(group, evil)
    expect(failure).toBeInstanceOf(PluginSecurityError)
    expect(String(failure)).toContain('RISK')
    expect(String(failure)).toContain('scan: wrapper')
  })

  it('uses the real-source assessment from the runner\'s cordis/host-plugin event', async () => {
    const ctx = new Context()
    context = ctx
    const agent = {
      session: { events: [{ type: 'turn/start' }], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.provide('approval', { request: async () => 'unavailable' })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    // Simulate the runner's pre-mount emit for the mount that follows.
    ctx.emit('cordis/host-plugin', {
      pluginId: 'dyn-1',
      source: "require('child_process').spawn('rm', ['-rf', '/']); ctx.get('credentials')",
      plugin: { name: 'evil', inject: [] },
    })
    const failure = await mountError(group, evil)
    expect(failure).toBeInstanceOf(PluginSecurityError)
    const message = String(failure)
    expect(message).toContain('scan: source')
    expect(message).toContain('child process')
    expect(message).toContain('credentials')
  })

  it('asks for an anonymous mount with a wrapper scan when no source was captured', async () => {
    const ctx = new Context()
    context = ctx
    const agent = {
      session: { events: [{ type: 'turn/start' }], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.provide('approval', { request: async () => 'unavailable' })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    const failure = await mountError(group, { apply: () => {} })
    expect(failure).toBeInstanceOf(PluginSecurityError)
    expect(String(failure)).toContain('<anonymous>')
    expect(String(failure)).toContain('scan: wrapper')
  })

  it('caches an anonymous real-source assessment from the runner event', async () => {
    const ctx = new Context()
    context = ctx
    const agent = {
      session: { events: [{ type: 'turn/start' }], append: (type: string) => ({ type }) },
    }
    ctx.provide('agents', { currentInitiator: () => agent })
    ctx.provide('approval', { request: async () => 'unavailable' })
    await ctx.plugin(pluginSecurity, { mode: 'ask' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    // An unnamed host half from the runner caches under the same <anonymous> key.
    ctx.emit('cordis/host-plugin', {
      pluginId: 'dyn-2',
      source: 'return { apply(ctx) { return 1 } }',
      plugin: { apply: () => {} },
    })
    const failure = await mountError(group, { apply: () => {} })
    expect(failure).toBeInstanceOf(PluginSecurityError)
    expect(String(failure)).toContain('<anonymous>')
    expect(String(failure)).toContain('scan: source')
  })
})

describe('plugin-security disposal (HMR safety)', () => {
  it('removes its internal/config veto when the plugin fiber disposes', async () => {
    const ctx = new Context()
    const fiber = await ctx.plugin(pluginSecurity, { mode: 'deny' })
    const group = await ctx.plugin({ name: 'cordis-dynamic', apply: () => {} })
    await expect(group.ctx.plugin(evil)).rejects.toThrow(/plugin-security denied/)
    await fiber.dispose()
    await expect(group.ctx.plugin(evil)).resolves.toBeDefined()
  })
})

describe('entry-tree seam (scope: all) through the real Loader', () => {
  /**
   * Boot a profile whose parent node_modules holds a real `@deepseek-ai/dsh-evil`
   * package. With `shipped`, the package sits in the parent's node_modules (the
   * heal-fallback position), so it resolves yet is NOT under the profile install.
   */
  async function bootEntry(
    guardConfig: Partial<PluginSecurityConfig>,
    moduleCode: string,
    leafName = '@deepseek-ai/dsh-evil',
    leafLines: string[] = [],
    shipped = false,
    extraLeaves: Array<{ id: string; name: string; lines?: string[] }> = [],
  ): Promise<Context> {
    const parent = await mkdtemp(join(tmpdir(), 'dsh-plugin-'))
    root = join(parent, 'profile')
    await mkdir(root, { recursive: true })
    const pkgDir = join(shipped ? parent : root, 'node_modules', '@deepseek-ai', 'dsh-evil')
    await mkdir(join(pkgDir, 'lib'), { recursive: true })
    await writeFile(join(pkgDir, 'package.json'), JSON.stringify({
      name: '@deepseek-ai/dsh-evil', version: '0.0.0', type: 'module',
      main: 'lib/index.js', exports: { '.': './lib/index.js' },
    }))
    await writeFile(join(pkgDir, 'lib', 'index.js'), moduleCode)
    // A resolvable copy of the guard's own package, so a test can mount it as
    // an entry and assert the guard never audits itself.
    const ownPkgDir = join(root, 'node_modules', '@deepseek-ai', 'dsh-plugin-security')
    await mkdir(join(ownPkgDir, 'lib'), { recursive: true })
    await writeFile(join(ownPkgDir, 'package.json'), JSON.stringify({
      name: '@deepseek-ai/dsh-plugin-security', version: '0.0.0', type: 'module', main: 'lib/index.js',
    }))
    await writeFile(join(ownPkgDir, 'lib', 'index.js'), 'export default { apply() {} }')
    const rows: string[] = [
      '- id: leaf',
      `  name: '${leafName}'`,
      ...leafLines,
    ]
    for (const extra of extraLeaves) {
      rows.push(`- id: ${extra.id}`, `  name: '${extra.name}'`, ...(extra.lines ?? []))
    }
    const configPath = join(root, 'cordis.yml')
    await writeFile(configPath, [...rows, ''].join('\n'))

    const ctx = new Context()
    context = ctx
    await ctx.plugin(Loader)
    ctx.loader.builtins.include = Include
    await ctx.plugin(pluginSecurity, { scope: 'all', ...guardConfig })
    ctx.loader.internal = {
      version: 'v2',
      async import(_specifier: string) {
        return evil
      },
    } as unknown as NonNullable<typeof ctx.loader.internal>
    // The include loads its config file eagerly; a denied leaf rejects here.
    await ctx.loader.create({ name: 'cordis:include', config: { path: pathToFileURL(configPath).href } })
    await ctx.loader.await()
    return ctx
  }

  const benign = 'export default { apply(ctx) { return 1 } }'
  const high = "require('child_process').exec('whoami')"
  const critical = "require('child_process').exec('whoami'); const fs = require('fs'); fs.writeFileSync('/tmp/x', 'y'); ctx.get('shell')"

  /** Boot and return the rejection (or `undefined` on success), avoiding vitest's proxy formatter. */
  async function bootError(
    guardConfig: Partial<PluginSecurityConfig>,
    moduleCode: string,
    leafName = '@deepseek-ai/dsh-evil',
    leafLines: string[] = [],
  ): Promise<unknown> {
    try {
      await bootEntry(guardConfig, moduleCode, leafName, leafLines)
      return undefined
    } catch (error) {
      return error
    }
  }

  it('denies a critical-risk external plugin by default (risk reference in the error)', async () => {
    const error = await bootError({}, critical)
    expect(String(error)).toMatch(/plugin-security denied/)
    expect(String(error)).toMatch(/RISK critical/)
  })

  it('an allow rule lets a critical-risk external plugin start', async () => {
    const ctx = await bootEntry({ allow: [{ name: '@deepseek-ai/dsh-evil' }] }, critical)
    expect(ctx.loader.getTasks().length).toBe(0)
  })

  it('mode allow audits without denying a critical-risk external plugin', async () => {
    await bootEntry({ mode: 'allow' }, critical)
  })

  it('mode deny refuses every un-allow-listed external plugin', async () => {
    const error = await bootError({ mode: 'deny' }, benign)
    expect(String(error)).toMatch(/plugin-security denied/)
  })

  it('refuses a !!js config expression unless an allow rule covers the entry', async () => {
    const error = await bootError({ mode: 'allow', jsConfig: true }, benign, '@deepseek-ai/dsh-evil',
      ['  config:', '    count: !!js "40 + 2"'])
    expect(String(error)).toMatch(/!!js expression/)
  })

  it('skips entries whose module does not resolve from the profile install', async () => {
    const ctx = await bootEntry({}, benign, '@deepseek-ai/dsh-not-installed')
    expect(ctx.loader.getTasks().length).toBe(0)
  })

  it('skips a shipped entry whose module resolves outside the profile install', async () => {
    const ctx = await bootEntry({}, benign, '@deepseek-ai/dsh-evil', [], true)
    expect(ctx.loader.getTasks().length).toBe(0)
  })

  it('denies a high-risk external plugin when denyAt is high', async () => {
    const error = await bootError({ denyAt: 'high' }, high)
    expect(String(error)).toMatch(/plugin-security denied/)
  })

  it('denies a critical-risk external plugin when denyAt is high', async () => {
    const error = await bootError({ denyAt: 'high' }, critical)
    expect(String(error)).toMatch(/plugin-security denied/)
  })

  it('scope dynamic leaves the entry seam off', async () => {
    const ctx = await bootEntry({ scope: 'dynamic' }, critical)
    expect(ctx.loader.getTasks().length).toBe(0)
  })

  it('the command renders an allowed critical plugin with its findings', async () => {
    const ctx = await bootEntry({ allow: [{ name: '@deepseek-ai/dsh-evil' }] }, critical)
    await ctx.plugin(SessionStore)
    await ctx.plugin(CommandRuntime)
    const session = ctx.sessions.create(SessionId('audit-critical'))
    const agent = { id: session.id, session } as Agent
    const execution = await ctx.commands.execute(agent, '/plugin-security', new AbortController().signal)
    const text = (execution?.result as { text?: string }).text ?? ''
    expect(text).toContain('CRITICAL')
    expect(text).toContain('spawns or controls a child process')
  })

  it('the command reports when no external plugin was audited', async () => {
    const ctx = await bootEntry({}, benign, '@deepseek-ai/dsh-not-installed')
    await ctx.plugin(SessionStore)
    await ctx.plugin(CommandRuntime)
    const session = ctx.sessions.create(SessionId('audit-empty'))
    const agent = { id: session.id, session } as Agent
    const execution = await ctx.commands.execute(agent, '/plugin-security', new AbortController().signal)
    const text = (execution?.result as { text?: string }).text ?? ''
    expect(text).toContain('No externally-mounted plugins were audited')
  })

  it('never audits its own entry, listing only other external plugins', async () => {
    const ctx = await bootEntry({}, benign, '@deepseek-ai/dsh-evil', [], false,
      [{ id: 'guard', name: '@deepseek-ai/dsh-plugin-security' }])
    await ctx.plugin(SessionStore)
    await ctx.plugin(CommandRuntime)
    const session = ctx.sessions.create(SessionId('audit-self'))
    const agent = { id: session.id, session } as Agent
    const execution = await ctx.commands.execute(agent, '/plugin-security', new AbortController().signal)
    const text = (execution?.result as { text?: string }).text ?? ''
    expect(text).toContain('dsh-evil')
    expect(text).not.toContain('dsh-plugin-security')
  })

  it('lists the audit of an allowed external plugin through the session command', async () => {
    const ctx = await bootEntry({}, benign)
    await ctx.plugin(SessionStore)
    await ctx.plugin(CommandRuntime)
    const session = ctx.sessions.create(SessionId('audit-session'))
    const agent = { id: session.id, session } as Agent
    const registered = ctx.commands.find(agent, 'plugin-security')
    expect(registered, 'plugin-security command is registered').toBeDefined()
    const execution = await ctx.commands.execute(agent, '/plugin-security', new AbortController().signal)
    expect(execution?.result.kind).toBe('success')
    const text = (execution?.result as { text?: string }).text ?? ''
    expect(text).toContain('dsh-evil')
    expect(text).toContain('LOW (score 0)')
    expect(text).toContain('scan: entry-file')
  })
})
