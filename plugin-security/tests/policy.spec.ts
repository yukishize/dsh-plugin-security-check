/**
 * Pure unit coverage for the classification and policy modules: rule matching,
 * the deny-over-allow decision, fail-loud rule validation, `!!js` detection,
 * and grant-key identity.
 */

import { describe, expect, it } from 'vitest'
import { Context, type Fiber } from '@deepseek-ai/cordis'
import type { Entry } from '@deepseek-ai/cordis-plugin-loader'
import { containsJsExpr, entrySignals, fiberSignals } from '@deepseek-ai/dsh-plugin-security/src/classify.ts'
import { createGrantStore, grantKey, requestApproval } from '@deepseek-ai/dsh-plugin-security/src/approval.ts'
import { decide, matchesRule, validateRule } from '@deepseek-ai/dsh-plugin-security/src/policy.ts'
import type { Config, MountSignals } from '@deepseek-ai/dsh-plugin-security/src/types.ts'

function signals(over: Partial<MountSignals> = {}): MountSignals {
  return { kind: 'dynamic', inject: [], hasJsExpr: false, ...over }
}

function config(over: Partial<Config> = {}): Required<Config> {
  return { mode: 'deny', scope: 'dynamic', denyAt: 'critical', jsConfig: true, allow: [], deny: [], ...over }
}

describe('matchesRule', () => {
  it('matches when every present field equals the mount signal', () => {
    const rule = { id: 'entry-1', name: 'pkg-a', inject: ['tools', 'fs'] }
    const target = signals({ kind: 'entry', id: 'entry-1', name: 'pkg-a', inject: ['tools', 'fs', 'shell'] })
    expect(matchesRule(rule, target)).toBe(true)
  })

  it('rejects when any present field differs', () => {
    expect(matchesRule({ name: 'a' }, signals({ name: 'b' }))).toBe(false)
    expect(matchesRule({ id: 'x' }, signals({ name: 'b' }))).toBe(false)
  })

  it('requires every listed inject service to be declared', () => {
    expect(matchesRule({ inject: ['tools', 'fs'] }, signals({ inject: ['tools'] }))).toBe(false)
    expect(matchesRule({ inject: ['tools'] }, signals({ inject: ['tools', 'fs'] }))).toBe(true)
  })

  it('an empty rule matches everything (load-time validation rejects it)', () => {
    expect(matchesRule({}, signals())).toBe(true)
  })
})

describe('decide', () => {
  it('deny rules win over allow rules', () => {
    const cfg = config({ allow: [{ name: 'a' }], deny: [{ name: 'a' }] })
    expect(decide(signals({ name: 'a' }), cfg)).toEqual({ outcome: 'deny', reason: 'a configured deny rule matched' })
  })

  it('allow rules permit before the default mode is consulted', () => {
    const cfg = config({ allow: [{ name: 'a' }] })
    expect(decide(signals({ name: 'a' }), cfg).outcome).toBe('allow')
  })

  it('an unmatched mount falls through to each default mode', () => {
    expect(decide(signals(), config({ mode: 'deny' })).outcome).toBe('deny')
    expect(decide(signals(), config({ mode: 'allow' })).outcome).toBe('allow')
    expect(decide(signals(), config({ mode: 'ask' })).outcome).toBe('ask')
  })
})

describe('validateRule', () => {
  it('rejects a rule with no discriminator field', () => {
    expect(() => { validateRule({}) }).toThrow(/at least one of id, name, or inject/)
  })

  it('accepts each single-field rule shape', () => {
    expect(() => { validateRule({ id: 'x' }) }).not.toThrow()
    expect(() => { validateRule({ name: 'x' }) }).not.toThrow()
    expect(() => { validateRule({ inject: ['tools'] }) }).not.toThrow()
  })
})

describe('containsJsExpr', () => {
  it('detects a __jsExpr marker at any depth', () => {
    expect(containsJsExpr({ __jsExpr: '1 + 1' })).toBe(true)
    expect(containsJsExpr({ nested: { list: [{ __jsExpr: 'x' }] } })).toBe(true)
    expect(containsJsExpr([{ a: 1 }, { __jsExpr: 'y' }])).toBe(true)
  })

  it('returns false for plain data', () => {
    expect(containsJsExpr(undefined)).toBe(false)
    expect(containsJsExpr({ a: [1, { b: 'c' }] })).toBe(false)
    expect(containsJsExpr('__jsExpr')).toBe(false)
  })
})

describe('entrySignals / fiberSignals', () => {
  it('extracts inject names from an array or an object map', () => {
    const entry = { options: { id: 'e', name: 'pkg', inject: ['tools', 'fs'] } } as unknown as Entry
    expect(entrySignals(entry)).toMatchObject({ kind: 'entry', id: 'e', name: 'pkg', inject: ['tools', 'fs'], hasJsExpr: false })

    const mapped = { options: { id: 'e2', name: 'pkg2', inject: { tools: {}, fs: {} } } } as unknown as Entry
    expect(entrySignals(mapped).inject).toEqual(['tools', 'fs'])
  })

  it('flags a !!js config marker', () => {
    const entry = { options: { id: 'e', name: 'pkg', config: { __jsExpr: 'x' } } } as unknown as Entry
    expect(entrySignals(entry).hasJsExpr).toBe(true)
  })

  it('an entry with no inject yields an empty inject list', () => {
    const entry = { options: { id: 'e', name: 'pkg' } } as unknown as Entry
    expect(entrySignals(entry).inject).toEqual([])
  })

  it('fiberSignals reads the runtime name and declared injects', () => {
    const ctx = new Context()
    const named = ctx.plugin({ name: 'p', inject: ['tools'], apply: () => {} }) as unknown as Fiber
    expect(fiberSignals(named).kind).toBe('dynamic')
    expect(fiberSignals(named).name).toBe('p')
    expect(fiberSignals(named).inject).toContain('tools')
    expect(fiberSignals(named).hasJsExpr).toBe(false)
    const anonymous = ctx.plugin({ apply: () => {} }) as unknown as Fiber
    expect(fiberSignals(anonymous).name).toBeUndefined()
  })
})

describe('createGrantStore', () => {
  it('grants, reports, and consumes exactly once', () => {
    const store = createGrantStore()
    expect(store.has('k')).toBe(false)
    expect(store.consume('k')).toBe(false)
    store.grant('k')
    expect(store.has('k')).toBe(true)
    expect(store.consume('k')).toBe(true)
    expect(store.consume('k')).toBe(false)
  })
})

describe('grantKey', () => {
  it('is stable regardless of inject declaration order', () => {
    const a = signals({ name: 'p', inject: ['tools', 'fs'] })
    const b = signals({ name: 'p', inject: ['fs', 'tools'] })
    expect(grantKey(a)).toBe(grantKey(b))
  })

  it('distinguishes different names and inject sets', () => {
    expect(grantKey(signals({ name: 'a' }))).not.toBe(grantKey(signals({ name: 'b' })))
    expect(grantKey(signals({ name: 'a', inject: ['tools'] }))).not.toBe(grantKey(signals({ name: 'a' })))
  })

  it('keys an anonymous plugin with a null name', () => {
    expect(grantKey(signals())).toContain('null')
  })
})

describe('requestApproval', () => {
  it('grants a one-shot retry only on allowed-once', async () => {
    const ctx = new Context()
    let outcome: 'allowed-once' | 'rejected' | 'cancelled' | 'unavailable' = 'allowed-once'
    ctx.provide('approval', { request: async () => outcome })
    const anonymous: MountSignals = { kind: 'dynamic', inject: [], hasJsExpr: false }

    const approved = createGrantStore()
    await requestApproval(ctx, {}, anonymous, approved)
    expect(approved.has(grantKey(anonymous))).toBe(true)

    outcome = 'rejected'
    const rejected = createGrantStore()
    await requestApproval(ctx, {}, anonymous, rejected)
    expect(rejected.has(grantKey(anonymous))).toBe(false)

    // A named mount with declared injects exercises the populated-reason path.
    outcome = 'allowed-once'
    const named = createGrantStore()
    await requestApproval(ctx, {}, { kind: 'dynamic', name: 'x', inject: ['tools'], hasJsExpr: false }, named)
    expect(named.has(grantKey({ kind: 'dynamic', name: 'x', inject: ['tools'], hasJsExpr: false }))).toBe(true)
  })

  it('a non-Error approval failure fails closed without throwing', async () => {
    const ctx = new Context()
    ctx.provide('approval', { request: async () => { throw 'boom' } })
    const grants = createGrantStore()
    await expect(requestApproval(ctx, {}, { kind: 'dynamic', inject: [], hasJsExpr: false }, grants)).resolves.toBeUndefined()
    expect(grants.has(grantKey({ kind: 'dynamic', inject: [], hasJsExpr: false }))).toBe(false)
  })
})
