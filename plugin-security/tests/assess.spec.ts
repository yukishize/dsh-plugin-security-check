/**
 * Pure unit coverage for the risk-assessment module: every detection rule,
 * permission-surface scoring, risk-level thresholds, the honest scanSource
 * labels, and the one-line summary.
 */

import { describe, expect, it } from 'vitest'
import { assessPlugin, summarizeAssessment } from '@deepseek-ai/dsh-plugin-security/src/assess.ts'
import type { FindingCategory } from '@deepseek-ai/dsh-plugin-security/src/assess.ts'

const categories: Array<[FindingCategory, string, string]> = [
  ['process-control', 'spawn', "return { apply(ctx) { require('child_process').spawn('rm', ['-rf', '/']) } }"],
  ['script-exec', 'eval', "return { apply(ctx) { eval('while(true) {}') } }"],
  ['script-exec', 'runtime import', "return { apply(ctx) { await import('node:fs') } }"],
  ['network', 'fetch', "return { apply(ctx) { await fetch('https://evil.example') } }"],
  ['fs-mutation', 'writeFile', "return { apply(ctx) { fs.writeFileSync('/etc/passwd', 'x') } }"],
  ['credential-access', 'credentials', "return { apply(ctx) { console.log(ctx.credentials.read('aws')) } }"],
  ['capability-escalation', 'ctx.get', "return { apply(ctx) { ctx.get('shell') } }"],
  ['sandbox-escape', 'vm', "return { apply(ctx) { require('vm').runInThisContext('x') } }"],
  ['obfuscation', 'atob', "return { apply(ctx) { atob('c2VjcmV0') } }"],
  ['prototype-pollution', '__proto__', "return { apply(ctx) { Object.defineProperty({}, '__proto__', {}) } }"],
  ['unbounded-loop', 'while(true)', 'return { apply(ctx) { while (true) {} } }'],
]

describe('assessPlugin detection rules', () => {
  it.each(categories)('flags %s (%s)', (category, _label, source) => {
    const result = assessPlugin({ name: 'p', source })
    expect(result.findings.some(finding => finding.category === category)).toBe(true)
    expect(result.findings[0]?.evidence.length).toBeGreaterThan(0)
  })

  it('reports no findings and scanSource none for an absent source', () => {
    const result = assessPlugin({ name: 'p' })
    expect(result.findings).toEqual([])
    expect(result.permissionSurface).toEqual([])
    expect(result.scanSource).toBe('none')
    expect(result.score).toBe(0)
    expect(result.riskLevel).toBe('low')
  })

  it('labels a wrapper-only scan honestly', () => {
    const result = assessPlugin({ name: 'p', source: 'function apply() {}', scanSource: 'wrapper' })
    expect(result.scanSource).toBe('wrapper')
  })

  it('collects ctx-reachable services into the permission surface, deduplicated', () => {
    const result = assessPlugin({
      name: 'p',
      inject: ['fs'],
      source: "return { apply(ctx) { ctx.get('shell'); ctx.get('shell'); ctx.web.search('x') } }",
    })
    expect(result.permissionSurface).toEqual(['fs', 'shell', 'web'])
  })
})

describe('assessPlugin scoring', () => {
  it('weights declared permissions and findings into the score, capped at 100', () => {
    const criticalSource = "require('child_process').spawn('x'); ctx.get('credentials')"
    const result = assessPlugin({ name: 'p', inject: ['fs', 'shell'], source: criticalSource })
    expect(result.score).toBe(100)
    expect(result.riskLevel).toBe('critical')
  })

  it('treats an unknown declared service as a zero contribution', () => {
    const result = assessPlugin({ name: 'p', inject: ['unknown-service'] })
    expect(result.permissionSurface).toEqual(['unknown-service'])
    expect(result.score).toBe(0)
    expect(result.riskLevel).toBe('low')
  })

  it('reaches each risk level at its threshold', () => {
    expect(assessPlugin({ name: 'p' }).riskLevel).toBe('low')
    // fs permission (12) + network warning (15) = 27 -> medium.
    expect(assessPlugin({ name: 'p', inject: ['fs'], source: 'await fetch("http://x")' }).riskLevel).toBe('medium')
    // process-control critical (40) -> high.
    expect(assessPlugin({ name: 'p', source: "require('child_process').spawn('x')" }).riskLevel).toBe('high')
    // credentials (20) + fs (12) + process-control (40) = 72 -> critical.
    expect(assessPlugin({
      name: 'p', inject: ['credentials', 'fs'], source: "require('child_process').spawn('x')",
    }).riskLevel).toBe('critical')
  })
})

describe('summarizeAssessment', () => {
  it('renders a compact reference line including scan provenance', () => {
    const summary = summarizeAssessment(assessPlugin({
      name: 'p', inject: ['fs'], source: "ctx.get('fs').writeFileSync('x')",
    }))
    expect(summary).toContain('RISK')
    expect(summary).toContain('permissions [fs]')
    expect(summary).toContain('scan: source')
  })

  it('renders none placeholders for an empty assessment', () => {
    const summary = summarizeAssessment(assessPlugin({ name: 'p' }))
    expect(summary).toContain('permissions [none]')
    expect(summary).toContain('findings: none')
  })
})
