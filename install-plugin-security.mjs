#!/usr/bin/env node
/**
 * One-click install of the plugin-security guard into a DeepSeek Harness profile.
 *
 * Idempotent and self-contained: it sources the sibling `plugin-security/`
 * package of THIS file (so it works from this repo on disk and after a GitHub
 * clone), copies it to a stable install location under the dsh home, links it
 * into the profile's pnpm workspace (package.json + lockfile), adds the mount
 * row to the profile's cordis.patch.yml, and verifies the composed tree.
 *
 * Re-running is a no-op; a stale install copy's `workspace:` specifiers are
 * rewritten to published versions on every run.
 */

import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const NAME = 'dsh-plugin-security'
const PKG_NAME = '@deepseek-ai/dsh-plugin-security'
const PANEL_PKG = '@deepseek-ai/dsh-client-ui-settings-plugin-security'
const PROFILE = process.env.DSH_PROFILE ?? 'web'
const MODE = process.env.DSH_PLUGIN_SECURITY_MODE ?? 'ask'

const repoRoot = fileURLToPath(new URL('.', import.meta.url))
const sourceDir = join(repoRoot, 'plugin-security')
const panelSourceDir = join(repoRoot, 'client-ui-settings-plugin-security')
const dshHome = process.env.DSH_HOME ?? join(homedir(), '.dsh')
const profileDir = join(dshHome, 'profiles', PROFILE)
const profileManifest = join(profileDir, 'package.json')
const profilePatch = join(profileDir, 'cordis.patch.yml')
const installDir = join(dshHome, 'plugins', 'plugin-security')
const panelInstallDir = join(dshHome, 'plugins', 'client-ui-settings-plugin-security')

/** Published versions for the safety-net rewrite of any leftover `workspace:` specifiers. */
const PUBLISHED = {
  '@deepseek-ai/schemastery': '^3.18.1',
  '@deepseek-ai/cordis': '^4.0.1',
  '@deepseek-ai/cordis-plugin-loader': '^1.0.2',
  '@deepseek-ai/cordis-plugin-include': '^4.0.1',
  '@deepseek-ai/dsh-commands': '^0.1.0-rc.5',
  '@deepseek-ai/dsh-invariants': '^0.1.0-rc.5',
  '@deepseek-ai/dsh-user-approval': '^0.1.0-rc.5',
}

function fail(message) {
  process.stderr.write(`${NAME}: ${message}\n`)
  process.exit(1)
}

function log(step, message) {
  process.stdout.write(`${NAME}: ${step} — ${message}\n`)
}

/** Copy a directory tree, keeping only what the runtime needs (lib, package.json, READMEs). */
function copyTree(from, to) {
  rmSync(to, { recursive: true, force: true })
  const walk = (base, rel) => {
    mkdirSync(rel, { recursive: true })
    for (const name of readdirSync(base)) {
      if (name === 'node_modules' || name === '.git' || name === 'src' || name === 'tests'
        || name === 'tsconfig.json') continue
      const src = join(base, name)
      const dst = join(rel, name)
      if (statSync(src).isDirectory()) walk(src, dst)
      else writeFileSync(dst, readFileSync(src))
    }
  }
  walk(from, to)
}

/** Normalize a package.json copy: rewrite `workspace:` specifiers to published versions. */
function normalizeManifest(manifestPath) {
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  let changed = false
  for (const section of ['dependencies', 'peerDependencies', 'devDependencies']) {
    const deps = manifest[section]
    if (typeof deps !== 'object' || deps === null) continue
    for (const [name, spec] of Object.entries(deps)) {
      if (typeof spec !== 'string' || !spec.startsWith('workspace:')) continue
      const published = PUBLISHED[name]
      if (published === undefined) {
        fail(`the plugin declares ${name}: "${spec}" (workspace protocol) which has no published fallback; ` +
          'clean the plugin package.json dependency versions before installing')
      }
      deps[name] = published
      changed = true
    }
  }
  if (changed) writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
}

function run(command, args) {
  const result = spawnSync(command, args, {
    stdio: 'inherit',
    shell: process.platform === 'win32',
  })
  if (result.error !== undefined) {
    const code = result.error.code
    if (code === 'ENOENT') fail(`"${command}" not found on PATH`)
    throw result.error
  }
  return result.status ?? 1
}

function pnpmAvailable() {
  return spawnSync('pnpm', ['--version'], { stdio: 'ignore' }).status === 0
}

function readProfileJson() {
  if (!existsSync(profileManifest)) {
    fail(`profile ${PROFILE} has no package.json at ${profileManifest}; boot the app once so the profile initializes`)
  }
  return JSON.parse(readFileSync(profileManifest, 'utf8'))
}

function patchHeader() {
  return '# Your patch layer for this dsh profile, applied after every bundle layer:\n'
    + '# a top-level YAML array of loader patch entries (id-targeted config\n'
    + '# overrides, disables, and insert lists; `!!js` expressions allowed).\n'
}

function patchRows() {
  return `- insert:
    - id: plugin-security
      name: '${PKG_NAME}'
      config:
        mode: ${MODE}
`
}

/** Ensure the mount row exists in the profile's cordis.patch.yml. Returns whether it was added. */
function ensurePatchRow() {
  if (!existsSync(profilePatch)) {
    writeFileSync(profilePatch, `${patchHeader()}${patchRows()}`)
    return true
  }
  const text = readFileSync(profilePatch, 'utf8')
  if (text.includes('id: plugin-security')) return false
  if (/^\s*\[\]\s*$/m.test(text)) {
    writeFileSync(profilePatch, text.replace(/^\s*\[\]\s*$/m, patchRows()))
  } else {
    writeFileSync(profilePatch, `${text.replace(/\s+$/, '')}\n${patchRows()}`)
  }
  return true
}

function verify() {
  // Reliable check: the plugin module must resolve from the profile's tree
  // (the published `npx @deepseek-ai/dsh` bin can be unavailable on odd PATHs).
  const probe = join(profileDir, '.plugin-security-probe.mjs')
  writeFileSync(probe, `import * as m from '${PKG_NAME}'; if (typeof m.apply !== 'function') process.exit(2)\n`)
  const probeResult = spawnSync(process.execPath, [probe], { encoding: 'utf8' })
  rmSync(probe, { force: true })
  if (probeResult.status === 0) {
    log('verify', `module resolves from the profile (${PKG_NAME})`)
  } else {
    log('verify', `module did not resolve from the profile — check ${profileDir}/node_modules`)
    return
  }
  // Best-effort composed-tree check through the published CLI.
  const dump = spawnSync('npx', ['--yes', '@deepseek-ai/dsh', '--profile', PROFILE, '--dump-config'], {
    encoding: 'utf8',
    shell: process.platform === 'win32',
  })
  const stdout = dump.stdout ?? ''
  if (stdout.includes('plugin-security')) {
    log('verify', `composed tree includes the plugin-security mount (profile ${PROFILE})`)
  } else if (dump.status === 0) {
    log('verify', `composed tree does not show plugin-security yet (profile ${PROFILE})`)
  } else {
    log('verify', 'could not run npx @deepseek-ai/dsh to dump the tree; run it yourself to confirm')
  }
}

/** Whether the profile's installed `file:` snapshot differs from the fresh install copy. */
function installedLibStale() {
  const installed = join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-plugin-security', 'lib', 'index.js')
  const source = join(installDir, 'lib', 'index.js')
  if (!existsSync(installed)) return true
  if (!existsSync(source)) return false
  try {
    return readFileSync(installed, 'utf8') !== readFileSync(source, 'utf8')
  } catch {
    return true
  }
}

/** Whether the profile's installed panel `file:` snapshot differs from the fresh copy. */
function panelInstalledStale() {
  const installed = join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-client-ui-settings-plugin-security', 'lib', 'client.js')
  const source = join(panelInstallDir, 'lib', 'client.js')
  if (!existsSync(installed)) return true
  if (!existsSync(source)) return false
  try {
    return readFileSync(installed, 'utf8') !== readFileSync(source, 'utf8')
  } catch {
    return true
  }
}

/** Ensure the security-audit web panel is mounted: copy, install, and a `dsh.client` patch row. */
function mountPanel() {
  if (!existsSync(join(panelSourceDir, 'lib', 'client.js'))) {
    fail(`no built panel at ${panelSourceDir}; build @deepseek-ai/dsh-client-ui-settings-plugin-security and refresh this copy`)
  }
  log('copy', `sourcing ${PANEL_PKG} from ${panelSourceDir}`)
  copyTree(panelSourceDir, panelInstallDir)
  const copyManifest = join(panelInstallDir, 'package.json')
  if (existsSync(copyManifest)) normalizeManifest(copyManifest)

  const deps = readProfileJson().dependencies ?? {}
  const panelSpec = `file:${panelInstallDir.split('\\').join('/')}`
  if (deps[PANEL_PKG] === undefined) {
    log('panel', `installing into profile ${PROFILE} (pnpm add "${panelSpec}")`)
    if (run('pnpm', ['--dir', profileDir, 'add', panelSpec]) !== 0) fail('pnpm add failed for the panel')
  } else if (panelInstalledStale()) {
    log('panel', 'installed snapshot is stale — re-adding to refresh it')
    if (run('pnpm', ['--dir', profileDir, 'remove', PANEL_PKG]) !== 0) fail('pnpm remove failed for the panel')
    if (run('pnpm', ['--dir', profileDir, 'add', panelSpec]) !== 0) fail('pnpm add failed for the panel')
  }

  const row = `- insert:
    - id: ui-settings-plugin-security
      name: '${PANEL_PKG}'
`
  const text = existsSync(profilePatch) ? readFileSync(profilePatch, 'utf8') : ''
  if (text.includes('id: ui-settings-plugin-security')) {
    log('panel', 'mount row already present')
  } else if (!existsSync(profilePatch)) {
    writeFileSync(profilePatch, `${patchHeader()}${row}`)
    log('panel', 'added the panel mount row to the profile patch')
  } else if (/^\s*\[\]\s*$/m.test(text)) {
    writeFileSync(profilePatch, text.replace(/^\s*\[\]\s*$/m, row))
    log('panel', 'added the panel mount row to the profile patch')
  } else {
    writeFileSync(profilePatch, `${text.replace(/\s+$/, '')}\n${row}`)
    log('panel', 'added the panel mount row to the profile patch')
  }
}

function main() {
  if (!existsSync(join(sourceDir, 'lib', 'index.js'))) {
    fail(`no built package at ${sourceDir}; build plugin-security (pnpm run build:lib:host) and refresh this copy`)
  }

  log('copy', `sourcing ${PKG_NAME} from ${sourceDir}`)
  copyTree(sourceDir, installDir)
  const copyManifest = join(installDir, 'package.json')
  if (existsSync(copyManifest)) normalizeManifest(copyManifest)

  if (!pnpmAvailable()) {
    log('pnpm', 'pnpm not on PATH — installing pnpm@11.7.0 globally')
    if (run('npm', ['install', '-g', 'pnpm@11.7.0']) !== 0) fail('failed to install pnpm')
  }

  const profile = readProfileJson()
  const deps = profile.dependencies ?? {}
  // `file:` (not `link:`): pnpm installs a file: dependency's own dependencies
  // (schemastery here), which a link: dependency does not.
  const fileSpec = `file:${installDir.split('\\').join('/')}`
  if (deps[PKG_NAME] === undefined) {
    log('register', `installing into profile ${PROFILE} (pnpm add "${fileSpec}")`)
    if (run('pnpm', ['--dir', profileDir, 'add', fileSpec]) !== 0) {
      fail(`pnpm add failed in ${profileDir} — the plugin stays a plain dependency only`)
    }
    log('register', 'the "declares no dsh.bundle" warning is expected; the patch insert row below mounts it')
  } else if (installedLibStale()) {
    // A `file:` dependency is a pnpm snapshot: content changes to the install
    // copy are not picked up by `pnpm install`, so re-add to rebuild it.
    log('register', 'installed snapshot is stale — re-adding to refresh it')
    if (run('pnpm', ['--dir', profileDir, 'remove', PKG_NAME]) !== 0) fail('pnpm remove failed')
    if (run('pnpm', ['--dir', profileDir, 'add', fileSpec]) !== 0) fail('pnpm add failed')
  } else {
    log('register', `already registered as ${deps[PKG_NAME]} — running pnpm install to keep the lockfile in sync`)
    if (run('pnpm', ['--dir', profileDir, 'install']) !== 0) fail('pnpm install failed')
  }

  if (ensurePatchRow()) log('patch', `added the plugin-security mount row (mode: ${MODE}) to ${profilePatch}`)
  else log('patch', 'mount row already present')

  mountPanel()

  verify()

  process.stdout.write('\n')
  process.stdout.write('Done. **Fully quit and reopen DeepSeek Harness** so the plugin-security guard mounts.\n')
  process.stdout.write('完成。**请完全退出并重新打开 DeepSeek Harness**，让 plugin-security 守卫生效。\n')
  process.stdout.write(`Check anytime: npx @deepseek-ai/dsh --profile ${PROFILE} --dump-config\n`)
}

main()
