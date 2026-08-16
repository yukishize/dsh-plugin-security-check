# dsh-plugin-security

A plugin-mount security guard for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness). Its primary job is **risk detection for externally-mounted plugins** — packages installed into a profile via `dsh plugin add`, a `file:` dependency, or a patch insert. Every external mount is audited **before any of its code runs**: the installed built file is scanned, its permission surface and risk are reported, and a `critical`-risk plugin is denied by default unless an allow rule covers it.

With the default `scope: 'all'`, `mode: 'ask'`, and `denyAt: 'never'`, the guard audits external mounts, refuses `!!js` config without an allow rule, and routes unmatched model-driven dynamic mounts (`cordis_define` / `cordis_run`) through a human approval showing a **risk-assessment reference value** (permission surface, suspicious-script findings with evidence, 0-100 score, honest `scan` provenance). The audit is **advisory** — it shows warnings in the interface and never auto-denies; setting `denyAt: 'critical'`/`'high'` opts into risk-based denial, and `mode: 'deny'` blocks external plugins outright. The audit is computed from the live loader tree over the profile's direct dependencies, so it is order-independent and stays focused on what you actually installed. In a session, the `/plugin-security` command lists every audited plugin; a Web Settings "Security audit" tab (see `client-ui-settings-plugin-security/`) shows the same list in the Plugins page.

## Install (one click)

Open a terminal and run:

```
node install-plugin-security.mjs
```

The script, idempotently:

1. Copies this repo's `plugin-security/` package into `~/.dsh/plugins/dsh-plugin-security/` (the install source under the profile).
2. Ensures `pnpm` is on PATH.
3. Installs the package into the `web` profile (`pnpm add "file:…"`), registering it in the profile's `package.json` and pnpm lockfile — so later `pnpm add`/`pnpm install` in the profile never clears it, and its runtime dependency (`schemastery`) is installed too.
4. Adds the mount row to `~/.dsh/profiles/web/cordis.patch.yml` (`mode: ask`).

Then **fully quit and reopen DeepSeek Harness** so the plugin mounts. Verify with:

```
npx @deepseek-ai/dsh --profile web --dump-config
```

The install-copy package.json is normalized on every run (any leftover `workspace:` specifier is rewritten to published versions), and a repeated run is a no-op. The script works identically from this repo on your disk and after cloning it from GitHub.

## Configure

Edit the mount row in `~/.dsh/profiles/web/cordis.patch.yml`:

```yaml
- id: plugin-security
  name: '@deepseek-ai/dsh-plugin-security'
  config:
    mode: ask           # deny | allow | ask
    scope: dynamic      # dynamic | all
    jsConfig: true
    allow: []
    deny: []
```

Deny rules win over allow rules; a rule sets at least one of `id`, `name`, or `inject`. Full semantics: see [`plugin-security/README.md`](plugin-security/README.md).

## Repository layout

```
plugin-security/                    the guard package (prebuilt lib/ + src + tests)
client-ui-settings-plugin-security/  the Web "Security audit" settings tab (optional, mounted by the script)
install-plugin-security.mjs          one-click installer (mounts the guard + the panel)
```

## License

[MIT](LICENSE)
