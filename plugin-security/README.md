# @deepseek-ai/dsh-plugin-security

English | [中文](README.zh.md)

A plugin-mount security guard. Its primary job is **risk detection for externally-mounted plugins** — packages installed into a profile via `dsh plugin add`, a `file:` dependency, or a patch insert. Every external mount is audited at boot: its built code is scanned for suspicious patterns, its permission surface is reported, and a 0-100 risk score is shown as an **advisory warning** in the interface — it never auto-denies. Risk-based denial only happens when an operator explicitly opts in via `denyAt`; explicit `deny` rules still block. A `/plugin-security` session command and a Web "Security audit" panel list every audited plugin with its risk and permissions. The model-driven self-modification path (`cordis-dynamic` mounts) is a second seam, asked through `ctx.approval` when unmatched. Decision record: [the plugin-security Agent Note](../../../.agents/notes/implemented/feature/2026-08-16-plugin-security-guard.md).

## Threat model

Plugins enter a running profile two ways: the model's self-modification toolset mounts host halves under the `cordis-dynamic` group (the host half executes arbitrary JavaScript; the VM sandbox is documented as containment for honest code, not a security boundary), and operators mount plugins externally via `dsh plugin add`, `file:` dependencies, or `cordis.patch.yml` inserts. Externally-mounted plugins run with full process authority — no sandbox sits in front of them — so their code and declared permissions deserve a risk assessment before they start. The guard audits every external mount and surfaces the risk as a warning; unmatched dynamic mounts are asked through `ctx.approval` with a risk reference value.

Two narrower threats are covered as well: a hostile `--patch` overlay or home `cordis.patch.yml` mounting an unexpected entry (caught by the external audit), and `!!js` config expressions (arbitrary code in configuration) on entries without an explicit allow rule.

## Trust model

| Mount path | Trust | Guarded by |
|---|---|---|
| Externally-mounted plugins (profile deps, patch inserts) | Audited; advisory warnings | `loader/patch-context` (default) |
| Shipped bundle/heal entries | Operator-installed via the harness; trusted | Not audited |
| `cordis-dynamic` host halves (model self-modification) | Untrusted; asked by default | `internal/config` (always) |
| Other raw `ctx.plugin()` mounts (core, boot glue) | Same trust as their mounter | Not vetted |

An entry counts as externally-mounted when its module file does NOT resolve from the shared heal fallback (the harness's shipped set); profile deps, local-path bundles, and any other mount are audited. Shipped rows resolve from the heal fallback and pass untouched.

The fiber seam fires for every plugin load, so a dynamic mount is caught no matter who triggered it — the `cordis_run` tool, a browser-half page approval, or a programmatic `runner.run()` call.

## Config

```yaml
- id: plugin-security
  name: '@deepseek-ai/dsh-plugin-security'
  config:
    mode: ask           # default; deny | allow | ask for an unmatched mount
    scope: all          # default; all audits external entries, dynamic only guards cordis-dynamic
    denyAt: never       # default; never | critical | high — risk-based denial is opt-in
    jsConfig: true      # default; deny !!js config without an explicit allow rule
    allow: []           # allow rules (evaluated after deny)
    deny: []            # deny rules (evaluated first)
```

```yaml
    allow:
      - name: my-monitor-plugin    # a plugin the model may mount freely / a critical external plugin allowed to start
      - id: 'data-pipeline'        # an entry-tree row allowed by id
    deny:
      - inject: [credentials]      # never mount anything that declares credentials
```

A rule matches when every present field equals the mount's signal: `id` matches the entry-tree row id, `name` matches the entry module specifier or the dynamic plugin's declared name, `inject` requires that every listed service appears in the mount's declarations. Deny rules win over allow rules. A rule with no field is a load-time error. For entries, the audit is advisory; setting `denyAt: 'critical'` or `'high'` opts into risk-based denial, `mode: 'deny'` refuses every un-allow-listed external plugin, and `mode: 'allow'` audits without any default denial. For dynamic mounts, `mode: 'ask'` routes unmatched mounts through the approval prompt below; `mode: 'deny'` blocks them outright.

## Enforcement seams

The entry seam vetoes by **throwing**; the dynamic fiber seam may only throw or call `next()` (the loader never awaits the `internal/config` waterfall, so only an exception stops the plugin).

- **`loader/patch-context` (awaited, `scope: 'all'`, the default).** Fires per entry-tree load before the entry's plugin starts. An entry whose module is a DIRECT profile dependency is audited: its built file is scanned, `!!js` config without an allow rule is refused, deny rules block, allow rules permit, and otherwise it is allowed and recorded as a warning (denied only when `denyAt` is explicitly set to a level its risk reaches). Transitive deps and shipped rows are not audited, `cordis:` builtins and group carriers pass, and the guard's own reload passes untouched.
- **`internal/config` (synchronous, always on).** Fires during every fiber load, before the plugin body runs. A fiber whose parent chain reaches the `cordis-dynamic` group is judged; `deny` throws, `allow` delegates, `ask` throws and starts an approval prompt (see below).
- **`cordis/host-plugin` (emit, always on).** The runner emits this just before a host half is mounted, carrying the evaluated plugin and its original source. The guard assesses that source and caches the result for the ask that follows, so the approval prompt can show a real-source risk reference instead of a wrapper scan.

## Risk assessment

Every audited mount carries a **reference value** — a warning in the interface, never an auto-denial. For each mount the guard produces: the plugin's **permission surface** (services it declares in `inject` or reaches through the code), a list of **suspicious-script findings** with evidence, a 0-100 **score**, and a `scan` label. The scan label is honest: `entry-file` means the installed built file was inspected (external mounts), `source` means the original host-half code was inspected (via `cordis/host-plugin`), `wrapper` means only the runner's guard wrapper was visible, and `none` means nothing was scanned. Detection ignores comments that merely mention a pattern.

Detection covers child-process control, string-to-code evaluation, outbound network, filesystem mutation, credential/session access, reaching high-privilege services, VM-context escape attempts, obfuscation, prototype pollution, and unbounded loops. Findings and declared permissions are weighted into the score (capped at 100) and mapped to `low` / `medium` / `high` / `critical`.

## Audit list

The `/plugin-security` command (registered when the commands service is composed) renders every externally-mounted plugin and its risk in the session chat, so it appears once a conversation is open:

```markdown
### plugin-security audit

- **@deepseek-ai/dsh-evil** — CRITICAL (score 95) · permissions [shell] · findings: spawns or controls a child process, … · scan: entry-file
```

A Web Settings panel — [`@deepseek-ai/dsh-client-ui-settings-plugin-security`](../../client/ui-settings-plugin-security/README.md) — shows the same audit as a "Security audit" tab in the Plugins settings page (name, description, risk, permissions, findings); it is **optionally mounted**, and reads the audit through the `pluginSecurityAudit` remote. Both surfaces recompute the audit from the **live loader tree on demand**, so they are order-independent: bundles and entries that loaded before the guard's listener are included too. Every audit is also logged at boot, and the guard's own entry is exempted by its own package name — its built code contains every detection pattern and reaches the `agents`/`approval`/`commands` services, so self-auditing would be pure noise.

## ask mode

`ask` is the approval-backed middle ground. When a dynamic mount matches no rule, the guard throws an `ask` error that fails the mount and issues a request through `ctx.approval` naming the plugin. An `allowed-once` answer records a one-shot grant for that plugin's name + inject set; the model retries the same mount and the grant is consumed. A rejection, cancellation, unavailable channel, missing agent, or absent approval service leaves the mount blocked (fail closed). The grant is name-keyed and consumed once, so it authorizes exactly one retry, not a standing right.

## Model Experience

### `cordis_run` denial and approval-ask errors

#### What the model sees

This plugin adds no prompt or schema. An external plugin mount is only denied when an explicit `deny` rule matches or the operator opted into risk-based denial (`denyAt` set); the denial fails the loader with a `plugin-security denied …` error naming the plugin and its risk assessment (e.g. `RISK critical`). An unmatched dynamic mount fails the `cordis_run` result with the approval-ask text below. The `/plugin-security` command is a human-facing audit list, not a model tool.

##### Denial (external mount)

```markdown
plugin-security denied entry mount "evil" of "@deepseek-ai/dsh-evil": its risk assessment is RISK critical (score 95) · permissions [shell] · findings: spawns or controls a child process, loads a module at runtime, mutates the filesystem · scan: entry-file. If this plugin is trusted, add an explicit allow rule for it to the plugin-security config.
```

##### Denial (dynamic mount)

```markdown
plugin-security denied dynamic mount of "evil": a configured deny rule matched. If this plugin is trusted, add an explicit allow rule for it to the plugin-security config.
```

##### Approval-ask

```markdown
plugin-security needs approval to mount dynamic mount of "evil"; RISK high (score 68) · permissions [fs, shell] · findings: eval, child_process.spawn · scan: source. An approval prompt was sent. After the user answers, retry this exact mount once.
```

#### Token effect

Zero tokens on permitted mounts. A denied or ask-deferred mount adds one small retained error result (`Error: plugin-security …`) and never executes the plugin, so no plugin output enters context.

#### KV Cache effect

Append-only; newly visible content follows the reusable request prefix and does not invalidate existing KV-cache entries.

## Known Limitations and Deferred Work

- **Name-keyed grants are spoofable** — a one-shot approval grant keys on the plugin's declared name plus its inject set, so two different packages sharing a name cannot be told apart at the fiber seam (the same name-based memory the runner's own client-package approval uses). Allow rules are the exact-identity tool.
- **The external audit is order-sensitive** — entry-tree rows load concurrently, so only entries whose patch-context fires after the guard's `apply` are audited; mount the guard early in the profile for full coverage.
- **The external discriminator is the profile's direct dependencies** — only entries whose module name is a key in the profile's `dependencies` are audited (`dsh plugin add`, `file:` deps, and patch inserts all land there). Transitive deps and shipped rows are skipped even when Node resolves them from a nearby installation (e.g. a monorepo on the same drive), which keeps the audit focused on what the operator actually installed.
- **Static scanning is a reference, not proof** — patterns match strings in the built file, so a plugin whose code mentions `child_process` in a comment or tool description is over-flagged, and obfuscated code can evade the rules; the `scan` label states what was actually inspected.
- **Ask answers racing a closed turn** — the background approval ask appends its `approval/decided` audit event whenever the human answers; if that lands after the turn closed, the pair crosses a turn boundary (the same slow-answerer caveat the approval seam documents).
- **No code-hash allowlist** — rules match identity signals (id/name/inject), not a hash of the mounted code; supply-chain verification stays with the package manager's install-time integrity.
- **The VM sandbox remains a non-goal** — a host half that escapes `node:vm` has full process authority, which no plugin can fence; this guard only decides whether a mount is allowed.
