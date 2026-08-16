# @deepseek-ai/dsh-plugin-security

[English](README.md) | 中文

插件挂载安全守卫。它的核心职责是**外接挂载插件的风险检测** —— 通过 `dsh plugin add`、`file:` 依赖或 patch insert 装进 profile 的包。每个外接挂载都会在启动时被审计：扫描其构建代码中的可疑模式、报告其权限面、给出 0-100 风险分，并在界面中以**警告参考**展示——绝不自动拒绝。只有当操作员显式设置 `denyAt` 时才启用按风险硬拒；显式 `deny` 规则仍然会挡。`/plugin-security` 会话命令与 Web「安全审计」面板列出每个被审计插件的风险与权限。模型驱动的自修改路径（`cordis-dynamic` 挂载）是第二道缝隙，未匹配时经 `ctx.approval` 询问。决策记录：[plugin-security Agent Note](../../../.agents/notes/implemented/feature/2026-08-16-plugin-security-guard.md)。

## 威胁模型

插件进入运行中的 profile 有两条途径：模型的自我修改工具集在 `cordis-dynamic` 组下挂载 host 半（host 半执行任意 JavaScript；VM 沙箱被文档化为"对诚实代码的收容，而非安全边界"），操作员则经 `dsh plugin add`、`file:` 依赖或 `cordis.patch.yml` insert 在外部挂载插件。外接插件以完整进程权限运行——前面没有沙箱——因此它们的代码与声明的权限在启动前值得一次风险评估。守卫审计每个外接挂载并把风险以警告形式呈现；未匹配的动态挂载经 `ctx.approval` 携带风险参考值询问。

还覆盖两个更窄的威胁：恶意的 `--patch` 覆盖或 home `cordis.patch.yml` 挂载意外条目（由外接审计捕获），以及没有显式 allow 规则的条目上的 `!!js` 配置表达式（配置里的任意代码）。

## 信任模型

| 挂载路径 | 信任 | 守卫生效点 |
|---|---|---|
| 外接挂载插件（profile 依赖、patch insert） | 审计；警告参考 | `loader/patch-context`（默认） |
| 已发布 bundle/heal 条目 | 由 harness 安装；受信任 | 不审计 |
| `cordis-dynamic` host 半（模型自修改） | 不受信任；默认询问 | `internal/config`（始终） |
| 其他裸 `ctx.plugin()` 挂载（core、boot 胶水） | 与其挂载者同级信任 | 不守卫 |

条目的模块名是 profile `package.json` 的 `dependencies` 里的键时算作外接挂载（`dsh plugin add`、`file:` 依赖、patch insert 都会落到那里）；传递依赖与已发布行会被跳过——即使 Node 把它们解析到附近的安装（例如同一盘符上的 monorepo）。

## 配置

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

规则在"每个已出现的字段都等于挂载信号"时匹配：`id` 匹配 entry-tree 行 id，`name` 匹配条目的模块说明符或动态插件声明的名字，`inject` 要求列出的每个服务都出现在挂载的声明里。deny 规则优先于 allow 规则。无任何字段的规则是加载期错误。对条目：审计是警告参考；显式设 `denyAt: 'critical'` 或 `'high'` 才启用按风险硬拒、`mode: 'deny'` 拒绝每个未 allow 的外接插件、`mode: 'allow'` 只审计不做任何默认拒绝。对动态挂载：`mode: 'ask'` 把未匹配挂载交给下面的审批提示；`mode: 'deny'` 直接挡下。

## 强制缝隙

入口缝隙以**抛异常**来 veto；动态 fiber 缝隙只能抛错或调用 `next()`（loader 从不 await `internal/config` 瀑布，只有异常能停下插件）。

- **`loader/patch-context`（await、`scope: 'all'`，默认）。** 在条目的插件启动前、每次 entry-tree 加载时触发。模块名是 profile 直接依赖的条目会被审计：扫描其构建文件、拒绝没有 allow 规则的 `!!js` 配置、deny 规则挡住、allow 规则放行，否则允许并记录为警告（仅当显式设置 `denyAt` 且风险达到时才会拒绝）。传递依赖与已发布行不审计，`cordis:` 内建与组行放行，本守卫自身的重载不受影响。
- **`internal/config`（同步、始终开启）。** 在每次 fiber 加载时、插件主体运行前触发。父链到达 `cordis-dynamic` 组的 fiber 会被判定：`deny` 抛错、`allow` 放行、`ask` 抛错并开启审批提示（见下）。
- **`cordis/host-plugin`（emit、始终开启）。** runner 在 host 半即将挂载前发出该事件，携带求值后的插件与其原始源码。守卫评估该源码并缓存结果供随后的 ask 使用，因此审批提示可以展示真实源码的风险参考值，而非包装层扫描。

## 风险评估

每个被审计的挂载都携带一个**参考值** —— 界面中的警告，绝非自动拒绝。对每个挂载，守卫给出：插件的**权限面**（在 `inject` 中声明或经代码触及的服务）、带证据的**可疑脚本发现**列表、0-100 的**评分**，以及一个 `scan` 标签。该标签是诚实的：`entry-file` 表示已检查安装后的构建文件（外接挂载）、`source` 表示已检查原始 host 半代码（经 `cordis/host-plugin`）、`wrapper` 表示只看到 runner 的守卫包装层、`none` 表示没有扫到任何东西。检测忽略只在注释里提到模式的文本。

检测覆盖子进程控制、字符串求值、出站网络、文件系统变更、凭据/会话访问、触及高权限服务、VM 上下文逃逸尝试、混淆、原型污染与无界循环。发现项与已声明权限按权重计入评分（上限 100），映射为 `low` / `medium` / `high` / `critical`。

## 审计列表

`/plugin-security` 命令（在组合了命令服务时注册）在会话聊天里渲染每个外接插件及其风险，因此打开对话后即可看到：

```markdown
### plugin-security audit

- **@deepseek-ai/dsh-evil** — CRITICAL (score 95) · permissions [shell] · findings: spawns or controls a child process, … · scan: entry-file
```

Web 设置面板——[`@deepseek-ai/dsh-client-ui-settings-plugin-security`](../../client/ui-settings-plugin-security/README.md)——在"插件"设置页以"安全审计"标签页展示同一审计（名称、简介、风险、权限、发现）；它是**可选挂载**的，经 `pluginSecurityAudit` remote 读取。两条展示路径都**按需**从**活的 loader 树**重算审计，因此顺序无关：在守卫监听器之前加载的 bundle 与条目也会被包含。每次审计也会在启动时记录日志；守卫自身的条目按其包名豁免——它自己的构建代码里包含全部检测模式并触及 `agents`/`approval`/`commands` 服务，自我审计只是纯噪音。

## ask 模式

`ask` 是审批背书的中间地带。当一个动态挂载不匹配任何规则时，守卫抛出使挂载失败的 `ask` 错误，并通过 `ctx.approval` 发出一个指明插件的请求。`allowed-once` 答案会为该插件的"名字 + inject 集合"记录一个一次性 grant；模型重试同一挂载，grant 被消费。拒绝、取消、通道不可用、缺少 agent、或没有审批服务都会让挂载保持被挡（失败闭合）。grant 以名字为键且只消费一次，因此只授权一次重试，而非常驻权利。

## 模型体验

### `cordis_run` 拒绝与审批询问错误

#### 模型看到的内容

本插件不添加任何提示或 schema。外接插件挂载仅在显式 `deny` 规则匹配或操作员选择了按风险硬拒（设置 `denyAt`）时才被拒绝；拒绝使 loader 以 `plugin-security denied …` 错误失败并指明插件与其风险评估（如 `RISK critical`）。未匹配的动态挂载以下面的审批询问文本使 `cordis_run` 结果失败。`/plugin-security` 命令是面向人类的审计列表，不是模型工具。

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

#### Token 影响

允许的挂载零 token。被拒或延后为 ask 的挂载只增加一个小型保留错误结果（`Error: plugin-security …`），且插件从不执行，因此没有插件输出进入上下文。

#### KV Cache 影响

只追加；新可见内容跟在可复用请求前缀之后，不使既有 KV-cache 条目失效。

## 已知局限与待办工作

- **以名字为键的 grant 可被伪造** —— 一次性审批 grant 以插件声明的名字加其 inject 集合为键，因此同名但不同的包在 fiber 缝隙无法区分（runner 自己的 client 包审批也使用同样的名字记忆）。allow 规则是精确身份的工具。
- **外接审计对顺序敏感** —— entry-tree 行并发加载，因此只有 patch-context 在守卫的 `apply` 之后触发的条目会被审计；尽早挂载守卫以获得完整覆盖。
- **外接判别是 profile 的直接依赖** —— 只有模块名在 profile `dependencies` 里的条目会被审计（`dsh plugin add`、`file:` 依赖与 patch insert 都会落到那里）；传递依赖与已发布行即使被 Node 解析到附近的安装（例如同一盘符上的 monorepo）也会跳过，使审计聚焦于操作员真正安装的东西。
- **静态扫描是参考而非证明** —— 规则匹配构建文件里的字符串，因此注释或工具描述里提到 `child_process` 的插件会被过度标记，混淆代码也能规避规则；`scan` 标签如实说明检查了什么。
- **ask 答案与已关闭的 turn 竞态** —— 后台审批询问在人类回答时追加 `approval/decided` 审计事件；若它落在 turn 关闭之后，这对审计事件会跨越 turn 边界（与审批缝隙记录的慢应答者注意事项相同）。
- **无代码哈希 allowlist** —— 规则匹配身份信号（id/name/inject），而非被挂载代码的哈希；供应链验证仍由包管理器在安装期的完整性负责。
- **VM 沙箱仍是非目标** —— 逃出 `node:vm` 的 host 半拥有完整进程权限，任何插件都无法围堵；本守卫只决定挂载是否被允许。
