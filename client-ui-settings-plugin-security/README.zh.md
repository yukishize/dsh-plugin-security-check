# @deepseek-ai/dsh-client-ui-settings-plugin-security

[English](README.md) | 中文

展示由 [`@deepseek-ai/dsh-plugin-security`](../../guard/plugin-security/README.md) 计算的外接插件安全审计的 Web 设置标签页。它在"插件"设置页注册一个"安全审计"标签，逐项列出每个外接插件的名称、简介、风险等级与分数、权限面与主要发现——通过主机侧 `pluginSecurityAudit` remote 实时读取。

面板是**可选挂载**的（不在随附的 web-app bundle 里）：需要它的部署把该包加进 profile 并按普通插件挂载，与守卫一起工作。没有守卫时，标签页显示不可用状态。

## 模型体验

### 设置"安全审计"标签页

#### 模型看到的内容

本包不添加任何提示或 schema，也不注册任何模型接口工具。它是面向人类的设置标签页，其数据来自主机侧 `ctx.remote.pluginSecurityAudit.list()` remote；模型永远不会收到它的内容。

#### Token 影响

零 token。标签页由浏览器端经主机 remote 调用渲染；没有内容进入模型上下文。

#### KV Cache 影响

无——不产生任何模型可见的输入或输出。

## 已知局限与待办工作

- **依赖守卫** —— 标签页调用 `ctx.remote.pluginSecurityAudit.list()`，由 `@deepseek-ai/dsh-plugin-security` 提供；没有它时标签页显示不可用状态。
- **尽力而为的数据** —— 审计是守卫的静态扫描参考值；它反映安装后的构建文件，而非运行时行为。
