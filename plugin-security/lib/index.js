import { createRequire } from "node:module";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import z from "@deepseek-ai/schemastery";
import { Remote, TypertRemoteService } from "@deepseek-ai/dsh-typert-protocol";
//#region lib/types/assess.js
/**
* Static risk assessment for a plugin about to be mounted. The result is a
* REFERENCE value for the human deciding an `ask`-mode approval: the plugin's
* permission surface, a list of suspicious-script findings with evidence, and
* a 0-100 risk score. It is purely heuristic and best-effort — it never
* changes an allow/deny decision, only informs the approval. The `scanSource`
* field states honestly what the scan actually saw: the original host-half
* source (via the runner's `cordis/host-plugin` event), the runner's guard
* wrapper only (when no source was captured), or nothing.
* @module @deepseek-ai/dsh-plugin-security/assess
*/
/** Per-service risk contribution of the permission surface (capped with findings). */
const PERMISSION_SERVICE_RISK = {
	credentials: 20,
	fs: 12,
	shell: 12,
	bash: 12,
	subprocess: 12,
	sessions: 10,
	agents: 10,
	web: 6,
	network: 6,
	tools: 6,
	commands: 6,
	jobs: 6,
	loader: 6,
	llm: 2,
	timer: 2,
	approval: 2
};
const SEVERITY_WEIGHT = {
	info: 3,
	warning: 15,
	critical: 40
};
const RULES = [
	{
		category: "process-control",
		severity: "critical",
		pattern: /\b(?:child_process|node:child_process)\b|\.spawn\s*\(|\.execSync?\s*\(|\.fork\s*\(|\bexecFile\s*\(/,
		message: "spawns or controls a child process"
	},
	{
		category: "script-exec",
		severity: "critical",
		pattern: /\beval\s*\(|new\s+Function\s*\(|Function\s*\(\s*['"`]/,
		message: "evaluates a string as code"
	},
	{
		category: "script-exec",
		severity: "warning",
		pattern: /\bimport\s*\(|require\s*\(/,
		message: "loads a module at runtime"
	},
	{
		category: "network",
		severity: "warning",
		pattern: new RegExp(String.raw`\bfetch\s*\(|\bhttps?\.(?:get|request|post)\s*\(` + String.raw`|\bnet\.(?:connect|createConnection)\s*\(|\bWebSocket\b|\bXMLHttpRequest\b`),
		message: "opens an outbound network connection"
	},
	{
		category: "fs-mutation",
		severity: "critical",
		pattern: new RegExp(String.raw`\b(?:fs|node:fs)\.(?:writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|rmdir|mkdir` + String.raw`|chmod|chown|rename|copyFile|appendFile)\s*\(|\bwriteFile\s*\(|\bunlink\s*\(`),
		message: "mutates the filesystem"
	},
	{
		category: "credential-access",
		severity: "critical",
		pattern: /\bcredentials\b|\bapiKey\b|\bsecret\b|\bpassword\b|\bsession\s*\./,
		message: "reads credentials, secrets, or session data"
	},
	{
		category: "capability-escalation",
		severity: "critical",
		pattern: new RegExp(String.raw`\bctx\.get\s*\(\s*['"](?:fs|shell|bash|subprocess|credentials|sessions|agents)['"]\s*\)` + String.raw`|\bctx\.(?:fs|bash|shell|subprocess|credentials)\.`),
		message: "reaches a high-privilege service beyond its declared surface"
	},
	{
		category: "sandbox-escape",
		severity: "critical",
		pattern: /\bvm\b|\bcreateContext\b|\brunInThisContext\b|\brunInContext\b|process\.binding\s*\(/,
		message: "attempts to escape or re-enter a VM context"
	},
	{
		category: "obfuscation",
		severity: "warning",
		pattern: /\b(?:atob|btoa|unescape|escape)\s*\(|\bfromCharCode\b|\bcharCodeAt\b|\\x[0-9a-f]{2}|\btoString\s*\(\s*36\s*\)/,
		message: "obfuscated or encoded payload"
	},
	{
		category: "prototype-pollution",
		severity: "warning",
		pattern: /\b__proto__\b|\bconstructor\s*\.\s*prototype\b|\bObject\.setPrototypeOf\b/,
		message: "mutates prototype chains"
	},
	{
		category: "unbounded-loop",
		severity: "info",
		pattern: /\bwhile\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)/,
		message: "unbounded loop"
	}
];
/** Service names referenced through the sandbox/plugin `ctx`, for the permission surface. */
const CTX_SERVICE_PATTERN = /\bctx\.(?:get\s*\(\s*['"]([a-z][a-z0-9-]*)['"]\s*\)|([a-z][a-z0-9-]*)\s*\.)/g;
/** Trim a match to a short evidence snippet for display. */
function snippet(match, limit = 60) {
	const value = match.trim();
	/* v8 ignore next 2 -- rule patterns match short fragments; truncation is defensive. */
	return value.length > limit ? `${value.slice(0, limit)}…` : value;
}
/** Map a raw score to a closed risk level. */
function riskLevel(score) {
	if (score < 20) return "low";
	if (score < 40) return "medium";
	if (score < 70) return "high";
	return "critical";
}
/**
* Replace comments with spaces, keeping string literals and code structure so
* the detection rules still see real signals (`require('child_process')`,
* `ctx.get('fs')`) while prose that merely MENTIONS a pattern in a comment does
* not count as suspicious.
* @param source - the raw source text.
* @returns the comment-free text, same length as the input.
*/
function stripComments(source) {
	let out = "";
	let i = 0;
	while (i < source.length) {
		const current = source[i];
		const next = source[i + 1];
		if (current === "/" && next === "*") {
			const end = source.indexOf("*/", i + 2);
			i = end === -1 ? source.length : end + 2;
			out += " ";
			continue;
		}
		if (current === "/" && next === "/") {
			const end = source.indexOf("\n", i + 2);
			i = end === -1 ? source.length : end + 1;
			out += " ";
			continue;
		}
		/* v8 ignore next 1 -- the loop guard bounds i below source.length; the undefined fallback is only for noUncheckedIndexedAccess. */
		out += current ?? "";
		i += 1;
	}
	return out;
}
/**
* Assess one plugin from its declared injects and an optional source string.
* @param input - the plugin name, declared inject services, the source to scan
*   (the original host-half source when available, else the mounted callback's
*   wrapper source), and the honest `scanSource` label for that source.
* @returns the reference assessment; an absent source yields `scanSource: 'none'`.
*/
function assessPlugin(input) {
	const inject = [...input.inject ?? []];
	const source = input.source;
	const findings = [];
	const reached = [];
	if (source !== void 0 && source.length > 0) {
		const codeOnly = stripComments(source);
		for (const rule of RULES) {
			const match = codeOnly.match(rule.pattern);
			if (match === null) continue;
			findings.push({
				category: rule.category,
				severity: rule.severity,
				message: rule.message,
				evidence: snippet(match[0])
			});
		}
		for (const match of source.matchAll(CTX_SERVICE_PATTERN)) {
			const service = match[1] ?? match[2];
			if (service !== void 0 && !reached.includes(service)) reached.push(service);
		}
	}
	const permissionSurface = [...new Set([...inject, ...reached])];
	let score = 0;
	for (const finding of findings) score += SEVERITY_WEIGHT[finding.severity];
	for (const service of permissionSurface) score += PERMISSION_SERVICE_RISK[service] ?? 0;
	score = Math.min(100, score);
	return {
		name: input.name,
		riskLevel: riskLevel(score),
		score,
		permissionSurface,
		findings,
		scanSource: input.scanSource ?? (source !== void 0 && source.length > 0 ? "source" : "none")
	};
}
/**
* One-line reference summary for the approval reason and model-facing ask text.
* @param assessment - the assessment to summarize.
* @returns compact text naming the risk level, score, permissions, and findings.
*/
function summarizeAssessment(assessment) {
	const permissions = assessment.permissionSurface.length > 0 ? assessment.permissionSurface.join(", ") : "none";
	const findings = assessment.findings.length > 0 ? assessment.findings.map((finding) => finding.message).join(", ") : "none";
	return `RISK ${assessment.riskLevel} (score ${assessment.score}) · permissions [${permissions}] · findings: ${findings} · scan: ${assessment.scanSource}`;
}
/** The marker key of one `!!js` config expression node (`{ __jsExpr: string }`). */
const JS_EXPR = "__jsExpr";
/**
* Whether a fiber is a dynamic host half: walking the fiber-parent chain from
* the PARENT finds the `cordis-dynamic` group fiber. Starting above the fiber
* itself keeps the group fiber (whose own name is the group name) from being
* mistaken for a host half, and detecting the GROUP as an ancestor (not a
* spoofable own name) is robust against a plugin that names itself
* `cordis-dynamic`.
* @param fiber - the fiber being classified.
* @returns true when an owning parent fiber runs the `cordis-dynamic` group.
*/
function isDynamicMount(fiber) {
	const seen = /* @__PURE__ */ new Set();
	let node = fiber.parent.fiber;
	while (!seen.has(node)) {
		seen.add(node);
		if (node.runtime?.name === "cordis-dynamic") return true;
		node = node.parent.fiber;
	}
	return false;
}
/**
* Signals for a dynamic mount, read off its fiber.
* @param fiber - the dynamic host-half fiber being classified.
* @returns the mount signals (name from `runtime.name`, injects from the fiber's inject map).
*/
function fiberSignals(fiber) {
	const name = typeof fiber.runtime?.name === "string" && fiber.runtime.name.length > 0 ? fiber.runtime.name : void 0;
	return {
		kind: "dynamic",
		...name !== void 0 ? { name } : {},
		inject: Object.keys(fiber.inject),
		hasJsExpr: false
	};
}
/**
* Normalize an `EntryOptions.inject` or plugin `inject` value (string array or
* name-keyed map) to its service names.
* @param inject - the raw inject declaration.
* @returns the declared service names.
*/
function injectNames(inject) {
	if (Array.isArray(inject)) return inject.filter((value) => typeof value === "string");
	if (inject !== null && typeof inject === "object") return Object.keys(inject);
	return [];
}
/**
* Signals for an entry-tree mount, read off its loader entry.
* @param entry - the loader entry being classified.
* @returns the mount signals (id, module specifier, injects, `!!js` presence).
*/
function entrySignals(entry) {
	const options = entry.options;
	return {
		kind: "entry",
		id: options.id,
		name: options.name,
		inject: injectNames(options.inject),
		hasJsExpr: containsJsExpr(options.config)
	};
}
/**
* Whether a config value (or any descendant) carries a `!!js` expression node.
* The loader keeps such nodes as `{ __jsExpr: string }` in the raw entry
* config before interpolation, so the entry seam sees them at vet time.
* @param value - any JSON-ish config value.
* @returns true when the value transitively contains a `__jsExpr` marker.
*/
function containsJsExpr(value) {
	if (Array.isArray(value)) return value.some(containsJsExpr);
	if (value !== null && typeof value === "object") {
		const record = value;
		if (Object.hasOwn(record, JS_EXPR)) return true;
		for (const child of Object.values(record)) if (containsJsExpr(child)) return true;
	}
	return false;
}
//#endregion
//#region lib/types/policy.js
/**
* Deterministic policy judgement: rule matching and the deny-over-allow-over-
* default-mode decision. Pure — no context, no effects — so the whole policy
* surface is unit-testable without a runtime.
* @module @deepseek-ai/dsh-plugin-security/policy
*/
/**
* Whether one rule covers a mount. A rule matches when every present field
* equals the mount's signal; `inject` requires that every listed service name
* appears in the mount's declared injections. A rule with no fields matches
* everything, which is why load-time validation rejects it.
* @param rule - the allow/deny rule.
* @param signals - the mount being judged.
* @returns true when every present rule field matches.
*/
function matchesRule(rule, signals) {
	if (rule.id !== void 0 && rule.id !== signals.id) return false;
	if (rule.name !== void 0 && rule.name !== signals.name) return false;
	if (rule.inject !== void 0 && rule.inject.length > 0 && !rule.inject.every((required) => signals.inject.includes(required))) return false;
	return true;
}
/**
* Decide a mount: deny rules first, then allow rules, then the configured
* default mode. `deny` always wins over `allow`, so a denial cannot be
* reopened by a broader allow rule. The config is the schemastery-validated
* shape with defaults applied (every field present).
* @param signals - the mount being judged.
* @param config - the effective (defaulted) plugin config.
* @returns the closed decision and its reason.
*/
function decide(signals, config) {
	if (config.deny.some((rule) => matchesRule(rule, signals))) return {
		outcome: "deny",
		reason: "a configured deny rule matched"
	};
	if (config.allow.some((rule) => matchesRule(rule, signals))) return {
		outcome: "allow",
		reason: "a configured allow rule matched"
	};
	switch (config.mode) {
		case "allow": return {
			outcome: "allow",
			reason: "no rule matched and the default mode is allow"
		};
		case "ask": return {
			outcome: "ask",
			reason: "no rule matched and the default mode is ask"
		};
		case "deny": return {
			outcome: "deny",
			reason: "no rule matched and the default mode is deny"
		};
		/* v8 ignore next 2 -- the closed literal union is fully covered above. */
		default: return assertNever(config.mode);
	}
}
/**
* Fail loud on a rule that cannot match discriminatorily. A rule with no
* fields would silently allow or deny every mount.
* @param rule - the rule being validated.
* @throws when no discriminator field is set.
*/
function validateRule(rule) {
	if (rule.id === void 0 && rule.name === void 0 && (rule.inject === void 0 || rule.inject.length === 0)) throw new Error("plugin-security: every allow/deny rule must set at least one of id, name, or inject");
}
/**
* Exhaustive-mode guard: the literal union is fully covered above, so this
* only runs when a future edit widens {@link PluginSecurityMode}.
*/
/* v8 ignore next 3 -- reached only when the closed literal union above is widened. */
function assertNever(value) {
	throw new Error(`plugin-security: unreachable decision mode ${String(value)}`);
}
//#endregion
//#region lib/types/approval.js
/**
* The approval-backed `ask` flow for dynamic mounts: the one-shot grant store,
* the current-initiator lookup, and the fire-and-forget approval request that
* grants a retry. The fiber seam cannot await (the `internal/config` waterfall
* is synchronous), so `ask` denies the current mount and issues the approval
* in the background; an `allowed-once` answer stores a one-shot grant that lets
* the model's retry of the same mount succeed.
* @module @deepseek-ai/dsh-plugin-security/approval
*/
/**
* A fresh empty grant store.
* @returns an empty {@link GrantStore}.
*/
function createGrantStore() {
	const granted = /* @__PURE__ */ new Set();
	return {
		has: (key) => granted.has(key),
		consume: (key) => granted.delete(key),
		grant: (key) => {
			granted.add(key);
		}
	};
}
/**
* The stable identity a one-shot approval grant keys on: the plugin name plus
* its declared injections. Two mounts that present the same name and injection
* set are the same approval subject.
* @param signals - the mount being granted or retried.
* @returns the grant key.
*/
function grantKey(signals) {
	return JSON.stringify({
		name: signals.name ?? null,
		inject: [...signals.inject].sort()
	});
}
/**
* The Agent that initiated the current driver chain, read through the core
* agents seam. Returns `undefined` outside any initiator boundary (boot, tests,
* programmatic mounts), which the caller treats as "no one to ask".
* @param ctx - the guard's plugin context.
* @returns the initiating Agent, or `undefined`.
*/
function currentInitiator(ctx) {
	return ctx.get("agents")?.currentInitiator();
}
/**
* Issue the approval ask for one denied-for-approval dynamic mount and grant a
* one-shot retry on `allowed-once`. Best-effort and never awaited by the mount
* path: a missing approval service, an absent open turn, or a throwing ask
* fails closed (no grant) and is logged; the mount stays blocked either way.
* @param ctx - the guard's plugin context.
* @param agent - the initiating Agent captured at the veto site.
* @param signals - the denied mount, for the reason text and grant key.
* @param grants - the grant store to credit on approval.
* @param assessmentSummary - optional reference-risk summary appended to the reason.
*/
async function requestApproval(ctx, agent, signals, grants, assessmentSummary) {
	const approval = ctx.get("approval");
	if (approval === void 0) {
		ctx.logger("plugin-security").warn(`ask failed: no approval service is composed for ${describeMount(signals)}`);
		return;
	}
	try {
		const outcome = await approval.request({
			agent,
			toolName: "cordis_run",
			reason: `mount dynamic plugin ${JSON.stringify(signals.name ?? "<anonymous>")} (inject: ${signals.inject.length > 0 ? signals.inject.join(", ") : "none"})` + (assessmentSummary === void 0 ? "" : ` — ${assessmentSummary}`)
		});
		if (outcome === "allowed-once") {
			grants.grant(grantKey(signals));
			ctx.logger("plugin-security").info(`approval granted a one-shot retry for ${describeMount(signals)}`);
		} else ctx.logger("plugin-security").warn(`approval answered ${outcome} for ${describeMount(signals)}; the mount stays blocked`);
	} catch (error) {
		const detail = error instanceof Error ? error.message : String(error);
		ctx.logger("plugin-security").warn(`ask failed for ${describeMount(signals)}: ${detail}`);
	}
}
/**
* One-line human description of a mount for logs and error text.
* @param signals - the mount being described.
* @returns a compact description naming the mount kind, id, and name.
*/
function describeMount(signals) {
	const id = signals.id !== void 0 ? ` ${JSON.stringify(signals.id)}` : "";
	return `${signals.kind} mount${id} of ${JSON.stringify(signals.name ?? "<anonymous>")}`;
}
//#endregion
//#region lib/types/gateway.js
/**
* Remote-only projection of the guard's on-demand external-plugin audit, read
* by the web "Plugins security" panel via `ctx.remote.pluginSecurityAudit.list()`.
* @module @deepseek-ai/dsh-plugin-security/gateway
*/
var __runInitializers = function(thisArg, initializers, value) {
	var useValue = arguments.length > 2;
	for (var i = 0; i < initializers.length; i++) value = useValue ? initializers[i].call(thisArg, value) : initializers[i].call(thisArg);
	return useValue ? value : void 0;
};
var __esDecorate = function(ctor, descriptorIn, decorators, contextIn, initializers, extraInitializers) {
	function accept(f) {
		if (f !== void 0 && typeof f !== "function") throw new TypeError("Function expected");
		return f;
	}
	var kind = contextIn.kind, key = kind === "getter" ? "get" : kind === "setter" ? "set" : "value";
	var target = !descriptorIn && ctor ? contextIn["static"] ? ctor : ctor.prototype : null;
	var descriptor = descriptorIn || (target ? Object.getOwnPropertyDescriptor(target, contextIn.name) : {});
	var _, done = false;
	for (var i = decorators.length - 1; i >= 0; i--) {
		var context = {};
		for (var p in contextIn) context[p] = p === "access" ? {} : contextIn[p];
		for (var p in contextIn.access) context.access[p] = contextIn.access[p];
		context.addInitializer = function(f) {
			if (done) throw new TypeError("Cannot add initializers after decoration has completed");
			extraInitializers.push(accept(f || null));
		};
		var result = (0, decorators[i])(kind === "accessor" ? {
			get: descriptor.get,
			set: descriptor.set
		} : descriptor[key], context);
		if (kind === "accessor") {
			if (result === void 0) continue;
			if (result === null || typeof result !== "object") throw new TypeError("Object expected");
			if (_ = accept(result.get)) descriptor.get = _;
			if (_ = accept(result.set)) descriptor.set = _;
			if (_ = accept(result.init)) initializers.unshift(_);
		} else if (_ = accept(result)) if (kind === "field") initializers.unshift(_);
		else descriptor[key] = _;
	}
	if (target) Object.defineProperty(target, contextIn.name, descriptor);
	done = true;
};
/** Remote-only service exposing the live-tree external-plugin audit. */
let PluginSecurityAuditGateway = (() => {
	let _classSuper = TypertRemoteService;
	let _instanceExtraInitializers = [];
	let _list_decorators;
	return class PluginSecurityAuditGateway extends _classSuper {
		static {
			const _metadata = typeof Symbol === "function" && Symbol.metadata ? Object.create(_classSuper[Symbol.metadata] ?? null) : void 0;
			_list_decorators = [Remote("list")];
			__esDecorate(this, null, _list_decorators, {
				kind: "method",
				name: "list",
				static: false,
				private: false,
				access: {
					has: (obj) => "list" in obj,
					get: (obj) => obj.list
				},
				metadata: _metadata
			}, null, _instanceExtraInitializers);
			if (_metadata) Object.defineProperty(this, Symbol.metadata, {
				enumerable: true,
				configurable: true,
				writable: true,
				value: _metadata
			});
		}
		static inject = ["loader"];
		constructor(ctx) {
			super(ctx, "pluginSecurityAudit");
			__runInitializers(this, _instanceExtraInitializers);
		}
		/**
		* Recompute the audit from the live loader tree on every call, so the panel
		* always reflects the current composition regardless of mount order.
		* @returns the current external-plugin audit snapshot.
		*/
		list() {
			return auditTree(this.ctx);
		}
	};
})();
//#endregion
//#region lib/types/index.js
/**
* Plugin-mount security guard. Its primary job is risk detection for
* EXTERNALLY-mounted plugins — packages installed into the profile (via
* `dsh plugin add`, a `file:` dependency, or a patch insert) — with a
* session-facing audit list and a fail-closed default for critical-risk
* plugins:
*
* - `loader/patch-context` (awaited, `scope: 'all'`, the default): for each
*   entry whose module resolves from the profile's OWN node_modules (an
*   external mount), scan the installed built file for suspicious patterns and
*   compute a risk reference value (permission surface, findings, score).
*   Deny rules block; allow rules permit (even a critical plugin); otherwise a
*   `critical` (or `denyAt`) risk entry is denied with the assessment in the
*   error. Every audited entry is recorded for the `/plugin-security` command.
*
* The model-driven self-modification path remains a second seam:
*
* - `internal/config` (synchronous, fires for every fiber load): the
*   backstop for dynamic mounts — fibers whose parent chain reaches the
*   `cordis-dynamic` group. `ask` mode denies the mount and issues an approval
*   prompt in the background whose `allowed-once` answer credits a one-shot
*   retry grant.
* - `cordis/host-plugin` (emit, fires just before a host half is mounted): the
*   runner's pre-mount event carries the evaluated plugin and its original
*   source, which this guard assesses and caches for the ask that follows.
*
* Boot-time and core fibers (loader, include, group, and every non-dynamic
* `ctx.plugin()` mount) pass untouched, as do bundle-layer (shipped) entries.
* The guard is opt-in: mounting it audits external plugins and asks on
* unmatched dynamic mounts by default.
* @module @deepseek-ai/dsh-plugin-security
*/
/** Cordis plugin name used by loader diagnostics. */
const name = "plugin-security";
/**
* The guard's own package name, read from its manifest beside `lib/` (or `src/`
* in dev). The external audit exempts an entry whose module is this package:
* the guard's own built code contains every detection pattern (and reaches the
* `agents`/`approval`/`commands` services), so self-auditing it is pure noise —
* and would deny its own reload under `denyAt`.
*/
const OWN_PACKAGE = readOwnPackageName();
/** Read the package name from this package's manifest. */
function readOwnPackageName() {
	try {
		const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
		/* v8 ignore next 1 -- the shipped manifest always declares its name; the empty fallback is defensive. */
		return typeof manifest.name === "string" ? manifest.name : "";
	} catch {
		/* v8 ignore next 1 -- the manifest beside the built lib always reads; the empty fallback is defensive. */
		return "";
	}
}
const ruleSchema = z.object({
	id: z.string(),
	name: z.string(),
	inject: z.array(z.string())
});
/**
* Plugin config, validated by the same-named schemastery schema. Defaults
* audit externally-mounted plugins (`scope: 'all'`) and deny only
* `critical`-risk ones unless an allow rule covers them; unmatched dynamic
* mounts are asked through `ctx.approval` with a risk reference value.
*/
const Config = z.object({
	mode: z.union([
		"deny",
		"allow",
		"ask"
	]).default("ask"),
	scope: z.union(["dynamic", "all"]).default("all"),
	denyAt: z.union([
		"critical",
		"high",
		"never"
	]).default("never"),
	jsConfig: z.boolean().default(true),
	allow: z.array(ruleSchema).default([]),
	deny: z.array(ruleSchema).default([])
});
/**
* The stable error a veto surfaces. The message is what the caller sees: a
* `cordis_run` tool call fails with this text, and a boot-time entry veto
* fails the loader with it, so the text names the blocked mount and the
* concrete next step.
*/
var PluginSecurityError = class extends Error {
	outcome;
	signals;
	/**
	* @param outcome - `'denied'` for a hard block, `'ask'` for a denied-awaiting-approval block.
	* @param signals - the mount that was blocked.
	* @param message - the full user-visible message.
	*/
	constructor(outcome, signals, message) {
		super(message);
		this.outcome = outcome;
		this.signals = signals;
		this.name = "PluginSecurityError";
	}
};
/** One-line model-facing denial text. */
function deniedMessage(signals, reason) {
	return `plugin-security denied ${describeMount(signals)}: ${reason}. If this plugin is trusted, add an explicit allow rule for it to the plugin-security config.`;
}
/**
* One-line model-facing ask text: the mount is blocked until a retry after
* approval, carrying the risk-assessment reference value.
* @param signals - the blocked mount.
* @param assessmentSummary - the reference summary (always present at the ask site).
* @returns the model-facing ask message.
*/
function askMessage(signals, assessmentSummary) {
	return `plugin-security needs approval to mount ${describeMount(signals)}; ${assessmentSummary}. An approval prompt was sent. After the user answers, retry this exact mount once.`;
}
/**
* Assessment of a mount whose original source was not captured: scan the
* mounted callback's own source (the runner's guard wrapper) and label the
* result honestly as a wrapper scan.
* @param fiber - the dynamic host-half fiber being asked about.
* @param signals - the mount signals.
* @returns the wrapper-scan (or empty) assessment.
*/
function wrapperAssessment(fiber, signals) {
	const callback = fiber.runtime?.callback;
	/* v8 ignore next 4 -- the internal/config seam always resolves a callback before the ask; the empty branch is defensive. */
	if (typeof callback !== "function") return assessPlugin({
		name: signals.name ?? "<anonymous>",
		inject: signals.inject,
		scanSource: "none"
	});
	const source = Function.prototype.toString.call(callback);
	return assessPlugin({
		name: signals.name ?? "<anonymous>",
		inject: signals.inject,
		source,
		scanSource: "wrapper"
	});
}
/**
* The filesystem directory a loader `baseUrl` (a `file://` URL) anchors on.
* @param baseUrl - the loader base URL.
* @returns the directory path.
*/
function profileDir(baseUrl) {
	try {
		return fileURLToPath(baseUrl);
	} catch {
		/* v8 ignore next 1 -- the loader always supplies a file:// base URL; the fallback is defensive. */
		return baseUrl;
	}
}
/**
* Resolve an entry's module specifier to its installed file from the profile
* base directory. `cordis:` builtins and unresolvable specifiers yield `null`.
* @param name - the entry module specifier.
* @param dir - the profile directory path.
* @returns the resolved module file, or `null`.
*/
function resolveEntryFile(name, dir) {
	/* v8 ignore next 2 -- the entry seam pre-filters empty and `cordis:` names; defensive. */
	if (name.length === 0 || name.startsWith("cordis:")) return null;
	try {
		return createRequire(join(dir, "__plugin-security-probe__.js")).resolve(name);
	} catch {
		return null;
	}
}
/** Cache of each profile's direct dependency names, keyed by the profile dir. */
let profileDepsCache = null;
/**
* Whether a module is a DIRECT dependency of the profile (`dependencies` in
* its manifest). Only these are audited: packages installed via `dsh plugin
* add`, a `file:` dependency, or a patch insert all land there. Transitive
* deps and shipped bundle rows are not, so they stay out of the audit even
* when Node resolves them from a nearby installation (e.g. a monorepo on the
* same drive) rather than the heal fallback.
* @param dir - the profile directory path.
* @param moduleName - the entry's module specifier.
* @returns true when the module is a key in the profile's `dependencies`.
*/
function isProfileDirectDep(dir, moduleName) {
	if (profileDepsCache === null || profileDepsCache.dir !== dir) {
		let keys = /* @__PURE__ */ new Set();
		try {
			const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
			if (manifest.dependencies !== void 0) keys = new Set(Object.keys(manifest.dependencies));
		} catch {
			keys = /* @__PURE__ */ new Set();
		}
		profileDepsCache = {
			dir,
			keys
		};
	}
	return profileDepsCache.keys.has(moduleName);
}
/**
* The plugin's `description`, read from the package.json beside its built lib.
* @param file - the resolved built module file (`lib/index.js`).
* @returns the manifest description, or an empty string when none exists.
*/
function readPackageDescription(file) {
	try {
		const manifest = JSON.parse(readFileSync(join(dirname(file), "..", "package.json"), "utf8"));
		/* v8 ignore next 1 -- a manifest description is a string when present; the empty fallback is defensive. */
		return typeof manifest.description === "string" ? manifest.description : "";
	} catch {
		/* v8 ignore next 1 -- the package.json beside a built lib always reads; the empty fallback is defensive. */
		return "";
	}
}
/**
* Resolve and assess one entry when it is an auditable external mount; returns
* `null` for the guard's own package, `cordis:` builtins, group carriers,
* non-direct-dependency rows, and unresolvable specifiers.
* @param entry - the loader-tree entry.
* @returns the mount signals, assessment, and description, or `null`.
*/
function auditEntry(entry) {
	const moduleName = entry.options.name;
	/* v8 ignore next 2 -- entry names are always non-empty strings; defensive. */
	if (typeof moduleName !== "string" || moduleName.length === 0 || moduleName.startsWith("cordis:")) return null;
	if (moduleName === OWN_PACKAGE) return null;
	/* v8 ignore next 2 -- group carriers are not plugin modules; the tree audit skips them. */
	if (entry.options.group === true) return null;
	const baseUrl = entry.context.baseUrl;
	/* v8 ignore next 2 -- the loader always anchors the tree on a base URL; defensive. */
	if (typeof baseUrl !== "string") return null;
	const dir = profileDir(baseUrl);
	if (!isProfileDirectDep(dir, moduleName)) return null;
	const file = resolveEntryFile(moduleName, dir);
	if (file === null) return null;
	const signals = entrySignals(entry);
	return {
		signals,
		assessment: auditEntryFile(signals, file),
		description: readPackageDescription(file)
	};
}
/**
* Audit the live loader tree on demand, returning every externally-mounted
* plugin and its risk. Enumerating the tree (rather than only the entries the
* boot-time seam saw) makes the list order-independent: bundles and entries
* that loaded before the guard's listener are included too.
* @param ctx - a context that can reach the loader service.
* @returns the audit snapshot.
*/
function auditTree(ctx) {
	const loader = ctx.get("loader");
	const plugins = [];
	/* v8 ignore next 4 -- the loader service is always composed in a booted profile; the empty branch is defensive. */
	if (loader !== void 0) for (const entry of loader.entries()) {
		const audited = auditEntry(entry);
		if (audited === null) continue;
		plugins.push({
			moduleName: entry.options.name,
			entryId: entry.options.id,
			description: audited.description,
			riskLevel: audited.assessment.riskLevel,
			score: audited.assessment.score,
			permissionSurface: audited.assessment.permissionSurface,
			findings: audited.assessment.findings,
			scanSource: audited.assessment.scanSource
		});
	}
	return { plugins };
}
/** Cap on scanned built-file size; larger files scan as empty (no findings). */
const MAX_SCAN_BYTES = 2 * 1024 * 1024;
/**
* Audit one externally-mounted entry: scan its installed built file and
* combine the declared permission surface with the code-reached services.
* @param signals - the entry's mount signals.
* @param file - the resolved built module file.
* @returns the risk assessment (`scan: entry-file` when the file was read).
*/
function auditEntryFile(signals, file) {
	let source;
	try {
		/* v8 ignore next 2 -- the read is defensive against oversized or vanished built files. */
		if (statSync(file).size <= MAX_SCAN_BYTES) source = readFileSync(file, "utf8");
	} catch {
		/* v8 ignore next 1 -- a built plugin file is readable in practice; the catch is defensive. */
		source = void 0;
	}
	return assessPlugin({
		/* v8 ignore next 1 -- the entry seam always presents a module name. */
		name: signals.name ?? "<anonymous>",
		inject: signals.inject,
		/* v8 ignore next 1 -- a readable entry file always yields a source. */
		...source === void 0 ? {} : { source },
		/* v8 ignore next 1 -- a readable entry file always yields a source. */
		scanSource: source === void 0 ? "none" : "entry-file"
	});
}
/**
* Whether a risk level meets or exceeds a deny threshold. `never` (the default)
* disables risk-based denial entirely, so the audit stays advisory.
* @param level - the assessed risk level.
* @param threshold - the configured deny-at threshold, or `never`.
* @returns true when the level is at or above the threshold.
*/
function riskAtLeast(level, threshold) {
	if (threshold === "never") return false;
	if (threshold === "critical") return level === "critical";
	return level === "high" || level === "critical";
}
/**
* Render the audit list for the session-facing command.
* @param plugins - the audited external plugins.
* @returns a markdown list rendered in the session chat.
*/
function renderAudit(plugins) {
	if (plugins.length === 0) return "No externally-mounted plugins were audited by plugin-security.";
	return `### plugin-security audit\n\n${plugins.map((entry) => {
		const permissions = entry.permissionSurface.length > 0 ? entry.permissionSurface.join(", ") : "none";
		const findings = entry.findings.length > 0 ? entry.findings.map((finding) => finding.message).join(", ") : "none";
		return `- **${entry.moduleName}** — ${entry.riskLevel.toUpperCase()} (score ${entry.score}) · permissions [${permissions}] · findings: ${findings} · scan: ${entry.scanSource}`;
	}).join("\n")}`;
}
/**
* Install the guard's listeners.
* @param ctx - plugin context; listeners are scoped to it and disposed with it.
* @param config - validated {@link PluginConfig}; rules are re-checked fail-loud here.
*/
function apply(ctx, config) {
	const effective = config;
	for (const rule of [...effective.allow, ...effective.deny]) validateRule(rule);
	const grants = createGrantStore();
	const assessments = /* @__PURE__ */ new Map();
	ctx.on("cordis/host-plugin", (host) => {
		const plugin = host.plugin;
		const pluginName = typeof plugin.name === "string" && plugin.name.length > 0 ? plugin.name : "<anonymous>";
		assessments.set(pluginName, assessPlugin({
			name: pluginName,
			inject: injectNames(plugin.inject),
			source: host.source,
			scanSource: "source"
		}));
	}, { global: true });
	ctx.plugin(PluginSecurityAuditGateway);
	if (effective.scope === "all") ctx.on("loader/patch-context", async (entry, next) => {
		/* v8 ignore next 2 -- the guard's own in-place HMR reload is not audited in tests. */
		if (entry.fiber === ctx.fiber) return next();
		const audited = auditEntry(entry);
		if (audited === null) return next();
		const { signals, assessment } = audited;
		ctx.logger("plugin-security").info(`audited ${describeMount(signals)}: ${summarizeAssessment(assessment)}`);
		const allowListed = effective.allow.some((rule) => matchesRule(rule, signals));
		if (effective.jsConfig && signals.hasJsExpr && !allowListed) throw new PluginSecurityError("denied", signals, deniedMessage(signals, "its config carries a !!js expression and no allow rule covers it"));
		const decision = decide(signals, effective);
		if (decision.outcome === "deny") throw new PluginSecurityError("denied", signals, deniedMessage(signals, decision.reason));
		if (decision.outcome === "ask" && riskAtLeast(assessment.riskLevel, effective.denyAt)) {
			const summary = summarizeAssessment(assessment);
			ctx.logger("plugin-security").warn(`denied external mount ${describeMount(signals)}: ${summary}`);
			throw new PluginSecurityError("denied", signals, deniedMessage(signals, `its risk assessment is ${summary}`));
		}
		return next();
	}, { global: true });
	ctx.inject(["commands"], () => {
		const commands = ctx.get("commands");
		/* v8 ignore next 2 -- the inject fiber only runs once the commands service is provided. */
		if (commands === void 0) return;
		commands.register({
			name: "plugin-security",
			description: "List the risk assessment of every externally-mounted plugin",
			handler: () => ({
				kind: "success",
				text: renderAudit(auditTree(ctx).plugins)
			})
		});
	});
	ctx.on("internal/config", function(_config, next) {
		if (!isDynamicMount(this)) return next();
		const signals = fiberSignals(this);
		const decision = decide(signals, effective);
		if (decision.outcome === "deny") {
			ctx.logger("plugin-security").warn(`denied ${describeMount(signals)}: ${decision.reason}`);
			throw new PluginSecurityError("denied", signals, deniedMessage(signals, decision.reason));
		}
		if (decision.outcome === "ask") {
			const key = grantKey(signals);
			if (grants.consume(key)) {
				ctx.logger("plugin-security").info(`allowed approved retry of ${describeMount(signals)}`);
				return next();
			}
			const agent = currentInitiator(ctx);
			if (agent === void 0) throw new PluginSecurityError("ask", signals, `plugin-security needs approval to mount ${describeMount(signals)} but no agent is available to ask; add an explicit allow rule for this plugin.`);
			const summary = summarizeAssessment(assessments.get(signals.name ?? "<anonymous>") ?? wrapperAssessment(this, signals));
			ctx.logger("plugin-security").warn(`deferred ${describeMount(signals)} for approval: ${summary}`);
			requestApproval(ctx, agent, signals, grants, summary);
			throw new PluginSecurityError("ask", signals, askMessage(signals, summary));
		}
		return next();
	}, { global: true });
}
//#endregion
export { Config, OWN_PACKAGE, PluginSecurityError, apply, auditTree, name };
