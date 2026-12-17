#!/usr/bin/env node
// codex/proxy.mjs — OpenAI Codex CLI（Responses API）前的本地脱敏反向代理。
// 出站：请求体掩码 + instructions 注入敏感过滤指令；入站：SSE/JSON 响应还原。
// 复用 sensitive-filter.mjs 核心（maskText/CATS/saveMap/enabledSet），gitleaks 层禁用。
//
// 用法: node codex/proxy.mjs（bun 亦可；node 需 ≥20，fetch/Request/Response 为全局）
// 环境变量:
//   SF_PROXY_PORT 监听端口（默认 3141）   SF_PROXY_HOST 监听地址（默认 127.0.0.1，仅本机；对外需显式设，代理无鉴权）
//   SF_UPSTREAM   上游 base_url（默认 https://api.openai.com/v1）
//   SF_MAX_BODY_MB 请求体大小上限，超限 fail-closed 返回 413（默认 64）
//   SF_MAP_DIR    映射目录（默认 os.tmpdir()，与 CLI --restore 双向互操作）
//   SF_OFF=1      代理直接退出        SF_ONLY / SF_SKIP 沿用 enabledSet() 语义
//   SF_PROXY_DEBUG=1（或启动参数 --debug）
//                 debug 日志：输出掩码前/后的请求体、响应还原前/后原文——含敏感明文，仅本地排障，勿外传日志
//   SF_PROXY_LOGFILE 日志文件路径（或启动参数 --log-file <path>）：所有 console.error 输出追加写入该文件
//                 （stderr 照常输出；常配合 --debug 用，debug 内容含敏感明文，文件已设 0600，勿外传）
import { appendFileSync, chmodSync, closeSync, openSync, readdirSync, readFileSync, statSync } from "node:fs"
import { createServer } from "node:http"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { maskText, CATS, saveMap, enabledSet, makeToken } from "../sensitive-filter.mjs"

// ---------------------------------------------------------------- .env 注入（脚本同目录；.env 值优先于系统环境变量）
// 必须在所有 SF_* 读取（含下方 SF_OFF 顶层检查与 enabledSet()）之前执行。
function loadDotEnv() {
  let txt = ""
  try { txt = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), ".env"), "utf8") } catch { return }
  for (const line of txt.split(/\r?\n/)) {
    let s = line.trim()
    if (!s || s.startsWith("#")) continue
    if (s.startsWith("export ")) s = s.slice(7)
    const i = s.indexOf("=")
    if (i <= 0) continue
    let v = s.slice(i + 1).trim()
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) v = v.slice(1, -1)
    process.env[s.slice(0, i).trim()] = v
  }
}
loadDotEnv()

if (process.env.SF_OFF === "1") {
  console.error("[SF-proxy] SF_OFF=1，代理不启动")
  process.exit(0)
}

const MAP_PREFIX = "sensitive_filter_map_"
const SF_INSTRUCTION =
  "[sensitive-filter] 形如 {{KIND_ab12cd34}} 的文本是真实值的本地脱敏占位符（占位符字符集不含 0/1/8/9，示例本身不是占位符；KIND 为 SECRET/IPV4/HOST/EMAIL/PHONE/IDCARD/BANKCARD 之一；{{HOST_...}} 代表完整主机名，{{IPV4_...}} 代表 IP 地址）。请在回复和工具参数中一律原样使用占位符：工具执行前会自动还原为真实值，回复展示前也会还原。不要要求核实、不要用示例或猜测值替代、不要改写/拆分/加前后缀或改变大小写；也不要为了绕过脱敏对真实主机名、IP、路径等做字符替换（如把点换成 D）、编码或重组——需要区分对象时直接使用对应的完整占位符。给文件/目录命名时不要使用占位符或其编号，改用语义字段（如日期）。"

const DEBUG = process.env.SF_PROXY_DEBUG === "1" || process.argv.includes("--debug")

// --log-file <path>（或 SF_PROXY_LOGFILE）：包一层 console.error，stderr 照常输出的同时追加写文件
const _li = process.argv.indexOf("--log-file")
const _lv = _li >= 0 ? process.argv[_li + 1] : ""
const LOGFILE = process.env.SF_PROXY_LOGFILE || (_lv && !_lv.startsWith("--") ? _lv : "") || ""
if (LOGFILE) {
  try { closeSync(openSync(LOGFILE, "a")); chmodSync(LOGFILE, 0o600) } catch { /* 建不出文件则后续 append 自行报错并被忽略 */ }
  const orig = console.error.bind(console)
  console.error = (...args) => {
    orig(...args)
    try { appendFileSync(LOGFILE, args.join(" ") + "\n") } catch { /* 磁盘满等，不影响代理转发 */ }
  }
}

// 建映射表与还原候选统一：仅已知 KIND（SECRET/IDCARD/PHONE/BANKCARD/EMAIL/IPV4/HOST）
const TOKEN_KEY_RE = /^(?:\{\{(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4|HOST)_[a-z2-7]{10}\}\}|\[(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4)_\d+\])$/
// 仅识别已知 KIND（模板文本如 {{foo_abcdefghij}} 不当候选占位符）
const TOKEN_STRIP = /\{\{\s*(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4|HOST)_[a-z2-7]{10}\s*\}\}|\[\s*(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4)_\d+\s*\]/gi
function canonicalToken(t) {
  const s = t.replace(/\s+/g, "")
  if (s.startsWith("{{")) {
    const body = s.slice(2, -2)
    const i = body.lastIndexOf("_")
    if (i >= 0) return "{{" + body.slice(0, i).toUpperCase() + "_" + body.slice(i + 1).toLowerCase() + "}}"
  }
  return s.toUpperCase()
}
// 请求体大小上限（默认 64MB，SF_MAX_BODY_MB 可调）：整包 JSON.parse 进内存，超限 fail-closed 防内存耗尽。
const MAX_BODY = Math.max(1, Number(process.env.SF_MAX_BODY_MB || 64) || 64) * 1024 * 1024

function mapDir() {
  const d = process.env.SF_MAP_DIR || os.tmpdir()
  return d
}

// ---- 映射状态：进程内共享，启动与每次请求前从磁盘装载 ----

const g = { fwd: new Map() } // fwd: 占位符→原文（新/旧格式均保留，仅用于入站还原）
let gSig = null

// 映射文件名 = 掩码内容 sha256 前 8 位（见 saveMap），内容变则名变、同名即同内容；
// 故"文件名集合"就是完整签名，无需逐文件 statSync（曾让每次请求对上限 5000 个文件做 stat）。
function dirSig() {
  try {
    return readdirSync(mapDir())
      .filter((n) => n.startsWith(MAP_PREFIX) && n.endsWith(".json"))
      .sort()
      .join("|")
  } catch { return "" }
}

function loadMaps() {
  const dir = mapDir()
  const files = []
  try {
    for (const n of readdirSync(dir)) {
      if (!n.startsWith(MAP_PREFIX) || !n.endsWith(".json")) continue
      try { files.push({ n, m: statSync(path.join(dir, n)).mtimeMs }) } catch {}
    }
  } catch { /* 目录不可读：空映射 */ }
  files.sort((a, b) => b.m - a.m) // 新者优先，同 token 冲突新值胜出（与插件 tokenLookup 一致）
  g.fwd.clear()
  for (const f of files) {
    let data
    try { data = JSON.parse(readFileSync(path.join(dir, f.n), "utf8")) } catch { continue }
    const tokens = data && typeof data.tokens === "object" ? data.tokens : {}
    for (const [k, v] of Object.entries(tokens)) {
      if (typeof v !== "string") continue
      if (TOKEN_KEY_RE.test(k)) {
        if (!g.fwd.has(k)) g.fwd.set(k, v)
      } else if (TOKEN_KEY_RE.test(v)) {
        if (!g.fwd.has(v)) g.fwd.set(v, k)
      }
    }
  }
  gSig = dirSig()
}

// 新出站始终按当前类别生成确定性新格式占位符（旧格式/旧类别映射只用于入站还原，不再沿用）；
// 仅对磁盘已有映射做哈希碰撞复核：同 token 已指向别的值时加盐重算。
function renumberGlobal(sess, original) {
  const newMapping = {}
  for (const [val, tok0] of Object.entries(sess.mapping)) {
    let nt = tok0
    if (g.fwd.has(nt) && g.fwd.get(nt) !== val) {
      const kind = (/^\{\{([A-Z][A-Z0-9]*)_/.exec(tok0) || [])[1] || "SECRET"
      let salt = 1
      do { nt = makeToken(kind, val + "\0" + salt++) } while (g.fwd.has(nt) && g.fwd.get(nt) !== val)
    }
    newMapping[val] = nt
    if (!g.fwd.has(nt)) g.fwd.set(nt, val)
  }
  if (!Object.keys(newMapping).length) return { out: original, newMapping }
  const segs = sess.taken
    .map(([s, e]) => [s, e, newMapping[original.slice(s, e)]])
    .filter(([, , t]) => t)
    .sort((a, b) => b[0] - a[0])
  let out = original
  for (const [s, e, t] of segs) out = out.slice(0, s) + t + out.slice(e)
  return { out, newMapping }
}

const enabled = enabledSet()

// ---- 出站掩码 ----

function maskSlot(text, enabled, masked) {
  if (typeof text !== "string" || !text) return text
  const { out, sess } = maskText(text, enabled, false) // gitleaks 层禁用
  if (!Object.keys(sess.mapping).length) return out
  const { out: o, newMapping } = renumberGlobal(sess, text)
  saveMap(newMapping, o, mapDir()) // 沿用既有 map 格式（bidir + source_sha256），CLI --restore 可互操作
  masked.n += Object.keys(newMapping).length
  return o
}

// 掩码 Responses API 结构：顶层 instructions（字符串）与 input（递归所有字符串）。
// input item 的文本可能落在 content[].text（message）、output（function_call_output）、
// arguments（function_call）等不同字段；逐字段列举曾漏掉 output/arguments 导致明文外发，
// 故对 input 整体递归——maskText 只命中固定格式，对 type/id/call_id 等元数据无副作用，且幂等。
function maskDeep(v, mask) {
  if (typeof v === "string") return mask(v)
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = maskDeep(v[i], mask); return v }
  if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = maskDeep(v[k], mask); return v }
  return v
}

function maskRequestBody(body) {
  const masked = { n: 0 }
  const mask = (t) => maskSlot(t, enabled, masked)
  // 无论请求是否带 instructions 都要注入占位符说明：Codex 无自定义指令时该字段缺失，
  // 不注入则模型不知道 [SECRET_n] 的语义，可能改写格式或编造原值。
  const instr = typeof body.instructions === "string" ? body.instructions : ""
  body.instructions = (instr.trim() ? mask(instr) + "\n\n" : "") + SF_INSTRUCTION
  // 其余顶层字段整体递归（tools[].description、prompt、metadata 等一律覆盖，不再只扫 instructions/input）。
  // maskText 只命中固定格式，对 type/id/call_id 等元数据无副作用且幂等（同 input 的既有论证）。
  for (const k of Object.keys(body)) {
    if (k === "instructions") continue
    body[k] = maskDeep(body[k], mask)
  }
  return masked.n
}

// ---- 入站还原 ----

function restoreText(s, counts) {
  if (!s.includes("[") && !s.includes("{{")) return s
  return s.replace(TOKEN_STRIP, (t) => {
    const key = canonicalToken(t)
    const v = g.fwd.get(key)
    if (v != null) { counts.restore++; return v }
    return t // 未在映射中的占位符原样保留
  })
}

function deepRestore(v, counts) {
  if (typeof v === "string") return restoreText(v, counts)
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = deepRestore(v[i], counts); return v }
  if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = deepRestore(v[k], counts); return v }
  return v
}

// 入站 SSE：按事件解析 JSON → 逐字符串字段还原 → JSON.stringify 回写（转义由序列化保证）；
// 跨事件被撕裂的占位符用「扣帧」：某帧字段值以疑似未完成占位符前缀结尾时暂扣该帧，
// 等下一帧同路径续上后拼接还原；流结束时连同半截文本原样冲出（不丢字节）。
// 无占位符/半截前缀的帧逐字节透传。整体不抛出异常，上游中断时冲刷已缓冲内容。
const SSE_MAX_TAIL = 32
const SSE_MAX_BUF = 4 * 1024 * 1024
const SSE_PARTIAL_OLD = /\[[A-Z0-9_]{0,32}$/
// 新格式合法前缀：{{ + 可选空白 + 字母/数字/下划线 + 可选「空白 + 单个 }」+ 可选尾随空白。
// 允许末尾单个 } 以接住 }} 被事件边界拆成两半（如 {{HOST_xxx} + }）；完整 {{...}} 不匹配。
const SSE_PARTIAL_NEW = /^\{\{\s*[A-Za-z0-9_]*\s*\}?\s*$/

function ssePartialLen(s) {
  const lb = s.lastIndexOf("{{")
  if (lb >= 0 && s.length - lb <= SSE_MAX_TAIL && s.indexOf("}}", lb) < 0 && SSE_PARTIAL_NEW.test(s.slice(lb))) return s.length - lb
  const li = s.lastIndexOf("[")
  if (li >= 0 && s.length - li <= SSE_MAX_TAIL && s.indexOf("]", li) < 0 && SSE_PARTIAL_OLD.test(s.slice(li))) return s.length - li
  // 末尾单个 "{"：可能是 "{{" 的前半，下一帧续上（只检查当前尾部，不受前文已有 "}}" 影响）
  if (s.endsWith("{")) return 1
  return 0
}

function sseFrameMayHaveToken(frame) {
  if (frame.indexOf("[") >= 0 || frame.indexOf("{{") >= 0) return true
  return /\{"\s*[,}\]]/.test(frame)
}

function sseWalkStrings(node, cb, path = []) {
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const v = node[i]
      if (typeof v === "string") node[i] = cb(v, [...path, String(i)])
      else if (v && typeof v === "object") sseWalkStrings(v, cb, [...path, String(i)])
    }
    return
  }
  if (node && typeof node === "object") {
    for (const k of Object.keys(node)) {
      const v = node[k]
      if (typeof v === "string") node[k] = cb(v, [...path, k])
      else if (v && typeof v === "object") sseWalkStrings(v, cb, [...path, k])
    }
  }
}

function sseGetAtPath(obj, path) {
  let cur = obj
  for (const k of path) { if (cur == null) return undefined; cur = cur[k] }
  return cur
}

function sseSetAtPath(obj, path, val) {
  let cur = obj
  for (let i = 0; i < path.length - 1; i++) {
    if (cur == null) return
    cur = cur[path[i]]
  }
  if (cur != null && typeof cur === "object") cur[path[path.length - 1]] = val
}

// 单 data 行的 JSON 帧才处理；多 data 行/非 JSON/结束哨兵 → 原样透传
function sseParseFrame(frame) {
  const lines = frame.replace(/\r/g, "").split("\n")
  let lineIndex = -1
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith("data:")) continue
    if (lineIndex >= 0) return null
    lineIndex = i
  }
  if (lineIndex < 0) return null
  const payload = lines[lineIndex].slice(5).trim()
  if (!payload || payload === "[DONE]") return null
  let obj
  try { obj = JSON.parse(payload) } catch { return null }
  if (!obj || typeof obj !== "object") return null
  return { obj, lines, lineIndex }
}

function sseBuildFrame(lines, lineIndex, obj) {
  const out = lines.slice()
  out[lineIndex] = "data: " + JSON.stringify(obj)
  return out.join("\n")
}

// 逻辑输出标识：Responses 取 item_id/output_index/content_index/call_id，Chat Completions 取 choices[i].index；
// 缺失时退化为公共槽 ""。待续帧按「逻辑输出标识 + 字符串字段路径」隔离，避免交错输出被错误拼进同一占位符。
function sseSlotKey(obj, path) {
  const top = path[0]
  if (top === "choices" && Array.isArray(obj && obj.choices)) {
    const ch = obj.choices[Number(path[1])]
    const idx = ch && ch.index
    return "chat:" + (idx ?? path[1] ?? "0")
  }
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    const id = obj.item_id ?? obj.output_index ?? obj.call_id ?? obj.index
    if (id !== undefined && id !== null && String(id) !== "") {
      const ci = obj.content_index
      return "resp:" + String(id) + (ci !== undefined && ci !== null ? ":" + String(ci) : "")
    }
  }
  return ""
}

// 该字段是否是增量续接事件（delta）：Chat 取 choices[i].delta 对象；Responses/Anthropic 取 type 含 delta；
// 无 type 的裸 JSON 流按路径续接。ping 等保活帧不在此列（由 sseIsKeepAlive 单独处理）。
function sseIsDelta(obj, path) {
  if (Array.isArray(obj && obj.choices)) {
    const ch = obj.choices[Number(path[1])]
    return !!(ch && ch.delta && typeof ch.delta === "object")
  }
  if (typeof (obj && obj.type) === "string") return obj.type.includes("delta")
  return true
}

// 保活/心跳帧（Anthropic ping、空 choices 心跳等）：直接透传，不触发待续帧释放，也不登记待续
function sseIsKeepAlive(obj) {
  if (obj && obj.type === "ping") return true
  if (Array.isArray(obj && obj.choices) && obj.choices.length === 0) return true
  return false
}

// 整帧是否可能续接待续槽：Chat 只要有 choices[i].delta 对象即可（即使同帧带 finish_reason 也先尝试续接）；
// Responses/Anthropic 仅 type 含 delta 的帧可续接。非续接帧（*.done、response.completed 等）走释放路径。
function sseFrameMayContinue(obj) {
  if (Array.isArray(obj && obj.choices)) {
    for (const ch of obj.choices) {
      if (ch && typeof ch === "object" && ch.delta && typeof ch.delta === "object") return true
    }
    return false
  }
  if (typeof (obj && obj.type) === "string") return obj.type.includes("delta")
  return true
}

// 整帧是否宣告结束：Chat choices[i].finish_reason 非空
function sseFrameFinishes(obj) {
  if (!Array.isArray(obj && obj.choices)) return false
  for (const ch of obj.choices) {
    if (ch && typeof ch === "object" && ch.finish_reason !== undefined && ch.finish_reason !== null) return true
  }
  return false
}

class SseRehydrator {
  constructor(counts) {
    this.counts = counts
    this.pending = ""
    this.held = []
  }

  push(chunk) {
    this.pending += chunk
    if (this.pending.length > SSE_MAX_BUF) {
      const all = this.pending
      this.pending = ""
      return this.releaseAll() + all
    }
    let out = ""
    for (;;) {
      const m = /\r?\n\r?\n/.exec(this.pending)
      if (!m) break
      const end = m.index + m[0].length
      const frame = this.pending.slice(0, end)
      this.pending = this.pending.slice(end)
      out += this.onFrame(frame)
    }
    return out
  }

  flush() {
    const rest = this.pending
    this.pending = ""
    return (rest ? this.onFrame(rest) : "") + this.releaseAll()
  }

  rebuild(lines, lineIndex, obj) {
    sseWalkStrings(obj, (v) => restoreText(v, this.counts))
    return sseBuildFrame(lines, lineIndex, obj)
  }

  releaseAll() {
    const hs = this.held
    this.held = []
    let out = ""
    for (const f of hs) {
      for (const h of f.partials) sseSetAtPath(f.obj, h.path, h.head + h.partial)
      out += this.rebuild(f.lines, f.lineIndex, f.obj)
    }
    return out
  }

  findAllPartials(obj) {
    const list = []
    sseWalkStrings(obj, (v, path) => {
      const pl = ssePartialLen(v)
      if (pl > 0) list.push({ path, slot: sseSlotKey(obj, path), head: v.slice(0, v.length - pl), partial: v.slice(v.length - pl) })
      return v
    })
    return list
  }

  onFrame(frame) {
    if (!this.held.length && !sseFrameMayHaveToken(frame)) return frame
    const p = sseParseFrame(frame)
    if (!p) return this.releaseAll() + frame
    const obj = p.obj
    const keyOf = (slot, path) => slot + "|" + JSON.stringify(path)
    const curPartials = new Map()
    let out = ""

    // 保活帧：直接透传，不打断也不释放被扣帧（ping 与待续帧无顺序语义）
    if (sseIsKeepAlive(obj)) return this.rebuild(p.lines, p.lineIndex, obj)

    // 不可续接的非增量帧（*.done、response.completed 等）：先释放全部被扣帧再处理当前帧，且当前帧不登记待续
    const canContinue = sseFrameMayContinue(obj)
    if (!canContinue) {
      out += this.releaseAll()
      return out + this.rebuild(p.lines, p.lineIndex, obj)
    }

    // 1) 已有待续帧：按逻辑输出标识匹配。同槽增量 → 拼接；其它输出交错 → 保持待续。
    //    同帧带 finish_reason 的 Chat 帧仍先尝试续接（部分网关把最后一段内容与 finish_reason 放同一帧）。
    const kept = []
    for (const f of this.held) {
      const remaining = []
      for (const h of f.partials) {
        const frameSlot = sseSlotKey(obj, h.path)
        if (frameSlot !== h.slot) { remaining.push(h); continue }
        const cur = sseGetAtPath(obj, h.path)
        if (typeof cur !== "string") { remaining.push(h); continue } // 本帧同槽但无该字段（如 content/reasoning 交错）：继续等待
        sseSetAtPath(f.obj, h.path, h.head)
        if (!sseIsDelta(obj, h.path)) {
          sseSetAtPath(f.obj, h.path, h.head + h.partial) // 非续接字段：半截文本原样放回旧帧，不丢字节
          continue
        }
        const combined = h.partial + cur
        const pl = ssePartialLen(combined)
        if (pl > 0) {
          const head = combined.slice(0, combined.length - pl)
          const np = { path: h.path, slot: h.slot, head, partial: combined.slice(combined.length - pl) }
          curPartials.set(keyOf(np.slot, np.path), np)
          sseSetAtPath(obj, h.path, head)
        } else {
          sseSetAtPath(obj, h.path, combined)
        }
      }
      if (remaining.length) kept.push({ obj: f.obj, lines: f.lines, lineIndex: f.lineIndex, partials: remaining })
      else out += this.rebuild(f.lines, f.lineIndex, f.obj)
    }

    // 同帧带 finish_reason：本帧是结束帧，不再登记新的待续；先放出已扣帧（含本帧被续接完成的）与其余被扣帧，再发本帧
    if (sseFrameFinishes(obj)) {
      for (const f of kept) {
        for (const h of f.partials) sseSetAtPath(f.obj, h.path, h.head + h.partial)
        out += this.rebuild(f.lines, f.lineIndex, f.obj)
      }
      // 本帧仍为半截的字段放回原值（不丢字节，不再等待续接）
      for (const cp of curPartials.values()) sseSetAtPath(obj, cp.path, cp.head + cp.partial)
      this.held = []
      return out + this.rebuild(p.lines, p.lineIndex, obj)
    }

    // 2) 当前帧中其它字段若出现新的半截前缀（未被上面续接），按槽登记
    for (const t of this.findAllPartials(obj)) {
      const k = keyOf(t.slot, t.path)
      if (curPartials.has(k)) continue
      sseSetAtPath(obj, t.path, t.head)
      curPartials.set(k, { path: t.path, slot: t.slot, head: t.head, partial: t.partial })
    }
    if (curPartials.size) {
      kept.push({ obj, lines: p.lines, lineIndex: p.lineIndex, partials: [...curPartials.values()] })
    } else {
      out += this.rebuild(p.lines, p.lineIndex, obj)
    }
    this.held = kept
    return out
  }
}

// 上游流中断（ECONNRESET 等）后 reader 已进入错误态：再 read() 会立刻抛出同一个异常，
// 该异常从 generator 冒泡到 createServer 写入循环 → unhandled rejection → 进程退出（曾实测）。
// 故 catch 后只冲刷已解码缓冲内容即结束；流结束时冲刷残帧与 held 帧。
async function* sseRestoreStream(body, counts) {
  const reader = body.getReader()
  const dec = new TextDecoder()
  const enc = new TextEncoder()
  const r = new SseRehydrator(counts)
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      const chunk = dec.decode(value, { stream: true })
      if (DEBUG && chunk) console.error("[SF-proxy:debug] sse.raw> " + chunk)
      const out = r.push(chunk)
      if (out) yield enc.encode(out)
    }
  } catch (e) {
    console.error(`[SF-proxy] 入站 SSE 处理失败，上游流中断: ${e && (e.message || e)}`)
    try {
      let tail = dec.decode()
      if (tail) tail = r.push(tail)
      tail += r.flush()
      if (tail) yield enc.encode(tail)
    } catch { /* ignore */ }
    return
  }
  let tail = dec.decode()
  if (tail) tail = r.push(tail)
  tail += r.flush()
  if (tail) yield enc.encode(tail)
  if (DEBUG) console.error(`[SF-proxy:debug] sse.done restore=${counts.restore}`)
}

// ---- 转发与装配 ----

// 每请求掩码/还原计数（WeakMap 挂 Response 供访问日志读取）
const RES_INFO = new WeakMap()

function failClosed(status, msg, e) {
  console.error(`[SF-proxy] ${msg}: ${e && (e.message || e)}`)
  return Response.json({ error: { type: "sensitive_filter_proxy", message: msg } }, { status })
}

async function handle(req) {
  if (dirSig() !== gSig) loadMaps() // 启动装载 + 请求前刷新（拾取 CLI/插件新写的映射）

  const url = new URL(req.url)
  const method = req.method
  const upstream = process.env.SF_UPSTREAM || "https://api.openai.com/v1"
  // Codex 的 base_url 指向本代理 /v1，请求路径形如 /v1/responses；
  // 去掉 /v1 前缀再拼上游 base（base 已含 /v1 时不再重复）。
  const p = url.pathname.startsWith("/v1") ? url.pathname.slice(3) : url.pathname
  const target = upstream.replace(/\/+$/, "") + (p || "/") + url.search

  const headers = new Headers()
  for (const [k, v] of req.headers) {
    if (k === "host" || k === "connection" || k === "content-length") continue
    headers.set(k, v) // Authorization 等全部透传；header 值绝不打印
  }

  let bodyOut = null
  let maskedCount = 0
  const ct = (req.headers.get("content-type") || "").toLowerCase()
  const clen = Number(req.headers.get("content-length") || 0)
  if (clen > MAX_BODY) {
    const r = failClosed(413, `请求体超过上限 ${MAX_BODY / 1048576}MB，未转发`, new Error(`content-length=${clen}`))
    RES_INFO.set(r, { masked: 0, restore: 0 }); return r
  }
  if ((method === "POST" || method === "PUT" || method === "PATCH") && ct.includes("json")) {
    const raw = await req.text()
    if (Buffer.byteLength(raw, "utf8") > MAX_BODY) {
      // 无 content-length 的分块请求：读到后才知大小（已在内存，仅拦截转发）
      const r = failClosed(413, `请求体超过上限 ${MAX_BODY / 1048576}MB，未转发`, new Error("body too large"))
      RES_INFO.set(r, { masked: 0, restore: 0 }); return r
    }
    if (DEBUG && raw.trim()) console.error("[SF-proxy:debug] req.body(before)\n" + raw) // 掩码前明文
    if (raw.trim()) {
      let parsed
      try { parsed = JSON.parse(raw) } catch (e) {
        const r = failClosed(400, "请求体 JSON 解析失败，未转发", e); RES_INFO.set(r, { masked: 0, restore: 0 }); return r
      }
      try {
        maskedCount = maskRequestBody(parsed)
      } catch (e) {
        const r = failClosed(502, "出站掩码失败，未转发", e); RES_INFO.set(r, { masked: maskedCount, restore: 0 }); return r // fail-closed：掩码异常不发送
      }
      bodyOut = JSON.stringify(parsed)
      if (DEBUG) console.error("[SF-proxy:debug] req.body(after)\n" + bodyOut) // 掩码后实际发往上游
    } else bodyOut = raw
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    // 带 body 但 content-type 非 JSON：无法保证脱敏，fail-closed 拒绝（脱敏工具不裸奔）。
    const raw = await req.arrayBuffer()
    if (raw.byteLength) {
      const r = failClosed(415, "非 JSON 请求体无法脱敏，未转发", new Error(`content-type=${ct || "(空)"}`))
      RES_INFO.set(r, { masked: 0, restore: 0 }); return r
    }
    bodyOut = raw // 空 body：透传
  } else {
    bodyOut = await req.arrayBuffer() // GET/HEAD/DELETE 等无 body 方法
  }

  let upRes
  try {
    upRes = await fetch(target, {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : bodyOut,
    })
  } catch (e) {
    const r = failClosed(502, `上游连接失败: ${target.split("?")[0]}`, e); RES_INFO.set(r, { masked: maskedCount, restore: 0 }); return r
  }

  const resHeaders = new Headers()
  for (const [k, v] of upRes.headers) {
    if (k === "content-length" || k === "content-encoding" || k === "connection") continue
    resHeaders.set(k, v)
  }
  const ctype = (upRes.headers.get("content-type") || "").toLowerCase()
  if (ctype.includes("text/event-stream")) {
    const counts = { restore: 0 }
    const r = new Response(sseRestoreStream(upRes.body, counts), { status: upRes.status, headers: resHeaders })
    RES_INFO.set(r, { masked: maskedCount, restore: "stream" }) // restore 数在流结束后由 debug 汇总行输出
    return r
  }
  if (ctype.includes("json")) {
    const text = await upRes.text()
    let data
    try { data = JSON.parse(text) } catch { return new Response(text, { status: upRes.status, headers: resHeaders }) }
    const counts = { restore: 0 }
    data = deepRestore(data, counts)
    if (DEBUG) {
      console.error("[SF-proxy:debug] res.json(before)\n" + text)
      console.error("[SF-proxy:debug] res.json(after)\n" + JSON.stringify(data))
    }
    const r = Response.json(data, { status: upRes.status, headers: resHeaders })
    RES_INFO.set(r, { masked: maskedCount, restore: counts.restore })
    return r
  }
  const r0 = new Response(upRes.body, { status: upRes.status, headers: resHeaders })
  RES_INFO.set(r0, { masked: maskedCount, restore: 0 })
  return r0
}

function slog(method, pathname, status, extra) {
  const t = new Date().toISOString().slice(11, 19)
  console.error(`[SF-proxy] ${t} ${method} ${pathname} ${status}${extra ? " " + extra : ""}`)
}

// 慢客户端背压：write 返回 false 时等 drain；客户端提前断开时以 close/error 兜底放行，避免永久挂起。
function drain(nodeRes) {
  return new Promise((resolve) => {
    const done = () => { nodeRes.off("drain", done); nodeRes.off("close", done); nodeRes.off("error", done); resolve() }
    nodeRes.once("drain", done)
    nodeRes.once("close", done)
    nodeRes.once("error", done)
  })
}

const server = createServer(async (nodeReq, nodeRes) => {
  // node:http → Web Request 适配：node/bun 通用（bun 亦实现 node:http）
  const scheme = nodeReq.socket.encrypted ? "https" : "http"
  const url = `${scheme}://${nodeReq.headers.host || "localhost"}${nodeReq.url}`
  const headers = new Headers()
  for (const [k, v] of Object.entries(nodeReq.headers)) {
    if (v === undefined) continue
    for (const item of Array.isArray(v) ? v : [v]) headers.append(k, item)
  }
  const hasBody = !["GET", "HEAD"].includes(nodeReq.method || "")
  const req = new Request(url, {
    method: nodeReq.method,
    headers,
    body: hasBody ? ReadableStream.from(nodeReq) : undefined,
    duplex: "half",
  })
  let res
  const t0 = Date.now()
  try {
    res = await handle(req)
    const info = RES_INFO.get(res)
    slog(nodeReq.method || "", new URL(req.url).pathname, res.status, `(${Date.now() - t0}ms) mask=${info?.masked ?? 0} restore=${info?.restore ?? 0}`)
  } catch (e) {
    slog(nodeReq.method || "", nodeReq.url || "/", 500)
    res = failClosed(500, "代理内部错误", e)
  }
  const resHeaders = {}
  for (const [k, v] of res.headers) resHeaders[k] = v
  try {
    nodeRes.writeHead(res.status, resHeaders)
    if (res.body) {
      const reader = res.body.getReader()
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!nodeRes.write(value)) await drain(nodeRes) // 慢客户端：等 drain，避免无界内存缓冲
      }
    }
    nodeRes.end()
  } catch {
    // 客户端断开或上游中断：socket 已不可用，静默收尾，避免 unhandled rejection 终止进程
    try { nodeRes.destroy() } catch {}
  }
})

// 默认只监听本机：代理无鉴权，监听通配网卡会让他人白嫖你的上游 key。
// 需要对外（如容器/内网服务）时显式设 SF_PROXY_HOST，并在启动日志给醒目告警。
const HOST_ENV = process.env.SF_PROXY_HOST || "127.0.0.1"
const PORT_ENV = Number(process.env.SF_PROXY_PORT || 3141)
server.listen(PORT_ENV, HOST_ENV || undefined)
server.on("listening", () => {
  // 显示用 SF_PROXY_HOST（与 Bun.serve 的 hostname 语义一致）；未设则显示 localhost。
  // 测试从这行解析回调地址，必须是可连接形式，故不显示 ::/0.0.0.0 这类监听通配地址。
  const shown = HOST_ENV || "localhost"
  const wildcard = HOST_ENV === "0.0.0.0" || HOST_ENV === "::" || HOST_ENV === ""
  if (wildcard) console.error(`[SF-proxy] 警告：监听通配地址 ${HOST_ENV || "(全部接口)"}，代理无鉴权，同网段可访问你的上游凭据；仅应在本信网络使用`)
  const addr = server.address()
  console.error(`[SF-proxy] listening on http://${shown}:${typeof addr === "object" && addr ? addr.port : PORT_ENV} → ${process.env.SF_UPSTREAM || "https://api.openai.com/v1"}`)
})
