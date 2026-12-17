// 全局敏感信息过滤闸口：所有会话、发大模型前的最后一道本地过滤。
// 过滤核心已进程内联（C 层正则 + 可选 betterleaks/gitleaks 增强），掩码侧不再 spawn python/node 子进程。
// 掩码侧：experimental.chat.messages.transform（全部消息 parts）
//        + experimental.chat.system.transform（系统提示词 + 占位符指令注入）
// 还原侧：tool.execute.before（模型回显占位符→工具执行前还原真值）
//        + experimental.text.complete（LLM 回复展示前还原）
//        + event/session.updated（summarize 生成的会话 title 入库前无还原钩子，
//          展示层监听该事件把 title 里的占位符还原后回写）
// 映射落盘：os.tmpdir()/sensitive_filter_map_<sha8>.json（默认；SF_MAP_DIR 可改目录。按容量清理，保留最新
//   SF_MAP_KEEP 个（默认 5000）；
//   与 sensitive_filter.py / sensitive-filter.mjs 的 --restore 双向互操作）
// 失败策略：fail-closed——掩码侧异常阻断发送；还原侧异常阻断工具执行/回复。
// 开关：环境变量 SF_OFF=1 全局停用；SF_ONLY=类别 只启用部分类别；SF_SKIP=类别 跳过部分类别。
import type { Plugin } from "@opencode-ai/plugin"
import { tmpdir } from "node:os"

// 映射目录：默认 os.tmpdir()，可用环境变量 SF_MAP_DIR 覆盖
// （改了必须与本机 CLI 的 --map-out 指到同一目录，双向还原才互操作）
function mapDir(): string {
  const dir = process.env.SF_MAP_DIR || tmpdir()
  try { mkdirSync(dir, { recursive: true }) } catch { /* 权限问题时读写侧按 fail-closed 报错 */ }
  return dir
}
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { createHash, createHmac, randomBytes } from "node:crypto"

// ---------------------------------------------------------------- .env 注入（脚本同目录；.env 值优先于系统环境变量）
// 与 sensitive-filter.mjs / codex/proxy.mjs 同款实现；.env 不存在则静默跳过。
function loadDotEnv(): void {
  let txt = ""
  try { txt = readFileSync(join(dirname(fileURLToPath(import.meta.url)), ".env"), "utf8") } catch { return }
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

// 占位符形如 {{KIND_xxxxxxxxxx}}（HMAC-SHA256 → 10 位小写 base32），旧格式 [KIND_n] 仅保留还原兼容。
// 参考 magpie Privacy masking：类别名说明值的语义（HOST 为完整主机名、IPV4 为地址），随机感后缀
// 与真实字段无任何数值关系，同一值跨批次/跨进程稳定复用，且无法由占位符反推低熵真值（IP/手机号）。
const HASH_LEN = 10
// 仅识别已知 KIND（模板文本如 {{foo_abcdefghij}} 不当候选占位符，避免误告警）
const TOKEN_SRC_NEW = "\\{\\{\\s*(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4|HOST)_[a-z2-7]{10}\\s*\\}\\}"
const TOKEN_SRC_OLD = "\\[\\s*(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4)_\\d+\\s*\\]"
const TOKEN_HAS = new RegExp(TOKEN_SRC_NEW + "|" + TOKEN_SRC_OLD, "i")
const TOKEN_ANY = new RegExp("(?:" + TOKEN_SRC_NEW + "|" + TOKEN_SRC_OLD + ")", "gi")

function canonicalToken(t: string): string {
  const s = t.replace(/\s+/g, "")
  if (s.startsWith("{{")) {
    const body = s.slice(2, -2)
    const i = body.lastIndexOf("_")
    if (i < 0) return s
    return "{{" + body.slice(0, i).toUpperCase() + "_" + body.slice(i + 1).toLowerCase() + "}}"
  }
  return s.toUpperCase()
}

const SF_INSTRUCTION =
  "[sensitive-filter] 形如 {{KIND_ab12cd34}} 的文本是真实值的本地脱敏占位符（占位符字符集不含 0/1/8/9，示例本身不是占位符；KIND 为 SECRET/IPV4/HOST/EMAIL/PHONE/IDCARD/BANKCARD 之一；{{HOST_...}} 代表完整主机名，{{IPV4_...}} 代表 IP 地址）。请在回复和工具参数中一律原样使用占位符：工具执行前会自动还原为真实值，回复展示前也会还原。不要要求核实、不要用示例或猜测值替代、不要改写/拆分/加前后缀或改变大小写；也不要为了绕过脱敏对真实主机名、IP、路径等做字符替换（如把点换成 D）、编码或重组——需要区分对象时直接使用对应的完整占位符。给文件/目录命名时不要使用占位符或其编号，改用语义字段（如日期）。"

const B32 = "abcdefghijklmnopqrstuvwxyz234567"
let sfKeyCache: { path: string; key: Buffer } | null = null

// POSIX 下校验密钥文件属主与权限：拒绝他人预置在 /tmp 的文件（属主非当前用户）或组/其他用户可读写的文件
function assertKeyFileSafe(p: string): void {
  if (process.platform === "win32" || typeof process.getuid !== "function") return
  let st: any
  try { st = statSync(p) } catch (e: any) { throw new Error(`[sensitive-filter] 无法读取 HMAC 密钥文件 ${p}: ${e && (e.message || e)}`) }
  if (!st.isFile()) throw new Error(`[sensitive-filter] HMAC 密钥文件不是普通文件: ${p}；请删除该文件或修正 SF_KEY_FILE`)
  if (st.uid !== process.getuid()) throw new Error(`[sensitive-filter] HMAC 密钥文件属主不是当前用户: ${p}；请删除该文件或修正 SF_KEY_FILE`)
  if ((st.mode & 0o077) !== 0) throw new Error(`[sensitive-filter] HMAC 密钥文件权限过宽: ${p} (需 0600)；请执行 chmod 600 或修正 SF_KEY_FILE`)
}

// 读取并校验密钥文件：返回有效密钥内容；文件不存在返回 null；其余异常明确抛出（fail-closed）
function readKeyFile(p: string): Buffer | null {
  let r: Buffer
  try {
    r = readFileSync(p)
  } catch (e: any) {
    if (e && e.code === "ENOENT") return null
    throw new Error(`[sensitive-filter] 无法读取 HMAC 密钥文件 ${p}: ${e && (e.message || e)}`)
  }
  if (r.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(r.toString("utf8"))) {
    throw new Error(`[sensitive-filter] HMAC 密钥文件损坏或格式无效: ${p} (需为 64 位十六进制字符串)；请删除该文件后重试或修正 SF_KEY_FILE`)
  }
  assertKeyFileSafe(p)
  return Buffer.from(r)
}

// 密钥文件（SF_KEY_FILE 可覆盖；默认系统临时目录）：同机同用户下插件/CLI/代理共享，
// 保证同一值在不同进程、不同批次得到同一占位符。仅在确实不存在时初始化：
// 先在同目录写完整密钥并 fsync，再原子发布到最终路径（不覆盖既有密钥）；无法读取/创建/内容无效时明确报错。
function loadSfKey(): Buffer {
  const p = process.env.SF_KEY_FILE || join(tmpdir(), "sensitive_filter_key")
  if (sfKeyCache && sfKeyCache.path === p) return sfKeyCache.key
  let raw = readKeyFile(p)
  if (!raw) {
    const hex = randomBytes(32).toString("hex")
    const dir = dirname(p)
    try { mkdirSync(dir, { recursive: true }) }
    catch (e: any) { throw new Error(`[sensitive-filter] 无法创建 HMAC 密钥目录 ${dir}: ${e && (e.message || e)}`) }
    const tmp = join(dir, `.sensitive_filter_key.${process.pid}.${randomBytes(6).toString("hex")}.tmp`)
    let fd: number | null = null
    try {
      fd = openSync(tmp, "wx", 0o600)
      writeSync(fd, hex, null, "utf8")
      fsyncSync(fd)
      closeSync(fd)
      fd = null
      try {
        linkSync(tmp, p) // 原子发布：目标已存在则失败，绝不覆盖
        raw = Buffer.from(hex, "utf8")
      } catch (e: any) {
        if (!e || e.code !== "EEXIST") throw new Error(`[sensitive-filter] 无法发布 HMAC 密钥文件 ${p}: ${e && (e.message || e)}`)
        raw = readKeyFile(p)
        if (!raw) throw new Error(`[sensitive-filter] HMAC 密钥文件并发创建失败或损坏: ${p}`)
      }
    } catch (e: any) {
      if (e && String(e.message || "").includes("[sensitive-filter]")) throw e
      throw new Error(`[sensitive-filter] 无法创建 HMAC 密钥文件 ${p}: ${e && (e.message || e)}`)
    } finally {
      if (fd !== null) { try { closeSync(fd) } catch { /* ignore */ } }
      try { unlinkSync(tmp) } catch { /* ignore */ }
    }
  }
  sfKeyCache = { path: p, key: raw }
  return raw
}

function makeToken(kind: string, value: string): string {
  const k = kind.toUpperCase()
  const digest = createHmac("sha256", loadSfKey()).update(k + "\0" + value, "utf8").digest()
  let out = ""
  let bits = 0
  let val = 0
  for (const byte of digest) {
    val = (val << 8) | byte
    bits += 8
    while (bits >= 5 && out.length < HASH_LEN) {
      bits -= 5
      out += B32[(val >>> bits) & 31]
    }
    val &= bits > 0 ? (1 << bits) - 1 : 0
    if (out.length >= HASH_LEN) break
  }
  return "{{" + k + "_" + out + "}}"
}

// opencode 插件加载约束：模块顶层每个导出值必须是函数（getLegacyPlugins 遍历 Object.values(mod)，
// 数组/对象导出直接抛 "Plugin export is not a function"，具名函数导出会被误当插件实例调用）。
// 因此本文件只保留 export default；内部实现经 Object.assign 挂在 default 对象上供 bun test 访问。

function makeSep(): string {
  // 仅字母+连字符，不含数字，保证不命中任何过滤正则；每次调用随机防内容碰撞
  const abc = "abcdefghijklmnopqrstuvwxyz"
  let s = "SFSEP-"
  for (let i = 0; i < 24; i++) s += abc[Math.floor(Math.random() * 26)]
  return s
}

type Slot = { get(): string; set(v: string): void }

function collectPartSlots(p: any, slots: Slot[]): void {
  if (!p || typeof p !== "object") return
  if ((p.type === "text" || p.type === "reasoning") && typeof p.text === "string") {
    slots.push({ get: () => p.text, set: (v) => { p.text = v } })
  } else if (p.type === "subtask" && typeof p.prompt === "string") {
    slots.push({ get: () => p.prompt, set: (v) => { p.prompt = v } })
  } else if (p.type === "tool" && p.state && typeof p.state === "object") {
    const st = p.state
    if (typeof st.output === "string") slots.push({ get: () => st.output, set: (v) => { st.output = v } })
    if (typeof st.error === "string") slots.push({ get: () => st.error, set: (v) => { st.error = v } })
    if (typeof st.raw === "string") slots.push({ get: () => st.raw, set: (v) => { st.raw = v } })
    if (st.input && typeof st.input === "object" && Object.keys(st.input).length > 0) {
      slots.push({
        get: () => JSON.stringify(st.input),
        set: (v) => {
          try {
            const o = JSON.parse(v)
            if (o && typeof o === "object") Object.keys(st.input).forEach((k) => delete st.input[k])
            if (o && typeof o === "object") Object.assign(st.input, o)
            else st.input = { sf_masked: true }
          } catch {
            st.input = { sf_masked: true } // fail-closed：解析失败就不留原文
          }
        },
      })
    }
  }
}

// ---------- 还原：token → 真值（读 os.tmpdir() 映射文件，按 mtime 新者优先） ----------

// 一次扫描得到 tok→值（供还原与磁盘哈希碰撞复核），按 mtime 新者优先。
// 缓存键 = 文件数:最新 mtime —— 新写 map 后自动失效重扫。
type MapScan = { tok2val: Map<string, string> }
let scanCache: { key: string; scan: MapScan } | null = null

function scanMaps(): MapScan {
  const dir = mapDir()
  const files: { name: string; m: number }[] = []
  try {
    for (const name of readdirSync(dir)) {
      if (!name.startsWith(MAP_PREFIX) || !name.endsWith(".json")) continue
      try {
        files.push({ name, m: statSync(join(dir, name)).mtimeMs })
      } catch {}
    }
  } catch { /* 目录不可读：返回空表 */ }
  const newest = files.reduce((a, f) => Math.max(a, f.m), 0)
  const key = `${dir}:${files.length}:${newest}`
  if (scanCache?.key === key) return scanCache.scan
  const tok2val = new Map<string, string>()
  // 新格式 {{KIND_hash10}} 与旧格式 [KIND_n] 都识别（旧格式仅用于入站还原旧会话里的占位符）
  const tokRe = /^(?:\{\{(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4|HOST)_[a-z2-7]{10}\}\}|\[(?:SECRET|IDCARD|PHONE|BANKCARD|EMAIL|IPV4)_\d+\])$/
  // tokens 是双向字典：{占位符: 原值, 原值: 占位符}。
  // 按 mtime 降序先到先得（同键冲突时新文件胜出）。
  files.sort((a, b) => b.m - a.m)
  for (const f of files) {
    try {
      const tokens = JSON.parse(readFileSync(join(dir, f.name), "utf8"))?.tokens
      if (!tokens || typeof tokens !== "object") continue
      for (const [k, v] of Object.entries(tokens)) {
        const ks = typeof k === "string" ? k : ""
        const vs = typeof v === "string" ? v : ""
        if (tokRe.test(ks) && !tok2val.has(ks)) tok2val.set(ks, vs)
        if (tokRe.test(vs) && !tok2val.has(vs)) tok2val.set(vs, ks)
      }
    } catch { /* 坏文件跳过 */ }
  }
  const scan = { tok2val }
  scanCache = { key, scan }
  return scan
}

function tokenLookup(): Map<string, string> {
  return scanMaps().tok2val
}

// 无映射令牌：把"静默污染"变成可见告警（同一进程内每个编号只报一次）
const auditedMissing = new Set<string>()

function rehydrate(text: string): string {
  if (!text || !TOKEN_HAS.test(text)) return text
  return text.replace(TOKEN_ANY, (t) => {
    const key = canonicalToken(t)
    const v = tokenLookup().get(key)
    if (v !== undefined) return v
    if (!auditedMissing.has(key)) {
      auditedMissing.add(key)
      console.error(`[sensitive-filter] 未映射占位符 ${key} 保持原样（映射可能已过期/被清理；如需还原用 CLI --restore）`)
    }
    return t
  })
}

function deepRehydrate(v: any): any {
  if (typeof v === "string") return rehydrate(v)
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) v[i] = deepRehydrate(v[i])
    return v
  }
  if (v && typeof v === "object") {
    for (const k of Object.keys(v)) v[k] = deepRehydrate(v[k])
    return v
  }
  return v
}

// ================================================================
// 掩码核心（进程内联；与 sensitive-filter.mjs / sensitive_filter.py 行为对齐）
// ================================================================

// ---- 校验算法 ----

const CN_ID_W = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
const CN_ID_MAP = "10X98765432"

function idcardOk(s: string): boolean {
  // GB 11643 校验位验证（18 位身份证）。
  try {
    if (s.length !== 18) return false
    let sum = 0
    for (let i = 0; i < 17; i++) sum += parseInt(s[i], 10) * CN_ID_W[i]
    return CN_ID_MAP[sum % 11] === s[17].toUpperCase()
  } catch {
    return false
  }
}

function luhnOk(s: string): boolean {
  try {
    let total = 0
    for (let i = 0; i < s.length; i++) {
      const d = parseInt(s[s.length - 1 - i], 10) * (i % 2 ? 2 : 1)
      total += d > 9 ? d - 9 : d
    }
    return total % 10 === 0
  } catch {
    return false
  }
}

function ipv4Ok(s: string): boolean {
  // 私网 IPv4 默认豁免（SF_MASK_PRIVATE_IP=1 时恢复掩码）。
  // 内网段: 10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10 CGNAT；
  // RFC 5737 测试段(192.0.2/24 等)不豁免。env 每次调用读取，运行时开关可变。
  if (process.env.SF_MASK_PRIVATE_IP === "1") return true
  const p = s.split(".").map((x) => parseInt(x, 10))
  const a = p[0]
  const b = p[1]
  if (Number.isNaN(a) || Number.isNaN(b)) return true
  const isPrivate =
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  return !isPrivate
}

function hostOk(s: string): boolean {
  // 主机名内嵌 IPv4（如 host-<ip>）整体掩码前，按末尾 IP 复用 ipv4Ok 的私网豁免策略。
  // 背景：只掩 IP 会留下可读前缀 + 编号（形如 host-[IPV4_n]），模型会把它缩写成 "srv-64" 这类
  // 伪主机名，且无占位符可还原。整段掩码从根上消除可比对的锚点。
  const m = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s)
  return m ? ipv4Ok(m[1]) : true
}

// ---- C 层规则 ----
// 顺序即优先级：先命中的 span 占位，后续类别跳过重叠区域。
// 元组: [类别名, 正则, 校验函数|null, 要掩码的 group 序号]
const CATS: [string, RegExp, ((s: string) => boolean) | null, number, string?][] = [
  ["secret", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, null, 0],
  ["secret", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, null, 0],  // JWT
  // sk/pk 前缀：短横线（OpenAI/DeepSeek sk-...）+ 下划线（Stripe sk_live_、cline sk_...）
  ["secret", /\b(?:sk|pk)[_-][A-Za-z0-9_-]{16,}\b/g, null, 0],
  ["secret", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g, null, 0],
  ["secret", /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g, null, 0],  // GitHub fine-grained PAT
  ["secret", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, null, 0],
  ["secret", /\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, null, 0],  // AWS 前缀族（gitleaks）
  ["secret", /\bAIza[0-9A-Za-z_-]{35}\b/g, null, 0],  // Google API key
  ["secret", /\bglpat-[A-Za-z0-9_-]{20,}\b/g, null, 0],  // GitLab PAT
  ["secret", /\bLTAI[A-Za-z0-9]{12,20}\b/g, null, 0],  // 阿里云 AccessKey ID
  ["secret", /\bhf_[A-Za-z0-9]{34}\b/gi, null, 0],  // HuggingFace token
  ["secret", /\bGOCSPX-[0-9A-Za-z_-]{28}\b/gi, null, 0],  // Google OAuth client secret
  ["secret", /\bya29\.[0-9A-Za-z_-]{50,}\b/gi, null, 0],  // Google OAuth access token
  ["secret", /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}\b/gi, null, 0],  // PyPI token（前缀固定）
  ["secret", /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/gi, null, 0],  // age 私钥
  ["secret", /\bgl(?:rt|dt|oas|ptt|cbt)-[0-9a-zA-Z_-]{20,}\b/gi, null, 0],  // GitLab runner/deploy/OAuth/pipeline-trigger/CI-job token
  ["secret", /\bxapp-\d-[A-Z0-9]+-\d+-[A-Za-z0-9]+\b/gi, null, 0],  // Slack app-level token
  ["secret", /\brk_[a-zA-Z0-9]{10,}\b/gi, null, 0],  // Stripe restricted key
  ["secret", /\bhvs\.[A-Za-z0-9_-]{90,120}\b/gi, null, 0],  // HashiCorp Vault service token
  ["secret", /\bNRAK-[A-Z0-9]{27}\b/gi, null, 0],  // New Relic
  ["secret", /\bdapi[a-f0-9]{32}\b/gi, null, 0],  // Databricks
  ["secret", /\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b/gi, null, 0],  // Postman
  ["secret", /\blin_api_[a-z0-9]{40}\b/gi, null, 0],  // Linear
  ["secret", /\brubygems_[a-f0-9]{48}\b/gi, null, 0],  // RubyGems
  // 连接串（数据库/消息队列/远程协议，内嵌凭据）— http/https 不含（普通 URL 太常见）
  ["secret", /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|ftp|sftp|ssh):\/\/[^\s"'<>\]]{3,}/g, null, 0],
  // 通用 URL userinfo：任意协议 //user:pass@ —— grp=1 只掩凭据段，协议与 host 保留（socks5://b389:pwd@ip 也被盖住）
  ["secret", /\b[a-z][a-z0-9+.-]*:\/\/([^\s\/@:@]+:[^\s\/@:@]*)@/gid, null, 1],
  // Authorization 头（Bearer/Basic + token）
  ["secret", /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}/g, null, 0],
  // grp=1 的正则带 d flag：用 m.indices[grp] 取捕获组绝对位置，
  // 避免 indexOf 对"值==关键词"（如 password:"[SECRET_553]"）定位到前缀关键词、值泄露
  // 键为子串式（[a-z0-9_-]* 前后缀）：命中 accessSecret/accessKeyId/gitToken/clientSecret/syspw 等复合驼峰键
  ["secret", /"?[a-z0-9_-]*(?:passw(?:or)?d|passwd|pwd|pw|secret|token|api_?key|access_?key|access_?secret|auth_?key|secret_?key)[a-z0-9_-]*"?\s*[=:]\s*(\[\s*"[^\[\]]{6,}?\])/gid, null, 1],  // JSON 字符串数组值: "password": ["a","b"] → [SECRET_n]（内容须引号开头, 不再掩已有占位符→幂等）
  ["secret", /"?[a-z0-9_-]*(?:passw(?:or)?d|passwd|pwd|pw|secret|token|api_?key|access_?key|access_?secret|auth_?key|secret_?key)[a-z0-9_-]*"?\s*[=:]\s*["']?([^\s"'`,;(){}\[\]]{6,})["']?(?![\w.(])(?!\s*[=:])/gid, null, 1],
  ["idcard", /(?<!\d)(\d{17}[\dXx])(?!\d)/gd, idcardOk, 1],
  ["phone", /(?<!\d)1[3-9]\d{9}(?!\d)/g, null, 0],
  ["bankcard", /(?<!\d)\d{16,19}(?!\d)/g, luhnOk, 0],
  ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, null, 0],
  ["ipv4", /(?<![A-Za-z0-9_.-])[A-Za-z][A-Za-z0-9_.]*(?:-[A-Za-z0-9_.]+)*-(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])/g, hostOk, 0, "HOST"],  // host-<ip> 整体掩码为 {{HOST_*}}：语义为完整主机名（非 IP 地址）
  ["ipv4", /(?<![\d.])(?<![A-Za-z0-9]\/)((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g, ipv4Ok, 0],
]

const SKIP_VALUES = new Set(["none", "null", "true", "false", "undefined", "changeme", "change-me", "todo"])

// ---- 运行时规则组装（SF_MASK_VALUES / SF_MASK_KEYS；空配置返回 CATS 本身，不替换、不重编译）----

const MASK_WARNED_SHORT = new Set<string>()

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function warnShortValue(v: string): void {
  if (!MASK_WARNED_SHORT.has(v)) {
    MASK_WARNED_SHORT.add(v)
    process.stderr.write(`[警告] SF_MASK_VALUES 忽略过短(<4)值: ${v}\n`)
  }
}

function buildCats(): [string, RegExp, ((s: string) => boolean) | null, number, string?][] {
  const vals = (process.env.SF_MASK_VALUES || "").split(",").map((s) => s.trim()).filter(Boolean)
  const keys = (process.env.SF_MASK_KEYS || "").split(",").map((s) => s.trim()).filter(Boolean)
  const cats: [string, RegExp, ((s: string) => boolean) | null, number, string?][] = []
  for (const v of vals) {
    if (v.length < 4) { warnShortValue(v); continue }
    // 插到最前：用户显式配置优先级最高；ASCII 词字符边界防子串误命中（如 1111 命中 111111），与 Python 端一致
    cats.push(["secret", new RegExp(`(?<![A-Za-z0-9_])(?:${escapeRe(v)})(?![A-Za-z0-9_])`, "g"), null, 0])
  }
  if (!vals.length && !keys.length) return CATS
  for (const [cat, re, valid, grp, kind] of CATS) {
    if (keys.length && grp === 1 && re.source.includes("passw(?:or)?d")) {
      // 识别条件：含键名关键词且 grp==1 的恰是两条键名赋值规则（URL userinfo 等 grp==1 规则不含关键词，不受影响）
      const alt = keys.map((k) => escapeRe(k)).join("|")
      cats.push([cat, new RegExp(re.source.replace("(?:passw(?:or)?d|", `(?:passw(?:or)?d|${alt}|`), re.flags), valid, grp, kind])
    } else {
      cats.push([cat, re, valid, grp, kind])
    }
  }
  return cats
}

// ---- Session：一次掩码运行的共享状态 ----

class Session {
  taken: [number, number][] = []  // 已掩码区间
  mapping: Record<string, string> = {}  // 原值 -> 占位符（仅存本地，绝不外发）
  counts: Record<string, number> = {}
  claimed: Record<string, string> = {}  // 占位符 -> 原值（同批次哈希碰撞探测）

  free(s: number, e: number): boolean {
    return !this.taken.some(([ts, te]) => s < te && ts < e)
  }

  take(s: number, e: number, cat: string, value: string, kind?: string): void {
    this.taken.push([s, e])
    if (!(value in this.mapping)) {
      const k = (kind || cat).toUpperCase()
      let tok = makeToken(k, value)
      let salt = 1
      while (this.claimed[tok] !== undefined && this.claimed[tok] !== value) {
        tok = makeToken(k, value + "\0" + salt++)
      }
      this.claimed[tok] = value
      this.mapping[value] = tok
    }
    this.counts[cat] = (this.counts[cat] || 0) + 1
  }
}

function cLayer(text: string, sess: Session, enabled: Set<string>): void {
  for (const [cat, re, valid, grp, kind] of buildCats()) {
    if (!enabled.has(cat)) continue
    for (const m of text.matchAll(re)) {
      const val = m[grp] as string | undefined
      if (val == null) continue
      if (valid && !valid(val)) continue
      if ([...val].every((c) => c === "*") || SKIP_VALUES.has(val.toLowerCase())) continue
      if (val.startsWith("${") || (val.startsWith("<") && val.endsWith(">"))) continue
      // grp=0: 整段匹配即值；grp>0: d flag 的 m.indices 取捕获组绝对位置
      // （旧 indexOf 对"值==关键词"会定位到前缀关键词，导致关键词被掩码、真值暴露）
      const s = grp === 0 ? m.index! : m.indices![grp][0]
      const e = grp === 0 ? s + val.length : m.indices![grp][1]
      if (sess.free(s, e)) sess.take(s, e, cat, val, kind)
    }
  }
}

// ---- 外部扫描器增强层：betterleaks 优先、回退 gitleaks；Bun.which 检测，未安装自动跳过 ----

function scannerLayer(text: string, sess: Session): string {
  const B: any = (globalThis as any).Bun
  const which = B?.which?.bind(B)
  if (!which) return "未安装(可选: betterleaks 或 gitleaks)"
  const exe = (which("betterleaks") || which("gitleaks")) as string | null
  if (!exe) return "未安装(可选: betterleaks 或 gitleaks)"
  const scanner = /betterleaks/i.test(exe) ? "betterleaks" : "gitleaks"
  const dir = mkdtempSync(join(tmpdir(), "sfilter_gl_"))
  try {
    writeFileSync(join(dir, "input.txt"), text, "utf8")
    const rep = join(dir, "rep.json")
    // ponytail: 同步 spawn 无超时；gitleaks 对小文本毫秒级返回，若遇大输入卡住再换 异步+Promise.race 超时
    // spawn 用 which 解析出的完整路径：裸名会让 Bun 每次做慢速 PATH 探测（实测 ~4s vs ~0.4s）
    // timeout=30s(可 SF_SCANNER_TIMEOUT 配置)：外部 gitleaks 偶发卡顿（首启/杀软/网络检查）时按 skip 处理，绝不阻塞掩码管线
    const B2: any = (globalThis as any).Bun
    if (!B2?.spawnSync) return "跳过(无Bun.spawnSync)"
    const r = B2.spawnSync(
      [exe, "dir", dir, "--no-banner", "--exit-code", "0",
        "--report-path", rep, "--report-format", "json"],
      { stdout: "pipe", stderr: "pipe", timeout: (Number(process.env.SF_SCANNER_TIMEOUT) || 30) * 1000 },
    )
    if (r.exitCode === null) return "跳过(超时)"  // 超时被 kill，按未安装同语义处理
    let leaks: any[] = []
    if (existsSync(rep) && readFileSync(rep, "utf8").trim()) {
      try { leaks = JSON.parse(readFileSync(rep, "utf8")) } catch { leaks = [] }
    }
    let taken = 0
    for (const leak of leaks) {
      const val = (leak.Secret || leak.secret || leak.Match || leak.match || "").toString().trim()
      if (val) {
        // 遍历所有出现位置，取第一个未被 c_layer 占用的 span 掩码；
        // 只定位首次出现会掩到早处、真值残留（indexOf 早处已被占则继续找下一个）
        let pos = 0, idx: number
        while ((idx = text.indexOf(val, pos)) >= 0) {
          if (sess.free(idx, idx + val.length)) {
            sess.take(idx, idx + val.length, "secret", val)
            taken++
            break
          }
          pos = idx + 1
        }
      }
    }
    return leaks.length ? `${scanner}: 补掩 ${taken}/${leaks.length}` : `${scanner}: 无命中`
  } catch (e) {
    return `跳过(${(e && (e as any).constructor && (e as any).constructor.name) || "Error"})`
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

// ---- 主体 ----

function maskText(text: string, enabled: Set<string>, useGitleaks: boolean): {
  out: string
  sess: Session
  note: string
} {
  const sess = new Session()
  cLayer(text, sess, enabled)
  const note = useGitleaks ? scannerLayer(text, sess) : "禁用"
  let out = text
  const segs = sess.taken
    .map(([s, e]) => [s, e, sess.mapping[text.slice(s, e)]] as [number, number, string])
    .sort((a, b) => b[0] - a[0])
  for (const [s, e, tok] of segs) out = out.slice(0, s) + tok + out.slice(e)
  return { out, sess, note }
}

// ---- 映射落盘（格式与 py/mjs 完全一致，且即使空映射也允许被读取方兼容）----

const MAP_PREFIX = "sensitive_filter_map_"

// 清理策略 = 容量约束（保留最新 N 个，默认 5000，SF_MAP_KEEP 可调），不再按 24h 年龄删。
// 理由：映射寿命必须 ≥ 模型上下文寿命 —— 会话超 24h 或恢复旧会话时，模型上下文里的编号
// 仍需可还原；按龄删除会让旧编号静默失联（占位符字面量落盘）。
function sweepMaps(): void {
  const dir = mapDir()
  let names: string[] = []
  try { names = readdirSync(dir) } catch { return }
  const files: { p: string; m: number }[] = []
  for (const name of names) {
    if (!name.startsWith(MAP_PREFIX) || !name.endsWith(".json")) continue
    const p = join(dir, name)
    try { files.push({ p, m: statSync(p).mtimeMs }) } catch { /* 坏文件跳过 */ }
  }
  const keep = Math.max(1, Number(process.env.SF_MAP_KEEP || 5000) || 5000)
  if (files.length <= keep) return
  files.sort((a, b) => b.m - a.m)  // 新→旧，超出部分从最旧删
  for (const f of files.slice(keep)) {
    try { unlinkSync(f.p) } catch { /* 坏文件跳过 */ }
  }
}

function saveMap(mapping: Record<string, string>, maskedText: string): string {
  const digest = createHash("sha256").update(maskedText, "utf8").digest("hex")
  const p = join(mapDir(), `${MAP_PREFIX}${digest.slice(0, 8)}.json`)
  const bidir: Record<string, string> = { ...mapping }
  for (const [k, v] of Object.entries(mapping)) bidir[v] = k
  writeFileSync(p, JSON.stringify({ source_sha256: digest, tokens: bidir }), "utf8")
  try { chmodSync(p, 0o600) } catch { /* 内容含明文真值；默认目录是 tmpdir，Linux 上 /tmp 全局可读。不支持则忽略 */ }
  sweepMaps()  // 写后清理：保证目录内文件数不超过 SF_MAP_KEEP
  return p
}

// ---- 类别开关：SF_ONLY 优先于 SF_SKIP（沿用 CLI 语义）----

function enabledSet(): Set<string> {
  const allCats = new Set(CATS.map((c) => c[0]))
  const only = process.env.SF_ONLY
  if (only) {
    return new Set(only.split(",").map((s) => s.trim()).filter((c) => allCats.has(c)))
  }
  const skip = new Set((process.env.SF_SKIP || "").split(",").map((s) => s.trim()))
  return new Set([...allCats].filter((c) => !skip.has(c)))
}

// 从占位符文本（新格式 {{KIND_hash10}} 或旧格式 [KIND_n]）提取类别名，无法识别时回退 SECRET。
function tokenKind(tok: string): string {
  const m = /^\{\{([A-Z][A-Z0-9]*)_[a-z2-7]{10}\}\}$/.exec(tok || "") || /^\[([A-Z][A-Z0-9]*)_\d+\]$/.exec(tok || "")
  return m ? m[1] : "SECRET"
}

// 按 sess.taken spans 重建原文并分配确定性占位符 {{KIND_hash10}}：同值恒同占位符，跨批次/跨进程稳定，
// 再做一次全局唯一性复核；不再维护全局递增编号（旧格式仅兼容还原）。
// boundaries：各 slot 在 original 中的区间。可跨行的规则（PEM、JSON 数组值等）会把 slot 间分隔符
// 整体吞进 span → 拆回时分段数错乱触发 fail-closed 误阻断；传 boundaries 时把跨界 span 裁到各 slot
// 区间内：分隔符必然存活，各子区间作为独立值掩码/映射/还原。
function renumber(sess: Session, original: string, boundaries?: Array<[number, number]>): { out: string; mapping: Record<string, string> } {
  const { tok2val } = scanMaps()
  const newMapping: Record<string, string> = {}
  const spans: Array<[number, number, string | undefined]> = sess.taken.flatMap(([s, e]) => {
    const oldTok = sess.mapping[original.slice(s, e)]
    if (!boundaries) return [[s, e, oldTok]] as Array<[number, number, string | undefined]>
    return boundaries
      .filter(([bs, be]) => bs < e && s < be)  // 与该 slot 区间相交的子区间（不含区间外的分隔符）
      .map(([bs, be]) => [Math.max(s, bs), Math.min(e, be), oldTok] as [number, number, string | undefined])
  })
  const valTok: Record<string, string> = {}
  // 批次内 + 磁盘已有映射统一查重，极稀有哈希碰撞时加盐（与 proxy renumberGlobal 一致）；
  // 旧格式映射只用于入站还原，新出站始终按新类别确定性生成
  const claimed: Record<string, string> = {}
  for (const [t, v] of tok2val) claimed[t] = v
  const segs = spans.map(([s, e, oldTok]) => {
    const val = original.slice(s, e)
    let newTok = valTok[val]
    if (!newTok) {
      const k = tokenKind(oldTok || "")
      newTok = makeToken(k, val)
      let salt = 1
      while (claimed[newTok] !== undefined && claimed[newTok] !== val) newTok = makeToken(k, val + "\0" + salt++)
      claimed[newTok] = val
      valTok[val] = newTok
    }
    newMapping[val] = newTok
    return [s, e, newTok] as [number, number, string]
  }).sort((a, b) => b[0] - a[0])  // 倒序插入：从后往前 splice 不影响前面的偏移
  let out = original
  for (const [s, e, tok] of segs) out = out.slice(0, s) + tok + out.slice(e)
  return { out, mapping: newMapping }
}

// ---- 批量掩码：与旧版插件同款 拼装-掩码-拆回 语义（sep 可注入便于测试）----

function maskBatch(slots: Slot[], sep: string = makeSep()): void {
  if (!slots.length) return
  // sep 两端必须带换行：避免相邻 slot 内容粘成同一个词导致 \b 边界失效
  const glue = "\n" + sep + "\n"
  const parts = slots.map((s) => s.get())
  const joined = parts.join(glue)
  // 各 slot 在 joined 中的区间（分隔符不在其中）——可跨行规则（PEM/JSON 数组值）误吞分隔符时供 renumber 裁界
  const boundaries: Array<[number, number]> = []
  let off = 0
  for (const p of parts) { boundaries.push([off, off + p.length]); off += p.length + glue.length }
  const { sess } = maskText(joined, enabledSet(), true)
  // 插件层重编号到全局唯一（修 system/messages 同号冲突）；maskText 的 out 丢弃，
  // 由 renumber 从原文 + taken spans 重建（避免字符串 replace 误伤旧字面 token）
  const { out, mapping } = renumber(sess, joined, boundaries)
  if (Object.keys(mapping).length) saveMap(mapping, out)
  const pieces = out.split(glue)
  if (pieces.length !== slots.length) {
    throw new Error(`[sensitive-filter] 分段数不匹配 ${pieces.length}/${slots.length}，阻断发送(fail-closed)`)
  }
  slots.forEach((s, i) => s.set(pieces[i]))
}

// ================================================================
// 插件
// ================================================================

const SensitiveFilterPlugin: Plugin = async ({ client }) => {
  if (process.env.SF_OFF === "1") return {}

  return {
    "experimental.chat.messages.transform": async (_input, output) => {
      const slots: Slot[] = []
      for (const m of output.messages) for (const p of m.parts) collectPartSlots(p, slots)
      maskBatch(slots)
    },
    "experimental.chat.system.transform": async (_input, output) => {
      const slots: Slot[] = []
      output.system.forEach((s, i) => {
        if (typeof s === "string") {
          slots.push({ get: () => output.system[i], set: (v) => { output.system[i] = v } })
        }
      })
      maskBatch(slots)
      output.system.push(SF_INSTRUCTION)
    },
    "tool.execute.before": async (_input, output) => {
      deepRehydrate(output.args) // 模型回显占位符 → 执行前还原真值
    },
    "experimental.text.complete": async (_input, output) => {
      if (typeof output.text === "string") output.text = rehydrate(output.text)
    },
    event: async ({ event }) => {
      // summarize 生成的 title 基于脱敏上下文，占位符字面量会原样入库并在 UI 展示；
      // title 不经过 tool.execute.before / text.complete —— 在此还原后回写。
      // 幂等：还原无变化（映射缺失）或已无占位符时不回写，session.update 触发的
      // 再次 session.updated 会因 title 无占位符直接返回，不会成环。
      if (event.type !== "session.updated") return
      const info = event.properties.info
      if (typeof info?.title !== "string" || !TOKEN_HAS.test(info.title)) return
      const fixed = rehydrate(info.title)
      if (fixed === info.title) return
      try {
        await client.session.update({ path: { id: info.id }, body: { title: fixed } })
      } catch (e) {
        console.error(`[sensitive-filter] 会话 title 还原回写失败: ${e}`)
      }
    },
  }
}

// 测试接口与内部实现的暴露统一放在下面的 default 对象上（Object.assign），
// 函数本身不再挂属性（V1 只调 server() 取返回值，不读函数属性）。

// ================================================================
// V2 适配（opencode v2 新插件 API；V1 走 server() 原逻辑，互不干扰）
// 映射（官方迁移表）：
//   experimental.chat.messages/system.transform → ctx.session.hook("context"/"compaction"/"generate"/"title")，改 event.system/event.messages
//   tool.execute.before → ctx.tool.hook("execute.before")
//   experimental.text.complete（无直接对应）→ ctx.session.hook("http.response")，SSE/JSON 原文替换还原
//   event session.renamed → ctx.event.subscribe + ctx.session.update 回写 title（rename 仅作兜底，2.0.x 无此方法）
// 说明：V2 Message 用 content 数组（V1 用 parts），system 用 {type:"text",text} 对象（V1 用 string）；
//   以下收集器两种形状都处理。核心掩码复用同一 maskBatch（拼装-掩码-拆回 + saveMap + fail-closed）。
// ================================================================

function collectV2PartSlot(p: any, slots: Slot[]): void {
  if (!p || typeof p !== "object") return
  const t = (p as any).type
  // V1 + V2 文本类：text / reasoning（reasoning 只动 text，encrypted 不动）
  if ((t === "text" || t === "reasoning") && typeof (p as any).text === "string") {
    slots.push({ get: () => p.text, set: (v) => { p.text = v } })
    return
  }
  // V2 compaction：text（encrypted 不动；null 跳过）
  if (t === "compaction" && typeof (p as any).text === "string") {
    slots.push({ get: () => p.text, set: (v) => { p.text = v } })
    return
  }
  // V1 subtask prompt
  if (t === "subtask" && typeof (p as any).prompt === "string") {
    slots.push({ get: () => p.prompt, set: (v) => { p.prompt = v } })
    return
  }
  // V1 tool state（output/error/raw/input JSON；fail-closed 语义复用）
  if (t === "tool" && (p as any).state && typeof (p as any).state === "object") {
    collectPartSlots(p, slots)
    return
  }
  // V2 tool-call：input 未知 JSON（string 直接槽；对象 JSON 槽，解析失败则 sf_masked 占位 fail-closed）
  if (t === "tool-call" && "input" in p) {
    if (typeof (p as any).input === "string") {
      slots.push({ get: () => p.input, set: (v) => { p.input = v } })
    } else if ((p as any).input && typeof (p as any).input === "object") {
      slots.push({
        get: () => JSON.stringify((p as any).input),
        set: (v) => {
          try {
            const o = JSON.parse(v)
            if (o && typeof o === "object") (p as any).input = o
            else (p as any).input = { sf_masked: true }
          } catch {
            (p as any).input = { sf_masked: true }
          }
        },
      })
    }
    return
  }
  // V2 tool-result：result.value（string 直接槽；content 数组逐条文本；对象 JSON 槽）
  if (t === "tool-result" && (p as any).result && typeof (p as any).result === "object") {
    const r: any = (p as any).result
    if (typeof r.value === "string") {
      slots.push({ get: () => r.value, set: (v) => { r.value = v } })
    } else if (Array.isArray(r.value)) {
      for (const item of r.value) {
        if (item && typeof item === "object" && typeof (item as any).text === "string") {
          slots.push({ get: () => (item as any).text, set: (v) => { (item as any).text = v } })
        }
      }
    } else if (r.value && typeof r.value === "object") {
      slots.push({
        get: () => JSON.stringify(r.value),
        set: (v) => {
          try { r.value = JSON.parse(v) } catch { r.value = { sf_masked: true } }
        },
      })
    }
    return
  }
  // 兜底：带 text 字符串字段的未知 part（media/file 含 url/uri 的不动，避免误改引用）
  if (typeof (p as any).text === "string" && t !== "media" && t !== "file") {
    slots.push({ get: () => p.text, set: (v) => { p.text = v } })
  }
}

function collectV2ContextSlots(event: any, slots: Slot[]): void {
  const sys = (event as any)?.system
  if (Array.isArray(sys)) {
    sys.forEach((s: any, i: number) => {
      if (typeof s === "string") {
        slots.push({ get: () => sys[i], set: (v) => { sys[i] = v } })
      } else if (s && typeof s === "object" && typeof s.text === "string") {
        slots.push({ get: () => s.text, set: (v) => { s.text = v } })
      }
    })
  }
  const msgs = (event as any)?.messages
  if (Array.isArray(msgs)) {
    for (const m of msgs) {
      if (!m || typeof m !== "object") continue
      if (Array.isArray((m as any).parts)) {
        for (const p of (m as any).parts) collectV2PartSlot(p, slots)
        continue
      }
      if (Array.isArray((m as any).content)) {
        for (const p of (m as any).content) collectV2PartSlot(p, slots)
        continue
      }
      if (typeof (m as any).content === "string") {
        const mm: any = m
        slots.push({ get: () => mm.content, set: (v) => { mm.content = v } })
      } else if (typeof (m as any).text === "string") {
        const mm: any = m
        slots.push({ get: () => mm.text, set: (v) => { mm.text = v } })
      }
    }
  }
}

function maskV2Event(event: any): void {
  const slots: Slot[] = []
  collectV2ContextSlots(event, slots)
  maskBatch(slots)
  // 占位符指令注入（对齐 V1 system.transform 尾部 push；V2 system 为对象数组时推对象）
  try {
    const sys = (event as any)?.system
    if (Array.isArray(sys)) {
      if (sys.some((s: any) => typeof s === "string")) (sys as any[]).push(SF_INSTRUCTION)
      else (sys as any[]).push({ type: "text", text: SF_INSTRUCTION })
    }
  } catch { /* 指令注入失败不阻断掩码主路径 */ }
}

// V2 工具参数还原。
// 注意：V2 事件里的 input 常是 Effect 的只读(immutable)结构，就地改写会抛
// "Attempted to assign to readonly property"。策略：
//   1) 无占位符直接跳过（绝大多数工具零开销、零副作用）
//   2) 先试就地还原；只读则整体替换为「还原后的深拷贝」
//   3) 仍失败只告警不抛出——还原失败只会让工具拿到占位符（过度脱敏，不泄密），
//      若在此抛出会把全部工具调用阻断，代价远大于收益
function isPlainObject(v: any): boolean {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false
  const c = (v as any).constructor
  return c === Object || c === undefined
}

function hasToken(v: any, depth = 0): boolean {
  if (v == null || depth > 8) return false
  if (typeof v === "string") return TOKEN_HAS.test(v)
  if (Array.isArray(v)) return v.some((x) => hasToken(x, depth + 1))
  if (isPlainObject(v)) return Object.keys(v).some((k) => hasToken(v[k], depth + 1))
  return false
}

function deepRehydrateClone(v: any): any {
  if (typeof v === "string") return rehydrate(v)
  if (Array.isArray(v)) return v.map((x) => deepRehydrateClone(x))
  if (isPlainObject(v)) {
    const o: Record<string, any> = {}
    for (const k of Object.keys(v)) o[k] = deepRehydrateClone(v[k])
    return o
  }
  return v // 非普通对象（类实例/Date 等）原样返回，避免破坏结构
}

async function rehydrateToolEventV2(event: any): Promise<void> {
  try {
    if (!event || typeof event !== "object") return
    // get/set 成对，避免 targets 与 current 下标错位（input 缺失时 args 会被跳过）
    const slots: Array<{ get: () => any; set: (v: any) => void }> = []
    if (event.input !== undefined) slots.push({ get: () => event.input, set: (v) => { event.input = v } })
    // 以下两个是 V1 时代/防御性字段；V2(2.0.x) 的工具钩子只给 event.input
    if (event.args !== undefined) slots.push({ get: () => event.args, set: (v) => { event.args = v } })
    if (event.output && typeof event.output === "object" && (event.output as any).args !== undefined) {
      slots.push({ get: () => (event.output as any).args, set: (v) => { (event.output as any).args = v } })
    }
    for (const slot of slots) {
      const val = slot.get()
      if (val === undefined || !hasToken(val)) continue
      try {
        deepRehydrate(val) // 就地（V1 同语义；V2 若可变则最省事）
      } catch {
        try {
          slot.set(deepRehydrateClone(val)) // 只读：整体替换为还原副本
        } catch (e2) {
          console.error(`[sensitive-filter] 工具参数还原跳过（结构只读）: ${e2}`)
        }
      }
    }
  } catch (e) {
    console.error(`[sensitive-filter] 工具参数还原跳过: ${e}`)
  }
}

// ================================================================
// V2 流式(SSE)还原
//
// 为什么不能「整段缓冲」：会破坏逐 token 输出。
// 为什么不能在原文上做字符串替换：① 真值可能含换行/引号/反斜杠，插进 JSON 字符串会破坏转义；
//   ② 流式下占位符几乎必然被切成多个 delta（一个占位符是多个 token），两半在原文里被 JSON
//   帧框隔开（形如 …"[SEC"}}] 换行 data: {…"RET_1]"…），正则永远匹配不上。
//
// 做法：按 SSE 帧解析 → JSON.parse → 逐字符串字段替换 → JSON.stringify 回写（转义交给序列化）。
//   跨帧撕裂用「扣帧」处理：某帧字段值以「疑似未完成的占位符前缀」结尾时，该帧暂不发出，
//   等下一帧同路径续上后拼接还原；仍不完整则继续扣。流结束时被扣帧连同半截文本原样冲出（不丢字节）。
//   正常回复里只有极少数帧会被扣（延迟约一个 delta），其余立即透传。
// ================================================================

// 占位符前缀：新格式 {{KIND_...（双花括号 + 字母/数字/下划线）或旧格式 [KIND_...（左方括号 + 大写/数字/下划线）
// 需宽松到能匹配「分类名被切开」的前缀（如 {{SEC、{{SECRET_ab），否则跨帧撕裂识别不出来；
// SSE_MAX_TAIL 保证不会长期扣住普通文本（超过即释放）。
const SSE_PARTIAL = /\[[A-Z0-9_]{0,32}$/
// 新格式合法前缀：{{ + 可选空白 + 字母/数字/下划线 + 可选「空白 + 单个 }」+ 可选尾随空白。
// 允许末尾单个 } 以接住 }} 被帧边界拆成两半（如 {{HOST_xxx} + }）；完整 {{...}} 不匹配。
const SSE_PARTIAL_NEW = /^\{\{\s*[A-Za-z0-9_]*\s*\}?\s*$/
const SSE_MAX_TAIL = 32            // 半截占位符的最大长度（超过就不可能是占位符前缀，立即释放）
const SSE_MAX_BUF = 4 * 1024 * 1024 // 单流缓冲上限，超限直接透传（防无界增长）

// 值尾部是"疑似未完成的占位符前缀"时返回其长度（扣留多少），否则 0
function ssePartialLen(s: string): number {
  // 新格式：从最后一个 "{{" 起未出现 "}}" 且仍是合法前缀
  const lb = s.lastIndexOf("{{")
  if (lb >= 0 && s.length - lb <= SSE_MAX_TAIL && s.indexOf("}}", lb) < 0 && SSE_PARTIAL_NEW.test(s.slice(lb))) return s.length - lb
  // 旧格式：从最后一个 "[" 起未出现 "]"
  const li = s.lastIndexOf("[")
  if (li >= 0 && s.length - li <= SSE_MAX_TAIL && s.indexOf("]", li) < 0 && SSE_PARTIAL.test(s.slice(li))) return s.length - li
  // 末尾单个 "{"：可能是 "{{" 的前半，下一帧续上（只检查当前尾部，不受前文已有 "}}" 影响）
  if (s.endsWith("{")) return 1
  return 0
}

// 帧内是否可能出现占位符/半截占位符：快速路径用（其余帧逐字节透传）
function frameMayHaveToken(frame: string): boolean {
  if (frame.indexOf("[") >= 0 || frame.indexOf("{{") >= 0) return true
  // JSON 字符串值以单个 "{" 结尾（如 "content":"abc{"）→ 下一帧可能续上 "{"
  return /\{"\s*[,}\]]/.test(frame)
}

function walkStrings(node: any, cb: (v: string, path: string[]) => string, path: string[] = []): void {
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const v = node[i]
      if (typeof v === "string") node[i] = cb(v, [...path, String(i)])
      else if (v && typeof v === "object") walkStrings(v, cb, [...path, String(i)])
    }
    return
  }
  if (node && typeof node === "object") {
    for (const k of Object.keys(node)) {
      const v = node[k]
      if (typeof v === "string") node[k] = cb(v, [...path, k])
      else if (v && typeof v === "object") walkStrings(v, cb, [...path, k])
    }
  }
}

function getAtPath(obj: any, path: string[]): any {
  let cur = obj
  for (const k of path) { if (cur == null) return undefined; cur = cur[k] }
  return cur
}

function setAtPath(obj: any, path: string[], val: string): void {
  let cur = obj
  for (let i = 0; i < path.length - 1; i++) {
    if (cur == null) return
    cur = cur[path[i]]
  }
  if (cur != null && typeof cur === "object") cur[path[path.length - 1]] = val
}

// 单 data 行的 JSON 帧才处理；结束哨兵/多 data 行/非 JSON → 原样透传
// 行尾先统一去掉 \r（JSON 字符串里的裸 CR 非法，只能是行结束符），重建时统一用 \n
function sseParseFrame(frame: string): { obj: any; lines: string[]; lineIndex: number } | null {
  const lines = frame.replace(/\r/g, "").split("\n")
  let lineIndex = -1
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith("data:")) continue
    if (lineIndex >= 0) return null // 多 data 行（少见）不处理，保证不破坏语义
    lineIndex = i
  }
  if (lineIndex < 0) return null
  const payload = lines[lineIndex].slice(5).trim()
  if (!payload || payload === "[DONE]") return null
  let obj: any
  try { obj = JSON.parse(payload) } catch { return null }
  if (!obj || typeof obj !== "object") return null
  return { obj, lines, lineIndex }
}

function sseBuildFrame(lines: string[], lineIndex: number, obj: any): string {
  const out = lines.slice()
  out[lineIndex] = "data: " + JSON.stringify(obj)
  return out.join("\n")
}

// 待续槽：按「逻辑输出标识 + 字符串字段路径」隔离保存。逻辑输出标识取响应中的 item_id/output_index/
// content_index（Responses 事件）或 choices[i].index（Chat Completions）；缺失时退化为公共槽 ""。
type SsePartialSlot = { path: string[]; slot: string; head: string; partial: string }
type SseHeldFrame = { obj: any; lines: string[]; lineIndex: number; partials: SsePartialSlot[] }

function sseSlotKey(obj: any, path: string[]): string {
  const top = path[0]
  if (top === "choices" && Array.isArray(obj?.choices)) {
    const idx = obj.choices[Number(path[1])]?.index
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
function sseIsDelta(obj: any, path: string[]): boolean {
  if (Array.isArray(obj?.choices)) {
    const ch = obj.choices[Number(path[1])]
    return !!(ch && ch.delta && typeof ch.delta === "object")
  }
  if (typeof obj?.type === "string") return obj.type.includes("delta")
  return true
}

// 保活/心跳帧（Anthropic ping、空 choices 心跳等）：直接透传，不触发待续帧释放，也不登记待续
function sseIsKeepAlive(obj: any): boolean {
  if (obj?.type === "ping") return true
  if (Array.isArray(obj?.choices) && obj.choices.length === 0) return true
  return false
}

// 整帧是否可能续接待续槽：Chat 只要有 choices[i].delta 对象即可（即使同帧带 finish_reason 也先尝试续接）；
// Responses/Anthropic 仅 type 含 delta 的帧可续接。非续接帧（*.done、response.completed 等）走释放路径。
function sseFrameMayContinue(obj: any): boolean {
  if (Array.isArray(obj?.choices)) {
    for (const ch of obj.choices) {
      if (ch && typeof ch === "object" && ch.delta && typeof ch.delta === "object") return true
    }
    return false
  }
  if (typeof obj?.type === "string") return obj.type.includes("delta")
  return true // 无 type 的裸 JSON 流按路径续接
}

// 整帧是否宣告结束：Chat choices[i].finish_reason 非空
function sseFrameFinishes(obj: any): boolean {
  if (!Array.isArray(obj?.choices)) return false
  for (const ch of obj.choices) {
    if (ch && typeof ch === "object" && ch.finish_reason !== undefined && ch.finish_reason !== null) return true
  }
  return false
}

// 流式还原器（纯字符串进出，便于单测；不依赖流 API）
class SseRehydrator {
  private pending = ""
  private held: SseHeldFrame[] = []
  rewrites = 0

  // 推入一段已解码文本，返回"现在可以安全发出去"的文本
  push(chunk: string): string {
    this.pending += chunk
    if (this.pending.length > SSE_MAX_BUF) {
      const all = this.pending
      this.pending = ""
      return this.releaseAll() + all // 超限：已扣帧吐出 + 其余原样透传
    }
    let out = ""
    // 帧边界兼容 LF 与 CRLF：反向代理/网关可能把换行规范成 CRLF，只认空行分隔会导致
    // 一帧都切不出来（整段缓冲到流结束才吐 + 完全不还原）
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

  // 流结束：被扣帧与残帧一并冲出，保证不丢字节
  flush(): string {
    const rest = this.pending
    this.pending = ""
    // onFrame 可能又扣下 rest（rest 自身以半截占位符结尾），故最后再 release 一次
    return (rest ? this.onFrame(rest) : "") + this.releaseAll()
  }

  // 还原全部字符串字段后按原帧结构回写
  private rebuild(lines: string[], lineIndex: number, obj: any): string {
    walkStrings(obj, (v) => {
      const r = rehydrate(v)
      if (r !== v) this.rewrites++
      return r
    })
    return sseBuildFrame(lines, lineIndex, obj)
  }

  private releaseAll(): string {
    const hs = this.held
    this.held = []
    let out = ""
    for (const f of hs) {
      for (const h of f.partials) setAtPath(f.obj, h.path, h.head + h.partial)
      out += this.rebuild(f.lines, f.lineIndex, f.obj)
    }
    return out
  }

  // 找一帧中所有以"疑似未完成占位符前缀"结尾的字符串字段
  private findAllPartials(obj: any): SsePartialSlot[] {
    const list: SsePartialSlot[] = []
    walkStrings(obj, (v, path) => {
      const pl = ssePartialLen(v)
      if (pl > 0) list.push({ path, slot: sseSlotKey(obj, path), head: v.slice(0, v.length - pl), partial: v.slice(v.length - pl) })
      return v
    })
    return list
  }

  private onFrame(frame: string): string {
    // 快速路径：无被扣帧且帧内没有左方括号/双花括号 → 不可能含占位符，逐字节透传
    if (!this.held.length && !frameMayHaveToken(frame)) return frame
    const p = sseParseFrame(frame)
    if (!p) return this.releaseAll() + frame // 非 JSON 帧（结束哨兵/event 行等）：先冲出被扣帧再原样透传
    const obj = p.obj
    const keyOf = (slot: string, path: string[]) => slot + "|" + JSON.stringify(path)
    const curPartials = new Map<string, SsePartialSlot>()
    let out = ""

    // 保活帧：直接透传，不打断也不释放被扣帧（ping 与待续帧无顺序语义）
    if (sseIsKeepAlive(obj)) return this.rebuild(p.lines, p.lineIndex, obj)

    // 不可续接的非增量帧（*.done、response.completed 等）：先释放全部被扣帧再处理当前帧，且当前帧不登记待续
    const canContinue = sseFrameMayContinue(obj)
    if (!canContinue) {
      out += this.releaseAll()
      return out + this.rebuild(p.lines, p.lineIndex, obj)
    }

    // 1) 处理已有待续帧：按逻辑输出标识匹配。同槽增量 → 拼接；其它输出交错 → 保持待续。
    //    同帧带 finish_reason 的 Chat 帧仍先尝试续接（部分网关把最后一段内容与 finish_reason 放同一帧）。
    const kept: SseHeldFrame[] = []
    for (const f of this.held) {
      const remaining: SsePartialSlot[] = []
      for (const h of f.partials) {
        const frameSlot = sseSlotKey(obj, h.path)
        if (frameSlot !== h.slot) { remaining.push(h); continue }
        const cur = getAtPath(obj, h.path)
        if (typeof cur !== "string") { remaining.push(h); continue } // 本帧同槽但无该字段（如 content/reasoning 交错）：继续等待
        setAtPath(f.obj, h.path, h.head) // 旧帧只保留已完整的前缀部分
        if (!sseIsDelta(obj, h.path)) {
          setAtPath(f.obj, h.path, h.head + h.partial) // 非续接字段：半截文本原样放回旧帧，不丢字节
          continue
        }
        const combined = h.partial + cur
        const pl = ssePartialLen(combined)
        if (pl > 0) {
          const head = combined.slice(0, combined.length - pl)
          const np: SsePartialSlot = { path: h.path, slot: h.slot, head, partial: combined.slice(combined.length - pl) }
          curPartials.set(keyOf(np.slot, np.path), np)
          setAtPath(obj, h.path, head)
        } else {
          // 只写回 combined，由 rebuild() 统一 rehydrate 一次
          setAtPath(obj, h.path, combined)
        }
      }
      if (remaining.length) kept.push({ obj: f.obj, lines: f.lines, lineIndex: f.lineIndex, partials: remaining })
      else out += this.rebuild(f.lines, f.lineIndex, f.obj)
    }

    // 同帧带 finish_reason：本帧是结束帧，不再登记新的待续；先放出已扣帧（含本帧被续接完成的）与其余被扣帧，再发本帧
    const finishing = sseFrameFinishes(obj)
    if (finishing) {
      for (const f of kept) {
        for (const h of f.partials) setAtPath(f.obj, h.path, h.head + h.partial)
        out += this.rebuild(f.lines, f.lineIndex, f.obj)
      }
      // 本帧仍为半截的字段放回原值（不丢字节，不再等待续接）
      for (const cp of curPartials.values()) setAtPath(obj, cp.path, cp.head + cp.partial)
      this.held = []
      return out + this.rebuild(p.lines, p.lineIndex, obj)
    }

    // 2) 当前帧中其它字段若出现新的半截前缀（未被上面续接的），按槽登记
    for (const t of this.findAllPartials(obj)) {
      const k = keyOf(t.slot, t.path)
      if (curPartials.has(k)) continue
      setAtPath(obj, t.path, t.head)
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

// 把 ReadableStream 逐块过 SseRehydrator；任何异常都不向外抛（不污染回复）：
// 能读到多少就冲出多少，上游中断后剩余字节随之丢弃（已缓冲部分不丢）。
// 注意：必须用 start 里的读循环，不能用 pull——pull 若本次未 enqueue（例如首块不含完整帧）会被判定无进展，
// 在部分运行时不再重入，流会永久停住（实测）。
function sseRehydrateStream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
  const reader = body.getReader()
  const dec = new TextDecoder()
  const enc = new TextEncoder()
  const r = new SseRehydrator()
  return new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        for (;;) {
          const { done, value } = await reader.read()
          if (done) break
          const out = r.push(dec.decode(value, { stream: true }))
          if (out) controller.enqueue(enc.encode(out))
        }
        const buffered = dec.decode()
        let tail = buffered ? r.push(buffered) : ""
        tail += r.flush()
        if (tail) controller.enqueue(enc.encode(tail))
      } catch (e) {
        // 上游流中断（ECONNRESET 等）后 reader 已进入错误态，再 read() 只会立刻抛同一个异常，
        // 剩余字节无从读取；此处把已缓冲内容照常冲出，尽量少丢，且绝不把异常抛给调用方
        console.error(`[sensitive-filter] SSE 还原中断，已缓冲内容照常冲出: ${e}`)
        try {
          const buffered = dec.decode()
          let tail = buffered ? r.push(buffered) : ""
          tail += r.flush()
          if (tail) controller.enqueue(enc.encode(tail))
        } catch { /* ignore */ }
      }
      try { controller.close() } catch { /* ignore */ }
    },
    cancel(reason) { try { void reader.cancel(reason) } catch { /* ignore */ } },
  })
}

async function rehydrateHttpResponseV2(event: any): Promise<void> {
  try {
    const res = event?.response
    if (!res) return
    let ct = ""
    try { ct = res.headers?.get?.("content-type") ?? "" } catch { ct = "" }
    if (/^(image|audio|video)\//i.test(ct) || /octet-stream/i.test(ct)) return
    // 流式(SSE)：逐帧 JSON 还原 + 跨帧扣帧（见上方说明）；SF_SSE_REHYDRATE=0 可整段放行
    if (/text\/event-stream/i.test(ct)) {
      if (process.env.SF_SSE_REHYDRATE === "0" || !res.body) return
      const hs = new Headers(res.headers)
      hs.delete("content-length")
      hs.delete("content-encoding")
      hs.delete("transfer-encoding")
      event.response = new Response(sseRehydrateStream(res.body), {
        status: res.status, statusText: res.statusText, headers: hs,
      })
      return
    }
    let txt = ""
    try { txt = await res.clone().text() } catch { return }
    if (!txt || !TOKEN_HAS.test(txt)) return
    // JSON 响应：先解析再递归还原字符串字段，最后由 JSON.stringify 统一转义（真值含换行/引号/反斜杠也安全）；
    // 普通文本响应才走原文替换。解析失败按普通文本兜底。
    let fixed: string
    if (/json/i.test(ct)) {
      try {
        const data = JSON.parse(txt)
        fixed = JSON.stringify(deepRehydrate(data))
      } catch {
        fixed = rehydrate(txt)
      }
    } else {
      fixed = rehydrate(txt)
    }
    if (fixed === txt) return
    // 还原后 body 长度变了：必须剔除 content-length，否则客户端按旧长度截断/挂起。
    // res.text() 返回的是已解码文本，若原响应带 content-encoding(gzip/br) 还留着该头，
    // 客户端会对明文再做一次 gunzip → 直接损坏。transfer-encoding 同理不能带。
    const h = new Headers(res.headers)
    h.delete("content-length")
    h.delete("content-encoding")
    h.delete("transfer-encoding")
    event.response = new Response(fixed, { status: res.status, statusText: res.statusText, headers: h })
  } catch (e) {
    console.error(`[sensitive-filter] http.response 还原跳过: ${e}`)
  }
}

// V2 会话标题还原。
// v2.15 原生事件是 `session.renamed`，体为平铺 `data:{ sessionID, title }`（无 properties/info 包装）；
// `session.updated` + `properties.info` 是 SessionV1 兼容层的形态，V2 不触发——两条都接，兜底无害。
// 回写用 ctx.session.update({ sessionID, title })（v2.15 校验过该方法存在，内部转 rename）。
function setupTitleWatcherV2(ctx: any, controller: AbortController): void {
  const restoreTitle = async (rawTitle: unknown, rawSessionID: unknown) => {
    if (typeof rawTitle !== "string" || !TOKEN_HAS.test(rawTitle)) return
    const fixed = rehydrate(rawTitle)
    // 空标题会被服务端当作"重新生成标题"（session.update 处理器里 title 为空即 generate），必须挡
    if (!fixed || fixed === rawTitle) return
    if (!rawSessionID) return
    const sessionID = rawSessionID
    const attempts = [
      () => ctx.session.update({ sessionID, title: fixed }),  // 2.0.x 插件上下文（已核实存在）
      () => ctx.session.rename({ sessionID, title: fixed }),  // 较新 V2 文档的命名
    ]
    for (const call of attempts) {
      try { await call(); return } catch { /* 试下一种形态 */ }
    }
    console.error("[sensitive-filter] 会话 title 还原回写失败：update/rename 均不可用")
  }

  void (async () => {
    try {
      for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
        try {
          const type = (event as any)?.type
          if (type === "session.renamed") {
            const d = (event as any)?.data
            await restoreTitle(d?.title, d?.sessionID ?? (event as any)?.sessionID)
          } else if (type === "session.updated") {
            const info = (event as any)?.properties?.info ?? (event as any)?.info
            await restoreTitle(info?.title, info?.id ?? info?.sessionID ?? (event as any)?.sessionID)
          }
        } catch { /* 单事件异常不中断订阅 */ }
      }
    } catch { /* abort/断开时退出 */ }
  })()
}

async function setupV2(ctx: any): Promise<() => void> {
  if (process.env.SF_OFF === "1") return () => {}
  const mask = (event: any) => {
    try {
      maskV2Event(event)
    } catch (e) {
      throw new Error(`[sensitive-filter] 掩码失败，已阻断发送(fail-closed): ${e}`)
    }
  }
  await ctx.session.hook("context", mask)
  try { await ctx.session.hook("compaction", mask) } catch { /* 旧 V2 无该 kind 则跳过 */ }
  try { await ctx.session.hook("generate", mask) } catch { /* 同上 */ }
  try { await ctx.session.hook("title", mask) } catch { /* 同上 */ }
  await ctx.tool.hook("execute.before", rehydrateToolEventV2)
  try {
    await ctx.session.hook("http.response", rehydrateHttpResponseV2)
  } catch (e) {
    console.error(`[sensitive-filter] http.response 钩子注册失败（回复占位符将保留原文）: ${e}`)
  }
  const controller = new AbortController()
  try { setupTitleWatcherV2(ctx, controller) } catch { /* 订阅失败不阻断主路径 */ }
  return () => { try { controller.abort() } catch { /* ignore */ } }
}

// 兼容导出：V1(>=1.18.29) 调 server() 走顶部 SensitiveFilterPlugin 原逻辑；V2 读 id/setup()。
// 不静态 import "@opencode/plugin"：V1 机器没装该包，静态 import 会导致 V1 加载失败；纯对象运行时零依赖。
// 测试接口（CATS/maskText/...）一并挂到 default 对象上，保持既有 bun test 的 default 解构可用。
export default Object.assign(
  {
    id: "sensitive-filter",
    setup: setupV2,
    server: SensitiveFilterPlugin,
  },
  {
    CATS,
    collectPartSlots,
    tokenLookup,
    rehydrate,
    deepRehydrate,
    maskText,
    saveMap,
    maskBatch,
    makeSep,
    renumber,
    SseRehydrator,
    sseRehydrateStream,
    sseSlotKey,
    makeToken,
    tokenKind,
    canonicalToken,
  },
)
