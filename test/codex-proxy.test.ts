// bun test: bun test test/codex-proxy.test.ts
// 测 codex/proxy.mjs：起 mock 上游（同进程随机端口）+ 代理子进程指向 mock。
// 断言：出站掩码 + instructions 注入 / 确定性编号 / SSE 跨 chunk 拆分还原 / JSON 递归还原 / SF_SKIP。
// 注意：占位符一律运行时拼接（T 助手 / 字符串分段），源码不写字面真值，注释只用 [SECRET_n] 形（无数字）。
import { afterAll, afterEach, beforeEach, describe, expect, test } from "bun:test"
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { spawnSync } from "node:child_process"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createHash } from "node:crypto"
import { makeToken } from "../sensitive-filter.mjs"

const ROOT = join(import.meta.dir, "..")
const PROXY = join(ROOT, "codex", "proxy.mjs")
const SF_INSTRUCTION = JSON.parse(readFileSync(join(ROOT, "opencode", "plugins", "sensitive-filter.ts"), "utf8")
  .match(/const SF_INSTRUCTION =\s*("[^"\r\n]*")/)[1])
const HOST = "local" + "host" // 本机回环（源码不写字面 IP，防会话插件改写）

const enc = new TextEncoder()
const T = (c, n) => "[" + c + "_" + n + "]"

// 合成假样本（非真实 token 格式）
const SK_KEY = "sk-" + "AbCdEf" + "0123456789AbCdEf0123456789"
const REAL_PHONE = "1390000" + "0001"
const REAL_MAIL = "user" + "@" + "example" + ".com"
const SOCKS_VAL = "socks5://" + "user1:pass1" + "@" + HOST // 掩码后 socks5://[SECRET_n]@HOST
const SSN_VAL = "sk-" + "ZzYyXxWv" + "9876543210AbCdEf9876543210" // 还原测试里 [SECRET_n] 映射到的真值

// 写一个既有格式的映射文件（供还原测试预置 [SECRET_n]/[PHONE_n] 映射）
function writeMap(dir, pairs) {
  const tokens = {}
  for (const [tok, val] of pairs) { tokens[tok] = val; tokens[val] = tok }
  writeFileSync(join(dir, "sensitive_filter_map_test.json"), JSON.stringify({
    source_sha256: createHash("sha256").update("x").digest("hex"),
    tokens,
  }), "utf8")
}

let procs = []
let maps = []
// 测试进程自身（makeToken）使用隔离密钥，不触碰系统临时目录里的真实密钥文件
const TEST_KEY_DIR = mkdtempSync(join(tmpdir(), "sf_proxy_key_"))
const TEST_KEY_FILE = join(TEST_KEY_DIR, "key")
writeFileSync(TEST_KEY_FILE, "a".repeat(64), "utf8")
let prevKeyFile: string | undefined
let prevMapDir: string | undefined
beforeEach(() => {
  prevKeyFile = process.env.SF_KEY_FILE
  prevMapDir = process.env.SF_MAP_DIR
  process.env.SF_KEY_FILE = TEST_KEY_FILE
  process.env.SF_MAP_DIR = TEST_KEY_DIR
})
afterEach(() => {
  if (prevKeyFile === undefined) delete process.env.SF_KEY_FILE
  else process.env.SF_KEY_FILE = prevKeyFile
  if (prevMapDir === undefined) delete process.env.SF_MAP_DIR
  else process.env.SF_MAP_DIR = prevMapDir
})
afterAll(() => {
  try { rmSync(TEST_KEY_DIR, { recursive: true, force: true }) } catch { /* ignore */ }
})
// Windows 下 bun 代理可能是经 shim 启动的子进程：只 kill 父进程会留下孤儿代理，必须按进程树终止
function killTree(p: any) {
  try {
    if (process.platform === "win32" && p && p.pid) {
      spawnSync("taskkill", ["/pid", String(p.pid), "/T", "/F"], { stdio: "ignore", timeout: 10000 })
      return
    }
  } catch { /* fallthrough */ }
  try { p.kill() } catch { /* ignore */ }
}
function cleanup() {
  for (const p of procs) killTree(p)
  procs = []
  for (const d of maps) { try { rmSync(d, { recursive: true, force: true }) } catch {} }
  maps = []
}
afterEach(cleanup)

// 子进程干净 env：剥离继承来的 SF_*（本机 .env 会被 bun 自动加载进测试进程，防其泄漏到子进程）
function cleanEnv(extra) {
  const env = {}
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith("SF_")) env[k] = v
  return { ...env, SF_KEY_FILE: TEST_KEY_FILE, ...extra }
}

// 临时树：复刻 sensitive-filter.mjs + codex/proxy.mjs（相对 import 成立），让代理读不到仓库根的 .env
function scaffoldProxy() {
  const d = mkdtempSync(join(tmpdir(), "sf_proxy_tree_"))
  maps.push(d)
  cpSync(join(ROOT, "sensitive-filter.mjs"), join(d, "sensitive-filter.mjs"))
  mkdirSync(join(d, "codex"))
  cpSync(PROXY, join(d, "codex", "proxy.mjs"))
  return d
}

// 起代理：临时树隔离环境；端口由内核分配（SF_PROXY_PORT=0）后从启动日志读回，避免"抢占-释放"端口竞态
function startProxy(upstreamUrl, env = {}) {
  const mapDir = mkdtempSync(join(tmpdir(), "sf_proxy_test_"))
  maps.push(mapDir)
  const tree = scaffoldProxy()
  const proc = Bun.spawn([process.execPath, join(tree, "codex", "proxy.mjs")], {
    cwd: tree,
    env: cleanEnv({ SF_PROXY_HOST: HOST, SF_PROXY_PORT: "0", SF_UPSTREAM: upstreamUrl, SF_MAP_DIR: mapDir, ...env }),
    stdout: "pipe",
    stderr: "pipe",
  })
  procs.push(proc)
  const errLog = []
  ;(async () => {
    const td = new TextDecoder()
    try { for await (const chunk of proc.stderr) errLog.push(td.decode(chunk)) } catch {}
  })()
  return (async () => {
    for (let i = 0; i < 120; i++) {
      if (proc.exitCode != null) throw new Error("proxy exited early: " + errLog.join(""))
      const m = /listening on (http:\/\/\S+)/.exec(errLog.join(""))
      if (m) return { url: m[1], mapDir, getErr: () => errLog.join("") }
      await Bun.sleep(50)
    }
    throw new Error("proxy not ready in time: " + errLog.join(""))
  })()
}

// mock 上游：记录收到的请求体，按场景返回 SSE / JSON
function startMock(onRequest) {
  const bodies = []
  const server = Bun.serve({
    hostname: HOST,
    port: 0,
    fetch: async (req) => {
      if (req.method === "GET") return new Response("ping")
      const raw = await req.text()
      bodies.push(raw)
      return onRequest(raw)
    },
  })
  return { url: `http://${HOST}:${server.port}`, bodies, stop: () => server.stop(true) }
}

describe("codex proxy", () => {
  test("(a) 出站掩码 + instructions 注入", async () => {
    const mock = startMock(() => Response.json({ ok: true }))
    const proxy = await startProxy(mock.url)

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer abc123" },
      body: JSON.stringify({
        model: "gpt-5-codex",
        instructions: "你是助手，帮我处理下面内容。",
        input: [
          { role: "user", content: [{ type: "input_text", text: "key=" + SK_KEY + " phone=" + REAL_PHONE + " mail=" + REAL_MAIL }] },
          { role: "user", content: [{ type: "input_text", text: SOCKS_VAL }] },
        ],
      }),
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true })
    expect(mock.bodies.length).toBe(1)

    const got = JSON.parse(mock.bodies[0])
    expect(got.instructions).toBe("你是助手，帮我处理下面内容。\n\n" + SF_INSTRUCTION)
    const allText = JSON.stringify(got)
    expect(allText).not.toContain(SK_KEY)
    expect(allText).not.toContain(REAL_PHONE)
    expect(allText).not.toContain(REAL_MAIL)
    expect(allText).not.toContain("user1:pass1")
    expect(allText).toContain(makeToken("SECRET", SK_KEY))
    expect(allText).toContain(makeToken("PHONE", REAL_PHONE))
    expect(allText).toContain(makeToken("EMAIL", REAL_MAIL))
    expect(allText).toContain("socks5://" + makeToken("SECRET", "user1:pass1") + "@" + HOST) // userinfo 单独掩、host 保留
    mock.stop()
  })

  test("(b) 同值二次请求占位符不变（确定性哈希）", async () => {
    const mock = startMock(() => Response.json({ ok: true }))
    const proxy = await startProxy(mock.url)

    const send = async (k) => {
      await fetch(proxy.url + "/v1/responses", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ input: [{ role: "user", content: [{ type: "input_text", text: k }] }] }),
      })
    }
    await send("auth=" + SK_KEY)
    expect(JSON.parse(mock.bodies[0]).instructions).toBe(SF_INSTRUCTION) // 无自定义指令也注入同一份说明
    const t1 = JSON.parse(mock.bodies[0]).input[0].content[0].text
    expect(t1).toContain(makeToken("SECRET", SK_KEY))

    // 第二次：同值 + 一个新值（SK_KEY 加后缀成新 secret 串）
    await send("auth=" + SK_KEY + " other=" + SK_KEY + "X1")
    const t2 = JSON.parse(mock.bodies[1]).input[0].content[0].text
    expect(t2).toContain(makeToken("SECRET", SK_KEY)) // 同值同占位符
    expect(t2).toContain(makeToken("SECRET", SK_KEY + "X1")) // 新值新占位符
    expect(makeToken("SECRET", SK_KEY + "X1")).not.toBe(makeToken("SECRET", SK_KEY))
    expect(t2).not.toContain(SK_KEY)
    mock.stop()
  })

  test("(c) SSE 流占位符跨 chunk 拆分还原、不丢字节（{{KIND_hash}} 与旧格式）", async () => {
    const tok = makeToken("SECRET", SSN_VAL)
    const legacy = T("SECRET", 1)
    const mock = startMock(() => {
      const sse = new ReadableStream({
        start(c) {
          const chunks = [
            "data: {\"text\":\"key is " + tok.slice(0, 5),
            tok.slice(5) + " legacy " + legacy.slice(0, 8),
            legacy.slice(8) + "\"}\n\ndata: {\"text\":\"done\"}\n\n",
          ]
          for (const x of chunks) c.enqueue(enc.encode(x))
          c.close()
        },
      })
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
    })
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[tok, SSN_VAL], [legacy, REAL_PHONE]])

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: "hi" }),
    })
    const out = await res.text()
    expect(out).toContain(SSN_VAL) // 新格式被还原为真值
    expect(out).toContain(REAL_PHONE) // 旧格式仍兼容还原
    expect(out).not.toContain(tok)
    expect(out).not.toContain(legacy)
    const expected = "data: {\"text\":\"key is " + SSN_VAL + " legacy " + REAL_PHONE + "\"}\n\ndata: {\"text\":\"done\"}\n\n"
    expect(out).toBe(expected) // 无丢字节/重复：逐字节拼全比对
    mock.stop()
  })

  test("(d) 普通 JSON 响应递归还原", async () => {
    const tokS = makeToken("SECRET", SSN_VAL)
    const tokP = makeToken("PHONE", REAL_PHONE)
    const mock = startMock(() =>
      Response.json({
        output: [{ content: [{ type: "output_text", text: "user=" + tokP + " done" }] }],
        meta: { nested: { deep: "token " + tokS } },
        untouched: "[" + "SECRET" + "_99] 不在映射中原样保留",
      }, { status: 200, headers: { "content-type": "application/json" } }))
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[tokS, SSN_VAL], [tokP, REAL_PHONE]])

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: "x" }),
    })
    const got = await res.json()
    expect(got.output[0].content[0].text).toBe("user=" + REAL_PHONE + " done")
    expect(got.meta.nested.deep).toBe("token " + SSN_VAL)
    expect(got.untouched).toBe("[" + "SECRET" + "_99] 不在映射中原样保留")
    mock.stop()
  })

  test("(e) SF_SKIP=secret 时对应值不被掩", async () => {
    const mock = startMock(() => Response.json({ ok: true }))
    const proxy = await startProxy(mock.url, { SF_SKIP: "secret" })

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: [{ role: "user", content: [{ type: "input_text", text: "key=" + SK_KEY + " phone=" + REAL_PHONE }] }] }),
    })
    expect(res.status).toBe(200)
    const got = JSON.parse(mock.bodies[0]).input[0].content[0].text
    expect(got).toContain(SK_KEY) // secret 类不掩
    expect(got).not.toContain(REAL_PHONE) // phone 仍掩
    mock.stop()
  })

  test("(f) SF_PROXY_DEBUG=1：常规日志带 mask/restore 计数，debug 输出掩码前后与还原前后", async () => {
    // mock 回显收到的（已掩码）body：还原层应把占位符还原回真值 → restore>0
    const mock = startMock((raw) => Response.json(JSON.parse(raw)))
    const proxy = await startProxy(mock.url, { SF_PROXY_DEBUG: "1" })

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: [{ role: "user", content: [{ type: "input_text", text: "key=" + SK_KEY + " phone=" + REAL_PHONE }] }] }),
    })
    expect(res.status).toBe(200)
    const sent = JSON.parse(mock.bodies[0]).input[0].content[0].text
    expect(sent).not.toContain(REAL_PHONE) // 出站已掩
    mock.stop()
    const err = proxy.getErr()
    expect(err).toContain("[SF-proxy:debug] req.body(before)") // 掩码前原文
    expect(err).toContain(REAL_PHONE) // before 里有明文（debug 设计如此）
    expect(err).toContain("[SF-proxy:debug] req.body(after)") // 掩码后实际发往上游
    expect(err).toContain("[SF-proxy:debug] res.json(before)")
    expect(err).toContain("[SF-proxy:debug] res.json(after)")
    expect(err).toMatch(/mask=[1-9]/) // 常规日志：掩了 1+ 处
    expect(err).toMatch(/restore=[1-9]/) // 常规日志：还原了 1+ 处
  })

  test("(g) SF_PROXY_LOGFILE：console.error 输出（含 debug）追加落盘", async () => {
    const logDir = mkdtempSync(join(tmpdir(), "sf_proxy_log_"))
    maps.push(logDir)
    const logFile = join(logDir, "proxy.log")
    const mock = startMock((raw) => Response.json(JSON.parse(raw)))
    const proxy = await startProxy(mock.url, { SF_PROXY_DEBUG: "1", SF_PROXY_LOGFILE: logFile })
    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: [{ role: "user", content: [{ type: "input_text", text: "key=" + SK_KEY }] }] }),
    })
    expect(res.status).toBe(200)
    await Bun.sleep(100) // 等最后一行访问日志刷进文件
    const log = readFileSync(logFile, "utf8")
    expect(log).toContain("listening on") // 启动行也进文件
    expect(log).toContain("[SF-proxy:debug] req.body(before)") // debug 明文进文件
    expect(log).toContain("[SF-proxy:debug] res.json(after)")
    expect(log).toMatch(/mask=[1-9]/) // 访问日志行进文件
    mock.stop()
  })

  test("(h) function_call_output.output / function_call.arguments 也掩码与还原（曾漏字段致明文外发）", async () => {
    const mock = startMock((raw) => Response.json(JSON.parse(raw))) // 回显已掩码 body，供还原层验证
    const proxy = await startProxy(mock.url)

    const HEX32 = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
    const connStr = "amqp://" + "svc:p4ssw0rd" + "@" + HOST + ":5672/vh"
    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        input: [
          { type: "function_call_output", call_id: "call_1", output: JSON.stringify({ DesSecretKey: HEX32, Connection: connStr }) },
          { type: "function_call", call_id: "call_2", name: "exec_command", arguments: JSON.stringify({ cmd: "curl -H 'Authorization: Bearer " + SK_KEY + "' http://" + HOST + "/" }) },
        ],
      }),
    })
    expect(res.status).toBe(200)

    // 出站：这两个字段的敏感值都已掩码（修复前 mask=0，明文外发）
    const sent = mock.bodies[0]
    expect(sent).not.toContain(HEX32)
    expect(sent).not.toContain("p4ssw0rd")
    expect(sent).not.toContain(SK_KEY)
    expect(sent).toContain(makeToken("SECRET", SK_KEY))
    expect(proxy.getErr()).toMatch(/mask=[1-9]/) // 访问日志：确实掩了

    // 入站：占位符还原回真值
    const got = await res.json()
    expect(JSON.parse(got.input[0].output).DesSecretKey).toBe(HEX32)
    expect(JSON.parse(got.input[0].output).Connection).toBe(connStr)
    expect(JSON.parse(got.input[1].arguments).cmd).toContain(SK_KEY)
    mock.stop()
  })

  test("(i) 上游 SSE 中途断连：代理不退出（不重读已损坏 reader），后续请求正常", async () => {
    let n = 0
    const mock = startMock(() => {
      n++
      if (n === 1) {
        const sse = new ReadableStream({
          start(c) {
            c.enqueue(enc.encode("data: {\"t\":\"partial\"}\n\n"))
            // 响应建立后再中断：同步 error 会让 fetch(upstream) 直接 reject 走 502 分支，测不到 SSE 流内断连
            setTimeout(() => c.error(new Error("socket closed")), 50) // 模拟上游中途 ECONNRESET
          },
        })
        return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
      }
      return Response.json({ ok: true })
    })
    const proxy = await startProxy(mock.url)

    // 第一次：上游流中断（客户端侧可能也断，属预期）
    try {
      const r1 = await fetch(proxy.url + "/v1/responses", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ input: "x" }),
      })
      await r1.text()
    } catch { /* 客户端侧断开属预期 */ }
    await Bun.sleep(300) // 等错误日志刷进 errLog

    expect(proxy.getErr()).toContain("入站 SSE 处理失败") // 走了兜底分支

    // 第二次：代理仍存活并正常服务（修复前此处因 unhandled rejection 已进程退出）
    const res2 = await fetch(proxy.url + "/v1/responses", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ input: "y" }),
    })
    expect(res2.status).toBe(200)
    expect(await res2.json()).toEqual({ ok: true })
    mock.stop()
  })

  test("(j) 出站不复用旧格式/旧类别映射：新 HOST 用新格式，旧格式仅入站还原", async () => {
    const hostname = "host-" + "203.0.113." + "91"
    const newTok = makeToken("HOST", hostname)
    const oldTok = T("IPV4", 88)
    const mock = startMock(() => Response.json({ text: "old=" + oldTok + " new=" + newTok }))
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[oldTok, hostname]])

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: "node " + hostname }),
    })
    expect(res.status).toBe(200)
    const sent = mock.bodies[0]
    expect(sent).not.toContain(hostname)
    expect(sent).toContain(newTok) // 新出站始终按 HOST 类别生成新格式占位符
    expect(sent).not.toContain(oldTok) // 不沿用旧格式/旧类别映射
    const got = await res.json()
    expect(got.text).toBe("old=" + hostname + " new=" + hostname) // 旧/new 入站均可还原
    mock.stop()
  })

  test("(k) SSE 跨事件 delta 拼接还原，特殊字符真值保持合法 JSON", async () => {
    const tokSplit = makeToken("SECRET", SSN_VAL)
    const special = "line1\nline2 \"q\" \\ end"
    const tokSpecial = makeToken("HOST", "host-" + "203.0.113." + "92")
    const mock = startMock(() => {
      const sse = new ReadableStream({
        start(c) {
          const send = (obj: unknown) => c.enqueue(enc.encode("event: response.output_text.delta\ndata: " + JSON.stringify(obj) + "\n\n"))
          send({ type: "response.output_text.delta", delta: "A " + tokSplit.slice(0, 8) })
          send({ type: "response.output_text.delta", delta: tokSplit.slice(8) + " B" })
          send({ type: "response.output_text.delta", delta: " C " + tokSpecial })
          c.enqueue(enc.encode("data: [DONE]\n\n"))
          c.close()
        },
      })
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
    })
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[tokSplit, SSN_VAL], [tokSpecial, special]])

    const res = await fetch(proxy.url + "/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: "hi" }),
    })
    expect(res.status).toBe(200)
    const out = await res.text()
    const frames = out.split("\n\n").filter((x) => x.startsWith("event:"))
    expect(frames.length).toBe(3)
    const deltas = frames.map((f) => {
      const dataLine = f.split("\n").find((l) => l.startsWith("data:"))!
      return JSON.parse(dataLine.slice(5).trim()).delta as string
    })
    expect(deltas.join("")).toBe("A " + SSN_VAL + " B C " + special)
    expect(out).not.toContain(tokSplit)
    expect(out).not.toContain(tokSpecial)
    expect(out).toContain("data: [DONE]")
    mock.stop()
  })

  test("(l) SF-06 代理 SSE 交错输出与同帧多字段均按逻辑输出/字段路径隔离还原", async () => {
    const tok = makeToken("SECRET", SSN_VAL)
    let mode = "multiplex"
    const mock = startMock(() => {
      const sse = new ReadableStream({
        start(c) {
          const send = (o: unknown) => c.enqueue(enc.encode("data: " + JSON.stringify(o) + "\n\n"))
          if (mode === "multiplex") {
            const item = (id: string, idx: number, delta: string) => ({ type: "response.output_text.delta", item_id: id, output_index: idx, content_index: 0, delta })
            send(item("msg_A", 0, "A " + tok.slice(0, 8)))
            send(item("msg_B", 1, "other"))
            send(item("msg_A", 0, tok.slice(8)))
          } else {
            const choice = (content: string, reasoning: string) => ({ choices: [{ index: 0, delta: { content, reasoning_content: reasoning } }] })
            send(choice(tok.slice(0, 8), tok.slice(0, 9)))
            send(choice(tok.slice(8), tok.slice(9)))
          }
          c.enqueue(enc.encode("data: [DONE]\n\n"))
          c.close()
        },
      })
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
    })
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[tok, SSN_VAL]])
    const post = async () => {
      const res = await fetch(proxy.url + "/v1/responses", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ input: "hi" }),
      })
      expect(res.status).toBe(200)
      return (await res.text()).split(/\r?\n\r?\n/).filter(Boolean).map((f) => {
        const l = f.split("\n").find((x) => x.startsWith("data:"))
        try { return JSON.parse(l!.slice(5).trim()) } catch { return null }
      }).filter(Boolean)
    }
    const mux = await post()
    const byItem: Record<string, string> = {}
    for (const o of mux) if (o.item_id) byItem[o.item_id] = (byItem[o.item_id] || "") + o.delta
    expect(byItem).toEqual({ msg_A: "A " + SSN_VAL, msg_B: "other" })

    mode = "dual"
    const dual = await post()
    const fields = { content: "", reasoning_content: "" }
    for (const o of dual) {
      const x = o.choices[0].delta
      fields.content += x.content
      fields.reasoning_content += x.reasoning_content
    }
    expect(fields).toEqual({ content: SSN_VAL, reasoning_content: SSN_VAL })
    mock.stop()
  })

  test("(m) 乱序回归：末尾 delta 被扣时 completed/done 与 finish_reason 帧不得越前", async () => {
    let mode = "responses"
    const mock = startMock(() => {
      const sse = new ReadableStream({
        start(c) {
          const send = (o: unknown) => c.enqueue(enc.encode("data: " + JSON.stringify(o) + "\n\n"))
          if (mode === "responses") {
            send({ type: "response.output_text.delta", item_id: "m1", output_index: 0, content_index: 0, delta: "tail {" })
            send({ type: "response.output_text.done", item_id: "m1", output_index: 0, content_index: 0, text: "tail {" })
            send({ type: "response.completed", response: {} })
          } else {
            send({ choices: [{ index: 0, delta: { content: "x [" }, finish_reason: null }] })
            send({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })
          }
          c.enqueue(enc.encode("data: [DONE]\n\n"))
          c.close()
        },
      })
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
    })
    const proxy = await startProxy(mock.url)
    const post = async () => {
      const res = await fetch(proxy.url + "/v1/responses", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ input: "hi" }),
      })
      expect(res.status).toBe(200)
      return (await res.text()).split(/\r?\n\r?\n/).filter(Boolean)
    }
    const rFrames = await post()
    expect(rFrames.map((f) => { try { return JSON.parse(f.replace(/^data: /, "")).type } catch { return f.trim() } }))
      .toEqual(["response.output_text.delta", "response.output_text.done", "response.completed", "data: [DONE]"])
    expect(JSON.parse(rFrames[0].replace(/^data: /, "")).delta).toBe("tail {")

    mode = "chat"
    const cFrames = await post()
    const p0 = JSON.parse(cFrames[0].replace(/^data: /, ""))
    const p1 = JSON.parse(cFrames[1].replace(/^data: /, ""))
    expect(p0.choices[0].delta.content).toBe("x [")
    expect(p1.choices[0].finish_reason).toBe("stop")
    expect(cFrames[2].trim()).toBe("data: [DONE]")
    mock.stop()
  })

  test("(n) 续片与 finish_reason 同帧 / Anthropic ping 夹在占位符中间：代理均能正确还原", async () => {
    const tok = T("EMAIL", 9)
    const real = "REAL_A"
    let mode = "finish"
    const mock = startMock(() => {
      const sse = new ReadableStream({
        start(c) {
          const send = (o: unknown) => c.enqueue(enc.encode("data: " + JSON.stringify(o) + "\n\n"))
          if (mode === "finish") {
            send({ choices: [{ index: 0, delta: { content: "x " + tok.slice(0, -1) }, finish_reason: null }] })
            send({ choices: [{ index: 0, delta: { content: tok.slice(-1) }, finish_reason: "stop" }] })
          } else {
            send({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "x " + tok.slice(0, -1) } })
            send({ type: "ping" })
            send({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: tok.slice(-1) } })
          }
          c.enqueue(enc.encode("data: [DONE]\n\n"))
          c.close()
        },
      })
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } })
    })
    const proxy = await startProxy(mock.url)
    writeMap(proxy.mapDir, [[tok, real]])
    const post = async () => {
      const res = await fetch(proxy.url + "/v1/responses", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ input: "hi" }),
      })
      expect(res.status).toBe(200)
      return (await res.text()).split(/\r?\n\r?\n/).filter(Boolean).map((f) => {
        const l = f.split("\n").find((x) => x.startsWith("data:"))
        try { return JSON.parse(l!.slice(5).trim()) } catch { return null }
      }).filter(Boolean)
    }
    const fin = await post()
    const text = fin.filter((o) => o.choices?.[0]?.delta?.content !== undefined).map((o) => o.choices[0].delta.content).join("")
    expect(text).toBe("x " + real)

    mode = "ping"
    const ping = await post()
    const ptext = ping.filter((o) => o.delta?.text !== undefined).map((o) => o.delta.text).join("")
    expect(ptext).toBe("x " + real)
    expect(ping.some((o) => o.type === "ping")).toBe(true)
    mock.stop()
  })
})
