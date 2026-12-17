// bun test: bun test test/sse-restore.test.ts
// 覆盖 opencode V2 流式(SSE)还原：跨帧撕裂占位符、JSON 转义安全、非占位符字节透传、不丢字节。
// 注意：所有占位符与样本运行时拼接，源码不写字面形态。
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import SensitiveFilterPlugin from "../opencode/plugins/sensitive-filter.ts"
const { SseRehydrator, sseRehydrateStream } = SensitiveFilterPlugin as any

const T = (c: string, n: number) => "[" + c + "_" + n + "]"
const frame = (o: unknown) => "data: " + JSON.stringify(o) + "\n\n"
const delta = (content: string) => frame({ choices: [{ delta: { content } }] })
const DONE = "data: [DONE]\n\n"

let prevDir: string | undefined
let dir = ""

function writeMap(pairs: Array<[string, string]>): void {
  const bidir: Record<string, string> = {}
  for (const [tok, val] of pairs) { bidir[tok] = val; bidir[val] = tok }
  writeFileSync(
    join(dir, "sensitive_filter_map_ssetest.json"),
    JSON.stringify({ source_sha256: createHash("sha256").update("z").digest("hex"), tokens: bidir }),
    "utf8",
  )
}

function run(chunks: string[]): string {
  const r = new SseRehydrator()
  let out = ""
  for (const c of chunks) out += r.push(c)
  out += r.flush()
  return out
}

// 取出所有 choices[0].delta.content，拼成"用户实际看到的文本"
function visible(out: string): string {
  return out.split("\n\n").filter(Boolean).map((f) => {
    try { return JSON.parse(f.replace(/^data: /, "")) } catch { return null }
  }).filter((o: any) => o && o.choices?.[0]?.delta?.content !== undefined)
    .map((o: any) => o.choices[0].delta.content as string).join("")
}

let prevKeyFile: string | undefined
beforeEach(() => {
  prevDir = process.env.SF_MAP_DIR
  prevKeyFile = process.env.SF_KEY_FILE
  dir = mkdtempSync(join(tmpdir(), "sf_sse_"))
  process.env.SF_MAP_DIR = dir
  const keyFile = join(dir, "key")
  writeFileSync(keyFile, "a".repeat(64), "utf8")
  process.env.SF_KEY_FILE = keyFile
})
afterEach(() => {
  if (prevDir === undefined) delete process.env.SF_MAP_DIR
  else process.env.SF_MAP_DIR = prevDir
  if (prevKeyFile === undefined) delete process.env.SF_KEY_FILE
  else process.env.SF_KEY_FILE = prevKeyFile
  if (dir) try { rmSync(dir, { recursive: true, force: true }) } catch { /* win32 偶发 EBUSY，无害 */ }
})

describe("SSE 流式还原", () => {
  test("跨 2 帧撕裂的占位符能还原", () => {
    const tok = T("IPV4", 1)
    const real = "192.0.2." + "77"
    writeMap([[tok, real]])
    const out = run([delta("The IP is " + tok.slice(0, 4)), delta(tok.slice(4)), DONE])
    expect(out).toContain(real)
    expect(out).not.toContain(tok)
    expect(visible(out)).toBe("The IP is " + real)
  })

  test("跨 3+ 帧撕裂（含分类名内切开）能还原", () => {
    const tok = T("SECRET", 3)
    const real = "sk-" + "AbCdEf0123456789AbCdEf0123456789"
    writeMap([[tok, real]])
    // 在 "[SE" / "CRET_" 处切开，模拟 provider 按 token 切片
    const out = run([delta("[SE"), delta("CRET_"), delta("3]"), DONE])
    expect(out).toContain(real)
    expect(visible(out)).toBe(real)
  })

  test("真值含换行/引号/反斜杠时仍输出合法 JSON 且值正确", () => {
    const tok = T("SECRET", 1)
    const real = "line1\nline2 \"q\" \\ end"
    writeMap([[tok, real]])
    const out = run([delta("key=" + tok), DONE])
    // 每个 JSON 帧都必须是合法 JSON（转义由 JSON.stringify 负责）
    for (const f of out.split("\n\n").filter((x) => x.startsWith("data: {"))) expect(() => JSON.parse(f.slice(6))).not.toThrow()
    expect(visible(out)).toBe("key=" + real)
  })

  test("无占位符的流逐字节透传", () => {
    const chunks = [delta("hello "), delta("world"), DONE]
    expect(run(chunks)).toBe(chunks.join(""))
  })

  test("[DONE] 保留且在末尾", () => {
    const tok = T("PHONE", 1)
    writeMap([[tok, "1390000000" + "1"]])
    const out = run([delta("call " + tok), DONE])
    expect(out.endsWith(DONE)).toBe(true)
    expect((out.match(/data: \[DONE\]/g) || []).length).toBe(1)
  })

  test("CRLF 分帧同样能立即输出并还原（网关规范化换行）", () => {
    const tok = T("IPV4", 6)
    const real = "192.0.2." + "6"
    writeMap([[tok, real]])
    const crlf = (c: string) => "data: " + JSON.stringify({ choices: [{ delta: { content: c } }] }) + "\r\n\r\n"
    const r = new SseRehydrator()
    const o1 = r.push(crlf("ip " + tok)) // 首帧推入后必须立即有输出（不能攒到流结束）
    const o2 = r.push("data: [DONE]\r\n\r\n")
    const o3 = r.flush()
    const all = o1 + o2 + o3
    expect(o1.length).toBeGreaterThan(0)
    expect(all).toContain(real)
    expect(all).not.toContain(tok)
  })

  test("新格式 {{KIND_hash10}} 跨 3 帧撕裂（含 '{{' 被拆成单字符）能还原", () => {
    const tok = "{{HOST_qwerty2345}}"
    const real = "jdboxsz-" + "203.0.113." + "77"
    writeMap([[tok, real]])
    const out = run([delta("host {"), delta("{HOST_qw"), delta("erty2345}}"), delta(" ok"), DONE])
    expect(visible(out)).toBe("host " + real + " ok")
    expect(out).not.toContain("qwerty2345")
  })

  test("新格式完整占位符能还原（SSE）", () => {
    const tok = "{{SECRET_abcdefghij}}"
    writeMap([[tok, "sk-" + "AbCdEf0123456789AbCdEf0123456789"]])
    const out = run([delta("key " + tok), DONE])
    expect(visible(out)).toBe("key sk-AbCdEf0123456789AbCdEf0123456789")
  })

  test("流结束时残留半截占位符不丢字节", () => {
    writeMap([[T("IPV4", 9), "198.51.100." + "9"]])
    const chunks = [delta("The IP is ["), delta("IPV")]
    const out = run(chunks)
    expect(visible(out)).toBe("The IP is [IPV")
  })

  test("非 JSON 的 data 帧与 event: 行原样保留（Anthropic 形态）", () => {
    const out = run(["event: ping\ndata: {\"type\":\"ping\"}\n\n", "data: [DONE]\n\n"])
    expect(out).toBe("event: ping\ndata: {\"type\":\"ping\"}\n\n" + "data: [DONE]\n\n")
  })

  test("tool_call.arguments 等其它字符串字段同样还原", () => {
    const tok = T("IPV4", 2)
    const real = "203.0.113." + "5"
    writeMap([[tok, real]])
    const out = run([frame({ choices: [{ delta: { tool_calls: [{ function: { arguments: "{\"host\":\"" + tok + "\"}" } }] } }] }), DONE])
    expect(out).toContain(real)
  })

  test("多字节字符被切到两个 chunk 也能正确还原（走流包装）", async () => {
    const tok = T("IPV4", 4)
    const real = "192.0.2." + "4"
    writeMap([[tok, real]])
    const text = delta("主机 " + tok + " 完成") + DONE
    const bytes = new TextEncoder().encode(text)
    // 从中间切开（故意切在多字节字符中间）
    const cut = bytes.indexOf(0xe4) + 1 // "主" 的首字节之后
    const chunks = [bytes.slice(0, cut), bytes.slice(cut)]
    const src = new ReadableStream<Uint8Array>({
      start(c) { for (const b of chunks) c.enqueue(b); c.close() },
    })
    const out = await new Response(sseRehydrateStream(src)).text()
    expect(out).toContain(real)
    expect(out).toContain("主机")
    expect(out.endsWith(DONE)).toBe(true)
  })

  test("新格式 }} 被拆到两帧（含空白变体）能还原", () => {
    const tok = "{{HOST_" + "qwerty2345" + "}}"
    const real = "host-" + "203.0.113." + "88"
    writeMap([[tok, real]])
    const out1 = run([delta("a " + tok.slice(0, -1)), delta("} b"), DONE])
    expect(visible(out1)).toBe("a " + real + " b")
    const spaced = "{{ HOST_" + "qwerty2345" + " }}"
    const out2 = run([delta("c " + spaced.slice(0, -1)), delta("} d"), DONE])
    expect(visible(out2)).toBe("c " + real + " d")
  })

  test("前文已有完整占位符的 }} 时，末尾单个 { 仍能跨帧拼接还原", () => {
    const tokA = "{{IPV4_" + "j2reieywfd" + "}}"
    const tokB = "{{HOST_" + "qwerty2345" + "}}"
    const realA = "192.0.2." + "71"
    const realB = "host-" + "203.0.113." + "72"
    writeMap([[tokA, realA], [tokB, realB]])
    const out = run([delta("a " + tokA + " {"), delta("{HOST_" + "qwerty2345" + "}} ok"), DONE])
    expect(visible(out)).toBe("a " + realA + " " + realB + " ok")
  })

  test("逐字符 delta 重放新格式占位符每个切点都能还原", () => {
    const tok = "{{HOST_" + "qwerty2345" + "}}"
    const real = "host-" + "203.0.113." + "73"
    writeMap([[tok, real]])
    const chunks = [...("x " + tok + " y")].map((c) => delta(c)).concat([DONE])
    expect(visible(run(chunks))).toBe("x " + real + " y")
  })

  test("跨帧拼接后只 rehydrate 一次：rewrites 计数正确，真值内占位符形态文本不被二次替换", () => {
    const tokSimple = "{{SECRET_" + "stuvw23456" + "}}"
    const tokA = "{{SECRET_" + "abcde23456" + "}}"
    const tokB = "{{HOST_" + "qwerty2345" + "}}"
    const realSimple = "value-only"
    const realA = "value " + tokB
    const realB = "REALHOST"
    writeMap([[tokSimple, realSimple], [tokA, realA], [tokB, realB]])

    const r1 = new SseRehydrator()
    let out1 = r1.push(delta("s " + tokSimple.slice(0, 8)))
    out1 += r1.push(delta(tokSimple.slice(8) + " e") + DONE)
    out1 += r1.flush()
    expect(visible(out1)).toBe("s " + realSimple + " e")
    expect(r1.rewrites).toBe(1)

    const r2 = new SseRehydrator()
    let out2 = r2.push(delta("x " + tokA.slice(0, 8)))
    out2 += r2.push(delta(tokA.slice(8) + " y") + DONE)
    out2 += r2.flush()
    expect(visible(out2)).toBe("x " + realA + " y")
    expect(visible(out2)).not.toContain(realB)
  })

  test("SF-06 交错输出：按逻辑输出标识隔离，不把 B 的输出拼进 A 的占位符", () => {
    const tok = "{{SECRET_" + "abcdefghij" + "}}"
    const real = "REAL_A"
    writeMap([[tok, real]])
    const item = (id: string, idx: number, delta: string) => frame({ type: "response.output_text.delta", item_id: id, output_index: idx, content_index: 0, delta })
    const out = run([item("msg_A", 0, "A " + tok.slice(0, 8)), item("msg_B", 1, "other"), item("msg_A", 0, tok.slice(8)), DONE])
    const byItem: Record<string, string> = {}
    for (const f of out.split("\n\n").filter(Boolean)) {
      try {
        const o = JSON.parse(f.replace(/^data: /, ""))
        if (o.item_id) byItem[o.item_id] = (byItem[o.item_id] || "") + o.delta
      } catch { /* [DONE] */ }
    }
    expect(byItem).toEqual({ msg_A: "A " + real, msg_B: "other" })
  })

  test("SF-06 同帧多个字段各含不同切点的半占位符，均能独立还原", () => {
    const tok = "{{SECRET_" + "abcdefghij" + "}}"
    const real = "REAL_A"
    writeMap([[tok, real]])
    const choice = (content: string, reasoning: string) => frame({ choices: [{ index: 0, delta: { content, reasoning_content: reasoning } }] })
    const out = run([choice(tok.slice(0, 8), tok.slice(0, 9)), choice(tok.slice(8), tok.slice(9)), DONE])
    const fields = { content: "", reasoning_content: "" }
    for (const f of out.split("\n\n").filter(Boolean)) {
      try {
        const x = JSON.parse(f.replace(/^data: /, "")).choices[0].delta
        fields.content += x.content
        fields.reasoning_content += x.reasoning_content
      } catch { /* [DONE] */ }
    }
    expect(fields).toEqual({ content: real, reasoning_content: real })
  })

  test("SF-06 同帧多字段一个续接成功、一个仍半截：只输出已就绪部分，不丢不重", () => {
    const tok = "{{SECRET_" + "abcdefghij" + "}}"
    const real = "REAL_A"
    writeMap([[tok, real]])
    // content 只切两半（第二帧完成后半段即完整）；reasoning_content 切三段（第二帧仍为半截）
    const f1 = frame({ choices: [{ index: 0, delta: { content: tok.slice(0, 10), reasoning_content: tok.slice(0, 4) } }] })
    const f2 = frame({ choices: [{ index: 0, delta: { content: tok.slice(10), reasoning_content: tok.slice(4, 12) } }] })
    const f3 = frame({ choices: [{ index: 0, delta: { reasoning_content: tok.slice(12) } }] })
    const out = run([f1, f2, f3, DONE])
    const content: string[] = []
    const reasoning: string[] = []
    for (const f of out.split("\n\n").filter(Boolean)) {
      try {
        const x = JSON.parse(f.replace(/^data: /, "")).choices[0].delta
        if (x.content !== undefined) content.push(x.content)
        if (x.reasoning_content !== undefined) reasoning.push(x.reasoning_content)
      } catch { /* [DONE] */ }
    }
    expect(content.join("")).toBe(real)
    expect(reasoning.join("")).toBe(real)
  })

  test("SF-06 同槽 done/completed 非增量事件释放半截文本，不丢字节", () => {
    const tok = "{{SECRET_" + "abcdefghij" + "}}"
    writeMap([[tok, "REAL_A"]])
    const item = (type: string, delta: string) => frame({ type, item_id: "msg_X", output_index: 0, content_index: 0, delta })
    const out = run([item("response.output_text.delta", "x " + tok.slice(0, 8)), frame({ type: "response.output_text.done", item_id: "msg_X", output_index: 0, content_index: 0, text: "x " + tok }), DONE])
    const vis: string[] = []
    for (const f of out.split("\n\n").filter(Boolean)) {
      try {
        const o = JSON.parse(f.replace(/^data: /, ""))
        if (typeof o.delta === "string") vis.push(o.delta)
        if (typeof o.text === "string") vis.push(o.text)
      } catch { /* [DONE] */ }
    }
    // 非增量帧先释放全部被扣帧（半截文本原样放出，不丢字节），done 帧的完整占位符正常还原
    expect(vis.join("")).toContain("x " + tok.slice(0, 8))
    expect(vis.join("")).toContain("x REAL_A")
  })

  test("乱序回归：Responses 末尾 delta 以 { 结尾被扣，completed/done 不得越前", () => {
    const out = run([
      frame({ type: "response.output_text.delta", item_id: "m1", output_index: 0, content_index: 0, delta: "tail {" }),
      frame({ type: "response.output_text.done", item_id: "m1", output_index: 0, content_index: 0, text: "tail {" }),
      frame({ type: "response.completed", response: {} }),
      DONE,
    ])
    const frames = out.split("\n\n").filter(Boolean)
    const types = frames.map((f) => {
      try { return JSON.parse(f.replace(/^data: /, "")).type } catch { return f.trim() }
    })
    expect(types).toEqual(["response.output_text.delta", "response.output_text.done", "response.completed", "data: [DONE]"])
    const delta = JSON.parse(frames[0].replace(/^data: /, "")).delta
    expect(delta).toBe("tail {")
  })

  test("续片与 finish_reason 同帧：先续接同槽再结束，占位符正常还原", () => {
    const tok = "[" + "EMAIL_9]"
    const real = "REAL_A"
    writeMap([[tok, real]])
    const out = run([
      frame({ choices: [{ index: 0, delta: { content: "x " + tok.slice(0, -1) }, finish_reason: null }] }),
      frame({ choices: [{ index: 0, delta: { content: tok.slice(-1) }, finish_reason: "stop" }] }),
      DONE,
    ])
    const content: string[] = []
    for (const f of out.split("\n\n").filter(Boolean)) {
      try {
        const x = JSON.parse(f.replace(/^data: /, "")).choices[0]
        if (typeof x.delta?.content === "string") content.push(x.delta.content)
        if (x.finish_reason) content.push("[" + x.finish_reason + "]")
      } catch { /* [DONE] */ }
    }
    expect(content.join("")).toBe("x " + real + "[stop]")
    expect(out).not.toContain(tok)
  })

  test("Anthropic ping 夹在占位符中间：直接透传不释放被扣帧，后续续片仍能还原", () => {
    const tok = "[" + "EMAIL_9]"
    const real = "REAL_A"
    writeMap([[tok, real]])
    const out = run([
      frame({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "x " + tok.slice(0, -1) } }),
      frame({ type: "ping" }),
      frame({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: tok.slice(-1) } }),
      DONE,
    ])
    const frames = out.split("\n\n").filter(Boolean)
    const parsed = frames.map((f) => { try { return JSON.parse(f.replace(/^data: /, "")) } catch { return null } })
    const texts = parsed.filter((o) => o && o.delta && typeof o.delta.text === "string").map((o) => o.delta.text)
    expect(texts.join("")).toBe("x " + real)
    expect(parsed.some((o) => o && o.type === "ping")).toBe(true)
    expect(out).not.toContain(tok)
  })

  test("乱序回归：Chat Completions 末尾 delta 以 [ 结尾被扣，finish_reason 帧不得越前", () => {
    const out = run([
      frame({ choices: [{ index: 0, delta: { content: "x [" }, finish_reason: null }] }),
      frame({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] }),
      DONE,
    ])
    const frames = out.split("\n\n").filter(Boolean)
    const parsed = frames.map((f) => {
      try { return JSON.parse(f.replace(/^data: /, "")) } catch { return null }
    })
    expect(parsed[0].choices[0].delta.content).toBe("x [")
    expect(parsed[0].choices[0].finish_reason).toBeNull()
    expect(parsed[1].choices[0].finish_reason).toBe("stop")
    expect(frames[2].trim()).toBe("data: [DONE]")
  })
})
