// bun test: py↔mjs 掩码输出对拍纳入自动化测试（原本只有手动脚本 test/parity/parity.mjs）。
// 复用 parity.mjs：样本缺失时用 gen_samples.py 现场生成，再逐字节比对 python 与 node 输出。
// 三份实现（py / mjs / ts 插件）各自独立，此测试用于自动捕获 py↔mjs 漂移；py↔ts 由 plugin.test.ts 覆盖。
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
// 隔离密钥：对拍子进程（py/node）不触碰系统临时目录里的真实密钥文件
const KEY_DIR = mkdtempSync(join(tmpdir(), "sf_parity_key_"))
const KEY_FILE = join(KEY_DIR, "key")
writeFileSync(KEY_FILE, "a".repeat(64), "utf8")

describe("py/mjs 对拍（parity.mjs 纳入 bun test）", () => {
  test("掩码输出逐字节一致", () => {
    let r: any
    try {
      r = spawnSync(process.execPath, [join(ROOT, "test", "parity", "parity.mjs")], {
        encoding: "utf8",
        timeout: 180000,
        env: { ...process.env, SF_KEY_FILE: KEY_FILE },
      })
    } finally {
      try { rmSync(KEY_DIR, { recursive: true, force: true }) } catch { /* ignore */ }
    }
    expect(r.error).toBeUndefined()
    // 成功仅打印 PARITY_OK；失败打印 PARITY_ERR / PARITY_DIFF（见 parity.mjs）
    expect(r.stdout.trim()).toMatch(/^PARITY_OK/)
    expect(r.status).toBe(0)
  }, 180000)
})
