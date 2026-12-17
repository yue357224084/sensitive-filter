# sensitive-filter

发给大模型前的本地敏感信息过滤,当前支持直接运行、opencode、codex / Local sensitive-info filter before sending to LLMs

**Reversible PII & secrets masking for LLM prompts** — CLI / OpenCode plugin / Codex reverse proxy. Zero dependency, fail-closed, sub-second.

把日志/配置/代码/流量记录等内容发给云端大模型（或贴进上下文）**之前**，先在本地过一遍本工具。零依赖、秒级完成；装了 betterleaks 或 gitleaks 自动增强密钥识别（两者二选一，betterleaks 优先）。

Run logs/config/code before pasting them into a cloud LLM (or your chat context). Zero dependencies, sub-second; betterleaks or gitleaks auto-enhances secret detection when installed (betterleaks takes precedence).

## 特性 / Features

- **可逆脱敏 reversible masking** — 身份证 / 手机号 / 银行卡 / 邮箱 / IPv4 / 各类 API 密钥替换为占位符，LLM 回复后 `--restore` 一键还原（PII masking, secrets redaction）
- **fail-closed** — 任何环节异常即阻断发送，原文绝不外泄（never leaks raw text on error）
- **零依赖 zero-dependency** — 纯 Python 或纯 Node.js 单文件，秒级完成（single file, sub-second）
- **三种接入 three integrations** — CLI 管道、opencode 插件（自动掩码/还原）、Codex 反向代理
- **密钥识别增强 secret detection** — 装了 betterleaks / gitleaks 自动补数百种厂商凭据格式（AWS / Stripe / GitHub / Slack / Google Cloud / GitLab 等）

## 脱敏 / Masking: 

| 类别 Category | 规则 Rule |
|---|---|
| 密钥 Secrets | PEM 私钥、JWT、`sk-`/`sk_`/`pk-`（含 Stripe `sk_live_`）、GitHub `ghp_`/`github_pat_`、GitLab `glpat-`/`glrt-`/`gldt-`/`gloas-`/`glptt-`/`glcbt-`、Slack `xox`/`xapp-`、AWS `AKIA/ASIA/ABIA/ACCA`、Google `AIza`/`GOCSPX-`/`ya29.`、阿里云 `LTAI`、HuggingFace `hf_`、PyPI `pypi-`、age `AGE-SECRET-KEY-1`、Stripe `rk_`、Vault `hvs.`、New Relic `NRAK-`、Databricks `dapi`、Postman `PMAK-`、Linear `lin_api_`、RubyGems `rubygems_`、连接串（mongodb/postgres/mysql/redis/ssh 等）、任意协议 URL 内嵌凭据 `//user:pass@`（socks5 含）、Authorization 头（Bearer/Basic）、`password=`/`"password":`/`token:` 赋值行、自定义字面值/键名（`SF_MASK_VALUES`/`SF_MASK_KEYS`） |
| 身份证 ID card | 18 位 + GB11643 校验位验证 |
| 手机号 Phone | 中国大陆手机号 |
| 银行卡 Bank card | Luhn 校验位验证（误报极低） |
| 邮箱 Email | 通用邮箱格式 |
| IPv4 | 点分十进制；内网段（10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10 CGNAT）默认豁免，`SF_MASK_PRIVATE_IP=1` 恢复掩码；RFC 5737 保留段不豁免。内嵌 IP 的主机名（`host-<ip>`、`a.b-<ip>:port`）整段掩码为 `{{HOST_xxxxxxxxxx}}`（语义为“完整主机名”，与 `{{IPV4_xxxxxxxxxx}}` 区分；私网内嵌与独立 IP 同策略豁免），不再留下可读前缀 + 顺序编号让模型缩写成 `srv-64` 这类无映射伪名 |

输出可逆：脱敏为 `{{KIND_xxxxxxxxxx}}` 形占位符（KIND：`SECRET`/`IDCARD`/`PHONE`/`BANKCARD`/`EMAIL`/`IPV4`/`HOST`，后缀为 HMAC-SHA256 派生的小写 base32 10 位哈希，字符集 `a-z2-7`）——同一值跨批次/跨进程恒得同一占位符，与真实字段无任何数值关系，在本地密钥未泄露前提下无法由占位符反推 IP/手机号等低熵真值。映射文件仅存本地，LLM 返回后 `--restore` 回填；旧格式 `[KIND_n]` 仅保留还原兼容（历史会话/旧映射仍可回填）。映射文件名与内容 sha256 绑定，防错配；超过上限自动清理（默认保留 5000 个，从最旧删）。

Reversible: tokens like `{{SECRET_ab23cd45ef}}`/`{{IPV4_k3v7x2mq7a}}`/`{{HOST_ab23cd45ef}}` (10-char lowercase base32 of a keyed HMAC-SHA256; the same value always gets the same placeholder, with no numeric relation to the real field, and assuming the local HMAC key stays secret it cannot be used to recover low-entropy values). Legacy `[KIND_n]` tokens are still restored for old maps. The mapping file stays local and `--restore` refills values after the LLM replies. Map filename is hash-bound to content; auto-cleaned by capacity (default keep 5000, oldest first).

## 用法 / Usage

```bash
# Python (零依赖 / zero-dep)
python sensitive_filter.py 文件.txt            # 脱敏文本 -> stdout, 报告 -> stderr
type app.log | python sensitive_filter.py
python sensitive_filter.py --selftest          # 自检 / self test

# Node.js 等价版 / equivalent (zero-dep)
node sensitive-filter.mjs 文件.txt
cat app.log | node sensitive-filter.mjs
node sensitive-filter.mjs --selftest

# 映射与还原 / map & restore
# 步骤 1: 脱敏，映射文件写到指定目录
python sensitive_filter.py app.log --map-out ./maps
# stdout = 脱敏文本（贴给 LLM），stderr = 报告
# 映射文件 ./maps/sensitive_filter_map_<sha8>.json 含 {source_sha256, tokens} 双向字典

# 步骤 2: 把脱敏文本贴给大模型，拿到回复
# （LLM 回复里的 {{IPV4_...}}/{{SECRET_...}} 等占位符可原样引用）

# 步骤 3: 还原——把 LLM 回复里的占位符换回原值
python sensitive_filter.py --restore llm_reply.txt --map ./maps/sensitive_filter_map_xxxxxxxx.json
# stdout = 还原后的文本

# 如果 LLM 改过占位符附近的内容（sha 配对不匹配），加 --force
python sensitive_filter.py --restore llm_reply.txt --map ./maps/sensitive_filter_map_xxxxxxxx.json --force

# Node.js 等价版同样支持 --map-out / --restore / --map / --force
node sensitive-filter.mjs --restore llm_reply.txt --map ./maps/sensitive_filter_map_xxxxxxxx.json

# 类别开关 / category switches
python sensitive_filter.py 文件.txt --only phone,idcard
node sensitive-filter.mjs 文件.txt --skip ipv4
```

- stdout = 脱敏文本；stderr = 报告（计数、映射路径、扫描器状态，**永不显示原值**）
- 已是 `********` / `${VAR}` / `<TOKEN>` 形式的值不会二次处理
- `--no-gitleaks` 禁用外部扫描器补充层（betterleaks/gitleaks）


## 原理与部署 / Principle & Deployment

**原理**：所有发往大模型的内容（用户消息、系统提示、工具输出）在出境前替换为占位符（`{{IPV4_...}}`/`{{HOST_...}}`/`{{SECRET_...}}` 等），映射文件仅存本地。模型只看到占位符，引用时原样保留。工具执行前与回复展示前自动还原为真值。任何环节异常则阻断发送（fail-closed），原文绝不外泄。

### opencode 插件

```bash
# 全局部署（所有项目生效）
mkdir -p ~/.config/opencode/plugins
cp opencode/plugins/sensitive-filter.ts ~/.config/opencode/plugins/

# 或项目级部署
mkdir -p .opencode/plugins
cp opencode/plugins/sensitive-filter.ts .opencode/plugins/
# 重启 opencode 生效
```

用法：装好后无需命令行调用——每次调用大模型前自动掩码全部消息与系统提示，工具执行前与回复展示前自动还原。开关与映射目录写在**插件自身目录**的 `.env`（如 `SF_MAP_DIR`/`SF_MAP_KEEP`）或系统环境变量（`.env` 优先）；若模型把占位符写进了文件，用 CLI `--restore`（必要时 `--force`）兜底还原。核心正则层进程内联，无需 Python；外部扫描器可选增强（betterleaks 优先、回退 gitleaks，未装自动跳过）。

> 注意：会话标题生成调用不过插件（opencode issue #46115），首条消息可能明文到达标题模型；如需规避设 `"agent": { "title": { "disable": true } }`。

**V1 / V2 兼容（双入口）**：插件 default 导出为 `{ id, setup, server }`。OpenCode V1(>=1.18.29) 走 `server()`（原钩子逻辑不变），V2 走 `setup()` 用新 API 注册等价钩子。V2 映射：`messages/system.transform` → `session.hook("context")`（同时注册 `compaction`/`generate`/`title`）、`tool.execute.before` → `tool.hook("execute.before")`、`event` → `event.subscribe()`；V1 的 `experimental.text.complete` 在 V2 无对应钩子，改用 `session.hook("http.response")` 还原。

**V2 流式(SSE)还原**：按 SSE 帧解析 → `JSON.parse` → 逐字符串字段替换 → `JSON.stringify` 回写（转义交给 JSON 序列化，故真值含换行/引号/反斜杠也安全）。占位符在流式下几乎必然被切成多个 delta（一个占位符是多个 token），跨帧撕裂用「扣帧」处理：某帧字段值以「疑似未完成的占位符前缀」结尾时该帧暂不发出，等下一帧同路径续上后拼接还原，流结束时连同半截文本原样冲出（不丢字节）。正常回复里只有极少数帧会被扣（延迟约一个 delta），其余立即透传；**不含 `[`、`{{` 或末尾单 `{` 的帧逐字节透传**（其余帧会经 JSON 重序列化：语义等价、字节可能变化）。遇到非增量帧（`*.done`、`response.completed`、无 delta 的 `finish_reason` 帧、`[DONE]` 等）时先释放全部被扣帧再发出当前帧，保证流末尾事件顺序不被越前；Chat 帧若同帧既含 delta 又带 `finish_reason`，会先尝试续接同槽再结束释放；`ping` / 空 `choices` 保活帧直接透传、不打断待续；帧边界 LF / CRLF 都认（网关可能规范化换行）。整体不向外抛异常（单帧异常原样透传，绝不污染回复；上游中断时已缓冲内容照常冲出），缓冲有上限，可用 `SF_SSE_REHYDRATE=0` 整段放行。

> V2 下仍无法还原的情况：WebSocket 型 provider 不走 `http.response`（需 `experimental.ws.receive`，暂未接入）；`tool_call.arguments` / Anthropic `input_json_delta.partial_json` 这类「JSON 内嵌 JSON」的字段只做单层替换，多层转义的真值可能不精确（工具参数另有 `tool.execute.before` 兜底还原）。

**V2 部署位置**：V2 自动发现 `plugin/` 与 `plugins/` 目录下的插件入口文件；不含入口文件的子目录不会被加载（把插件放在顶层，别塞进子目录），且 V2 不读 V1 的 `tui.json`。插件需放在该目录或写入 `opencode.json` 的 `plugins` 数组。

### Codex CLI 代理

Codex 无原生请求改写钩子，通过本地反向代理接入：

```bash
# 1. 启动代理（后台；node/bun 均可，node 需 ≥20）
SF_UPSTREAM=https://your-upstream/v1 node codex/proxy.mjs

# 2. config.toml 指向代理
# [model_providers.openaig]
# base_url = "http://127.0.0.1:3141/v1"

# 3. 重启 codex
```

代理出站掩码 `instructions`/`input` + 注入占位符指令 + `{{KIND_hash10}}` 确定性占位符与持久映射（与 CLI/插件互操作，新出站不复用旧格式/旧类别映射）；入站 SSE 按事件 JSON 解码 + 逐字段还原 + JSON 序列化回写（跨事件/跨 chunk 撕裂拼接、新旧格式均支持，转义安全）+ JSON 递归还原。

排障：`--debug`（等价 `SF_PROXY_DEBUG=1`）输出掩码/还原前后的明文请求与响应；`--log-file <路径>`（等价 `SF_PROXY_LOGFILE`）把日志追加写入文件（含 debug 明文，文件设 0600，勿外传）。

## 开关配置 / Configuration  --均可在.env配置中修改

| 变量 | 作用 | 默认 |
|---|---|---|
| `SF_OFF=1` | 全局停用 | — |
| `SF_ONLY=类别` | 只启用指定类别 | 全部 |
| `SF_SKIP=类别` | 跳过指定类别 | 无 |
| `SF_MAP_DIR=目录` | 映射文件目录（CLI 用 `--map-out`） | 系统临时目录 |
| `SF_MAP_KEEP=数量` | 映射保留上限（从最旧清理） | 5000 |
| `SF_KEY_FILE=路径` | 占位符 HMAC 密钥文件（同机插件/CLI/代理应指向同一文件，0600；格式为 64 位十六进制字符串，不存在时自动生成并原子发布；损坏/不可读写时直接报错，不静默改用临时密钥）。**多用户 Linux 建议显式设为私有目录路径**（如 `~/.config/sensitive-filter/key`）：默认位置在共享 `/tmp`，仅靠 `link()` 不覆盖与属主/权限校验（POSIX 下拒绝属主非当前用户或组/其他用户可读写的密钥文件）防护，仍建议避免使用共享临时目录 | 系统临时目录 `sensitive_filter_key` |
| `SF_MASK_PRIVATE_IP=1` | 私网 IPv4（10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10 CGNAT）也掩码；不设 = 内网默认豁免 | 内网豁免 |
| `SF_MASK_VALUES=值,...` | 自定义字面值脱敏（逗号分隔，≥4 字符，过短忽略并告警；命中归 SECRET 类、优先级最高） | 无 |
| `SF_MASK_KEYS=键,...` | 自定义键名脱敏（逗号分隔；命中 `key=`/`key:` 赋值行掩值、键名保留；子串式匹配、大小写不敏感） | 无 |
| `SF_SCANNER_TIMEOUT=秒` | 外部扫描器（betterleaks/gitleaks）单次执行超时 | 30 |
| `SF_PROXY_PORT` | Codex 代理监听端口 | 3141 |
| `SF_PROXY_HOST` | Codex 代理监听地址 | 仅本机 localhost（对外需显式设） |
| `SF_UPSTREAM` | Codex 代理转发上游 | OpenAI 官方 |
| `SF_PROXY_DEBUG=1` | Codex 代理调试日志（掩码前/后请求体、还原前/后响应，含明文，仅本地排障） | 关 |
| `SF_PROXY_LOGFILE` | Codex 代理日志文件路径（等价 `--log-file`，stderr 照常输出，文件设 0600） | 仅 stderr |
| `SF_MAX_BODY_MB` | Codex 代理请求体大小上限，超限 fail-closed 返回 413 | 64 |

映射文件为 `sensitive_filter_map_<sha8>.json`（`{source_sha256, tokens}` 双向字典，仅存本地）。插件与 CLI 须指向**同一目录**才能互相还原（插件用 `SF_MAP_DIR`，CLI 用 `--map-out`）。

配置优先级：同目录 `.env` > 系统环境变量。仓库根有 `.env.example` 模板：复制为 `.env` 并取消注释即生效（`.env` 已被 `.gitignore` 忽略，不会提交真实密钥）。各程序读自身所在目录的 `.env`。

## 层级架构 / Layers

| 层 Layer | 依赖 Dependency | 覆盖 Coverage |
|---|---|---|
| C 层（默认）regex layer | 无 / none | 密钥/连接串/Authorization 头/身份证/手机/银行卡/邮箱/IPv4 |
| betterleaks / gitleaks | 自动检测（二选一） | 补充密钥/凭据格式识别；betterleaks 优先，未安装自动跳过 |

## 已知边界 / Known limits

- 中文语义 PII（人名/地址）当前不覆盖——正则层只抓固定格式
- 带空格/横线分组的银行卡不检测；15 位旧身份证不检测
- 纯格式规则（手机号/IP）有少量误报属正常，宁多勿漏
- 关键名字串匹配（`passwd`/`token`/`secret` 等）区分不了「标识符」与「凭据值」，纯词如 `passwd` 也可能被登记掩码——属宁多勿漏取舍
- 占位符查不到映射时（映射被清理/跨机/跨目录）保持原样并在 stderr 告警一次，不会静默改写
- SSE 流式还原的两条设计取舍（均不影响 OpenAI / Anthropic 标准流）：
  - 多输出槽交错（如 Responses 的不同 `output_index`/`item_id`）时，后到槽的帧可能先于被扣的旧槽帧发出；各槽内容语义正确，但事件里的 `sequence_number` 可能不再严格递增。依赖严格递增序号的客户端需知悉（可按 `sequence_number` 排序或忽略该字段）。
  - 只有「单 `data:` 行的 JSON 帧」会做还原；多 `data:` 行、非 JSON 的明文 SSE 帧原样透传（先释放被扣帧再透传，不丢字节），其中的占位符不会被替换——是还原覆盖边界，不会泄漏真值。
- HMAC 密钥文件：默认在系统临时目录；多用户 Linux 建议用 `SF_KEY_FILE` 指向私有目录（如 `~/.config/sensitive-filter/key`）。POSIX 下会校验密钥文件属主为当前用户且权限为 0600，不满足时 fail-closed；密钥发布依赖同目录硬链接（NTFS / 常见 Linux 文件系统支持；FAT、部分网络盘不支持时会明确报错 fail-closed，不会静默退回临时密钥）
- 占位符本身不携带真实结构（如 `{{HOST_...}}` 只说明“这是一台主机名”），刻意不暴露真实前缀/IP 结构；若某任务必须依据真值本身判断（如核对主机名前缀），请改用工具返回的布尔结论、或对该类别临时设 `SF_SKIP`/`SF_ONLY`（并确认可接受明文外发）
- 脱敏只覆盖「发往模型的那份拷贝」：本地数据库 part 列、临时映射文件（含双向还原表）均为明文，请自行控制目录权限与清理
- 不检测编码后的敏感值：base64/URL/hex 编码过的内容不会命中（**有意不实现解码层**——本工具防的是明文顺手泄漏，编码绕过属有意规避，且解码正常文本会显著抬高误报）。如需覆盖，请在调用方先解码，或依赖上游网关的入站审核

## 语义 PII 扩展（预留）/ Semantic PII extension (reserved)

如需识别中文人名/地址等语义 PII，可选集成 [GLiNER](https://github.com/urchade/gliner)（零样本 NER）。当前版本未接入，正则层已覆盖身份证/手机/银行卡等高确定性格式。GLiNER 主流 PII 模型 `gliner_multi_pii-v1` 不含中文，中文语义识别需额外中文 NER 模型或 deny-list 补偿。

English: To recognize Chinese names/addresses (semantic PII), optionally integrate GLiNER. Current version uses regex only; GLiNER integration is reserved for future work.

## 外部扫描器安装 / Installing scanner (betterleaks / gitleaks)

外部扫描器是可选增强层（几百种密钥/凭据格式），未安装时自动跳过，不影响核心功能。**两者只需装一个**：同时存在时优先用 betterleaks（gitleaks 原作者的继任实现，CLI 兼容）。
- **betterleaks**   https://github.com/betterleaks/betterleaks
- **gitleaks**  https://github.com/gitleaks/gitleaks/

它的价值（实测结论）：
- **厂商前缀长尾**：SaaS/云厂商 token 的 detector 由上游持续更新（`SG.`、`npm_`、`glsa_`、`.atlasv1.`、Slack webhook 等），规则维护外包给上游。
- **熵启发式**：`generic-api-key`（关键词 + 高熵值）可抓无固定前缀的凭据——本工具为避免对话文本误报，主动不做熵检测。
- **betterleaks 额外能力**：`validate` 联网校验（会把命中的候选 token 发往对应厂商 API 验真，隐私敏感场景勿用；本工具自身从不调用它）、prefilter、自定义配置。
- **边界**：多数规则带熵阈值，hex/低熵字符集的真实厂商 token（dapi/PMAK/rubygems/NRAK- 等）与低熵关键词值会漏报——这类由本项目内置正则兜住；中文 PII、URL userinfo、PEM 等结构型规则为本项目独有。


## Credits / 致谢

- **[gitleaks](https://github.com/gitleaks/gitleaks)** (MIT) — 外部扫描层的第一实现；本项目按其 `dir` 子命令的参数方式调用。
- **[betterleaks](https://github.com/betterleaks/betterleaks)** (MIT) — gitleaks 原作者与社区维护的继任实现（CLI 兼容、规则更多；本项目优先检测并调用）。
- **[@rehydra/opencode](https://github.com/rehydra-ai/rehydra-sdk)** (MIT) — 还原闭环设计参考了该项目的实现思路。我们的差异：映射落盘可跨进程还原（其映射纯内存进程重启不可逆）、中文 PII 三件套（身份证 GB11643 / 手机 / 银联 Luhn）、显式 fail-closed、零依赖。

## License

MIT — see [LICENSE](LICENSE).
