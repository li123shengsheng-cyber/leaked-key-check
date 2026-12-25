# leaked-key-check

**One leaked private key in a log file can drain a wallet — this scans the files your AI agent can read (MCP configs, logs, chat transcripts, notes) for leaked wallet keys, and never prints the secret itself.**

**钱包私钥只要漏进一个日志文件，钱包就可能被掏空——这个工具专扫 AI 助手能读到的文件（MCP 配置、日志、聊天记录、笔记）里漏出的钱包密钥，而且报告里绝不打印密钥原文。**

Generic secret scanners flag everything and understand nothing about wallets: they cannot tell a **public address** (safe to share) from a **private key** (game over). `leaked-key-check` only recognises wallet-specific shapes, scores the scan 0–100 with a plain-language verdict, and reports each hit as *file, line, rule and a short SHA-256 fingerprint* — so the report itself is safe to paste into a chat, a ticket, or CI logs.

通用密钥扫描器什么都报、又不懂钱包：它分不清**公开地址**（可以随便发）和**私钥**（漏了就完蛋）。`leaked-key-check` 只认钱包专用的密钥形态，给 0–100 分和白话结论，每条命中只报*文件、行号、规则和 SHA-256 指纹前 8 位*——报告本身可以放心贴进聊天、工单和 CI 日志。

## Install / 安装

```bash
# no install needed — clone and run (zero dependencies, Node ≥ 18)
git clone https://github.com/li123shengsheng-cyber/leaked-key-check
cd leaked-key-check
node bin/leaked-key-check.js <file-or-directory>
```

## Usage / 用法

```bash
# scan a project, an MCP config folder, or a pile of agent logs
node bin/leaked-key-check.js ~/my-project
node bin/leaked-key-check.js ~/.config/my-mcp-client

# machine-readable output for scripts and CI
node bin/leaked-key-check.js . --json

# CI gate: fail the build unless the score is at least 90
node bin/leaked-key-check.js . --min-score=90
```

Exit codes: `0` = score meets `--min-score` (default 100), `1` = below it, `2` = bad target.

## Example output / 示例输出

```text
leaked-key-check: examples/broken
files scanned: 1
HIT WK-01 examples/broken/leaked-config.js:4 ethereum-style private key (0x + 64 hex) fp:be1e8f78
HIT WK-03 examples/broken/leaked-config.js:7 seed/mnemonic wording followed by 12 words (possible phrase) fp:23692b98
score: 0/100  verdict: EXPOSED  hits: 6
note: no secret values printed — fingerprints are sha256 prefixes only.
action: treat any real key found as compromised — move funds, rotate the key, then clean the file.
```

Try it yourself / 自己试试：

```bash
node bin/leaked-key-check.js examples/healthy   # 100 CLEAN
node bin/leaked-key-check.js examples/broken    # 0 EXPOSED (all keys in there are fake test patterns)
```

## Rules / 规则

| Rule | What it catches | 抓什么 | Points |
|------|-----------------|--------|--------|
| WK-01 | Ethereum-style private key: `0x` + 64 hex, anywhere | 以太坊式私钥：`0x`+64 位十六进制，无条件命中 | −40 |
| WK-02 | Raw 64-hex string next to key wording (same or previous line) | 裸 64 位十六进制串，且同行/上一行有密钥语境词（避免误伤哈希） | −30 |
| WK-03 | Seed wording (`mnemonic`, `seed phrase`, 助记词…) followed by ≥ 8 words | 助记词/种子短语语境词后跟 ≥ 8 个单词 | −40 |
| WK-04 | Solana-style key: JSON `secretKey` / `privateKey` byte array (40+ numbers) | Solana 式密钥：JSON 里 40+ 个数字的字节数组 | −40 |
| WK-05 | Extended private key `xprv…`, or WIF format next to key wording | 扩展私钥 `xprv…`；或有密钥语境的 WIF 形态 | −30 |

Score → verdict: **90–100 CLEAN** · **60–89 REVIEW** (check each hit by hand) · **0–59 EXPOSED** (treat real keys as compromised: move funds, rotate, then clean).

分数 → 结论：**90–100 CLEAN** · **60–89 REVIEW**（逐条人工确认）· **0–59 EXPOSED**（真钥按已泄露处理：先转走资产、换钥，再清文件）。

## What it deliberately does NOT flag / 故意不报的

- **Public wallet addresses** (ETH `0x…` 40-hex, Solana base58) — addresses are meant to be public. 公开钱包地址不报。
- **Bare hashes** — a 64-hex string with no key wording nearby is usually a SHA-256 or a commit, not a key. 没有密钥语境的裸哈希不报。
- **Well-known public test vectors** — the all-zero key, `0x…01`, the Hardhat account #0 key, and the BIP-39 `abandon ×11 + about` mnemonic are documented publicly and control no real funds. 知名公开测试向量不报。

## Safety design / 安全设计

- **Read-only.** It never modifies a file. 只读扫描，绝不改文件。
- **Fingerprints only.** A hit shows `sha256(secret)`'s first 8 hex chars — enough to check "is this the same key as that one?", useless for recovering the key. A dedicated test proves no secret value (or fragment) ever reaches the report or the JSON output. 只报指纹，有专门测试证明报告里不会出现密钥原文或片段。
- **Offline, zero dependencies.** No network, no telemetry, nothing to install. 不联网、零依赖。
- Skips `.git`, `node_modules`, binary files and files over 1 MB. 自动跳过 `.git`、`node_modules`、二进制与超大文件。

Found a real leak? 不要把原文贴进任何聊天或工单：先把资产转走、弃用旧钥，再清理文件。Never paste the original secret into any chat or ticket: move the funds, abandon the old key, then clean the file.

## Test / 测试

```bash
npm test   # 16 tests, all passing
```

Real-world check: scanning the author's own `mcp-guard-cli` repo (20 files) and a 97-file connector-docs tree both score **100 CLEAN**.

真实目录实测：作者自己的 `mcp-guard-cli` 仓库（20 个文件）与 97 个文件的连接器文档树，均为 **100 分 CLEAN**。

## License / 许可证

MIT — see [LICENSE](LICENSE).
