# Secora Core

本机只读安全检查工具。用一条命令了解开发环境和系统防护中有哪些设置需要复核。检查只在当前设备上进行，运行时仅用 Python 标准库，无需账号或服务端。

## 快速开始

在仓库根目录使用 Python 3.11 或更新版本。直接从源码启动即可。

```powershell
python -m secora scan
python -m secora scan --project . --fail-on high
python -m secora scan --format html --output secora-report.html
```

需要命令行入口时，在独立环境中从当前目录安装。首次构建可能需要下载 setuptools。

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install --no-deps .
.venv\Scripts\secora scan --format json
```

默认输出到终端。`--output` 创建 UTF-8 文件，遇到同名文件会中止。报告包含风险类别、配置位置提示和端口号，建议存放在仓库外。

## 检查范围

| 检查 | 读取范围和限制 |
| --- | --- |
| Windows 主机 | 通过系统 PowerShell 读取 Defender、网络防火墙配置、系统盘 BitLocker 和本地 TCP 监听信息。无法读取时标为未确认，其他系统跳过这些检查。 |
| 端口 | 只比对内置的 16 个常用端口，包括 SSH、Docker、MySQL、Redis 和远程桌面。不尝试连接，无法据此断定具体服务或公网可达性。 |
| MCP 与智能体 | 用户目录下的 Codex、Claude Code、Claude Desktop 和 Cursor 常用配置。识别疑似固定凭据、非回环明文连接、包版本、内联命令和部分权限设置。 |
| Skills | 检查 `.codex`、`.agents`、`.claude`、`.cursor` 的 `skills` 目录下一层的 `SKILL.md`。示例和警告也可能触发规则，不执行脚本。 |
| 开发环境 | 静态检查 `.ssh/config` 中的主机密钥检查和代理转发设置，以及 `.docker/config.json` 中的认证信息存储。不会读取私钥或执行 Include。 |
| 可选项目 | 仅在提供 `--project` 后检查该目录的 `.mcp.json`、Cursor 与 Codex 配置、上述技能目录、`.env`、`.env.local`、`.env.production`、`.npmrc` 和常用 Compose 文件。 |

只传入可信的本地实际目录。读取前检查路径组成部分，跳过符号链接和 Windows 重解析点。若 Codex 配置通过链接管理，使用 `--codex-home` 指向含 `config.toml` 和 `skills` 的实际目录。该参数只影响当前扫描。配置文件不应在检查过程中被不可信进程替换。

单份智能体配置最多 1 MiB、128 个 MCP 条目，技能文档最多 256 份、每份 128 KiB，开发配置每份最多 512 KiB。对超限和格式错误的输入会标记覆盖不完整。启发式检查可能误报或漏报，不会查询凭据有效性、远程漏洞库或 Git 历史。

## 报告与本地策略

程序接口为 `secora.scanner.scan(project=None, codex_home=None)`。目录参数为 `pathlib.Path`。JSON 报告采用 `schema_version=1`，时间 `scanned_at` 为 UTC。`summary` 中 `high / medium / low` 统计提醒条数，`ok / review / unknown / skipped` 统计检查项数。

`checks` 包含 `id, group, title, status, summary, partial, findings`。每条提醒包含 `rule, severity, title, detail, advice, location`。未确认表示无法完整检查，已跳过表示不适用或缺少输入。发现风险且部分输入不可用时保留提醒，并标记 `partial`。通过仅表示已检查范围内未命中规则。

- 默认完成扫描返回 0，提醒保留在报告中。
- `--fail-on high|medium|low` 在达到或超过阈值时返回 1。
- `--require-complete` 遇到未确认、跳过或不完整时优先返回 2。参数错误和文件写入失败也返回 2。

## 只读 MCP 工具

使用安装环境中的 `secora-mcp`，或将客户端的命令设为已安装此包的 Python 解释器，参数设为 `["-I", "-m", "secora", "mcp"]`。传输方式为 stdio。工具 `secora_scan` 不接受参数，只运行默认检查。客户端无法传入路径、命令或要求修复。

MCP 结果按规则聚合，包含状态、时间、等级、标题、建议和计数，省略原始配置、路径和定位信息。客户端可能把工具结果转发给模型，请先确认其数据处理方式。

## 开发验证

```powershell
python -m unittest discover -v
```

测试使用合成输入，Windows 专用测试只处理构造的监听端点。请勿将实际检查报告、个人配置、凭据或第三方私有实现放入本仓库。
