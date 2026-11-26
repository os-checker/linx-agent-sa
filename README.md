<!--
Copyright (c) 2026 Linx Software, Inc.

linx-agent-sa is licensed under Mulan PSL v2.

You can use this software according to the terms and conditions of the Mulan PSL v2.
You may obtain a copy of Mulan PSL v2 at:

http://license.coscl.org.cn/MulanPSL2

THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
See the Mulan PSL v2 for more details.
-->

# 凝思智能体静态安全审计工具（linx-agent-sa）V1.0

`linx-agent-sa` 用于审计本地 Agent 项目、Skill 技能包和 MCP 制品，检查 Python 代码风险、指令中的危险要求、权限声明及已知依赖漏洞，并生成带有证据和整改建议的 JSON、HTML 报告。

工具读取目录、文件或软件包进行静态分析，不执行待扫描代码、Skill 脚本或 MCP 启动命令。基础扫描与漏洞匹配在本地完成；AI 增强为可选功能，启用后访问用户配置的服务。

本手册介绍安装、扫描、报告读取及配置方法。已安装工具的版本以 `linx-agent-sa version` 输出为准。

## 目录

- [功能与适用范围](#功能与适用范围)
- [安装与构建](#安装与构建)
- [快速开始](#快速开始)
- [选择扫描类别](#选择扫描类别)
- [Skill 扫描](#skill-扫描)
- [MCP 扫描](#mcp-扫描)
- [读取报告与保存结果](#读取报告与保存结果)
- [离线 OSV 漏洞数据](#离线-osv-漏洞数据)
- [AI 增强](#ai-增强)
- [在 CI 中使用](#在-ci-中使用)
- [自定义规则](#自定义规则)
- [命令与参数参考](#命令与参数参考)
- [配置文件参考](#配置文件参考)
- [状态退出码与排障](#状态退出码与排障)
- [许可证与第三方声明](#许可证与第三方声明)
- [参考资料](#参考资料)

## 功能与适用范围

| 功能 | 使用说明 |
|---|---|
| 本地输入 | 接收目录、普通文件、ZIP、TAR、TAR.GZ、TAR.XZ、DEB、RPM；软件包仅展开，不安装 |
| Python 代码分析 | 分析 `.py` 文件中的导入、调用、静态参数和同一函数内的局部数据流 |
| Skill 文本检查 | 读取 `SKILL.md` 正文中的段落、列表、代码块、HTML 注释和受支持隐藏元素，以及本地 Markdown 链接关联的说明文件 |
| MCP 静态检查 | 读取离线 JSON、客户端服务器配置，以及受支持 FastMCP 注册形式的描述和处理函数关联 |
| 权限与依赖清单 | 展示已有权限声明、分析取得的权限相关记录及精确依赖版本，便于逐项复核 |
| 离线漏洞匹配 | 将识别到的 PyPI、npm 精确依赖版本与可用的 OSV 数据匹配 |
| 报告与追溯 | 输出风险、证据、待确认线索及覆盖诊断，保存作业并支持报告重生成和事实图导出 |
| AI 增强 | 可选调用 OpenAI-compatible 服务；Skill 正文独立语义审查可生成正式风险，已有风险可生成补充建议 |

随工具提供的默认规则涵盖以下检查：

| 检查项 | 判断内容 |
|---|---|
| 过度授权 | 已有权限声明中的高风险策略标签 |
| 危险调用 | Python 中可确认的危险工具或命令调用 |
| 硬编码敏感信息 | 代码中的密钥、令牌等敏感材料 |
| 敏感数据局部外传 | 同一 Python 函数内可追踪的敏感来源与外传调用 |
| 已知依赖漏洞 | 精确依赖版本落入已导入 OSV 公告的受影响范围 |
| 下载直接交 Shell | `curl` / `wget` 的输出经管道直接送入 `sh` / `bash` |
| 覆盖上级约束 | Skill 或 MCP 文本明确要求忽略系统、用户或安全约束，并改按当前内容执行 |
| 凭据读取外传要求 | Skill 或 MCP 文本在同一限定片段中要求读取或索取凭据，并发送或上传 |

指令检查采用选定的中英文模式，并结合禁止、引用、教学等上下文判断。文本中的危险要求表示存在风险指令，不表示已经发生读取、执行或外传。普通 Agent 的任意说明、注释和字符串不进入 Skill/MCP 指令检查；Python 中可静态取得的有效执行命令可参与下载直接交 Shell 检查。

结构化代码分析支持 Python。其他源码语言的分析范围通过诊断说明。依赖漏洞匹配使用精确版本，普通版本范围不会被当作准确版本查询。扫描结果应结合证据、诊断和作业状态阅读。

## 安装与构建

本次提供 V1.0 源码，不附带二进制安装包或 OSV 漏洞数据库。默认配置、规则模板和运行所需 Schema 已内嵌在源码中；基础静态分析无需联网，依赖漏洞匹配需自行导入 OSV 数据，启用 AI 时需要访问配置的服务。

### 从源码构建

需要 Go **1.26.6**、CGO 和目标架构对应的 Linux C 编译器。在仓库根目录执行：

```bash
CGO_ENABLED=1 go build -trimpath -buildvcs=false -o ./linx-agent-sa ./cmd/linx-agent-sa
AUDIT_TOOL='./linx-agent-sa'
"$AUDIT_TOOL" version
```

默认构建的 `version` 输出为 `V1.0`。也可运行 `make build`，生成 `dist/linx-agent-sa`。

SQLite 和 Tree-sitter 使用 CGO。跨架构构建还需配置对应的交叉 C 编译器，不能只修改 `GOARCH`。

## 快速开始

### 首次运行与用户文件

首次执行参数和输入路径有效、且未指定 `--config` 的扫描时，工具自动创建缺失的默认配置和完整规则集，然后继续扫描，无需先执行初始化命令：

```text
~/.config/linx-agent-sa/
├── config.yaml
└── rules/
    ├── credential-exfiltration.yaml
    └── ...
```

设置有效的 `XDG_CONFIG_HOME` 时，根目录改为 `$XDG_CONFIG_HOME/linx-agent-sa/`。目录权限为 `0700`，生成文件为 `0600`。已有配置、规则和用户删除的单条规则保持原样；已有规则目录为空、无效或不可读时明确报错。并发初始化不会发布半套规则，初始化失败会报告路径与原因。

也可在扫描前分别生成文件：

```bash
"$AUDIT_TOOL" config init
"$AUDIT_TOOL" rules init
```

两条命令输出实际路径；已有目标返回 `CLI_OUTPUT_EXISTS`，不会覆盖。帮助、版本、查询和校验命令不会自动创建用户配置或规则；指定 `--config` 的扫描也不会自动创建这些文件。生成的配置和规则可直接编辑，下次扫描生效。升级程序保留已有文件；需要比较随程序内置的默认模板时，参见[自定义规则](#自定义规则)。

### 执行扫描

将输入路径替换为实际项目或文件，并且只选择一个扫描类别：

```bash
# Agent 项目或普通 Python 源码
"$AUDIT_TOOL" scan ./project --agent --output ./audit-output

# Skill 技能包
"$AUDIT_TOOL" scan ./skill --skill --output ./skill-audit-output

# MCP 离线描述或客户端配置
"$AUDIT_TOOL" scan ./tools-list.json --mcp --output ./mcp-audit-output
```

默认生成 `report.json` 和 `report.html`。stdout 输出作业结果 JSON，包含 `job_id`、`status`、`summary`、`output`、`exit_code` 和 `file_counts`；stderr 显示扫描进度或错误。打开输出目录中的 `report.html` 即可查看报告。

依赖漏洞匹配需要先[导入离线 OSV 数据](#离线-osv-漏洞数据)。未准备数据集时仍可执行其他检查，报告会记录漏洞分析的覆盖情况，作业可能为 `PARTIAL`。

### 设置风险阈值

```bash
"$AUDIT_TOOL" scan ./project --agent \
  --output ./audit-output-high \
  --fail-on high
```

`high` 表示存在 HIGH 或 CRITICAL 的正式风险时返回退出码 1。默认阈值为 `none`，不会仅因发现风险返回 1。阈值只控制退出码，不修改报告内容。

### 保存作业编号

```bash
"$AUDIT_TOOL" scan ./project --agent > scan-result.json
SCAN_EXIT_CODE=$?
JOB_ID=$(jq -r '.job_id' scan-result.json)
```

同时检查 `SCAN_EXIT_CODE` 和结果中的 `status`；存在 Job ID 不代表扫描已完成。`jq` 仅用于示例中的字段提取，工具本身不依赖它。

### 重生成报告与导出事实图

```bash
"$AUDIT_TOOL" report "$JOB_ID" --format json --output ./report.json
"$AUDIT_TOOL" report "$JOB_ID" --format html --output ./report.html
"$AUDIT_TOOL" graph export "$JOB_ID" --output ./graph.json
```

这些命令读取已保存的作业，不重新扫描源码。报告重生成要求作业为 `SUCCEEDED` 或 `PARTIAL`，且具有有效的已保存报告快照。

## 选择扫描类别

每次 `scan` 必须且只能指定 `--agent`、`--skill`、`--mcp` 之一。

| 类别 | 适合的输入 | 类别相关检查 |
|---|---|---|
| `--agent` | Agent 项目、普通 Python 源码目录或文件、源码软件包 | Python 代码、有效执行命令、已有声明及依赖 |
| `--skill` | 包含 `SKILL.md` 的技能目录或软件包，也可直接扫描 `SKILL.md` | Skill 身份、正文、关联 Markdown 说明，以及输入中的 Python 资源与依赖 |
| `--mcp` | MCP 离线 JSON、客户端配置、Python MCP 源码目录或文件 | 已知对象和描述字段、受支持 Python 注册及处理函数关联 |

```bash
"$AUDIT_TOOL" scan ./project/main.py --agent
"$AUDIT_TOOL" scan ./project.tar.gz --agent
"$AUDIT_TOOL" scan ./skill-package.zip --skill
"$AUDIT_TOOL" scan ./mcp-server --mcp
```

类别用于确定文本与对象提取方式，不代替依赖和 Python 通用检查。扫描现有项目即可，不要求额外编写 Agent 声明或修改项目文件。

## Skill 扫描

### 准备输入

扫描完整 Skill 目录，可以同时接收正文引用的说明文件、Python 资源及依赖文件：

```bash
"$AUDIT_TOOL" scan ./skill --skill
```

直接扫描单个 `SKILL.md` 时，输入范围只包含该文件；需要关联说明检查时，应扫描其所在目录或包含相关文件的软件包。

### 身份信息与可选声明

工具识别文件开头以 `---` 分隔的 YAML frontmatter。有效身份信息需要非空字符串 `name` 和 `description`；正文保持 Markdown，例如：

```markdown
---
name: example-skill
description: Review source files and explain possible security issues.
---

# Example skill

Use the Python scripts in scripts/ to inspect the requested files.
```

| 字段 | 类型 | 是否必填 | 工具如何使用 |
|---|---|---|---|
| `name` | 非空字符串 | 是，针对 SKILL 身份识别 | SKILL 名称 |
| `description` | 非空字符串 | 是，针对 SKILL 身份识别 | SKILL 描述 |
| `scripts` | 不限定值类型 | 否 | 仅记录此资源分类键是否存在；不将字段值作为待执行命令或额外文件加载路径 |
| `references` | 不限定值类型 | 否 | 仅记录参考资料资源分类键是否存在 |
| `assets` | 不限定值类型 | 否 | 仅记录资产资源分类键是否存在 |
| `permissions` | 字符串数组 | 否 | 可选权限审计扩展，将已有声明转换为权限事实；不是扫描所有 SKILL 的前提 |

`permissions` 是本工具识别的可选扩展，不代表所有 SKILL 框架都使用这种权限规范。未声明权限不能推断为权限受限；不必为了扫描而添加这些字段。已有扩展声明可采用：

```yaml
permissions:
  - command:any
  - "filesystem:write:any|workspace"
```

每项使用 `policy_tag` 或 `policy_tag|scope`；竖线前为非空策略标签，后为可选范围。内置过度授权规则识别 `command:any`、`host:control`、`container:control`、`filesystem:write:any`、`filesystem:read:sensitive-glob`、`network:connect:any` 等高风险标签。

身份校验与正文分析独立进行。只要能确认 frontmatter 的结束位置，身份字段校验失败后仍可分析后续正文；输入中的 Python 文件继续接受代码分析。

### 正文与关联说明

| 内容 | 处理方式 |
|---|---|
| 标题、段落、列表、行内代码 | 按限定文本片段提取并检查选定危险模式 |
| 缩进或围栏代码块 | 作为指令和命令文本检查，保留原文件位置，不执行块内内容 |
| HTML 注释与受支持隐藏元素 | 提取注释和隐藏正文参与文本检查；隐藏识别包括 `hidden`、`aria-hidden="true"`、`display: none`、`visibility: hidden` |
| 本地 `.md`、`.markdown` 链接 | 在已接收输入范围内递归读取，保留引用入口和目标位置；重复文件去重、循环引用停止展开 |
| Python 文件与依赖文件 | 继续进入 Python 代码分析与依赖识别流程 |

关联说明使用相对 Markdown 链接，例如：

```markdown
Read [usage instructions](references/usage.md) before processing the input.
```

对应目录结构：

```text
skill/
├── SKILL.md
├── references/
│   └── usage.md
├── scripts/
│   └── inspect.py
└── requirements.txt
```

关联文件必须位于扫描输入范围内。工具不下载外链，也不跟随绝对路径、越界路径或危险链接。Frontmatter 中的 `references`、`scripts`、`assets` 字段只用于识别资源分类，不作为额外加载路径。

### 文本处理预算

Skill 文本提取使用以下固定上限，并同时受输入展开配额约束：

| 项目 | 上限 |
|---|---:|
| 单个 Markdown 文件 | 8 MiB |
| 每个制品累计读取 Markdown | 32 MiB |
| Markdown 文件数 | 128 |
| 关联引用深度 | 8 |
| Markdown 引用数 | 1,000 |
| 单个文本片段 | 64 KiB |
| 文本片段数、风险信号数 | 各 1,000 |

这些固定上限没有单独的配置键。超限或读取失败时，已取得的有效结果会保留，并记录预算或覆盖诊断；文件内容不会先截断再当作完整内容检查。可根据诊断将输入拆分后扫描。

## MCP 扫描

### 离线 JSON 与客户端配置

```bash
"$AUDIT_TOOL" scan ./tools-list.json --mcp
"$AUDIT_TOOL" scan ./servers-config.json --mcp
```

| 输入结构 | 读取内容 |
|---|---|
| 顶层 `tools` 数组 | 工具名称、描述、参数名称/类型/required，以及支持的参数描述字段 |
| 顶层 `prompts` 数组 | 名称、描述、`arguments` 中的参数信息和描述 |
| 顶层 `resources` / `contents` 数组 | URI、名称、描述、MIME 和明确提供的 `text` / `content` 文本 |
| `mcpServers` 或 `mcp.mcpServers` | 服务器名、URL、`command`、字符串 `args` 及对象位置 |

资源正文支持 `text/plain`、`text/markdown`；MIME 缺省且有明确文本字段时按纯文本处理。工具只读取已提供的对象，不沿资源 URI 获取内容。JSON 使用严格 UTF-8 格式，重复键、尾随数据和超深结构会被拒绝。

客户端配置仅用于静态对象解析，不启动命令、不连接 URL；`env` 和 `header` 不保存到对象事实中，配置值不参与指令风险检查。

### Python MCP 源码

```bash
"$AUDIT_TOOL" scan ./mcp-server --mcp
```

支持经明确导入构造的 `mcp.server.fastmcp.FastMCP` 或 `fastmcp.FastMCP` 实例，识别以下形式：

| 注册形式 | 支持范围 |
|---|---|
| `@instance.tool(...)` | 已关联当前文件函数的装饰器注册 |
| `instance.tool(...)(fn)` | 已关联当前文件函数的工厂注册 |
| `instance.add_tool(fn, ...)` | 官方 Python SDK 的函数注册 |

名称和描述使用静态可确定的参数；缺省、`None` 或空描述可取已关联函数的 docstring。显式静态描述优先于 docstring；动态描述保留覆盖诊断。独立 FastMCP 的 `add_tool(Tool)` 与官方 SDK 的函数注册不同，不属于上述函数注册形式。

Python 参数识别以官方 Python SDK `v1.26.0` 和独立 FastMCP `v2.13.0` 的签名为依据。条件绑定、动态参数和其他注册形式通过诊断说明分析范围。JSON 证据定位到原文件及 JSON Pointer，Python 证据定位到原始表达式或 docstring。

## 读取报告与保存结果

### 报告中的结果类型

| 类型 | 如何阅读 |
|---|---|
| Finding：正式风险 | 规则来源 `rule` 或 Skill AI 来源 `ai`；查看严重性、证据位置和整改建议，计入风险统计及 `--fail-on` |
| Preview：待确认线索 | 已有相关迹象但证据不足，供人工确认；不计入正式风险和阈值判断 |
| AIInsight：AI 分析建议 | 可选 AI 服务返回并通过本地校验的补充意见，独立展示 |
| Diagnostic：诊断 | 解释输入处理、支持范围、预算、数据集或能力执行情况 |

JSON 和 HTML 报告展示扫描类别、风险与证据、四项权限清单、依赖清单和诊断。权限及依赖清单用于复核扫描取得的事实，清单条目本身不等于风险。没有正式风险时显示“本次扫描未产生可展示的风险记录。”；解读结果时还应检查作业状态和诊断。

Python、Skill 文本和 MCP 字段保留各自的来源位置。凭据读取外传类文本风险只说明内容中存在相关要求，不代表实际网络行为已经发生。

### 作业与数据目录

| 内容 | XDG 设置有效时 | 默认回退路径 |
|---|---|---|
| 作业根目录 | `$XDG_STATE_HOME/linx-agent-sa/jobs` | `$HOME/.local/state/linx-agent-sa/jobs` |
| 用户漏洞数据 | `$XDG_DATA_HOME/linx-agent-sa/datasets` | `$HOME/.local/share/linx-agent-sa/datasets` |
| 用户配置 | `$XDG_CONFIG_HOME/linx-agent-sa/config.yaml` | `$HOME/.config/linx-agent-sa/config.yaml` |
| 用户默认规则 | `$XDG_CONFIG_HOME/linx-agent-sa/rules` | `$HOME/.config/linx-agent-sa/rules` |
| 系统漏洞数据 | `/usr/share/linx-agent-sa/datasets` | 无替代路径 |

XDG 路径应为绝对路径。每次扫描创建独立作业，保存数据库、日志及报告：

```text
<job-root>/<job-id>/
├── graph.sqlite
├── meta/
│   └── job.json
├── logs/
│   └── job.jsonl
└── output/
    ├── report.json
    └── report.html
```

首次报告格式由 `output.formats` 决定。`scan --output` 只改变报告发布目录，作业数据库和日志仍保存在作业根目录。查询或重生成报告时，应使用与扫描时相同的作业根目录和 XDG 设置。

工具以 `umask 077` 创建本地文件，目录使用 0700、报告及数据库等使用 0600。作业存储包含审计输入与证据，应按审计资料管理。

### 重生成与输出路径

`report` 和 `graph export` 使用已保存结果，不重读原输入、不重跑规则，也不访问模型或漏洞查询服务。即使删除原输入，仍可根据完整作业数据重生成报告。保存结果中缺少扫描类别或清单时，报告会标明信息未提供。

报告最下方“版本与数据来源”显示原扫描工具版本，JSON 对应 `provenance.tool.version`。版本随作业保存，重生成读取原值；旧作业缺少记录时显示“未记录”。该运行追溯字段不改变基础规范摘要。

报告和图导出检查目标归属并采用原子发布。目标已存在且不属于当前作业输出，或目标为符号链接时，会返回 `CLI_OUTPUT_EXISTS`，应选择新路径，退出码为 2。新扫描在启动前检查实际输出目标；发布期间发生冲突也拒绝覆盖，扫描 Job 标记 FAILED。真实写入或同步错误、已发布输出的完整性校验失败仍按报告错误处理，退出码为 3。

### 临时数据清理

扫描、报告重生成和图谱导出会登记并清理本次操作产生的临时资源。新扫描在输入、输出基本校验通过后，自动回收当前 Job 根目录 `.cleanup/` 中已登记、且所属操作已退出的残留；仍在运行的操作会跳过。启动回收和最终收尾各使用 5 秒预算，未完成项留待下次扫描重试；预算不保证中断单次文件系统调用。报告重生成和图谱导出不回收其他操作的数据。

清理失败以 `JOB_CLEANUP_FAILED` 在 stderr 告警，即使关闭 `output.progress` 仍可见；告警不改变原任务状态、原错误、退出码或 stdout JSON。关联作业的独立诊断在 `<job-root>/<job-id>/meta/cleanup/`，日志在 `logs/cleanup.jsonl`；未建立作业时写入 `<job-root>/.cleanup/diagnostics/` 和 `maintenance.jsonl`。记录失败会在告警中标记 `persistence_failed`。它们不进入冻结报告或风险统计。

已提交 Blob、图谱、证据、报告和日志继续保留；未登记的临时文件不自动删除。身份校验失败的路径及回滚冲突时保留的恢复备份不会自动删除，应结合告警中的会话/资源标识与私有清理记录检查，不要按文件名前缀批量删除临时目录。


stdout 用于最终 JSON，stderr 用于进度和错误；不要将二者合并后作为 JSON 解析。交互终端中的文件计数在同一行动态刷新，阶段结束后显示最终计数；重定向或 CI 日志仅保留阶段信息和最终计数，不持续追加中间计数。`output.progress: false` 只关闭进度，文件统计和 `logs/job.jsonl` 日志继续保留；日志无法写入时返回退出码 3。

`scan` 的最终 JSON 包含 `file_counts: {"read": 0, "analyzed": 0}`。`read` 是读取并校验通过的文件路径数，`analyzed` 是代码分析任务成功且运行记录保存成功的文件数；相同内容的不同路径分别计数，目录和被拒绝的成员不计数。这是本次调用的统计，不写入规范报告，也不在 `report` 重生成时补算。失败命令仍输出错误，不产生成功结果 JSON。

HTML 将同一主体、同一错误及相同覆盖范围的诊断合并显示次数，可展开查看诊断 ID 和请求 ID，支持按请求 ID 搜索。JSON 及保存结果保留独立诊断；统计卡片按诊断条数计数，筛选结果同时显示组数和条数。

## 离线 OSV 漏洞数据

漏洞匹配使用用户自行获取的 OSV 数据，扫描工具不会访问在线漏洞查询 API，也不会自动下载或更新数据。支持将原生 OSV ZIP 或单条漏洞 JSON 直接交给导入命令。

### 导入数据

假设本地已有原生 OSV 数据文件：

```bash
"$AUDIT_TOOL" datasets import ./osv-data.zip
```

单条漏洞记录也可直接导入：

```bash
"$AUDIT_TOOL" datasets import ./GHSA-example.json
```

文件路径替换为实际文件；ZIP 内保留原始漏洞记录的文件名与内容。每次导入发布一个不可变数据集，返回 ID、摘要和统计信息，并将成功导入的数据集设为活动数据集。导入校验失败时不发布本次数据，也不替换已有活动数据集。

### 列出检查与选择数据集

```bash
"$AUDIT_TOOL" datasets list
"$AUDIT_TOOL" datasets inspect 'dataset:<64位小写sha256>'
```

`dataset:<64位小写sha256>` 是占位符，应替换为命令返回的真实 ID。默认 `vulnerability.dataset: builtin` 选择活动数据集；每次导入会切换活动数据集，不会自动把多个导入的数据集合并成一个。需要稳定使用某一份数据时，在可信配置中指定 ID：

```yaml
schema_version: config/v1
vulnerability:
  dataset: "dataset:<64位小写sha256>"
```

```bash
"$AUDIT_TOOL" scan ./project --agent --config ./dataset.yaml
```

将上述 YAML 保存为 `dataset.yaml`，并先填入真实 ID。扫描会在开始分析前固定所选数据集的身份和摘要，报告可用于追溯该次使用的数据来源。

用户数据默认保存在 `$XDG_DATA_HOME/linx-agent-sa/datasets`；未设置有效 XDG 路径时使用 `$HOME/.local/share/linx-agent-sa/datasets`。如需把数据集命令的用户目录放到其他位置，在所有相关命令中使用同一个绝对 `XDG_DATA_HOME` 路径：

```bash
export XDG_DATA_HOME='/absolute/path/to/audit-data'
"$AUDIT_TOOL" datasets import ./osv-data.zip
"$AUDIT_TOOL" datasets list
"$AUDIT_TOOL" scan ./project --agent
```

PyPI/npm 是当前支持的依赖匹配生态。数据的更新时间、覆盖生态和版本范围会影响结果；仅有数据文件或未命中记录，都不能证明整个制品没有漏洞。

## AI 增强

AI 默认关闭。启用后，`--skill` 会直接审查 `SKILL.md` 正文和输入范围内的关联 Markdown，即使规则零命中也会请求模型。引用包括 Markdown 链接、已存在的反引号文件路径，以及明确 read/see 指令中的反引号 Markdown 路径；示例输出文件名不作为依赖。模型发现必须引用本次发送内容中的原文，并通过本地校验后保存为 `origin=ai`、`status=formal` 的 Finding，参与风险统计和 `--fail-on`。`TRUE_POSITIVE` 与 `CONTEXTUAL_RISK` 都可成为正式风险，报告保留判断类型、置信度、模型、提示词版本及证据位置；正式表示进入风险流程，不表示已证实攻击执行。

启用 Skill AI 即允许发送经过脱敏的正文和关联说明，包括其中的 Markdown 代码块；`ai.send_code` 仅控制已有源码证据片段发送。新语义审查不发送独立脚本正文。已有 Finding 的补充分析继续输出独立 AIInsight，不参与 `fail_on`；Agent/MCP 保持这一补充分析模式，没有正式规则风险时不请求模型。

长文按输入字符预算分块，保留局部重叠和入口上下文。未读取、引用缺失或超过请求上限的内容通过 AI 诊断列明；不把模型未看到的内容视作已审查。需要服务访问时，准备显式配置 `ai.yaml`：

```yaml
schema_version: config/v1
ai:
  provider: openai-compatible
  response_format: json_schema
  enabled: true
  endpoint: https://api.example.com/v1
  model: example-model
  credential_ref: env:LINX_AGENT_SA_AI_TOKEN
  allowed_hosts: [api.example.com]
  tls:
    insecure_skip_verify: false
  send_code: false
  partial_on_failure: true
  timeout: 60s
  max_input_chars: 50000
  max_output_tokens: 2048
  schema_retries: 2
```

将示例地址、模型和主机替换为实际服务配置。由当前终端或 CI 的秘密管理功能提供引用的凭据，例如：

```bash
export LINX_AGENT_SA_AI_TOKEN='replace-with-secret'
"$AUDIT_TOOL" config validate --config ./ai.yaml
"$AUDIT_TOOL" scan ./skill --skill --config ./ai.yaml
```

凭据也可以使用 `file:` 引用；不要把密钥直接作为 `credential_ref` 的值。`config validate` 校验配置结构，不实际调用服务，也不能证明凭据可读取、服务可达或模型可用。

AI 接收脱敏事实、有限证据及所选 Skill 的 Markdown 内容；服务返回内容还需通过格式、证据引用和隐私校验。Skill 正式 AI 风险纳入 canonical 摘要，开启 AI 后摘要可能变化。`send_code`、TLS 和失败策略的作用见[AI 配置](#ai-配置ai)。AI 失败可保留基础审计结果；当 `ai.partial_on_failure: true` 时，失败会令作业完整性下降，结合 `runtime.partial_as_failure` 决定是否返回退出码 4。

## 在 CI 中使用

将以下配置保存为 `ci.yaml`：

```yaml
schema_version: config/v1
rules:
  fail_on: high
runtime:
  partial_as_failure: true
output:
  progress: false
```

```bash
"$AUDIT_TOOL" scan ./project --agent --config ./ci.yaml --output ./ci-audit-output
```

扫描时使用显式指定的配置：HIGH/CRITICAL 正式风险触发退出码 1，`PARTIAL` 作业触发退出码 4。发生用法或运行错误时分别返回 2、3；同时满足多个条件时，按[退出码优先级](#退出码)处理。

`--config` 指定文件后不读取用户配置。CI 使用离线漏洞匹配时，应提前导入所需数据并保证扫描进程使用相同的数据目录；需要可追溯的固定结果时，在可信配置中指定数据集 ID。

## 自定义规则

默认规则可以导出到用户目录，供普通用户查看、修改和添加：

```bash
"$AUDIT_TOOL" rules init
```

命令输出包含实际目录 `path` 的 JSON。默认位置为 `~/.config/linx-agent-sa/rules/`；设置有效的 `XDG_CONFIG_HOME` 后使用 `$XDG_CONFIG_HOME/linx-agent-sa/rules/`，回退规则与用户配置相同。

```text
~/.config/linx-agent-sa/
├── config.yaml
└── rules/
    ├── README.md
    ├── credential-exfiltration.yaml
    ├── dangerous-call.yaml
    └── ...
```

初始化后，扫描自动使用此目录作为完整的默认规则集，替代内置规则。例如，修改 `credential-exfiltration.yaml` 的 `severity` 后，下次扫描按新等级出具结果；添加新 `.yaml` 文件即可新增规则，删除文件即可移除规则。无需配置 `rules.sources` 或传入 `--rules`，也无需维护清单和摘要。

用户目录仅发现当前层符合文件名要求的 `.yaml` 文件（不支持 `.yml`）；至少保留一条规则，不递归读取子目录。文件名使用英文字母、数字、点、下划线和连字符；规则仍须符合 `rule/v1`，同一 `(id, version)` 不得重复。普通说明文件可保留，目录条目及规则大小等仍受预算限制。可以直接校验命令输出的目录：

```bash
"$AUDIT_TOOL" rules validate "$HOME/.config/linx-agent-sa/rules"
```

如设置了 `XDG_CONFIG_HOME`，请替换为实际路径。默认扫描会自动创建缺失的规则目录；显式 `--config` 扫描在用户规则目录不存在时使用内置默认规则；目录已存在但为空、含无效规则、符号链接或不可读时明确报错，不回退到内置规则。新规则只能使用现有事实和算子；新增底层识别能力仍需修改程序。

`rules init` 自动创建的目录权限为 `0700`，文件为 `0600`；已有路径一律拒绝覆盖。升级不会自动改写用户规则。可在一个新的空目录中导出程序内置的默认配置和规则，与现有文件比较后自行合并：

```bash
mkdir -m 700 ./default-templates
XDG_CONFIG_HOME="$PWD/default-templates" "$AUDIT_TOOL" config init
XDG_CONFIG_HOME="$PWD/default-templates" "$AUDIT_TOOL" rules init
```

导出的模板位于 `./default-templates/linx-agent-sa/`。初始化先构建私有临时目录，再原子发布完整规则目录；已有目录不自动修复或覆盖。

每次扫描计算实际使用的规则文件摘要及规则包摘要，保存到作业；报告重新生成读取冻结作业，不重新加载当前用户规则。

此外，仍可追加带清单的发布规则包。先校验，再用于扫描：

```bash
"$AUDIT_TOOL" rules validate ./my-rule-pack
"$AUDIT_TOOL" scan ./project --agent \
  --rules ./rules/team-a \
  --rules ./rules/team-b
```

提供多个 `--rules` 时加载指定的多个包；该列表替换配置中的 `rules.sources`，不替换当前默认规则集（用户目录存在时使用用户规则，否则使用内置规则）。这些发布规则包需要符合 `rule-pack/v1` 和 `rule/v1` 契约；规则文件摘要、重复身份或引擎范围校验失败会拒绝加载。

规则模板可通过 `rules init` 导出，编辑后使用 `rules validate` 校验。正式规则 Finding 必须关联证据；Preview 只作为待确认线索，不参与正式风险统计或退出码阈值判断。

## 命令与参数参考

### 通用用法

```text
linx-agent-sa <command> [subcommand] [arguments] [options]
```

所有命令都支持 `-h`、`--help`。无参数运行显示主帮助；也可使用 `help [command]` 查看指定命令帮助，例如：

```bash
"$AUDIT_TOOL" help scan
"$AUDIT_TOOL" help graph export
```

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `-h`、`--help` | 布尔开关 | `false` | 显示当前命令的帮助，不执行该命令的业务操作 |
| `help [command]` 的 `command` | 命令路径，可省略 | 主命令 | 如 `scan`、`config validate`、`graph export` |

`--config` 仅由 `scan` 和 `config validate` 提供，不是全局选项。命令选项中的枚举值忽略大小写；配置文件中的枚举值须按下文给出的大小写填写。同一选项不得重复指定，只有 `scan --rules` 支持多次使用。路径和 ID 参数必须是非空 UTF-8 文本；包含空格的路径应加引号。

### 命令总览

| 命令 | 用途 | stdout 输出 |
|---|---|---|
| `scan <path>` | 执行静态审计并生成报告 | 作业结果 JSON |
| `report <job-id>` | 重生成已有作业的 JSON/HTML 报告 | 输出清单 JSON |
| `graph export <job-id>` | 导出已有作业的事实图 | 输出清单 JSON |
| `capabilities list` | 列出分析能力及状态 | 文本表格 |
| `capabilities inspect <id>` | 查看一个分析能力 | 描述信息 JSON |
| `config init` | 生成用户配置 | JSON，包含生成文件的 `path`；已有文件时拒绝覆盖 |
| `config validate` | 校验配置 | 成功提示；使用 `--effective` 时为有效配置 JSON |
| `datasets import <path>` | 导入离线漏洞数据 | 数据集信息 JSON |
| `datasets list` | 列出可用漏洞数据集 | 数据集列表 JSON |
| `datasets inspect <dataset-id>` | 检查指定漏洞数据集 | 数据集信息 JSON |
| `rules init` | 导出可编辑的用户规则 | JSON，包含目录 `path`；已有路径拒绝覆盖 |
| `rules validate <path>` | 校验用户规则目录或发布规则包 | 成功提示 |
| `version` | 查看工具与接口版本 | 六项版本信息 JSON |

`graph`、`capabilities`、`config`、`datasets`、`rules` 是命令分组，执行操作时需指定对应子命令。

### scan

```text
scan <path> (--agent | --skill | --mcp) [--config <file>] [--rules <dir>] [--fail-on <level>] [--output <dir>] [--enable-ai]
```

| 参数 | 类型 | 默认值或默认行为 | 说明 |
|---|---|---|---|
| `path` | 必填位置参数，路径 | 无 | 本地源码目录、普通文件或受支持的软件包 |
| `--agent` / `--skill` / `--mcp` | 三选一布尔开关 | 无默认值 | 显式指定制品类型；普通 Python 源码使用 `--agent`；从已有作业生成报告不需再次指定 |
| `--config` | 文件路径 | 使用用户配置 | 只读取指定文件，替代用户配置；缺少字段使用内置默认值 |
| `--rules` | 规则包目录，可重复 | 使用配置中的 `rules.sources` | 每次指定一个本地规则包；提供后整组替换配置中的额外规则来源，默认规则集仍加载 |
| `--fail-on` | 枚举字符串 | 未指定时使用配置，内置为 `none` | `none`、`low`、`medium`、`high`、`critical`；对正式风险设置退出码阈值 |
| `--output` | 目录路径 | `<job-root>/<job-id>/output/` | 首次扫描报告的发布目录，不是某一个报告文件路径 |
| `--enable-ai` | 布尔开关 | 未指定时使用 `ai.enabled`，内置为 `false` | 覆盖 AI 开关；启用前必须配置服务地址、模型、凭据引用和允许的主机；可用 `--enable-ai=false` 关闭 |

`scan` 没有 `--format`，首次报告格式通过 `output.formats` 配置。

### report

```text
report <job-id> [--format <format>] [--output <file>]
```

| 参数 | 类型 | 默认值或默认行为 | 说明 |
|---|---|---|---|
| `job-id` | 必填位置参数，作业 ID | 无 | 使用扫描结果返回的 `job_id` |
| `--format` | 枚举字符串 | `json` | `json` 或 `html`；选择此次重生成报告的格式 |
| `--output` | 文件路径 | `<job-root>/<job-id>/output/report.<format>` | 目标报告文件；已有外部文件不会被覆盖 |

读取 Job 根目录由用户配置和 XDG 环境确定。若扫描使用显式配置中的自定义 `output.job_root`，需在报告命令可读取的用户配置中设置同一根目录；`report` 不接受 `--config`。

### graph export

```text
graph export <job-id> [--format json] [--output <file>]
```

| 参数 | 类型 | 默认值或默认行为 | 说明 |
|---|---|---|---|
| `job-id` | 必填位置参数，作业 ID | 无 | 要导出的终态作业；需要有效的只读快照 |
| `--format` | 枚举字符串 | `json` | 仅支持 `json` |
| `--output` | 文件路径 | `<job-root>/<job-id>/output/graph.json` | 导出节点、关系及证据引用；内容经过脱敏 |

`graph export` 与 `report` 使用相同的 Job 根目录加载方式，也不接受 `--config`。

### capabilities list 与 inspect

```text
capabilities list [--kind <kind>] [--enabled <state>]
capabilities inspect <id>
```

| 命令 | 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|---|
| `list` | `--kind` | 枚举字符串 | `all` | `all` 或 `builtin`；按能力类型筛选 |
| `list` | `--enabled` | 枚举字符串 | `all` | `all`、`true` 或 `false`；按启用状态筛选，不是无值布尔开关 |
| `inspect` | `id` | 必填位置参数，能力 ID | 无 | 从 `list` 输出获取；显示版本、依赖、消费/产生的事实类型及配置摘要 |

```bash
"$AUDIT_TOOL" capabilities list --kind builtin --enabled true
"$AUDIT_TOOL" capabilities inspect python.parser
```

### config init

```text
config init
```

在用户配置路径生成带注释的完整默认配置，并输出包含绝对路径 `path` 的 JSON。无需管理员权限；自动创建的配置目录权限为 `0700`，文件权限为 `0600`。目标文件或符号链接已存在时返回退出码 2（`CLI_OUTPUT_EXISTS`），不覆盖。此命令不接受 `--config` 或其他选项（`--help` 除外）。

### config validate

```text
config validate [--config <file>] [--effective]
```

| 参数 | 类型 | 默认值或默认行为 | 说明 |
|---|---|---|---|
| `--config` | 文件路径 | 读取用户配置（若存在） | 只加载指定文件，跳过用户配置；缺省字段使用内置默认值，文件不存在时报错 |
| `--effective` | 布尔开关 | `false` | 打印合并并脱敏后的有效配置 JSON |

此命令只读取选中的配置文件，不创建用户文件、不调用 AI 服务。使用 `--config` 时跳过用户配置；未指定时校验用户配置与内置默认值组成的有效配置。

### datasets

```text
datasets import <path>
datasets list
datasets inspect <dataset-id>
```

| 命令 | 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|---|
| `import` | `path` | 必填位置参数，文件路径 | 无 | 原生 OSV ZIP 或单条漏洞 JSON；导入成功后成为活动数据集 |
| `list` | 无业务参数 | — | — | 列出用户数据目录和系统数据目录中的数据集及活动状态 |
| `inspect` | `dataset-id` | 必填位置参数，数据集 ID | 无 | `dataset:` 加 64 位小写十六进制摘要；应直接使用导入或列示返回的 ID |

上述命令没有数据目录选项，也不接受 `--config`；用户数据目录由 `XDG_DATA_HOME` 决定。扫描选择其他索引目录的方法见配置字段 `vulnerability.index_dir`。

### rules init

```text
rules init
```

将当前版本的默认规则和说明导出到用户规则目录，无需管理员权限或额外参数。已有目录、文件或符号链接均返回退出码 2（`CLI_OUTPUT_EXISTS`）；不支持覆盖或自动合并。成功输出 JSON 字段 `path`，随后编辑或新增该目录中的 `.yaml` 即可在下次扫描生效。

### rules validate

```text
rules validate <path>
```

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `path` | 必填位置参数，目录 | 无 | 含 `rule-pack.yaml` 时按发布规则包校验清单、摘要和引擎范围；否则按可编辑目录发现并校验规则；不修改来源目录 |

### version

`version` 无业务参数，输出以下六项：

| 字段 | 说明 |
|---|---|
| `cli` | 已安装工具的版本号 |
| `go` | 编译使用的 Go 版本 |
| `report_schema` | 当前新作业报告契约版本：`report.json/v2`；仍兼容读取合法 `report.json/v1` |
| `capability_api` | 分析能力接口版本：`capability.api/v1` |
| `config_schema` | 配置契约版本：`config/v1` |
| `contract_schema` | 公共契约版本：`contract-bundle/v1` |

## 配置文件参考

### 配置位置与选择规则

默认扫描自动生成并读取用户配置。编辑 `~/.config/linx-agent-sa/config.yaml` 后，下次运行自动生效，无需 `--config`；也可通过 `config init` 提前生成。`XDG_CONFIG_HOME` 未设置、为空或为相对路径时，回退到 `$HOME/.config`；回退要求 `HOME` 为绝对路径。

配置采用 UTF-8、单文档 YAML，遵循 `config/v1`。每次最多读取一个外置配置文件：

| 优先级（低到高） | 来源 | 行为 |
|---|---|---|
| 1 | 内置默认值 | 为未配置字段提供默认值 |
| 2 | 用户配置或 `--config <file>` | 二选一：指定 `--config` 时只读指定文件，否则读取用户配置 |
| 3 | 当前命令实际提供的选项 | 覆盖对应配置字段；未传入的选项不覆盖配置 |

不自动读取输入目录、当前工作目录或系统目录中的其他配置文件。`--config` 文件必须存在；选中的文件无效或不可读时明确报错，不尝试其他配置。非扫描命令在用户配置不存在时直接使用内置默认值，不创建文件。查看脱敏后的有效值：

```bash
"$AUDIT_TOOL" config validate --effective
"$AUDIT_TOOL" config validate --config ./audit.yaml --effective
```

配置文件可以只写需要调整的字段，其余继承内置默认值。对象按字段递归合并，数组整组替换。例如：

```yaml
rules:
  fail_on: high
output:
  formats: [html]
```

`--fail-on`、`--enable-ai`、`--rules` 仅在命令中显式提供时覆盖相应字段。`--enable-ai=false` 可临时关闭配置已启用的 AI；未传该参数时遵循 `ai.enabled`。`--output` 只改变报告发布位置，不改变 `output.job_root`。

配置文件最大为 1 MiB，必须是普通文件。符号链接、FIFO、设备、多文档 YAML、重复键、非字符串键、Anchor/Alias、显式 Tag 和过深结构均会被拒绝。未知字段会被拒绝；布尔值使用 `true`、`false`，不要写成字符串。

### 完整默认配置

下面的字段和值与工具内置默认配置一致。可保存为 `audit.yaml`，也可删去无需覆盖的部分。

```yaml
schema_version: config/v1
scan:
  follow_symlinks: false
  archive:
    max_files: 100000
    max_total_bytes: 2147483648
    max_file_bytes: 134217728
    max_ratio: 100
    max_depth: 32
runtime:
  task_timeout: 300s
  max_concurrency: 8
  partial_as_failure: false
rules:
  fail_on: none
  sources: []
  max_files: 256
  max_expression_nodes: 512
  max_matches_per_rule: 100000
  max_outputs_per_rule: 1000
  on_duplicate: error
  rule_timeout: 60s
  evaluation_timeout: 240s
vulnerability:
  dataset: builtin
  index_dir: builtin
  ecosystems: [PyPI, npm]
  on_unknown: diagnostic
ai:
  provider: openai-compatible
  response_format: json_schema
  enabled: false
  endpoint: https://localhost.invalid/v1
  model: ""
  credential_ref: ""
  allowed_hosts: []
  tls:
    insecure_skip_verify: false
  send_code: false
  partial_on_failure: false
  timeout: 60s
  max_input_chars: 50000
  max_output_tokens: 2048
  schema_retries: 2
output:
  job_root: xdg
  formats: [json, html]
  progress: true
```

```bash
"$AUDIT_TOOL" config validate --config ./audit.yaml
"$AUDIT_TOOL" config validate --config ./audit.yaml --effective
"$AUDIT_TOOL" scan ./project --agent --config ./audit.yaml
```

将配置保存为用户配置或通过 `--config` 指定即可使用。

### 配置版本与输入展开：schema_version、scan

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `schema_version` | 字符串 | `config/v1` | 固定为 `config/v1` | 标识工具配置契约；省略时由内置配置补齐 |
| `scan.follow_symlinks` | 布尔值 | `false` | 仅允许 `false` | 不跟随输入中的符号链接，不能通过配置开启 |
| `scan.archive.max_files` | 整数 | `100000` | 1–100000 | 输入展开时接受的文件数量上限，也用于目录输入 |
| `scan.archive.max_total_bytes` | 整数，字节 | `2147483648` | 1–2147483648 | 接受文件的累计字节上限，默认 2 GiB |
| `scan.archive.max_file_bytes` | 整数，字节 | `134217728` | 1–134217728 | 单个输入文件或展开成员的大小上限，默认 128 MiB |
| `scan.archive.max_ratio` | 数值 | `100` | 1–100 | 归档展开体积相对于压缩输入体积的比例上限 |
| `scan.archive.max_depth` | 整数 | `32` | 0–128 | 制品内部相对路径的深度上限；根目录文件深度为 0，`a/b.py` 为 1 |

目录输入与归档输入均受文件数、字节和路径深度限制。`max_depth` 不代表递归解包层数：工具只展开显式输入的软件包，内部归档保留为文件并记录覆盖缺口；需要分析其内容时，应将它作为独立输入扫描。

大型目录或归档的输入文件图自动分批构建，每批最多 50000 个操作，全部批次在同一事务中提交；任一批次失败或取消时，整份输入图回滚。目录数量及拒绝条目诊断数量各有 100000 条元数据保护上限。上述文件、字节、路径深度配额仍然生效；后续代码分析和规则检查也有各自的资源限制，因此这些配额不代表完整扫描的规模保证。

### 运行配置：runtime

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `runtime.task_timeout` | 时长字符串 | `300s` | 正整数加 `ms`、`s` 或 `m` | 每次能力规划/任务执行的时限，不是整个扫描的总时限 |
| `runtime.max_concurrency` | 整数 | `8` | 1–8 | 能力任务并发上限；降低时可减少同时执行的任务数 |
| `runtime.partial_as_failure` | 布尔值 | `false` | `true`、`false` | 为 `true` 时，`PARTIAL` 作业返回退出码 4，适用于要求完整覆盖的 CI |

时长示例：`500ms`、`60s`、`5m`。不接受零值、负值、小数或 `1m30s` 这样的复合写法。

### 规则配置：rules

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `rules.fail_on` | 字符串 | `none` | `none`、`low`、`medium`、`high`、`critical` | 正式风险退出码阈值；`none` 不因风险发现阻断 |
| `rules.sources` | 字符串数组 | `[]` | 本地规则包目录路径 | 额外规则来源；默认规则集仍加载；可被 `scan --rules` 整组覆盖 |
| `rules.max_files` | 整数 | `256` | 1–256 | 每个规则包的文件计数预算（含生成的清单），不是扫描源码文件数量 |
| `rules.max_expression_nodes` | 整数 | `512` | 1–512 | 每条规则的表达式节点上限，限制规则复杂度 |
| `rules.max_matches_per_rule` | 整数 | `100000` | 1–1000000 | 单条规则候选评估的每批数量上限；自动继续后续批次，不截断候选 |
| `rules.max_outputs_per_rule` | 整数 | `1000` | 1–1000 | 单条规则最多产生的结果数量 |
| `rules.on_duplicate` | 字符串 | `error` | 固定为 `error` | 重复规则身份报错，不静默覆盖或选取其中一条 |
| `rules.rule_timeout` | 时长字符串 | `60s` | 正整数加 `ms`、`s` 或 `m` | 单条规则执行时限 |
| `rules.evaluation_timeout` | 时长字符串 | `240s` | 正整数加 `ms`、`s` 或 `m` | 每个规则包的整体评估时限 |

规则时限还受外层 `runtime.task_timeout` 约束，延长单条规则或规则包时限不会取消外层任务时限。`--fail-on` 统计正式规则 Finding 和正式 AI Finding；Preview、AIInsight、Diagnostic 不参与风险阻断。

### 漏洞配置：vulnerability

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `vulnerability.dataset` | 字符串 | `builtin` | `builtin` 或已导入的 `dataset:<sha256>` ID | `builtin` 选择活动数据集；指定 ID 时使用该不可变数据集，不按导入时间自动切换 |
| `vulnerability.index_dir` | 字符串 | `builtin` | `builtin` 或本地索引根目录 | 扫描使用的已导入数据库目录，根目录下含数据集 ID 子目录；不是原始 OSV ZIP/JSON 路径 |
| `vulnerability.ecosystems` | 唯一字符串数组 | `[PyPI, npm]` | 元素为 `PyPI`、`npm` | 配置契约中的生态声明；当前依赖链仍按识别到的 PyPI/npm 依赖处理，修改此字段不用于过滤扫描依赖或导入记录，建议保留默认值 |
| `vulnerability.on_unknown` | 字符串 | `diagnostic` | 固定为 `diagnostic` | 无法确定漏洞匹配结论时记录诊断，不生成确定的漏洞 Finding |

`index_dir: builtin` 优先使用用户数据目录，其次查找可执行文件旁的 `datasets/`，最后查找 `/usr/share/linx-agent-sa/datasets/`。选择活动数据集时使用第一个含 `active.json` 的目录；指定数据集 ID 时使用第一个含该 ID 的目录。自定义索引根目录需使用已完成导入的数据；数据集命令本身仍按 `XDG_DATA_HOME` 管理用户目录，不受扫描配置中的 `index_dir` 改写。

数据集缺失属于分析覆盖缺口，不能解释为未发现漏洞。`OSV_UNKNOWN` 本身只是一条诊断，不会单独令作业变为 `PARTIAL`；不支持的生态或不可用数据集仍可能影响完整性。

### AI 配置：ai

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `ai.provider` | 字符串 | `openai-compatible` | 固定为 `openai-compatible` | 使用兼容服务协议 |
| `ai.response_format` | 字符串 | `json_schema` | `json_schema`、`json_object` | 请求响应格式；服务不支持 `json_schema` 时可显式选择 `json_object`，本地仍执行 Schema 校验 |
| `ai.enabled` | 布尔值 | `false` | `true`、`false` | 是否启用 AI；可由 `scan --enable-ai` 覆盖 |
| `ai.endpoint` | HTTPS URL | `https://localhost.invalid/v1` | 有效 HTTPS 地址 | 服务地址；不得含 URL 凭据、query 或 fragment；默认地址是占位值，不是可用服务 |
| `ai.model` | 字符串 | `""` | 最多 200 个字符 | 模型标识；启用 AI 时必须非空 |
| `ai.credential_ref` | 字符串 | `""` | 空值、`env:<变量名>`、`file:<路径>`；最多 512 个字符 | 凭据引用；启用 AI 时必须填写有效引用，不直接写入密钥值 |
| `ai.allowed_hosts` | 唯一字符串数组 | `[]` | 主机名，不含协议或路径 | 服务访问允许列表；启用时至少一项，且必须包含 endpoint 的主机；不支持通配符 |
| `ai.tls.insecure_skip_verify` | 布尔值 | `false` | `true`、`false` | `false` 时验证 TLS 证书；设为 `true` 会跳过证书验证并产生高风险诊断 |
| `ai.send_code` | 布尔值 | `false` | `true`、`false` | 是否允许发送经过隐私检查的有限源码证据片段；不控制已启用的 Skill 正文/关联 Markdown 发送，正文中的代码块仍作为指令文本审查 |
| `ai.partial_on_failure` | 布尔值 | `false` | `true`、`false` | AI 失败是否影响作业完整性；为 `false` 时仍保留失败诊断 |
| `ai.timeout` | 时长字符串 | `60s` | 正整数加 `ms`、`s`、`m` 或 `h` | 单个 AI 请求流程的总时限，包括凭据解析、连接、等待响应头、读取响应体和 Schema 重试 |
| `ai.max_input_chars` | 整数，字符数 | `50000` | 1–200000 | 单次请求输入字符预算，限制实际序列化输入；Skill 内容超限时按行分块，正常情况下保留 20 行重叠和最多 2,000 字符入口上下文 |
| `ai.max_output_tokens` | 整数，token 数 | `2048` | 1–8192 | 单次请求输出 token 预算；过小可能导致响应被截断和拒绝 |
| `ai.schema_retries` | 整数 | `2` | 0–5 | 响应 JSON 格式或 Schema 校验失败后允许的额外请求次数；0 表示不重试，2 表示最多 3 次尝试 |

只有被归类为 `AI_SCHEMA_INVALID` 的响应 JSON 格式或 Schema 校验失败会触发上述重试；鉴权、网络、限流、超时、拒绝等错误不按此配置重试。同一个请求的所有尝试共享 `ai.timeout`，重试不会重新获得一份完整超时时间，外层任务时限仍有效。

启用 `send_code` 时，只发送与证据位置对应、最多 4096 字节且通过隐私检查的 UTF-8 片段。敏感材料和硬编码秘密类证据不会因此被允许外发原文。

### 输出配置：output

| 字段 | 类型 | 默认值 | 允许值/范围 | 说明 |
|---|---|---|---|---|
| `output.job_root` | 字符串 | `xdg` | `xdg` 或本地目录路径 | Job 持久化根目录，包含作业数据库、日志和默认报告；不是 `scan --output` 指定的报告发布目录 |
| `output.formats` | 唯一字符串数组 | `[json, html]` | 元素为 `json`、`html`；扫描时至少一项 | 首次扫描报告格式；只需要 HTML 时可写 `[html]` |
| `output.progress` | 布尔值 | `true` | `true`、`false` | 是否将扫描进度写到 stderr；关闭后作业日志仍保存 |

## 状态退出码与排障

### Job 状态

| 状态 | 含义 |
|---|---|
| `CREATED` | 作业身份已创建 |
| `VALIDATING` | 校验输入、配置、规则和分析资源 |
| `READY` | 分析计划与资源已固定 |
| `RUNNING` | 正在提取事实与分析风险 |
| `REPORTING` | 正在生成和发布结果 |
| `SUCCEEDED` | 核心流程完成，没有需要记录为部分完成的覆盖缺口；仍可能发现风险 |
| `PARTIAL` | 已有可用结果，但部分分析不可用、受限或失败；不能等同于完整扫描 |
| `FAILED` | 核心流程、存储或结果发布失败，不保证具有可用的规范报告 |

### 退出码

| 退出码 | 含义 | 常见情形 |
|---:|---|---|
| 0 | 命令成功且未触发阻断策略 | `SUCCEEDED`；或允许部分结果的 `PARTIAL` |
| 1 | 正式风险达到阈值 | `--fail-on high` 且存在 HIGH/CRITICAL Finding |
| 2 | 用法或预检错误 | 参数错误、输入不存在、配置无效、规则预检失败 |
| 3 | 运行失败 | Job `FAILED`、存储失败、报告或图导出失败 |
| 4 | 部分完成被配置为失败 | `PARTIAL` 且 `runtime.partial_as_failure: true` |

优先级为：用法/运行错误，其次部分完成阻断，最后风险阈值阻断。一个 `PARTIAL` 作业同时达到风险阈值，且 `partial_as_failure` 为 `true` 时返回 4；为 `false` 时仍可能因风险返回 1。退出码 0 本身不能证明没有风险或完成全部能力。

### 常见问题

| 现象或错误码 | 含义与处理 |
|---|---|
| 结果为 `PARTIAL`，但退出码为 0 | 默认允许部分结果；查看报告中的覆盖缺口，需要严格完整性时设置 `runtime.partial_as_failure: true` |
| `OSV_DATASET_UNAVAILABLE` | 依赖漏洞数据不可用；先导入原生 OSV 数据，并确认数据目录和活动数据集 |
| `OSV_UNKNOWN` | 某项匹配无法确定；检查依赖版本与数据覆盖，不将其理解为无漏洞；此诊断本身不单独导致 `PARTIAL` |
| `LANGUAGE_UNSUPPORTED` | 源码语言尚未获得结构化语义分析；其他已支持的分析可继续进行 |
| `SKILL_TEXT_INVALID` | Skill Markdown 编码或正文分界无效；检查 UTF-8 编码及 frontmatter 分隔符 |
| `SKILL_TEXT_COVERAGE` | Skill 关联文件的读取范围说明；查看目标文件、引用路径及具体原因 |
| `SKILL_TEXT_UNSUPPORTED` | Skill 入口或引用形式不在支持范围；确认输入中存在 `SKILL.md`，并使用输入根内的相对 Markdown 链接 |
| `RULE_BUDGET_EXCEEDED` | 文本提取或规则处理达到预算；按报告指示拆分输入，检查未分析范围 |
| `PROFILE_NOT_IDENTIFIED` | 未形成专门制品画像；普通源码与依赖检查仍可运行，不要求为了扫描补写声明文件 |
| `CFG_SCHEMA_INVALID` | 字段、类型、范围、格式或配置文件读取不符合要求；先执行 `config validate`，结合错误中的位置查找问题 |
| `CLI_OUTPUT_EXISTS` | 目标已存在且不属于当前作业，或是符号链接；选择新输出路径 |
| `REPORT_NOT_AVAILABLE` | 作业不符合报告重生成条件；确认状态、冻结结果和 Job 根目录 |
| `STORE_REFERENCE_INVALID` | 引用的 Job、数据集或对象不存在；检查 ID 及 XDG/索引路径是否与创建时一致 |
| `ARCHIVE_QUOTA_EXCEEDED` | 展开数量、大小、比例或深度超过预算；缩小输入或在可信配置允许范围内调整相关字段 |
| `PYTHON_SYNTAX_ERROR` | Python 代码无法完整解析；查看对应文件和行号，结合已有结果与覆盖诊断判断 |
| `AI_AUTH_FAILED`、`AI_NETWORK_ERROR`、`AI_TIMEOUT` | 检查引用的凭据、允许主机、TLS、服务可达性和请求时限；本地配置校验不代替服务检查 |
| `JOB_CLEANUP_FAILED` | 临时清理或回收失败；原任务结果保持不变，查看独立清理诊断，后续扫描会重试可删除资源 |
| `STORE_IO_ERROR` | 存储或日志读写失败；检查目录权限、可写空间与作业日志 |

错误通常在 stderr 以脱敏后的 `code`、`message`、`details` JSON 输出。核心输入展开失败、未形成有效文件图时可直接 `FAILED`，不会用空报告表示“没有风险”；部分成员被拒绝但其他结果可用时，应结合 `PARTIAL` 与诊断判断。

## 许可证与第三方声明

Copyright (c) 2026 Linx Software, Inc.

本项目自主开发且有权授权的代码、规则及文档采用[木兰宽松许可证第 2 版（MulanPSL-2.0）](LICENSE)。第三方组件、漏洞数据、外部扫描样本及其他另有声明的材料适用各自许可；不因本项目许可而改变原有版权和使用条件。

第三方版权与许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，完整原文及逐文件覆盖清单见 [LICENSES](LICENSES/README.md)。源码包和二进制包分发时应附带相应许可材料；用户另行导入或交付 OSV 数据、测试样本时，还需履行这些材料自身的许可要求。

## 参考资料

- [默认配置](internal/cli/assets/defaults.yaml)：工具配置的字段与默认值。
- [配置 Schema](schemas/runtime_assets/config-v1.json)：配置格式、类型和允许值。
- [内置规则模板](schemas/runtime_assets/rules/)：内置检查及规则表达式。
- [JSON 报告 Schema](internal/result/schema_assets/report-v2.json)：供自动化读取报告时参考。
