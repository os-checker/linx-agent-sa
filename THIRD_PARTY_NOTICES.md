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

# 第三方许可证与版权声明

本文件适用于 linx-agent-sa 的第三方依赖和相关数据来源。项目自主且有权授权的代码、规则与文档采用 [MulanPSL-2.0](LICENSE)；第三方材料继续适用各自许可，本文及项目版权头不替换上游权利声明。完整原文见 [LICENSES](LICENSES/README.md)。

## 软件组件

清单列明当前 go.mod（包含 replace）中的 CLI 依赖、Go 运行时及随附的补充许可材料。下表的版权信息为摘要，完整版权、免责、署名和子组件声明以保存的原文为准；不会以本项目公司名替换上游作者。

| 组件／上游 | 实际版本 | 原许可 | 版权与归属摘要 | 用途及许可文件 |
|---|---|---|---|---|
| [github.com/inconshreveable/mousetrap](https://github.com/inconshreveable/mousetrap) | v1.1.0 | Apache-2.0 | Copyright 2022 Alan Shreve (@inconshreveable) | 平台相关直接依赖；[原文](LICENSES/go/github.com/inconshreveable/mousetrap@v1.1.0/LICENSE) |
| [github.com/klauspost/compress](https://github.com/klauspost/compress) | v1.18.0 | BSD-3-Clause; per-file MIT and Apache-2.0 notices retained | Copyright (c) 2012 The Go Authors. All rights reserved. | CLI 运行依赖；[原文](LICENSES/go/github.com/klauspost/compress@v1.18.0/LICENSE) |
| [github.com/mattn/go-pointer](https://github.com/mattn/go-pointer) | v0.0.1 | MIT | Copyright (c) 2019 Yasuhiro Matsumoto | CLI 运行依赖；[原文](LICENSES/go/github.com/mattn/go-pointer@v0.0.1/LICENSE) |
| [github.com/mattn/go-sqlite3](https://github.com/mattn/go-sqlite3) | v1.14.48 | MIT; SQLite core public domain | Copyright (c) 2014 Yasuhiro Matsumoto | CLI 运行依赖；[原文](LICENSES/go/github.com/mattn/go-sqlite3@v1.14.48/LICENSE) |
| [github.com/santhosh-tekuri/jsonschema/v6](https://github.com/santhosh-tekuri/jsonschema) | v6.0.2 | Apache-2.0 | Santhosh Tekuri（上游维护者；LICENSE 未填写具名版权行） | CLI 运行依赖；[原文](LICENSES/go/github.com/santhosh-tekuri/jsonschema/v6@v6.0.2/LICENSE) |
| [github.com/spf13/cobra](https://github.com/spf13/cobra) | v1.10.2 | Apache-2.0 | Copyright 2013-2023 The Cobra Authors | CLI 运行依赖；[原文](LICENSES/go/github.com/spf13/cobra@v1.10.2/LICENSE.txt) |
| [github.com/spf13/pflag](https://github.com/spf13/pflag) | v1.0.9 | BSD-3-Clause | Copyright (c) 2012 Alex Ogier. All rights reserved. | CLI 运行依赖；[原文](LICENSES/go/github.com/spf13/pflag@v1.0.9/LICENSE) |
| [github.com/tree-sitter/go-tree-sitter](https://github.com/tree-sitter/go-tree-sitter) | v0.24.1-0.20250202211042-adc13ffd8b2c | MIT; Unicode/ICU notices | Copyright (c) 2024 Amaan Qureshi <amaanq12@gmail.com>；Unicode, Inc.、IBM 及原文所列其他贡献者 | CLI 运行依赖；[原文](LICENSES/go/github.com/tree-sitter/go-tree-sitter@v0.24.1-0.20250202211042-adc13ffd8b2c/LICENSE) |
| [github.com/tree-sitter/tree-sitter-python](https://github.com/tree-sitter/tree-sitter-python) | v0.25.0 | MIT | Copyright (c) 2016 Max Brunsfeld | CLI 运行依赖；[原文](LICENSES/go/github.com/tree-sitter/tree-sitter-python@v0.25.0/LICENSE) |
| [github.com/ulikunitz/xz](https://github.com/ulikunitz/xz) | v0.5.15 | BSD-3-Clause | Copyright (c) 2014-2022  Ulrich Kunitz | CLI 运行依赖；[原文](LICENSES/go/github.com/ulikunitz/xz@v0.5.15/LICENSE) |
| [github.com/yuin/goldmark](https://github.com/yuin/goldmark) | v1.8.5 | MIT | Copyright (c) 2019 Yusuke Inuzuka | CLI 运行依赖；[原文](LICENSES/go/github.com/yuin/goldmark@v1.8.5/LICENSE) |
| [go.yaml.in/yaml/v3](https://pkg.go.dev/go.yaml.in/yaml/v3@v3.0.2) | v3.0.2 | MIT and Apache-2.0, by file; NOTICE retained | Kirill Simonov；Canonical Ltd. | CLI 运行依赖；[原文](LICENSES/go/go.yaml.in/yaml/v3@v3.0.2/LICENSE) |
| [golang.org/x/text](https://pkg.go.dev/golang.org/x/text@v0.21.0) | v0.21.0 | BSD-3-Clause | Copyright 2009 The Go Authors. | CLI 运行依赖；[原文](LICENSES/go/golang.org/x/text@v0.21.0/LICENSE) |
| [Go runtime, standard library and used vendored packages](https://go.dev/LICENSE) | go1.26.6 | BSD-3-Clause | Copyright 2009 The Go Authors. | 编译进入二进制；[原文](LICENSES/go-runtime/go1.26.6/LICENSE) |
| [PyYAML](https://pypi.org/project/PyYAML/6.0.2/) | 6.0.2 | MIT | Copyright (c) 2017-2021 Ingy döt Net | 补充许可材料（非运行依赖）；[原文](LICENSES/python/PyYAML@6.0.2/LICENSE) |
| [jsonschema](https://pypi.org/project/jsonschema/4.23.0/) | 4.23.0 | MIT | Copyright (c) 2013 Julian Berman | 补充许可材料（非运行依赖）；[原文](LICENSES/python/jsonschema@4.23.0/COPYING) |
| [attrs](https://pypi.org/project/attrs/26.1.0/) | 26.1.0 | MIT | Copyright (c) 2015 Hynek Schlawack and the attrs contributors | 补充许可材料（非运行依赖）；[原文](LICENSES/python/attrs@26.1.0/LICENSE) |
| [jsonschema-specifications](https://pypi.org/project/jsonschema-specifications/2025.9.1/) | 2025.9.1 | MIT | Copyright (c) 2022 Julian Berman | 补充许可材料（非运行依赖）；[原文](LICENSES/python/jsonschema-specifications@2025.9.1/COPYING) |
| [referencing](https://pypi.org/project/referencing/0.37.0/) | 0.37.0 | MIT | Copyright (c) 2022 Julian Berman | 补充许可材料（非运行依赖）；[原文](LICENSES/python/referencing@0.37.0/COPYING) |
| [rpds-py](https://pypi.org/project/rpds-py/2026.9.1/) | 2026.9.1 | MIT | Copyright (c) 2023 Julian Berman | 补充许可材料（非运行依赖）；[原文](LICENSES/python/rpds-py@2026.9.1/LICENSE) |
| [typing_extensions](https://pypi.org/project/typing_extensions/4.16.0/) | 4.16.0 | PSF-2.0; full bundled BeOpen/CNRI/CWI historical license notices retained | Python Software Foundation；另含 BeOpen/CNRI/CWI 历史声明 | 补充许可材料（非运行依赖）；[原文](LICENSES/python/typing_extensions@4.16.0/LICENSE) |

机器可读的版本、用途、版权行、原文位置、来源及 SHA-256 见 [components.json](LICENSES/components.json)。未被当前 CLI 导入的模块图节点单独列在该文件的 module_graph_only 中；上游项目自己的测试依赖不等于本项目测试或运行时已使用的依赖。

Python 许可原文作为补充归属材料保留；本源码包不包含 Python 文档工具或其环境，也不要求安装这些 Python 组件。

## 需要保留的组件声明

- YAML 在 go.mod 中声明 v3.0.4，但通过 replace 实际采用 v3.0.2。其 libyaml 移植文件适用 MIT，其余文件适用 Apache-2.0，不能将其写成任意任选的双重许可；[NOTICE](LICENSES/go/go.yaml.in/yaml/v3@v3.0.2/NOTICE)一并保留。
- Tree-sitter Go 绑定带有参与编译的 C 核心。除根 MIT 许可外，保留 [Unicode/ICU 及附带第三方声明](LICENSES/go/github.com/tree-sitter/go-tree-sitter@v0.24.1-0.20250202211042-adc13ffd8b2c/src/unicode/LICENSE)。
- compress 的本项目使用范围是 zstd，内含 MIT 的 xxhash；随附原文还覆盖完整模块中未使用的其他子目录，不表示本工具启用了这些子组件。具体组件关联见机器清单。
- go-sqlite3 封装采用 MIT；内嵌 SQLite 核心的[公有领域声明](LICENSES/go/github.com/mattn/go-sqlite3@v1.14.48/SQLite-PUBLIC-DOMAIN.txt)另行保留，不能把封装代码也称为公有领域。SQLite 官方说明见 https://www.sqlite.org/copyright.html 。
- Go 标准库、运行时及本次实际使用的标准库 vendor 组件许可保存在 [go-runtime](LICENSES/go-runtime/go1.26.6/LICENSE)。
- 部分模块的版权信息位于源码头而非根 LICENSE；对应 SOURCE-COPYRIGHTS.txt 保存具名文件中的原始版权行。Apache 标准文本未填写版权人的组件不补造作者、年份或权利人。

分发 MIT/BSD 组件时保留规定的版权、许可、条件与免责声明。Apache-2.0 组件还需保留适用的 NOTICE、归属和修改说明。不得以这些组件作者或机构为本产品背书。发布二进制包和源码包时，应同时携带本文件、根 LICENSE 与相应 LICENSES 原文。

## OSV 漏洞数据

本工具读取用户自行获取并导入的离线 OSV 数据，不将上游公告改授木兰许可，也不因转换成 SQLite 索引而取得公告权利。索引可包含原始公告 JSON；分发数据 ZIP、索引、包含公告正文的报告或证据时，都需核查所含材料的原许可。

常见数据来源如下；来源关系及许可按 [OSV 官方来源表](https://google.github.io/osv.dev/data/)核对。它们是来源说明，不表示每个来源均被工具或本仓库附带。

| 数据来源 | 许可／完整文本 | 原始材料与归属入口 |
|---|---|---|
| GitHub Advisory Database | [CC-BY-4.0](LICENSES/data-and-system/CC-BY-4.0.txt) | https://github.com/github/advisory-database/blob/main/LICENSE.md |
| PyPI Advisory Database | [CC-BY-4.0](LICENSES/data-and-system/CC-BY-4.0.txt) | https://github.com/pypa/advisory-database/blob/main/LICENSE |
| OSS-Fuzz 漏洞公告 | [CC-BY-4.0](LICENSES/data-and-system/CC-BY-4.0.txt) | https://github.com/google/oss-fuzz-vulns/blob/main/LICENSE |
| OpenSSF Malicious Packages | [Apache-2.0](LICENSES/data-and-system/Apache-2.0.txt) | https://github.com/ossf/malicious-packages/blob/main/LICENSE |
| Ubuntu／Alpine 等来源（如另行导入） | [CC-BY-SA-4.0](LICENSES/data-and-system/CC-BY-SA-4.0.txt) | 按官方来源表及实际上游确认；改编材料的相同方式共享义务单独处理 |
| Chainguard／Wolfi（如另行导入） | [CC-BY-NC-ND-4.0](LICENSES/data-and-system/CC-BY-NC-ND-4.0.txt) | 含非商业及禁止分发改编材料限制，不得按统一宽松商业数据集分发 |

数据权利人和署名方以实际公告及其上游声明为准。再分发时应提供所用快照的来源、日期／版本、哈希、许可、原始链接与上游要求的署名；对导入、过滤、规范化等修改进行说明。公告 ID 前缀或下载目录名只能提供来源线索，不能替代逐条来源追溯。CC-BY 等许可的义务以涉及受保护内容及相关数据库权利的实际使用为准。

## 标准、参考实现及 AI

CVSS is owned by FIRST.Org, Inc. and used by permission. CVSS 标准归属于 FIRST；使用及公开分值应遵守相应规范，包括适用的归属和分值／向量披露要求。规范与条件：https://www.first.org/cvss/v3.1/specification-document 和 https://www.first.org/cvss/v4.0/specification-document 。本项目自主实现的评分／校验代码不将标准原文改授木兰许可。

本项目参考 Cisco skill-scanner/mcp-scanner 的能力设计并独立实现，没有复制或翻译其源码、规则或提示词；如以后引入相关材料，应补充对应 Apache-2.0 版权、LICENSE/NOTICE 与修改记录。

AI 增强通过自有 OpenAI-compatible HTTP 客户端调用用户配置的服务。本仓库不随 CLI 分发模型权重；服务输入、输出与使用限制适用实际提供方的协议，项目开源许可不替代服务合同。

## 编译工具链与系统库

源码构建需要 Go 和支持目标架构的 C 工具链。本源码包不包含编译器或系统库。使用 Zig/musl 构建时，相关原文见 [musl 版权及许可](LICENSES/data-and-system/musl-COPYRIGHT.txt)及 [Zig 许可](LICENSES/data-and-system/Zig-LICENSE.txt)；实际链接方式和系统依赖以用户构建结果为准。

采用系统 glibc 动态构建时，程序使用主机的 glibc 和加载器，源码包未包含它们。glibc 主要适用 [LGPL-2.1-or-later](LICENSES/data-and-system/LGPL-2.1-or-later.txt)及上游各文件声明；系统库版本和准确条款以实际交付主机／镜像为准。发行 libc、加载器、系统镜像或静态链接版本时，应独立满足相关源码、通知及必要的重新链接要求；动态依赖不表示本项目自主代码被改授 LGPL。


## 外部扫描样本

扫描输入、第三方 Agent／Skill／MCP 项目及其证据继续适用原许可，不能因为工具能读取它们就宣称拥有再分发权。本次许可文件不包含或重新授权仓库外的测试材料包。
