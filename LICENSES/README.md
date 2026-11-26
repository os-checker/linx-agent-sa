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

# 许可材料索引

项目自主且有权授权的内容适用根目录 [LICENSE](../LICENSE) 中的 MulanPSL-2.0。完整第三方归属和分发边界见 [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)。

- `coverage.json`：逐文件记录项目许可证的覆盖方法及保留原样的例外，覆盖本次源码包中的全部文件。
- `components.json`：组件版本、实际用途、版权信息、许可文件位置、来源和 SHA-256；完整模块图中未使用的节点另列。
- `go/`：实际 Go 组件及平台相关直接依赖的原始 LICENSE/NOTICE、内嵌组件许可和源码版权行。YAML 使用 replace 后的版本。
- `go-runtime/`：Go 标准库／运行时和实际使用的 vendor 组件原始许可。
- `python/`：补充保存的 Python 组件原始许可；本源码包不包含这些工具或其环境，它们不是 CLI 运行依赖。
- `data-and-system/`：相关漏洞数据及系统库的标准许可全文，供与来源声明一起分发；附带这些文本不表示本仓库捆绑了相应数据或系统库。

第三方原始许可文本不添加 Linx 版权所有头。SOURCE-COPYRIGHTS.txt 是具名上游源码版权行的保留摘录，不能用于替换完整许可。标准许可来自 SPDX License List；组件原文来自固定 Go 模块或具名 Python 分发包。

Go/Python/Makefile 等使用合法注释添加项目完整声明，Markdown 使用 HTML 注释并保留 front matter。JSON、YAML、SQL、校验和、生成资源和运行内嵌内容通过根 LICENSE 与覆盖清单声明许可；不为逐文件声明改变这些资源的字节、摘要或语法。

所有许可材料均放在运行资源目录外，不改变现有 go:embed 文件集合。交付二进制或源码时，应携带项目许可、第三方归属声明和相关完整原文；另行打包数据、模型、样本、venv 或系统镜像时，按实际包含内容补充其许可和义务。
