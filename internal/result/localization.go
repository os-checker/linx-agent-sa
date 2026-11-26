// Copyright (c) 2026 Linx Software, Inc.
//
// linx-agent-sa is licensed under Mulan PSL v2.
//
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//
// http://license.coscl.org.cn/MulanPSL2
//
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

package result

import (
	"fmt"
	"regexp"
	"strings"
)

func chineseLabel(value any) string {
	raw := fmt.Sprint(value)
	labels := map[string]string{"SUCCEEDED": "检查完成", "PARTIAL": "检查未全部完成", "CRITICAL": "严重风险", "HIGH": "高风险", "MEDIUM": "中风险", "LOW": "低风险", "INFO": "提示", "UNKNOWN": "未定级", "high": "高", "medium": "中", "low": "低", "true": "是", "false": "否", "WARN": "警告", "ERROR": "错误", "PROFILE": "画像识别", "INPUT": "输入展开", "FACTS": "事实提取", "RISK": "风险分析", "AI": "AI 分析", "network.abnormal-egress": "异常外联", "prompt.injection": "提示注入与工具投毒", "permission.overbroad": "过度授权", "tool.dangerous-call": "危险调用", "dependency.vulnerability": "依赖漏洞", "secret.embedded": "嵌入敏感信息", "sensitive.egress.local": "敏感信息流转"}
	if text, ok := labels[raw]; ok {
		return text
	}
	return raw
}

func coverageReason(code string) string {
	messages := map[string]string{
		"PYTHON_SYNTAX_ERROR":               "Python 存在语法错误，仅保留可解析的事实；请修正代码后重新扫描。",
		"PYTHON_UNRESOLVED":                 "静态嵌入代码候选因资源限制、取消或解析失败而未完成分析。",
		"AI_TLS_VERIFICATION_DISABLED":      "AI 连接的 TLS 证书校验已关闭，请在可信配置中恢复证书校验。",
		"AI_CREDENTIAL_INVALID":             "AI 凭据不可用，请检查凭据引用。",
		"AI_AUTH_FAILED":                    "AI 服务认证失败，请检查凭据和服务权限。",
		"AI_INPUT_REJECTED":                 "AI 输入未通过隐私或引用校验，本次未发送该输入。",
		"AI_OUTPUT_REJECTED":                "AI 输出未通过内容校验，已拒绝该响应。",
		"AI_TIMEOUT":                        "AI 请求超时，本次增强建议未完成。",
		"AI_RATE_LIMITED":                   "AI 服务限制了请求频率，本次增强建议未完成。",
		"AI_NETWORK_ERROR":                  "无法连接 AI 服务，本次增强建议未完成。",
		"AI_PROVIDER_INVALID":               "AI 服务配置或响应协议无效，请核对兼容接口配置。",
		"AI_PROVIDER_REFUSED":               "AI 服务拒绝了本次请求，未生成增强建议。",
		"AI_SCHEMA_INVALID":                 "AI 响应不符合结构化协议，已拒绝整份响应。",
		"AI_BUDGET_EXCEEDED":                "AI 分析超过配置预算，剩余增强建议未完成。",
		"AI_OUTPUT_TRUNCATED":               "AI 响应被截断，已拒绝不完整的建议。",
		"INPUT_NOT_FOUND":                   "扫描期间输入无法读取，文件图或部分内容未建立；请检查输入后重新扫描。",
		"INPUT_UNSUPPORTED":                 "输入或归档成员无法解析，相关内容未完成检查；请使用受支持且完整的输入后重新扫描。",
		"LANGUAGE_UNSUPPORTED":              "制品包含当前没有代码事实分析器的语言；该部分源码检查未完成。",
		"OSV_UNKNOWN":                       "漏洞记录的版本约束无法可靠解释，本次依赖匹配未完成，请更新漏洞数据后重新扫描。",
		"OSV_UNSUPPORTED":                   "当前漏洞数据集或适配器未覆盖该生态或匹配方式，本次依赖匹配未完成。",
		"DEPENDENCY_VERSION_AMBIGUOUS":      "锁文件或准确版本无法可靠解释，对应依赖的漏洞匹配未完成。",
		"OSV_DATASET_UNAVAILABLE":           "漏洞匹配未完成：尚无可用漏洞库，请导入 OSV 数据集后重新扫描。",
		"PROFILE_NOT_IDENTIFIED":            "未提供可选画像；通用源码与依赖规则仍会执行，缺少声明事实时不推断权限安全。",
		"PROFILE_AMBIGUOUS":                 "发现多个制品描述，尚未确定独立扫描范围；请分别扫描各 Agent 或 SKILL 目录。通用源码与依赖规则仍会执行。",
		"PROFILE_OUTPUT_QUOTA_EXCEEDED":     "画像事实超过输出配额，画像相关检查未完成；请拆分输入。",
		"PROFILE_MARKER_INVALID":            "制品描述文件格式不完整，请核对可选的 agent.yaml 声明。",
		"PROFILE_MARKER_TOO_LARGE":          "制品描述文件超过读取上限，请缩小描述文件。",
		"PROFILE_SKILL_FRONTMATTER_MISSING": "SKILL.md 缺少开头的 YAML 元数据，请补充 name 和 description。",
		"PROFILE_SKILL_FRONTMATTER_INVALID": "SKILL.md 元数据不完整，请核对开头 YAML 中的 name 和 description。",
		"ARCHIVE_QUOTA_EXCEEDED":            "输入展开超过配额，文件图和代码检查未完成；请缩小输入或调整可信配置。",
		"ARCHIVE_PATH_ESCAPE":               "输入包含越界路径，相关内容已跳过；请修正归档后重新扫描。",
		"ARCHIVE_UNSAFE_LINK":               "输入中的符号链接未被跟随；成员链接已跳过，其余普通文件继续检查。",
	}
	if text, ok := messages[code]; ok {
		return text
	}
	return code
}

func diagnosticMessage(code, fallback string) string {
	if strings.HasPrefix(code, "MCP_STATIC_") || code == "RULE_BUDGET_EXCEEDED" {
		base, suffix := fallback, ""
		if parts := mcpSourceByte.FindStringSubmatch(fallback); parts != nil {
			base, suffix = parts[1], "（源文件字节位置 "+parts[2]+"）"
		}
		if translated, ok := mcpDiagnosticTranslations[base]; ok {
			return translated + suffix
		}
	}
	if text, ok := diagnosticTextTranslations[fallback]; ok {
		return text
	}
	return fallback
}

// Limitation translation uses the original field text, never a code-wide
// coverage summary that would erase the distinction from Message.
func localizedDiagnosticLimitation(code, text string) string { return diagnosticMessage(code, text) }

var diagnosticTextTranslations = map[string]string{
	"AI credential could not be resolved safely":                   "无法安全取得 AI 凭据。",
	"AI input failed the privacy or ownership policy":              "AI 输入未通过隐私或归属校验。",
	"AI TLS certificate verification is disabled":                  "AI TLS 证书校验已关闭。",
	"AI provider authentication failed":                            "AI 服务认证失败。",
	"AI provider request timed out":                                "AI 请求超时。",
	"AI provider rate limit was reached":                           "AI 服务限制了请求频率。",
	"AI provider network request failed":                           "无法连接 AI 服务。",
	"AI provider returned an invalid protocol response":            "AI 服务返回了无效的协议响应。",
	"AI provider refused the request":                              "AI 服务拒绝了请求。",
	"AI request budget was exhausted":                              "AI 请求预算已耗尽。",
	"AI provider output was truncated":                             "AI 响应被截断。",
	"AI output failed the privacy policy":                          "AI 输出未通过隐私校验。",
	"AI response failed schema or reference validation":            "AI 响应未通过结构或引用校验。",
	"AI enhancement was not performed for this request":            "此请求未完成 AI 增强分析。",
	"The AI connection is vulnerable to interception":              "该连接存在被拦截的风险。",
	"Remaining AI requests were not started":                       "剩余 AI 请求未启动。",
	"The incomplete AI response was discarded":                     "不完整的 AI 响应已丢弃。",
	"The AI response was discarded":                                "AI 响应已丢弃。",
	"Skill AI review has incomplete coverage":                      "Skill AI 审查覆盖不完整。",
	"See details.coverage for unreviewed files and byte ranges":    "未审查的文件和字节范围见 details.coverage。",
	"unsupported archive entry":                                    "归档成员不符合安全处理要求。",
	"entry was rejected and omitted from the immutable file graph": "该成员已拒绝，未进入不可变文件图。",
	"input expansion was not completed":                            "输入展开未完成。",
	"no immutable file graph was published":                        "未发布不可变文件图。",
}

func chineseConfidence(value any) string {
	raw := fmt.Sprint(value)
	switch raw {
	case "HIGH":
		return "高"
	case "MEDIUM":
		return "中"
	case "LOW":
		return "低"
	}
	return raw
}

var mcpSourceByte = regexp.MustCompile(`^(.*) \(source byte ([0-9]+)\)$`)

var mcpDiagnosticTranslations = map[string]string{
	"MCP static scan coverage":                                      "MCP 静态扫描覆盖说明",
	"MCP object limit reached; remaining objects were not checked":  "MCP 对象数量达到上限，其余对象未检查。",
	"supported text field must be a string":                         "受支持的文本字段必须为字符串，该字段未检查。",
	"field location limit reached":                                  "字段位置数量达到上限，其余字段未检查。",
	"MCP text budget exceeded; field was not truncated or analyzed": "MCP 文本超过分析预算，该字段未截断，也未分析。",
	"JSON encoding is not UTF-8":                                    "JSON 编码不是 UTF-8，未完成解析。",
	"invalid, ambiguous or over-depth MCP JSON":                     "MCP JSON 无效、存在重复键或嵌套过深，未完成解析。",
	"MCP collection must be an array":                               "MCP 集合必须为数组，该集合未检查。",
	"MCP object limit reached":                                      "MCP 对象数量达到上限，其余对象未检查。",
	"MCP entry must be an object":                                   "MCP 条目必须为对象，该条目已跳过。",
	"MCP entry lacks a static name or resource URI":                 "MCP 条目缺少静态名称或资源 URI，该条目已跳过。",
	"inputSchema must be an object":                                 "inputSchema 必须为对象，该参数结构未检查。",
	"prompt argument must have a static name":                       "提示词参数必须具有静态名称，该参数已跳过。",
	"parameter limit reached":                                       "参数数量达到上限，其余参数未检查。",
	"arguments must be an array":                                    "arguments 必须为数组，该参数集合未检查。",
	"MIME type must be a string":                                    "MIME 类型必须为字符串，该内容未检查。",
	"resource MIME type is outside the text whitelist":              "资源 MIME 类型不在受支持的文本白名单内。",
	"binary or nested resource content is not supported":            "不支持二进制或嵌套资源内容。",
	"JSON-RPC wrapping is not supported":                            "不支持 JSON-RPC 包装格式。",
	"only explicit MCP object fields and supported static descriptions were checked; runtime behavior and online enumeration were not checked": "仅检查明确的 MCP 对象字段和受支持的静态描述；未检查运行时行为，也未枚举在线服务。",
	"JSON has no supported MCP collection or client configuration":                                                                             "JSON 中没有受支持的 MCP 集合或客户端配置。",
	"parameter nesting exceeds budget":                                  "参数嵌套深度超过预算，更深层参数未检查。",
	"schema references are not expanded":                                "不展开 Schema 引用。",
	"parameter schema must be an object":                                "参数 Schema 必须为对象，该参数未检查。",
	"properties must be an object":                                      "properties 必须为对象，该参数结构未检查。",
	"only object items schemas are supported":                           "仅支持对象形式的 items Schema。",
	"schema branch is outside the supported properties/items traversal": "此 Schema 分支超出受支持的 properties/items 遍历范围。",
	"mcpServers must be an object":                                      "mcpServers 必须为对象，该配置未检查。",
	"server entry must be an object":                                    "服务器条目必须为对象，该条目已跳过。",
	"conflicting URL fields":                                            "服务器 URL 字段冲突，该条目已跳过。",
	"server entry lacks URL or command":                                 "服务器条目缺少 URL 或启动命令，该条目已跳过。",
	"args must be a string array within the 1000 item budget":           "args 必须为不超过 1000 项的字符串数组。",
	"server field budget reached":                                       "服务器字段达到预算上限，其余字段未检查。",
	"non-string argument skipped":                                       "已跳过非字符串参数。",
	"client configuration objects only; commands, URLs, env and headers were not executed, connected or risk checked": "仅解析客户端配置对象；未执行命令、连接 URL，也未对命令、URL、环境变量或请求头进行风险检查。",
	"MCP file exceeds the 64 MiB read budget":      "MCP 文件超过 64 MiB 读取预算，该文件未检查。",
	"MCP file exceeds read budget":                 "MCP 文件超过读取预算，该文件未检查。",
	"Python MCP registrations could not be parsed": "无法解析 Python MCP 注册，相关检查未完成。",
	"Python MCP checks cover definite imported FastMCP tool decorators and tool(...)(handler), plus official Python SDK add_tool(function); signatures are pinned per SDK; conditional bindings, custom wrappers and dynamic registrations are not inferred": "Python MCP 检查覆盖具有明确导入来源的 FastMCP 工具装饰器、tool(...)(handler) 及官方 Python SDK add_tool(function)；按各 SDK 的固定签名解析，不推断条件绑定、自定义包装或动态注册。",
	"unsupported MCP file type": "不支持此 MCP 文件类型。",
	"MCP object metadata or location cannot be safely represented; object skipped":                                       "无法安全表示 MCP 对象的元数据或位置，该对象已跳过。",
	"MCP object identity exceeds canonical key budget":                                                                   "MCP 对象身份超过规范键预算，该对象已跳过。",
	"MCP field exceeds the risk identity budget":                                                                         "MCP 字段超过风险身份预算，该字段未检查。",
	"MCP fragment exceeded analyzer budget":                                                                              "MCP 片段超过分析预算，该片段未完成检查。",
	"MCP signal budget reached; remaining candidates were not analyzed":                                                  "MCP 风险信号达到预算上限，其余候选未分析。",
	"conditional or exception-dependent binding cannot establish a definite MCP association":                             "条件或异常相关绑定无法建立明确的 MCP 关联。",
	"MCP registration limit reached":                                                                                     "MCP 注册数量达到上限，其余注册未检查。",
	"dynamic, conditional or unresolved MCP handler is not supported":                                                    "不支持动态、条件相关或无法解析的 MCP 处理函数。",
	"custom handler decorators are not supported":                                                                        "不支持自定义处理函数装饰器。",
	"dynamic or invalid MCP tool name is not supported":                                                                  "不支持动态或无效的 MCP 工具名称。",
	"MCP tool name is empty":                                                                                             "MCP 工具名称为空。",
	"dynamic description is not analyzed and does not fall back to docstring":                                            "动态描述不参与分析，也不回退使用文档字符串。",
	"bare tool decorator is not supported; use tool(...)":                                                                "不支持不带参数的 tool 装饰器，请使用 tool(...)。",
	"MCP decorator receiver or SDK registration is outside the supported matrix":                                         "MCP 装饰器接收对象或 SDK 注册形式超出支持范围。",
	"SDK or custom registration API is outside the supported matrix":                                                     "此 SDK 或自定义注册 API 超出支持范围。",
	"direct tool(handler) form is not supported; use an explicit decorator or add_tool":                                  "不支持直接 tool(handler) 形式，请使用明确的装饰器或 add_tool。",
	"tool decorator application requires exactly one static handler argument":                                            "tool 装饰器应用必须且只能包含一个静态处理函数参数。",
	"registration receiver has no supported unshadowed MCP provenance":                                                   "注册接收对象没有受支持且未被遮蔽的 MCP 来源。",
	"MCP handler must be a same-file static function":                                                                    "MCP 处理函数必须为同一文件中的静态函数。",
	"Python syntax errors limit MCP registration coverage":                                                               "Python 语法错误导致 MCP 注册检查不完整。",
	"dynamic or duplicate registration arguments are not supported":                                                      "不支持动态或重复的注册参数。",
	"unsupported SDK registration method":                                                                                "不支持此 SDK 注册方法。",
	"standalone FastMCP.add_tool requires a Tool object; function registration is not supported; use tool(...)(handler)": "独立 FastMCP.add_tool 要求 Tool 对象，不支持函数注册；请使用 tool(...)(handler)。",
	"registration SDK provenance is not supported":                                                                       "不支持此注册的 SDK 来源。",
	"registration has extra positional arguments outside the supported SDK signature":                                    "注册包含超出受支持 SDK 签名的额外位置参数。",
	"registration has an unknown keyword outside the supported SDK signature":                                            "注册包含超出受支持 SDK 签名的未知关键字参数。",
	"registration assigns the same parameter both positionally and by keyword":                                           "注册通过位置和关键字重复指定同一参数。",
	"standalone tool name_or_fn and name cannot be associated unambiguously":                                             "无法明确关联独立 tool 的 name_or_fn 与 name。",
}
