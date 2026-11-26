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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"regexp"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// BuildHTML renders a deterministic, escaped, redacted human report.
func BuildHTML(report Report) (string, error) {
	return BuildHTMLBundle(RenderBundle{Report: report, Evidence: []Evidence{}})
}

// BuildHTMLBundle renders HTML from the same immutable safe bundle used by
// report.json, including validated Evidence URI, location and preview data.
func BuildHTMLBundle(bundle RenderBundle) (string, error) {
	report := cloneReport(bundle.Report)
	if err := RedactReport(&report); err != nil {
		return "", err
	}
	if err := NormalizeReportCollections(&report); err != nil {
		return "", err
	}
	if err := ValidateReportObject(report); err != nil {
		return "", err
	}
	if err := VerifyCanonicalDigest(report); err != nil {
		return "", err
	}
	groups, err := groupHTMLDiagnostics(bundle.Report.Diagnostics, report.Diagnostics)
	if err != nil {
		return "", err
	}
	evidenceByID := make(map[string]Evidence, len(bundle.Evidence))
	for _, item := range bundle.Evidence {
		redacted, err := redactEvidence(item)
		if err != nil {
			return "", err
		}
		if err := validateEvidence(redacted); err != nil {
			return "", err
		}
		evidenceByID[redacted.ID] = redacted
	}
	view := struct {
		Report
		Evidence               map[string]Evidence
		VulnerabilityByFinding map[string]*htmlVulnerability
		DiagnosticStats        htmlDiagnosticStats
		DiagnosticGroups       []htmlDiagnosticGroup
	}{Report: report, Evidence: evidenceByID, VulnerabilityByFinding: htmlVulnerabilities(report.Vulnerabilities), DiagnosticStats: summarizeDiagnostics(report.Diagnostics), DiagnosticGroups: groups}
	page := htmlReportPage()
	page = strings.Replace(page, `<section class="section" id="findings">`, permissionInventorySection+`<section class="section" id="findings">`, 1)
	page = strings.Replace(page, `<strong>已完成的检查中未发现命中项</strong><span>当前没有可进入正式整改流程的风险发现。</span>`, `<strong>本次扫描未产生可展示的风险记录。</strong>`, 1)
	page = strings.Replace(page, `.section-note{display:none}`, `.section-head .section-note:not(.section-count){display:none}`, 1)
	page = strings.Replace(page, `<section class="section" id="findings">`, dependencyInventorySection+`<section class="section" id="findings">`, 1)
	page = strings.Replace(page, `<td class="finding-title-cell">{{$finding.Title}}</td>`, `<td class="finding-title-cell">{{$finding.Title}}{{with index $.VulnerabilityByFinding $finding.ID}}<br><code class="mono">OSV: {{.OSVID}}</code>{{if .Aliases}}<br><span class="metric-note">别名：{{join .Aliases ", "}}</span>{{end}}{{end}}</td>`, 1)
	page = strings.Replace(page, `<code>{{.Job.ID}}</code></div></div>`, `<code>{{.Job.ScanObject}}</code></div></div>`, 1)
	page = strings.Replace(page, `<aside class="hero-status" aria-label="审计状态">`, `<aside class="hero-status" aria-label="审计状态"><div class="status-row"><span class="status-label">制品类型</span><span class="status-value">{{artifactType .Job.ArtifactType}}</span></div>`, 1)
	page = strings.Replace(page, `<td class="finding-title-cell">{{.Title}}</td>`, `<td class="preview-title-cell">{{.Title}}</td>`, 1)
	page = strings.Replace(page, `"[data-diagnostic-row]"`, `"[data-"+"diagnostic-row]"`, 1)
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"aiFinding": func(f Finding) *contract.AIFindingMetadata {
			a, err := contract.AIFindingSource(f)
			if err != nil {
				return nil
			}
			return &a
		},
		"location": formatEvidenceLocation,
		"permissionLocation": func(proof PermissionInventoryProof) string {
			return formatEvidenceLocation(Evidence{Location: proof.Location})
		},
		"dependencyLocation": func(location Location) string {
			if location.StartLine != nil {
				if location.JSONPointer != "" {
					return fmt.Sprintf("行 %d · %s", *location.StartLine, location.JSONPointer)
				}
				return fmt.Sprintf("行 %d", *location.StartLine)
			}
			return formatEvidenceLocation(Evidence{Location: location})
		},
		"firstDependencies": func(items []DependencyInventoryItem) []DependencyInventoryItem {
			if len(items) > 20 {
				return items[:20]
			}
			return items
		},
		"remainingDependencies": func(items []DependencyInventoryItem) []DependencyInventoryItem {
			if len(items) > 20 {
				return items[20:]
			}
			return nil
		},
		"permissionLabel": func(kind string) string {
			switch kind {
			case "file_read":
				return "文件读取"
			case "file_write_delete":
				return "文件写入/删除"
			case "command_execution":
				return "命令执行"
			case "network_access":
				return "网络访问"
			default:
				return kind
			}
		},
		"firstPermissionEvidence": func(values []PermissionInventoryProof) []PermissionInventoryProof {
			if len(values) > 3 {
				return values[:3]
			}
			return values
		},
		"remainingPermissionEvidence": func(values []PermissionInventoryProof) []PermissionInventoryProof {
			if len(values) > 3 {
				return values[3:]
			}
			return nil
		},
		"label": chineseLabel,
		"artifactType": func(value contract.ArtifactType) string {
			if value == "" {
				return "未提供"
			}
			return string(value)
		},
		"confidence":           chineseConfidence,
		"reason":               coverageReason,
		"diagnostic":           diagnosticMessage,
		"diagnosticLimitation": localizedDiagnosticLimitation,
		"statusTone":           statusTone,
		"severityTone":         severityTone,
		"diagnosticTone":       diagnosticTone,
		"join":                 strings.Join,
		"add": func(left, right int) int {
			return left + right
		},
		"add64": addDiagnosticPercent,
	}).Parse(page)
	if err != nil {
		return "", common.NewError(common.ErrorReportSchemaInvalid, "html template is invalid", nil, err)
	}
	var buffer bytes.Buffer
	if err := tmpl.Execute(&buffer, view); err != nil {
		return "", common.NewError(common.ErrorReportSchemaInvalid, "html rendering failed", nil, err)
	}
	return buffer.String(), nil
}

const permissionInventorySection = `<section class="section" id="permissions"><header class="section-head"><div class="section-title"><div class="section-index">P</div><div><div class="section-kicker">Permissions</div><h2>权限清单</h2></div></div></header><div class="section-body">{{if .PermissionInventory}}{{range .PermissionInventory.Items}}<h3>{{permissionLabel .Kind}}</h3>{{if .Groups}}<div class="table-wrap"><table aria-label="{{permissionLabel .Kind}}明细"><thead><tr><th>权限/能力项</th><th>来源类型</th><th>范围</th><th>所属制品</th><th>代表证据</th></tr></thead><tbody>{{range .Groups}}<tr><td>{{.Capability}}</td><td>{{.SourceType}}</td><td>{{.Scope}}</td><td><code class="mono">{{.ArtifactID}}</code></td><td>{{if .Evidence}}<details class="evidence-details permission-evidence"><summary>{{len .Evidence}} 处代表证据</summary>{{range firstPermissionEvidence .Evidence}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span>URI：<code class="mono">{{.URI}}</code> · 位置：{{permissionLocation .}}</span><p>预览：<code class="mono">{{.Preview}}</code></p></div>{{end}}{{with remainingPermissionEvidence .Evidence}}<details class="evidence-details"><summary>其余 {{len .}} 处证据</summary>{{range .}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span>URI：<code class="mono">{{.URI}}</code> · 位置：{{permissionLocation .}}</span><p>预览：<code class="mono">{{.Preview}}</code></p></div>{{end}}</details>{{end}}</details>{{else}}<span>位置未知</span>{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="section-note permission-empty">` + PermissionEmptyMessage + `</p>{{end}}{{end}}{{else}}<p class="section-note permission-empty">` + PermissionLegacyMessage + `</p>{{end}}</div></section>`

const dependencyInventorySection = `<section class="section" id="dependencies"><header class="section-head"><div class="section-title"><div class="section-index">D</div><div><div class="section-kicker">Dependencies</div><h2>依赖清单</h2></div></div>{{with .DependencyInventory}}<p class="section-note">共 {{len .Items}} 条已保存记录</p>{{end}}</header><div class="section-body">{{if .DependencyInventory}}{{if .DependencyInventory.Items}}<div class="table-wrap"><table aria-label="依赖清单明细"><thead><tr><th>名称</th><th>版本</th><th>生态</th><th>来源位置</th><th>所属制品</th><th>证据</th></tr></thead><tbody>{{range firstDependencies .DependencyInventory.Items}}<tr><td><code class="mono">{{.NormalizedName}}</code></td><td><code class="mono">{{.ExactVersion}}</code></td><td>{{.Ecosystem}}</td><td><code class="mono">{{.Source.URI}}</code><br>{{dependencyLocation .Location}}</td><td><code class="mono">{{.ArtifactID}}</code></td><td><details class="evidence-details"><summary>{{len .Evidence}} 处来源证据</summary>{{range .Evidence}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span><code class="mono">{{.URI}}</code> · {{dependencyLocation .Location}}</span><p>{{.Preview}}</p></div>{{end}}</details></td></tr>{{end}}</tbody></table></div>{{with remainingDependencies .DependencyInventory.Items}}<details class="evidence-details"><summary>其余 {{len .}} 条依赖</summary><div class="table-wrap"><table aria-label="其余依赖清单明细"><thead><tr><th>名称</th><th>版本</th><th>生态</th><th>来源位置</th><th>所属制品</th><th>证据</th></tr></thead><tbody>{{range .}}<tr><td><code class="mono">{{.NormalizedName}}</code></td><td><code class="mono">{{.ExactVersion}}</code></td><td>{{.Ecosystem}}</td><td><code class="mono">{{.Source.URI}}</code><br>{{dependencyLocation .Location}}</td><td><code class="mono">{{.ArtifactID}}</code></td><td><details class="evidence-details"><summary>{{len .Evidence}} 处来源证据</summary>{{range .Evidence}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span><code class="mono">{{.URI}}</code> · {{dependencyLocation .Location}}</span><p>{{.Preview}}</p></div>{{end}}</details></td></tr>{{end}}</tbody></table></div></details>{{end}}{{else}}<p class="section-note dependency-empty">` + DependencyEmptyMessage + `</p>{{end}}{{else}}<p class="section-note dependency-empty">` + DependencyLegacyMessage + `</p>{{end}}</div></section>`

type htmlVulnerability struct {
	OSVID   string
	Aliases []string
}

func htmlVulnerabilities(agg *VulnerabilityAggregation) map[string]*htmlVulnerability {
	result := map[string]*htmlVulnerability{}
	if agg == nil {
		return result
	}
	for _, group := range agg.Groups {
		for _, advisory := range group.Advisories {
			result[advisory.FindingID] = &htmlVulnerability{OSVID: advisory.OSVID, Aliases: group.Aliases}
		}
	}
	return result
}

func htmlReportPage() string {
	return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>凝思智能体静态安全审计工具 · 安全审计报告 · {{.Job.ID}}</title>
<meta name="description" content="凝思智能体静态安全审计工具 · 安全审计分析报告">
<style>
:root{--ink:#10233f;--muted:#667994;--line:#dce7f5;--panel:#fff;--blue:#0a63ff;--cyan:#24b9ff;--green:#18b884;--orange:#ff9d2e;--red:#ef4d64;--purple:#7a5af8;--shadow:0 18px 45px rgba(34,83,139,.1);--radius:20px}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;color:var(--ink);font-family:Inter,"PingFang SC","Microsoft YaHei",system-ui,-apple-system,sans-serif;background:#edf4fc;line-height:1.65}button,input{font:inherit}button{cursor:pointer}.page-shell{min-height:100vh;background:linear-gradient(180deg,#051a3d 0,#0b2d5b 400px,#eef5fc 401px)}
.topbar{height:68px;border-bottom:1px solid rgba(255,255,255,.12);display:flex;align-items:center;justify-content:space-between;padding:0 max(24px,calc((100vw - 1440px)/2));color:#fff}.brand{display:flex;align-items:center;gap:12px;font-weight:720;letter-spacing:.02em}.brand-mark{width:34px;height:38px}.brand small{display:block;font-size:11px;font-weight:500;letter-spacing:.15em;color:#93add1;text-transform:uppercase}.top-actions{display:flex;align-items:center;gap:12px;font-size:13px;color:#c4d5ec}.live{display:inline-flex;align-items:center;gap:7px;padding:6px 10px;border:1px solid rgba(54,238,180,.26);background:rgba(24,184,132,.1);border-radius:999px;color:#70e6bf}.live-dot{width:7px;height:7px;border-radius:50%;background:#37d7a3;box-shadow:0 0 0 5px rgba(55,215,163,.12)}
.hero{max-width:1440px;margin:auto;padding:42px 24px 114px;color:#fff;display:grid;grid-template-columns:1fr auto;gap:32px;align-items:start}.eyebrow{display:flex;align-items:center;gap:10px;font-size:13px;letter-spacing:.18em;color:#70bfff;text-transform:uppercase}.eyebrow:before{content:"";width:30px;height:2px;background:linear-gradient(90deg,var(--cyan),transparent)}h1{font-size:42px;line-height:1.15;margin:14px 0 12px}.hero-copy{margin:0;max-width:680px;color:#b4c9e5;font-size:15px}.job-pill{margin-top:26px;display:inline-flex;align-items:center;gap:11px;max-width:100%;padding:10px 14px;border-radius:10px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.12);color:#cce1fb}.job-pill span{font-size:12px;color:#77a5d9}.job-pill code{font:600 13px/1.3 "SFMono-Regular",Consolas,monospace;overflow-wrap:anywhere}.hero-status{width:316px;background:linear-gradient(145deg,rgba(17,63,118,.9),rgba(11,41,82,.72));border:1px solid rgba(100,182,255,.19);box-shadow:0 22px 60px rgba(0,0,0,.24);border-radius:18px;padding:20px}.status-row{display:flex;justify-content:space-between;align-items:center;padding:14px 0;border-bottom:1px solid rgba(255,255,255,.08)}.status-row:first-child{padding-top:0}.status-row:last-child{border-bottom:0;padding-bottom:0}.status-label{font-size:16px;font-weight:720;color:#d9e8fa}.status-value{display:flex;align-items:center;gap:7px;font-size:13px;font-weight:620;color:#aac2df}.status-icon{display:grid;place-items:center;width:21px;height:21px;border-radius:7px}.status-icon svg{width:13px;height:13px}.status-icon.success{background:rgba(24,184,132,.17);color:#50ddb0}.status-icon.partial{background:rgba(255,157,46,.18);color:#ffc36f}.status-icon.neutral{background:rgba(255,255,255,.12);color:#fff}.status-icon.tone-critical,.status-icon.tone-high{background:rgba(239,77,100,.18);color:#ff9aaa}.status-icon.tone-medium{background:rgba(255,157,46,.18);color:#ffc36f}.status-icon.tone-low{background:rgba(24,184,132,.17);color:#50ddb0}.status-icon.tone-unknown{background:rgba(255,255,255,.12);color:#fff}
.report{max-width:1440px;margin:-76px auto 0;padding:0 24px 56px;position:relative;z-index:3}.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.metric{background:var(--panel);border:1px solid rgba(208,224,242,.8);border-radius:16px;padding:20px;box-shadow:var(--shadow);display:flex;gap:16px;align-items:center;min-height:112px;position:relative;overflow:hidden}.metric:after{content:"";position:absolute;width:70px;height:70px;border-radius:50%;right:-28px;top:-28px;background:var(--accent-soft)}.metric-icon{width:48px;height:48px;border-radius:14px;display:grid;place-items:center;background:var(--accent-soft);color:var(--accent);flex:0 0 auto}.metric-icon svg{width:23px;height:23px}.metric-copy{min-width:0}.metric-value{font-size:30px;font-weight:780;line-height:1.1;color:var(--accent);font-variant-numeric:tabular-nums}.metric-label{font-size:14px;font-weight:650;margin-top:5px}.metric-note{font-size:12px;color:#8a9bb1}
.section{margin-top:24px;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);box-shadow:0 12px 34px rgba(36,77,124,.06);overflow:hidden;scroll-margin-top:18px}.section-head{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;padding:24px 26px 20px;border-bottom:1px solid #e8f0f9}.section-title{display:flex;gap:13px}.section-kicker{font-size:12px;color:var(--blue);font-weight:750;letter-spacing:.12em;text-transform:uppercase}.section h2{font-size:22px;margin:2px 0 0;line-height:1.35}.section-index{width:35px;height:35px;border-radius:11px;display:grid;place-items:center;background:#eaf3ff;color:var(--blue);font-size:12px;font-weight:800}.section-note{margin:0;color:var(--muted);font-size:13px;text-align:right}.permission-empty,.dependency-empty{text-align:left}.section-count{padding:7px 12px;border-radius:10px;background:#edf5ff;border:1px solid #d5e6fb;color:#0759d6;font-size:15px;font-weight:760}.section-body{padding:24px 26px}.mono{font:12px/1.55 "SFMono-Regular",Consolas,monospace;color:#35516f;overflow-wrap:anywhere}
.findings-wrap,.table-wrap{overflow:auto;border:1px solid #dce7f3;border-radius:15px}.findings-table{min-width:1040px}.findings-table th{padding:12px 14px;background:#f1f6fc;color:#536b87}.findings-table td{padding:15px 14px;vertical-align:top}.findings-table th:first-child,.findings-table td:first-child{width:58px;text-align:center}.finding-summary-row{background:#fff}.finding-summary-row:hover,.finding-summary-row.expanded{background:#f6faff}.toggle-button{width:32px;height:32px;border:1px solid #cfe0f2;border-radius:9px;background:#edf5ff;color:#0759d6;display:inline-grid;place-items:center}.toggle-button:hover{background:#dfeeff;border-color:#9fc4f1}.toggle-button:focus-visible{outline:3px solid rgba(10,99,255,.18);outline-offset:2px}.toggle-chevron{width:8px;height:8px;border-right:2px solid currentColor;border-bottom:2px solid currentColor;transform:rotate(45deg) translate(-1px,-1px);transition:transform .18s ease}.toggle-button[aria-expanded="true"] .toggle-chevron{transform:rotate(225deg) translate(-1px,-1px)}.finding-title-cell{font-weight:720;color:#153251}.finding-subject{max-width:370px}.finding-detail td{padding:0 16px 16px;background:#f6faff}.finding-detail[hidden]{display:none}.detail-panel{display:grid;grid-template-columns:minmax(0,.8fr) minmax(0,1.2fr);gap:12px;padding:16px;border:1px solid #d8e6f5;border-radius:13px;background:#fff;box-shadow:0 8px 20px rgba(46,87,136,.05);text-align:left}.detail-block{min-width:0;padding:13px 14px;border-radius:11px;background:#f4f8fd}.detail-block.rule-source{grid-column:1/-1;background:#edf5ff}.detail-label{display:block;margin-bottom:5px;color:#617994;font-size:12px;font-weight:800}.detail-block p{margin:0;color:#405a76;font-size:13px;overflow-wrap:anywhere}.detail-block p+p{margin-top:6px}.detail-evidence{border-left:3px solid #5a9dff}.detail-fix{border-left:3px solid #18b884}.detail-analysis{grid-column:1/-1;border-left:3px solid var(--purple);background:#f5f2ff}.risk-level{display:inline-flex;align-items:center;gap:6px;padding:5px 9px;border-radius:999px;background:#fff3e5;color:#b65d00;font-size:12px;font-weight:760}.risk-level:before{content:"";width:7px;height:7px;border-radius:50%;background:#d97900}.risk-level.tone-critical,.risk-level.tone-high{background:#fff0f3;color:#d8324c}.risk-level.tone-critical:before,.risk-level.tone-high:before{background:#ef4d64}.risk-level.tone-low{background:#e8fbf4;color:#07835f}.risk-level.tone-low:before{background:#18b884}.risk-level.tone-unknown{background:#edf5ff;color:#0759d6}.risk-level.tone-unknown:before{background:#0a63ff}.category-confidence{display:flex;align-items:center;gap:7px;flex-wrap:wrap}.category-confidence .split{color:#a1b2c4}.badge{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;padding:6px 10px;border-radius:999px;font-size:12px;font-weight:750}.badge.blue{background:#eaf3ff;color:#0759d6}.ai-source-cell{max-width:350px;color:#4f6680}.detail-evidence-list{display:grid;gap:7px}.evidence-details{margin-top:8px}.evidence-details summary{cursor:pointer;color:#0759d6;font-size:12px;font-weight:750}.evidence-item{padding:8px 10px;border:1px solid #dce8f5;background:#fff;border-radius:9px}.evidence-item code{display:block}.evidence-item span{display:block;margin-top:2px;color:#607892;font-size:12px;overflow-wrap:anywhere}.evidence-item p{margin:4px 0 0;color:#405a76;font-size:12px;overflow-wrap:anywhere}.empty-state{display:flex;align-items:center;justify-content:center;gap:14px;min-height:112px;border:1px dashed #c9d9eb;background:#f8fbff;border-radius:15px}.empty-icon{width:42px;height:42px;border-radius:50%;background:#e8faf4;color:var(--green);display:grid;place-items:center}.empty-icon svg{width:20px}.empty-state strong{display:block}.empty-state span{font-size:13px;color:var(--muted)}
.chart-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:22px}.chart-card{border:1px solid #e0eaf5;border-radius:16px;padding:20px}.chart-card h3{font-size:15px;margin:0}.chart-sub{font-size:12px;color:#8496ac;margin-top:2px}.distribution{display:grid;grid-template-columns:142px 1fr;gap:26px;align-items:center;margin-top:18px}.donut{width:136px;height:136px;border-radius:50%;background:#eaf0f7;position:relative;display:grid;place-items:center}.donut:after{content:"";position:absolute;inset:15px;background:#fff;border-radius:50%;box-shadow:inset 0 0 0 1px #edf2f7}.donut-value{position:relative;z-index:1;text-align:center}.donut-value strong{font-size:29px;display:block;line-height:1}.donut-value span{font-size:11px;color:#8496ac}.legend{display:grid;gap:10px}.legend-row{display:grid;grid-template-columns:10px 1fr auto;gap:9px;align-items:center;font-size:13px}.legend-dot{width:8px;height:8px;border-radius:3px}.stage-bars{display:grid;gap:18px;margin-top:29px}.bar-head{display:flex;justify-content:space-between;font-size:13px;margin-bottom:7px}.bar-head span{color:#5d718b}.bar-track{height:11px;background:#ebf1f7;border-radius:99px;overflow:hidden}.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#075eff,#26b7ff)}.toolbar{display:flex;gap:10px;align-items:center;justify-content:space-between;margin-bottom:14px}.filters{display:flex;gap:8px;flex-wrap:wrap}.filter-btn{border:1px solid #d9e5f2;background:#fff;color:#5d718b;border-radius:9px;padding:7px 11px;font-size:13px}.filter-btn.active{border-color:#8bbaff;background:#edf5ff;color:#0759d6;font-weight:700}.search{width:min(300px,100%);position:relative}.search input{width:100%;border:1px solid #d9e5f2;border-radius:10px;padding:8px 11px 8px 34px;outline:none;color:var(--ink);background:#fbfdff}.search input:focus{border-color:#75aaff;box-shadow:0 0 0 3px rgba(10,99,255,.09)}.search svg{position:absolute;left:11px;top:10px;width:16px;color:#8195ad}table{border-collapse:collapse;width:100%;min-width:850px}th,td{text-align:left;padding:13px 15px;border-bottom:1px solid #e7eef7;vertical-align:top;font-size:13px}th{position:sticky;top:0;background:#f4f8fd;color:#617691;font-size:12px;font-weight:750}tbody tr:hover{background:#f8fbff}tbody tr:last-child td{border-bottom:0}.row-no{color:#9aabbf;font-variant-numeric:tabular-nums}.level-cell{display:flex;align-items:center;gap:7px;font-weight:700}.level-cell:before{content:"";width:7px;height:7px;border-radius:50%;background:#7a9ab9;box-shadow:0 0 0 4px #edf4fb}.level-cell.tone-info{color:#0759d6}.level-cell.tone-info:before{background:#0a63ff}.level-cell.tone-warn{color:#b65d00}.level-cell.tone-warn:before{background:var(--orange)}.level-cell.tone-error{color:#d8324c}.level-cell.tone-error:before{background:var(--red)}.desc-cell{max-width:380px;color:#435a74}.meta{color:#71859e}.provenance{margin-top:24px;background:linear-gradient(145deg,#071d3e,#0b2f5f);color:#c8daef;border-radius:18px;padding:24px 26px;box-shadow:0 16px 36px rgba(7,29,62,.14)}.provenance h2{font-size:18px;color:#fff;margin:0 0 17px}.provenance-grid{display:grid;grid-template-columns:130px minmax(0,1fr);gap:9px 16px}.prov-label{color:#8fadd0;font-size:13px;font-weight:720}.prov-value{min-width:0;color:#d8e7f8;font-size:12px;overflow-wrap:anywhere}.prov-value code{font:11px/1.55 "SFMono-Regular",Consolas,monospace;color:#a9d1ff}.provenance .scope-details{background:rgba(255,255,255,.06);border-color:rgba(157,199,239,.22)}.provenance .scope-details summary{color:#cfe4fb}.provenance .profile{background:rgba(255,255,255,.06);border-color:rgba(157,199,239,.18)}.provenance .profile p{color:#c8daef}.provenance .profile strong{color:#8fadd0}.footer{text-align:center;padding:25px 0 0;font-size:12px;color:#8396ad}
@media(max-width:1050px){.metrics{grid-template-columns:1fr 1fr}.hero{grid-template-columns:1fr}.hero-status{width:100%;display:grid;grid-template-columns:repeat(3,1fr);gap:0 20px}.status-row{padding:8px 0;border-bottom:0}.detail-panel,.chart-grid{grid-template-columns:1fr}}@media(max-width:700px){.topbar{height:auto;padding:16px 18px}.top-actions>span:last-child{display:none}.hero{padding:32px 18px 102px}.hero-status{grid-template-columns:1fr}.status-row{border-bottom:1px solid rgba(255,255,255,.08);padding:11px 0}.report{padding:0 12px 35px}.metrics{grid-template-columns:1fr 1fr;gap:10px}.metric{padding:15px;min-height:95px}.metric-icon{width:39px;height:39px}.metric-value{font-size:25px}.section-head,.section-body{padding:19px 17px}.section-note{display:none}.section-count{display:block;font-size:13px;padding:6px 9px}.distribution{grid-template-columns:112px 1fr;gap:17px}.donut{width:110px;height:110px}.toolbar{align-items:stretch;flex-direction:column}.search{width:100%}.provenance{padding:20px}.top-actions{font-size:12px}.brand small{display:none}}@media(max-width:460px){.metrics{grid-template-columns:1fr}.hero h1{font-size:30px}.job-pill{align-items:flex-start;flex-direction:column}.metric{min-height:82px}.chart-card{padding:16px}.distribution{grid-template-columns:1fr}.donut{margin:auto}.provenance-grid{grid-template-columns:1fr;gap:3px}.prov-value{margin-bottom:8px}}@media print{body{background:#fff}.page-shell{background:#fff}.topbar,.hero{color:#10233f;background:#fff}.topbar{border-bottom:1px solid #ddd}.brand small,.hero-copy,.status-label{color:#52606d}.hero{padding-bottom:92px}.hero-status{background:#fff;color:#10233f;box-shadow:none;border-color:#dce7f5}.report{margin-top:-70px}.section,.metric{box-shadow:none}.table-wrap,.findings-wrap{overflow:visible}.provenance{background:#f5f7fa;color:#10233f}.provenance h2{color:#10233f}.prov-label{color:#52606d}.prov-value,.prov-value code{color:#10233f}}
</style></head>
<body data-job-id="{{.Job.ID}}">
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3 20 6v6c0 5-3.2 8.2-8 10-4.8-1.8-8-5-8-10V6z" fill="currentColor" opacity=".16"/><path d="M12 3 20 6v6c0 5-3.2 8.2-8 10-4.8-1.8-8-5-8-10V6zM8.5 12l2.2 2.2 4.8-5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></symbol><symbol id="i-check" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="m8 12 2.6 2.7L16.5 9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol><symbol id="i-alert" viewBox="0 0 24 24"><path d="M12 3 22 20H2z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 9v5m0 3h.01" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol><symbol id="i-spark" viewBox="0 0 24 24"><path d="m12 2 1.6 5.1L19 9l-5.4 1.9L12 16l-1.6-5.1L5 9l5.4-1.9zM19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z" fill="currentColor"/></symbol><symbol id="i-data" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="8" ry="3" fill="none" stroke="currentColor" stroke-width="2"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6" fill="none" stroke="currentColor" stroke-width="2"/></symbol><symbol id="i-search" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="m16 16 4 4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol></svg>
<div class="page-shell"><header class="topbar"><div class="brand"><svg class="brand-mark"><use href="#i-shield"/></svg><div>linx-agent-sa<small>凝思智能体静态安全审计工具</small></div></div><div class="top-actions"><span class="live"><span class="live-dot"></span>{{label .Job.Status}}</span><span>报告版本 · {{.SchemaVersion}}</span></div></header>
<section class="hero" aria-labelledby="report-title"><div><div class="eyebrow">Security Intelligence Report</div><h1 id="report-title">安全审计分析报告</h1><p class="hero-copy">聚合静态扫描、规则命中与 AI 风险研判，快速定位高关注代码路径及整改优先级。</p><div class="job-pill"><span>扫描主体</span><code>{{.Job.ID}}</code></div></div><aside class="hero-status" aria-label="审计状态"><div class="status-row"><span class="status-label">扫描状态</span><span class="status-value"><span class="status-icon {{statusTone .Job.Status}}"><svg><use href="#i-check"/></svg></span>{{label .Job.Status}}</span></div><div class="status-row"><span class="status-label">最高风险</span><span class="status-value"><span class="status-icon {{severityTone .Summary.HighestSeverity}}"><svg><use href="#i-alert"/></svg></span>{{label .Summary.HighestSeverity}}</span></div><div class="status-row"><span class="status-label">阻断阈值</span><span class="status-value"><span class="status-icon {{if .Summary.FailOnTriggered}}partial{{else}}neutral{{end}}"><svg><use href="#i-check"/></svg></span>{{label .Summary.FailOnTriggered}}</span></div></aside></section>
<main class="report"><section class="metrics" aria-label="核心数据"><article class="metric" style="--accent:#ef4d64;--accent-soft:#fff0f3"><div class="metric-icon"><svg><use href="#i-alert"/></svg></div><div class="metric-copy"><div class="metric-value">{{.Summary.Counts.Findings}}</div><div class="metric-label">正式结果条目</div><div class="metric-note">按 Finding 条目计数</div></div></article><article class="metric" style="--accent:#18b884;--accent-soft:#e9fbf5"><div class="metric-icon"><svg><use href="#i-check"/></svg></div><div class="metric-copy"><div class="metric-value">{{.Summary.Counts.Previews}}</div><div class="metric-label">待确认线索</div><div class="metric-note">{{if .Previews}}需要人工复核{{else}}当前无待办线索{{end}}</div></div></article><article class="metric" style="--accent:#0a63ff;--accent-soft:#eaf3ff"><div class="metric-icon"><svg><use href="#i-spark"/></svg></div><div class="metric-copy"><div class="metric-value">{{.Summary.Counts.AIInsights}}</div><div class="metric-label">AI 分析建议</div><div class="metric-note">{{if .AIInsights}}来自冻结报告数据{{else}}本次未生成建议{{end}}</div></div></article><article class="metric" style="--accent:#7a5af8;--accent-soft:#f1edff"><div class="metric-icon"><svg><use href="#i-data"/></svg></div><div class="metric-copy"><div class="metric-value">{{.Summary.Counts.Diagnostics}}</div><div class="metric-label">诊断信息</div><div class="metric-note">按级别与阶段统计{{if .Diagnostics}} · 全量明细{{end}}</div></div></article></section>
<section class="section" id="findings"><header class="section-head"><div class="section-title"><div class="section-index">01</div><div><div class="section-kicker">Findings</div><h2>正式风险发现</h2></div></div><p class="section-note section-count">共 {{len .Findings}} 条正式结果 · 点击首列展开详情</p></header><div class="section-body">{{if .Findings}}<div class="findings-wrap"><table class="findings-table" aria-label="正式风险发现列表"><thead><tr><th aria-label="展开详情"></th><th>标题</th><th>风险等级</th><th>类别 / 置信度</th><th>主体</th></tr></thead><tbody>{{range $index,$finding := .Findings}}<tr class="finding-summary-row"><td><button class="toggle-button" type="button" data-item="风险" data-index="{{add $index 1}}" aria-expanded="false" aria-controls="finding-detail-{{$index}}" aria-label="展开第 {{add $index 1}} 项风险详情"><span class="toggle-chevron"></span></button></td><td class="finding-title-cell">{{$finding.Title}}</td><td><span class="risk-level {{severityTone $finding.Severity}}">{{label $finding.Severity}}</span></td><td><span class="category-confidence"><span>{{label $finding.Category}}</span><span class="split">/</span><span>{{confidence $finding.Confidence}}</span></span></td><td class="finding-subject"><code class="mono">{{$finding.SubjectID}}</code></td></tr><tr class="finding-detail" id="finding-detail-{{$index}}" hidden><td colspan="5"><div class="detail-panel"><div class="detail-block rule-source">{{if eq $finding.Origin "ai"}}<span class="detail-label">AI 语义审查</span>{{with aiFinding $finding}}<p>模型：{{.Provider}} / {{.Model}} · 提示词：{{.PromptTemplateVersion}}</p><p>判断：{{.Verdict}} · 置信度：{{$finding.Confidence}}</p><p>{{.Analysis}}</p>{{end}}{{else}}<span class="detail-label">规则来源</span><code class="mono">{{$finding.RulePackID}}@{{$finding.RulePackVersion}}/{{$finding.RuleID}}@{{$finding.RuleVersion}}</code>{{end}}<p>来源：{{$finding.Origin}} · 状态：{{$finding.Status}}</p></div><div class="detail-block detail-evidence"><span class="detail-label">证据</span>{{if $finding.EvidenceIDs}}<div class="detail-evidence-list">{{range $finding.EvidenceIDs}}{{$id := .}}{{with index $.Evidence $id}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span>URI：<code class="mono">{{.URI}}</code> · 位置：{{location .}}</span><p>预览：<code class="mono">{{.Preview}}</code></p></div>{{else}}<div class="evidence-item"><code class="mono">{{$id}}</code><span>证据内容未随本报告提供</span></div>{{end}}{{end}}</div>{{else}}<p>无关联证据</p>{{end}}</div><div class="detail-block detail-fix"><span class="detail-label">整改建议</span><p>{{$finding.Remediation}}</p></div></div></td></tr>{{end}}</tbody></table></div>{{else}}<div class="empty-state"><div class="empty-icon"><svg><use href="#i-check"/></svg></div><div><strong>已完成的检查中未发现命中项</strong><span>当前没有可进入正式整改流程的风险发现。</span></div></div>{{end}}</div></section>
<section class="section" id="previews"><header class="section-head"><div class="section-title"><div class="section-index">02</div><div><div class="section-kicker">Clues</div><h2>待确认线索</h2></div></div><p class="section-note">{{len .Previews}} 项待人工复核</p></header><div class="section-body">{{if .Previews}}<div class="findings-wrap"><table class="findings-table" aria-label="待确认线索列表"><thead><tr><th>标题</th><th>类别</th><th>置信度</th><th>主体</th><th>规则来源</th><th>证据</th></tr></thead><tbody>{{range .Previews}}<tr><td class="finding-title-cell">{{.Title}}</td><td>{{label .Category}}</td><td><span class="badge blue">{{confidence .Confidence}}</span></td><td class="finding-subject"><code class="mono">{{.SubjectID}}</code></td><td><code class="mono">{{.RulePackID}}@{{.RulePackVersion}}/{{.RuleID}}@{{.RuleVersion}}</code></td><td><details class="evidence-details"><summary>{{len .EvidenceIDs}} 项证据</summary><div class="detail-evidence-list">{{range .EvidenceIDs}}{{$id := .}}{{with index $.Evidence $id}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span>URI：<code class="mono">{{.URI}}</code> · 位置：{{location .}}</span><p>预览：<code class="mono">{{.Preview}}</code></p></div>{{else}}<div class="evidence-item"><code class="mono">{{$id}}</code><span>证据内容未随本报告提供</span></div>{{end}}{{end}}</div></details></td></tr><tr><td colspan="6" class="desc-cell"><strong>说明：</strong>{{.Description}}<span class="meta"> · 来源：{{.Origin}}</span></td></tr>{{end}}</tbody></table></div>{{else}}<div class="empty-state"><div class="empty-icon"><svg><use href="#i-check"/></svg></div><div><strong>无待确认线索</strong><span>本次扫描未产生需要人工确认的候选线索。</span></div></div>{{end}}</div></section>
<section class="section" id="ai-analysis"><header class="section-head"><div class="section-title"><div class="section-index">03</div><div><div class="section-kicker">AI Insight</div><h2>AI 分析建议</h2></div></div><p class="section-note section-count">共 {{len .AIInsights}} 项 · 点击首列展开详情</p></header><div class="section-body">{{if .AIInsights}}<div class="findings-wrap"><table class="findings-table" aria-label="AI 分析建议列表"><thead><tr><th aria-label="展开详情"></th><th>标题</th><th>建议风险等级</th><th>置信度</th><th>来源</th></tr></thead><tbody>{{range $index,$insight := .AIInsights}}<tr class="finding-summary-row"><td><button class="toggle-button" type="button" data-item="AI 分析建议" data-index="{{add $index 1}}" aria-expanded="false" aria-controls="ai-detail-{{$index}}" aria-label="展开第 {{add $index 1}} 项 AI 分析建议详情"><span class="toggle-chevron"></span></button></td><td class="finding-title-cell">{{$insight.Title}}</td><td><span class="risk-level {{severityTone $insight.SuggestedSeverity}}">{{label $insight.SuggestedSeverity}}</span></td><td><span class="badge blue">{{confidence $insight.Confidence}}</span></td><td class="ai-source-cell">{{$insight.Provider}} / {{$insight.Model}} / 提示词版本 {{$insight.PromptTemplateVersion}}</td></tr><tr class="finding-detail" id="ai-detail-{{$index}}" hidden><td colspan="5"><div class="detail-panel"><div class="detail-block rule-source"><span class="detail-label">来源与主体</span><p>{{$insight.Provider}} / {{$insight.Model}} / 提示词版本 {{$insight.PromptTemplateVersion}}</p><p>类别：{{label $insight.Category}} · 主体：<code class="mono">{{$insight.SubjectID}}</code></p><p>响应摘要：<code class="mono">{{$insight.ResponseDigest}}</code></p></div><div class="detail-block detail-analysis"><span class="detail-label">分析</span><p>{{$insight.Analysis}}</p></div><div class="detail-block detail-fix"><span class="detail-label">整改建议</span><p>{{$insight.Remediation}}</p></div><div class="detail-block detail-evidence"><span class="detail-label">证据</span>{{if $insight.EvidenceIDs}}<div class="detail-evidence-list">{{range $insight.EvidenceIDs}}{{$id := .}}{{with index $.Evidence $id}}<div class="evidence-item"><code class="mono">{{.ID}}</code><span>URI：<code class="mono">{{.URI}}</code> · 位置：{{location .}}</span><p>预览：<code class="mono">{{.Preview}}</code></p></div>{{else}}<div class="evidence-item"><code class="mono">{{$id}}</code><span>证据内容未随本报告提供</span></div>{{end}}{{end}}</div>{{else}}<p>无关联证据</p>{{end}}</div></div></td></tr>{{end}}</tbody></table></div>{{else}}<div class="empty-state"><div class="empty-icon"><svg><use href="#i-check"/></svg></div><div><strong>无 AI 分析建议</strong><span>本次报告没有可展示的增强分析结果。</span></div></div>{{end}}</div></section>
<section class="section" id="diagnostics"><header class="section-head"><div class="section-title"><div class="section-index">04</div><div><div class="section-kicker">Diagnostics</div><h2>诊断信息</h2></div></div><p class="section-note">图形统计 + 相同诊断分组</p></header><div class="section-body"><div class="chart-grid"><article class="chart-card"><h3>诊断信息分布</h3><div class="chart-sub">按诊断级别统计</div><div class="distribution"><div class="donut"{{if .DiagnosticStats.Total}} style="background:conic-gradient(#0a63ff 0 {{.DiagnosticStats.InfoPercent}}%,#ff9d2e {{.DiagnosticStats.InfoPercent}}% {{add64 .DiagnosticStats.InfoPercent .DiagnosticStats.WarnPercent}}%,#ef4d64 {{add64 .DiagnosticStats.InfoPercent .DiagnosticStats.WarnPercent}}% 100%)"{{end}}><div class="donut-value"><strong>{{.DiagnosticStats.Total}}</strong><span>诊断总数</span></div></div><div class="legend"><div class="legend-row"><span class="legend-dot" style="background:#0a63ff"></span><span>提示</span><strong>{{.DiagnosticStats.Info}}</strong></div><div class="legend-row"><span class="legend-dot" style="background:#ff9d2e"></span><span>警告</span><strong>{{.DiagnosticStats.Warn}}</strong></div><div class="legend-row"><span class="legend-dot" style="background:#ef4d64"></span><span>错误</span><strong>{{.DiagnosticStats.Error}}</strong></div></div></div></article><article class="chart-card"><h3>诊断阶段分布</h3><div class="chart-sub">按检测流程阶段统计</div><div class="stage-bars">{{range .DiagnosticStats.Phases}}<div><div class="bar-head"><span>{{.Label}}</span><strong>{{.Count}} · {{.Percent}}%</strong></div><div class="bar-track"><div class="bar-fill" style="width:{{.Percent}}%"></div></div></div>{{end}}</div></article></div><div class="toolbar"><div class="filters" role="group" aria-label="诊断级别筛选"><button class="filter-btn active" type="button" data-filter="all">全部 {{.DiagnosticStats.Total}}</button><button class="filter-btn" type="button" data-filter="INFO">提示 {{.DiagnosticStats.Info}}</button><button class="filter-btn" type="button" data-filter="WARN">警告 {{.DiagnosticStats.Warn}}</button><button class="filter-btn" type="button" data-filter="ERROR">错误 {{.DiagnosticStats.Error}}</button></div><label class="search"><svg><use href="#i-search"/></svg><input id="diag-search" type="search" placeholder="搜索代码或说明" aria-label="搜索诊断信息"></label></div>{{if .Diagnostics}}<div class="table-wrap"><table aria-label="诊断信息明细"><thead><tr><th style="width:70px">序号</th><th>级别</th><th>代码</th><th>阶段</th><th>说明</th><th>覆盖限制</th><th>生产者 / 主体</th></tr></thead><tbody>{{range $index,$group := .DiagnosticGroups}}{{$diagnostic := $group.Diagnostic}}<tr data-diagnostic-row data-count="{{len $group.Members}}" data-level="{{$diagnostic.Level}}"><td class="row-no">{{add $index 1}}</td><td><span class="level-cell {{diagnosticTone $diagnostic.Level}}">{{label $diagnostic.Level}}</span></td><td><code class="mono">{{$diagnostic.Code}}</code></td><td>{{label $diagnostic.Phase}}</td><td class="desc-cell">{{diagnostic $diagnostic.Code $diagnostic.Message}}</td><td class="desc-cell">{{diagnosticLimitation $diagnostic.Code $diagnostic.Limitation}}</td><td class="desc-cell">{{$diagnostic.Producer}}{{if $diagnostic.SubjectID}} · <code class="mono">{{$diagnostic.SubjectID}}</code>{{end}}<details class="evidence-details"><summary>{{len $group.Members}} 条诊断 · 查看标识</summary>{{range $group.Members}}<div>诊断 ID：<code class="mono">{{.ID}}</code>{{if .RequestID}}<br>请求 ID：<code class="mono">{{.RequestID}}</code>{{end}}</div>{{end}}</details></td></tr>{{end}}</tbody></table></div><p class="section-note section-count" data-diagnostic-result>显示 {{len .DiagnosticGroups}} / {{len .DiagnosticGroups}} 组 · {{.DiagnosticStats.Total}} / {{.DiagnosticStats.Total}} 条</p>{{else}}<div class="empty-state"><div class="empty-icon"><svg><use href="#i-check"/></svg></div><div><strong>无诊断信息</strong><span>本次报告没有需要展示的诊断条目。</span></div></div>{{end}}</div></section>
<section class="provenance" id="provenance" aria-labelledby="prov-title"><h2 id="prov-title">版本与数据来源</h2><div class="provenance-grid"><div class="prov-label">工具版本</div><div class="prov-value">{{with .Provenance.Tool}}<code>{{.Version}}</code>{{else}}未记录{{end}}</div><div class="prov-label">配置摘要</div><div class="prov-value"><code>{{.Provenance.SemanticConfigDigest}}</code></div><div class="prov-label">规则集</div><div class="prov-value"><code>{{.Provenance.Ruleset.Digest}}</code>（{{len .Provenance.Ruleset.Packs}} 个规则包）{{range .Provenance.Ruleset.Packs}}<details class="scope-details"><summary>{{.PackID}} · {{.Version}}</summary><div class="profile"><p><strong>来源：</strong>{{.SourceKind}} · schema {{.SchemaVersion}} · 引擎 {{.EngineRange}}</p><p><strong>摘要：</strong><code class="mono">{{.Digest}}</code></p><p><strong>规则数：</strong>{{len .Rules}}</p></div></details>{{end}}</div><div class="prov-label">分析能力</div><div class="prov-value">{{range $i,$v := .Provenance.Capabilities}}{{if $i}}, {{end}}<code>{{$v.ID}}@{{$v.Version}}</code> · API {{$v.APIVersion}} · 配置 <code>{{$v.ConfigSchemaDigest}}</code>{{end}}</div><div class="prov-label">解析器</div><div class="prov-value">{{.Provenance.Parser.Language}} / {{.Provenance.Parser.Implementation}} {{.Provenance.Parser.Version}} / <code>{{.Provenance.Parser.GrammarDigest}}</code></div><div class="prov-label">漏洞库</div><div class="prov-value">{{if .Provenance.Dataset.Unavailable}}漏洞库不可用，本次未完成依赖漏洞匹配{{else}}{{.Provenance.Dataset.DatasetID}} ({{.Provenance.Dataset.SchemaVersion}}) / <code>{{.Provenance.Dataset.Digest}}</code>{{if .Provenance.Dataset.Ecosystems}} · 生态：{{join .Provenance.Dataset.Ecosystems "、"}}{{end}}{{end}}</div>{{with .Provenance.AI}}<div class="prov-label">AI</div><div class="prov-value">启用={{label .Enabled}}{{if .Enabled}}，{{.Provider}} / {{.Model}} / 提示词版本 {{.PromptTemplateVersion}}，响应数={{.ResponseCount}}{{end}}</div>{{end}}<div class="prov-label">基础结果摘要</div><div class="prov-value"><code>{{.CanonicalDigest}}</code></div></div></section><footer class="footer">凝思智能体静态安全审计工具（linx-agent-sa）· 本报告由自动化安全审计流程生成</footer></main></div>
<script>(()=>{document.querySelectorAll(".toggle-button").forEach(button=>{button.addEventListener("click",()=>{const detail=document.getElementById(button.getAttribute("aria-controls"));const summary=button.closest(".finding-summary-row");const expanded=button.getAttribute("aria-expanded")==="true";const item=button.dataset.item||"条目";const itemIndex=button.dataset.index||"";button.setAttribute("aria-expanded",String(!expanded));button.setAttribute("aria-label",(expanded?"展开":"收起")+"第 "+itemIndex+" 项"+item+"详情");summary.classList.toggle("expanded",!expanded);detail.hidden=expanded})});const rows=Array.from(document.querySelectorAll("[data-diagnostic-row]"));const count=document.querySelector("[data-diagnostic-result]");const input=document.querySelector("#diag-search");let filter="all";function renderDiagnostics(){const query=(input&&input.value||"").trim().toLowerCase();let visible=0,items=0,total=0;rows.forEach(row=>{total+=Number(row.dataset.count||1)});rows.forEach(row=>{const show=(filter==="all"||row.dataset.level===filter)&&(!query||row.textContent.toLowerCase().includes(query));row.hidden=!show;if(show){visible++;items+=Number(row.dataset.count||1)}});if(count)count.textContent="显示 "+visible+" / "+rows.length+" 组 · "+items+" / "+total+" 条"}document.querySelectorAll(".filter-btn").forEach(button=>button.addEventListener("click",()=>{document.querySelectorAll(".filter-btn").forEach(item=>item.classList.remove("active"));button.classList.add("active");filter=button.dataset.filter||"all";renderDiagnostics()}));if(input)input.addEventListener("input",renderDiagnostics)})()</script></body></html>`
}

type htmlDiagnosticPhase struct {
	Label   string
	Count   uint64
	Percent uint64
}

type htmlDiagnosticStats struct {
	Total        uint64
	Info         uint64
	Warn         uint64
	Error        uint64
	InfoPercent  uint64
	WarnPercent  uint64
	ErrorPercent uint64
	Phases       []htmlDiagnosticPhase
}

func summarizeDiagnostics(diagnostics []Diagnostic) htmlDiagnosticStats {
	stats := htmlDiagnosticStats{}
	counts := map[contract.Phase]uint64{}
	for _, diagnostic := range diagnostics {
		stats.Total++
		switch diagnostic.Level {
		case "INFO":
			stats.Info++
		case "WARN":
			stats.Warn++
		case "ERROR":
			stats.Error++
		}
		counts[diagnostic.Phase]++
	}
	phases := []contract.Phase{contract.PhaseInput, contract.PhaseProfile, contract.PhaseFacts, contract.PhaseRisk, contract.PhaseAI, contract.PhaseAggregate, contract.PhaseReport}
	for _, phase := range phases {
		stats.Phases = append(stats.Phases, htmlDiagnosticPhase{Label: chineseLabel(phase), Count: counts[phase], Percent: diagnosticPercent(counts[phase], stats.Total)})
	}
	stats.InfoPercent = diagnosticPercent(stats.Info, stats.Total)
	stats.WarnPercent = diagnosticPercent(stats.Warn, stats.Total)
	stats.ErrorPercent = diagnosticPercent(stats.Error, stats.Total)
	return stats
}

func diagnosticPercent(count, total uint64) uint64 {
	if total == 0 {
		return 0
	}
	return count * 100 / total
}

func addDiagnosticPercent(left, right uint64) uint64 {
	return left + right
}

func statusTone(value any) string {
	switch fmt.Sprint(value) {
	case "SUCCEEDED":
		return "success"
	case "PARTIAL":
		return "partial"
	default:
		return "neutral"
	}
}

func severityTone(value any) string {
	switch fmt.Sprint(value) {
	case "CRITICAL":
		return "tone-critical"
	case "HIGH":
		return "tone-high"
	case "MEDIUM":
		return "tone-medium"
	case "LOW":
		return "tone-low"
	default:
		return "tone-unknown"
	}
}

func diagnosticTone(value any) string {
	switch fmt.Sprint(value) {
	case "INFO":
		return "tone-info"
	case "WARN":
		return "tone-warn"
	case "ERROR":
		return "tone-error"
	default:
		return ""
	}
}

func HarvestHTML(ctx context.Context, snapshot ReadOnlySnapshot, path string, supplied ...AggregateOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateFrozenOverrides(snapshot, supplied); err != nil {
		return "", err
	}
	bundle, err := BuildRenderBundle(snapshot)
	if err != nil {
		return "", err
	}
	html, err := BuildHTMLBundle(bundle)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(path) == "" {
		return html, nil
	}
	target, err := validateOutputTarget(path)
	if err != nil {
		return "", err
	}
	if err := commitOutputFile(ctx, target, []byte(html), false, bundle.Report.Job.ID, "html"); err != nil {
		return "", err
	}
	return html, nil
}

func formatEvidenceLocation(e Evidence) string {
	if e.Location.JSONPointer != "" {
		return e.Location.JSONPointer
	}
	if e.Location.StartLine != nil && e.Location.StartColumn != nil && e.Location.EndLine != nil && e.Location.EndColumn != nil {
		return fmt.Sprintf("行 %d:%d-%d:%d", *e.Location.StartLine, *e.Location.StartColumn, *e.Location.EndLine, *e.Location.EndColumn)
	}
	if e.Location.StartByte != nil && e.Location.EndByte != nil {
		return fmt.Sprintf("字节 %d-%d", *e.Location.StartByte, *e.Location.EndByte)
	}
	return "位置未知"
}

var manifestDiagnosticPointerPattern = regexp.MustCompile(`^/(?:project|tool|build-system|requirements|dependencies|devDependencies|optionalDependencies|packages|package|sources|overrides|group|default|develop|metadata)(?:/[A-Za-z0-9_@.+~%-]+)*$`)

func safeDiagnosticPointer(raw json.RawMessage) string {
	var details struct {
		URI      string `json:"uri"`
		Location struct {
			JSONPointer string `json:"json_pointer"`
		} `json:"location"`
	}
	if json.Unmarshal(raw, &details) != nil || !strings.HasPrefix(details.URI, "artifact:///") || len(details.Location.JSONPointer) > 512 || !manifestDiagnosticPointerPattern.MatchString(details.Location.JSONPointer) {
		return ""
	}
	return details.Location.JSONPointer
}
