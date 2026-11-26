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
	"crypto/subtle"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// PrepareFrozenReportState computes the authoritative summary and base digest
// before the snapshot is frozen. Storage adapters persist the returned state
// together with the graph and planned terminal status.
func PrepareFrozenReportState(job contract.FrozenJob, metadata JobReport, results SnapshotResults, provenance Provenance, options AggregateOptions, aiCapabilityIDs []string) (FrozenReportState, error) {
	if job.Status != contract.JobSucceeded && job.Status != contract.JobPartial {
		return FrozenReportState{}, resultError(common.ErrorStoreSchemaInvalid, "frozen report state requires a planned terminal status", map[string]any{"status": job.Status})
	}
	scanObject, err := extractScanObject(results)
	if err != nil {
		return FrozenReportState{}, err
	}
	metadata.ID = job.JobID
	metadata.Status = job.Status
	metadata.ScanObject = scanObject
	if job.ArtifactType != metadata.ArtifactType {
		return FrozenReportState{}, resultError(common.ErrorStoreSchemaInvalid, "frozen artifact type differs from job", nil)
	}
	reportVersion := ReportSchemaVersionV1
	if metadata.ArtifactType != "" {
		reportVersion = ReportSchemaVersionV2
	}
	if err := validateJobReport(metadata); err != nil {
		return FrozenReportState{}, err
	}
	if strings.TrimSpace(options.FailOn) == "" {
		options.FailOn = "none"
	}
	options.JobStatus = job.Status
	options.PartialReasons = stableStrings(options.PartialReasons)
	options.AIPartialReasons = stableStrings(options.AIPartialReasons)

	results = normalizeSnapshotSemanticCollections(results)
	provenance = provenanceWithAICapabilityIDs(provenance, aiCapabilityIDs)
	classifyFrozenDiagnostics(results.Diagnostics, aiCapabilityIDs)
	correlated, err := Correlate(results)
	if err != nil {
		return FrozenReportState{}, err
	}
	results.Findings = correlated.Findings
	results.Previews = correlated.Previews
	results.AIInsights = correlated.AIInsights
	results.Diagnostics = correlated.Diagnostics
	results.Evidence = correlated.Evidence
	if err := ValidateFrozenClosure(job.JobID, results, provenance); err != nil {
		return FrozenReportState{}, err
	}
	summary, err := Aggregate(correlated, options)
	if err != nil {
		return FrozenReportState{}, err
	}
	var permissionInventory *PermissionInventory
	var dependencyInventory *DependencyInventory
	if reportVersion == ReportSchemaVersionV2 {
		permissionInventory, err = BuildPermissionInventory(results)
		if err != nil {
			return FrozenReportState{}, err
		}
		dependencyInventory, err = BuildDependencyInventory(results)
		if err != nil {
			return FrozenReportState{}, err
		}
	}
	report := Report{
		SchemaVersion:       reportVersion,
		Job:                 metadata,
		ArtifactProfiles:    results.ArtifactProfiles,
		PermissionInventory: permissionInventory,
		DependencyInventory: dependencyInventory,
		Findings:            correlated.Findings,
		Previews:            correlated.Previews,
		Summary:             summary,
		AIInsights:          correlated.AIInsights,
		Diagnostics:         correlated.Diagnostics,
		Provenance:          provenance,
	}
	if err := RedactReport(&report); err != nil {
		return FrozenReportState{}, err
	}
	if err := NormalizeReportCollections(&report); err != nil {
		return FrozenReportState{}, err
	}
	digest, err := CanonicalDigest(report)
	if err != nil {
		return FrozenReportState{}, err
	}
	report.CanonicalDigest = digest
	job.CanonicalDigest = digest
	if err := ValidateReportObject(report); err != nil {
		return FrozenReportState{}, err
	}
	return cloneFrozenReportState(FrozenReportState{
		Job:                 job,
		ReportVersion:       reportVersion,
		PermissionInventory: permissionInventory,
		DependencyInventory: dependencyInventory,
		Metadata:            metadata,
		Results:             results,
		Provenance:          provenance,
		Summary:             summary,
		CanonicalDigest:     digest,
		FailOn:              strings.ToLower(strings.TrimSpace(options.FailOn)),
		BasePartialReasons:  options.PartialReasons,
		AIPartialReasons:    options.AIPartialReasons,
		AICapabilityIDs:     stableStrings(aiCapabilityIDs),
	}), nil
}

// BuildRenderBundle consumes one complete frozen state and constructs the
// shared safe data bundle for JSON and HTML. Recalculation is verification
// only: the persisted summary and digest remain authoritative.
func BuildRenderBundle(snapshot ReadOnlySnapshot) (RenderBundle, error) {
	job, err := ValidateReportSnapshot(snapshot)
	if err != nil {
		return RenderBundle{}, err
	}
	provider, ok := snapshot.(FrozenReportStateProvider)
	if !ok {
		return RenderBundle{}, resultError(common.ErrorStoreSchemaInvalid, "complete frozen report state is unavailable", map[string]any{"job_id": job.JobID})
	}
	state := cloneFrozenReportState(provider.FrozenReportState())
	state.Provenance = provenanceWithAICapabilityIDs(state.Provenance, state.AICapabilityIDs)
	if err := validateFrozenReportStateEnvelope(job, state); err != nil {
		return RenderBundle{}, err
	}
	classifyFrozenDiagnostics(state.Results.Diagnostics, state.AICapabilityIDs)
	state.Results = normalizeSnapshotSemanticCollections(state.Results)
	correlated, err := Correlate(state.Results)
	if err != nil {
		return RenderBundle{}, err
	}
	state.Results.Findings = correlated.Findings
	state.Results.Previews = correlated.Previews
	state.Results.AIInsights = correlated.AIInsights
	state.Results.Diagnostics = correlated.Diagnostics
	state.Results.Evidence = correlated.Evidence
	diagnosticLocations := make(map[string]string, len(correlated.Diagnostics))
	for _, diagnostic := range correlated.Diagnostics {
		if pointer := safeDiagnosticPointer(diagnostic.Details); pointer != "" {
			diagnosticLocations[diagnostic.ID] = pointer
		}
	}
	if err := ValidateFrozenClosure(job.JobID, state.Results, state.Provenance); err != nil {
		return RenderBundle{}, err
	}
	if state.PermissionInventory != nil {
		expectedInventory, err := BuildPermissionInventory(state.Results)
		if err != nil {
			return RenderBundle{}, err
		}
		equal, err := canonicalEqual(state.PermissionInventory, expectedInventory)
		if err != nil || !equal {
			return RenderBundle{}, common.NewError(common.ErrorStoreSchemaInvalid, "frozen permission inventory does not match frozen graph", map[string]any{"job_id": job.JobID}, err)
		}
	}
	if state.DependencyInventory != nil {
		expectedInventory, err := BuildDependencyInventory(state.Results)
		if err != nil {
			return RenderBundle{}, err
		}
		equal, err := canonicalEqual(state.DependencyInventory, expectedInventory)
		if err != nil || !equal {
			return RenderBundle{}, common.NewError(common.ErrorStoreSchemaInvalid, "frozen dependency inventory does not match frozen graph", map[string]any{"job_id": job.JobID}, err)
		}
	}

	expectedSummary, err := Aggregate(correlated, AggregateOptions{
		JobStatus:        job.Status,
		FailOn:           state.FailOn,
		PartialReasons:   state.BasePartialReasons,
		AIPartialReasons: state.AIPartialReasons,
	})
	if err != nil {
		return RenderBundle{}, err
	}
	if equal, err := canonicalEqual(cloneSummary(state.Summary), expectedSummary); err != nil || !equal {
		return RenderBundle{}, common.NewError(common.ErrorStoreSchemaInvalid, "frozen summary does not match frozen results", map[string]any{"job_id": job.JobID}, err)
	}
	vulnerabilities, err := buildVulnerabilityAggregation(state.Results, correlated.Findings)
	if err != nil {
		return RenderBundle{}, err
	}

	report := Report{
		SchemaVersion:       frozenReportVersion(state),
		Job:                 state.Metadata,
		ArtifactProfiles:    state.Results.ArtifactProfiles,
		PermissionInventory: state.PermissionInventory,
		DependencyInventory: state.DependencyInventory,
		Findings:            correlated.Findings,
		Previews:            correlated.Previews,
		Summary:             cloneSummary(state.Summary),
		Vulnerabilities:     vulnerabilities,
		AIInsights:          correlated.AIInsights,
		Diagnostics:         correlated.Diagnostics,
		Provenance:          state.Provenance,
		CanonicalDigest:     state.CanonicalDigest,
	}
	if err := RedactReport(&report); err != nil {
		return RenderBundle{}, err
	}
	evidence := append([]Evidence(nil), correlated.Evidence...)
	for i := range evidence {
		evidence[i], err = redactEvidence(evidence[i])
		if err != nil {
			return RenderBundle{}, err
		}
	}
	if err := NormalizeReportCollections(&report); err != nil {
		return RenderBundle{}, err
	}
	StableSortEvidence(evidence)
	if err := ValidateReportObject(report); err != nil {
		return RenderBundle{}, err
	}
	digest, err := CanonicalDigest(report)
	if err != nil {
		return RenderBundle{}, err
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(state.CanonicalDigest)) != 1 {
		return RenderBundle{}, resultError(common.ErrorStoreSchemaInvalid, "frozen canonical digest does not match report semantics", map[string]any{"job_id": job.JobID})
	}
	return RenderBundle{Report: report, Evidence: evidence, DiagnosticLocations: diagnosticLocations}, nil
}

func validateFrozenOverrides(snapshot ReadOnlySnapshot, supplied []AggregateOptions) error {
	if len(supplied) == 0 {
		return nil
	}
	provider, ok := snapshot.(FrozenReportStateProvider)
	if !ok {
		return resultError(common.ErrorStoreSchemaInvalid, "complete frozen report state is unavailable", nil)
	}
	state := provider.FrozenReportState()
	requested := supplied[0]
	if requested.FailOn != "" && !strings.EqualFold(strings.TrimSpace(requested.FailOn), state.FailOn) {
		return resultError(common.ErrorReportSchemaInvalid, "report options cannot override frozen fail-on policy", nil)
	}
	if len(requested.PartialReasons) != 0 || len(requested.AIPartialReasons) != 0 {
		return resultError(common.ErrorReportSchemaInvalid, "report options cannot override frozen completeness reasons", nil)
	}
	return nil
}

func validateFrozenReportStateEnvelope(job contract.FrozenJob, state FrozenReportState) error {
	if state.Job != job {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen state identity does not match snapshot", map[string]any{"job_id": job.JobID})
	}
	if state.Metadata.ID != job.JobID || state.Metadata.Status != job.Status {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen report metadata does not match snapshot", map[string]any{"job_id": job.JobID})
	}
	if err := validateJobReport(state.Metadata); err != nil {
		return err
	}
	if state.Metadata.ArtifactType != job.ArtifactType {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen artifact type differs from job", map[string]any{"job_id": job.JobID})
	}
	if state.ReportVersion == "" {
		if state.Metadata.ArtifactType != "" {
			return resultError(common.ErrorStoreSchemaInvalid, "new frozen report version is missing", map[string]any{"job_id": job.JobID})
		}
	} else if state.ReportVersion != ReportSchemaVersionV1 && state.ReportVersion != ReportSchemaVersionV2 {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen report version is unknown", map[string]any{"job_id": job.JobID})
	}
	if frozenReportVersion(state) == ReportSchemaVersionV2 && !state.Metadata.ArtifactType.Valid() || frozenReportVersion(state) == ReportSchemaVersionV1 && state.Metadata.ArtifactType != "" {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen report version and artifact type disagree", map[string]any{"job_id": job.JobID})
	}
	if frozenReportVersion(state) == ReportSchemaVersionV1 && (state.PermissionInventory != nil || state.DependencyInventory != nil) {
		return resultError(common.ErrorStoreSchemaInvalid, "legacy frozen report cannot contain inventories", map[string]any{"job_id": job.JobID})
	}
	if !validDigest(state.CanonicalDigest) {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen canonical digest is missing or invalid", map[string]any{"job_id": job.JobID})
	}
	if job.CanonicalDigest != "" && subtle.ConstantTimeCompare([]byte(job.CanonicalDigest), []byte(state.CanonicalDigest)) != 1 {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen job canonical digest does not match frozen summary", map[string]any{"job_id": job.JobID})
	}
	if strings.TrimSpace(state.FailOn) == "" {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen fail-on policy is missing", map[string]any{"job_id": job.JobID})
	}
	if state.Summary.JobStatus != job.Status {
		return resultError(common.ErrorStoreSchemaInvalid, "frozen summary status does not match snapshot", map[string]any{"job_id": job.JobID})
	}
	return nil
}

func frozenReportVersion(state FrozenReportState) string {
	if state.ReportVersion == "" {
		return ReportSchemaVersionV1
	}
	return state.ReportVersion
}

func provenanceWithAICapabilityIDs(provenance Provenance, aiCapabilityIDs []string) Provenance {
	provenance = cloneProvenance(provenance)
	if len(aiCapabilityIDs) == 0 {
		return provenance
	}
	if provenance.AI == nil {
		provenance.AI = &AIProvenance{}
	}
	provenance.AI.CapabilityIDs = stableStrings(append(provenance.AI.CapabilityIDs, aiCapabilityIDs...))
	return provenance
}

func classifyFrozenDiagnostics(diagnostics []Diagnostic, aiCapabilityIDs []string) {
	ai := make(map[string]struct{}, len(aiCapabilityIDs))
	for _, id := range aiCapabilityIDs {
		ai[id] = struct{}{}
	}
	for i := range diagnostics {
		_, producerIsAI := ai[diagnostics[i].Producer]
		diagnostics[i].AIOnly = producerIsAI
	}
}
