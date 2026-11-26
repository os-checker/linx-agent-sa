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
	"context"
	"errors"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func normalizeResultError(err error, fallback common.ErrorCode, message string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if _, ok := common.CodeOf(err); ok {
		return err
	}
	return common.NewError(fallback, message, nil, err)
}

// DiagnosticForError creates a deterministic, display-safe Diagnostic without
// copying structured-error details that may contain sensitive values.
func DiagnosticForError(phase contract.Phase, subjectID, producer string, err error) Diagnostic {
	code := common.ErrorReportSchemaInvalid
	if resolved, ok := common.CodeOf(err); ok {
		code = resolved
	}
	message := "result processing failed"
	if err != nil {
		if safe, redactErr := redactOutputText(err.Error()); redactErr == nil && safe != "" {
			message = safe
		}
	}
	message = truncateRunes(message, 1000)
	if producer == "" {
		producer = "result"
	}
	limitation := diagnosticLimitation(code)
	projection := map[string]any{
		"code":       string(code),
		"level":      "ERROR",
		"phase":      phase,
		"subject_id": subjectID,
		"message":    message,
		"limitation": limitation,
		"producer":   producer,
	}
	digest, digestErr := common.CanonicalDigest(projection)
	if digestErr != nil {
		digest = common.SHA256Hex([]byte(string(code) + "|" + string(phase) + "|" + subjectID + "|" + producer))
	}
	return Diagnostic{
		ID:         "diagnostic:" + digest,
		Code:       string(code),
		Level:      "ERROR",
		Phase:      phase,
		SubjectID:  subjectID,
		Message:    message,
		Limitation: limitation,
		Producer:   producer,
	}
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func diagnosticLimitation(code common.ErrorCode) string {
	switch code {
	case common.ErrorReportNotAvailable:
		return "Formal report output is unavailable for this job state."
	case common.ErrorReportAtomicWriteFailed:
		return "The output set was not published as complete."
	case common.ErrorStoreReferenceInvalid:
		return "One or more frozen result-to-evidence references are invalid."
	case common.ErrorStoreSchemaInvalid, common.ErrorReportSchemaInvalid:
		return "The frozen result set or generated report did not satisfy its schema."
	default:
		return "Result processing could not complete safely."
	}
}
