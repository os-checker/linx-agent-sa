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

package common

import (
	stderrors "errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxDetailCloneDepth = 64

// ErrorCode is the repository-wide stable error code type.
type ErrorCode string

const (
	ErrorCLIUnknownCommand          ErrorCode = "CLI_UNKNOWN_COMMAND"
	ErrorCLIInvalidArgument         ErrorCode = "CLI_INVALID_ARGUMENT"
	ErrorCLIOutputExists            ErrorCode = "CLI_OUTPUT_EXISTS"
	ErrorCFGSchemaInvalid           ErrorCode = "CFG_SCHEMA_INVALID"
	ErrorCFGForbiddenKey            ErrorCode = "CFG_FORBIDDEN_KEY"
	ErrorInputNotFound              ErrorCode = "INPUT_NOT_FOUND"
	ErrorInputUnsupported           ErrorCode = "INPUT_UNSUPPORTED"
	ErrorArchivePathEscape          ErrorCode = "ARCHIVE_PATH_ESCAPE"
	ErrorArchiveUnsafeLink          ErrorCode = "ARCHIVE_UNSAFE_LINK"
	ErrorArchiveQuotaExceeded       ErrorCode = "ARCHIVE_QUOTA_EXCEEDED"
	ErrorProfileAmbiguous           ErrorCode = "PROFILE_AMBIGUOUS"
	ErrorPythonSyntax               ErrorCode = "PYTHON_SYNTAX_ERROR"
	ErrorPythonUnresolved           ErrorCode = "PYTHON_UNRESOLVED"
	ErrorDependencyVersionAmbiguous ErrorCode = "DEPENDENCY_VERSION_AMBIGUOUS"
	ErrorOSVUnknown                 ErrorCode = "OSV_UNKNOWN"
	ErrorOSVUnsupported             ErrorCode = "OSV_UNSUPPORTED"
	ErrorRuleSchemaInvalid          ErrorCode = "RULE_SCHEMA_INVALID"
	ErrorRuleDigestMismatch         ErrorCode = "RULE_DIGEST_MISMATCH"
	ErrorRuleBudgetExceeded         ErrorCode = "RULE_BUDGET_EXCEEDED"
	ErrorStoreSchemaInvalid         ErrorCode = "STORE_SCHEMA_INVALID"
	ErrorStoreReferenceInvalid      ErrorCode = "STORE_REFERENCE_INVALID"
	ErrorStoreIDConflict            ErrorCode = "STORE_ID_CONFLICT"
	ErrorJobCleanupFailed           ErrorCode = "JOB_CLEANUP_FAILED"
	ErrorStoreIO                    ErrorCode = "STORE_IO_ERROR"
	ErrorAICredentialInvalid        ErrorCode = "AI_CREDENTIAL_INVALID"
	ErrorAIInputRejected            ErrorCode = "AI_INPUT_REJECTED"
	ErrorAIRateLimited              ErrorCode = "AI_RATE_LIMITED"
	ErrorAINetwork                  ErrorCode = "AI_NETWORK_ERROR"
	ErrorAIProviderInvalid          ErrorCode = "AI_PROVIDER_INVALID"
	ErrorAIProviderRefused          ErrorCode = "AI_PROVIDER_REFUSED"
	ErrorAIBudgetExceeded           ErrorCode = "AI_BUDGET_EXCEEDED"
	ErrorAIOutputTruncated          ErrorCode = "AI_OUTPUT_TRUNCATED"
	ErrorAIOutputRejected           ErrorCode = "AI_OUTPUT_REJECTED"
	ErrorAITLSVerificationDisabled  ErrorCode = "AI_TLS_VERIFICATION_DISABLED"
	ErrorAIAuthFailed               ErrorCode = "AI_AUTH_FAILED"
	ErrorAITimeout                  ErrorCode = "AI_TIMEOUT"
	ErrorAISchemaInvalid            ErrorCode = "AI_SCHEMA_INVALID"
	ErrorReportSchemaInvalid        ErrorCode = "REPORT_SCHEMA_INVALID"
	ErrorReportAtomicWriteFailed    ErrorCode = "REPORT_ATOMIC_WRITE_FAILED"
	ErrorReportNotAvailable         ErrorCode = "REPORT_NOT_AVAILABLE"
)

// StructuredError is the stable error boundary used across internal modules.
type StructuredError interface {
	error
	Code() ErrorCode
	Details() map[string]any
	Unwrap() error
}

var (
	errorCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
	knownErrorCodes  = map[ErrorCode]struct{}{
		ErrorCLIUnknownCommand:          {},
		ErrorCLIInvalidArgument:         {},
		ErrorCLIOutputExists:            {},
		ErrorCFGSchemaInvalid:           {},
		ErrorCFGForbiddenKey:            {},
		ErrorInputNotFound:              {},
		ErrorInputUnsupported:           {},
		ErrorArchivePathEscape:          {},
		ErrorArchiveUnsafeLink:          {},
		ErrorArchiveQuotaExceeded:       {},
		ErrorProfileAmbiguous:           {},
		ErrorPythonSyntax:               {},
		ErrorPythonUnresolved:           {},
		ErrorDependencyVersionAmbiguous: {},
		ErrorOSVUnknown:                 {},
		ErrorOSVUnsupported:             {},
		ErrorRuleSchemaInvalid:          {},
		ErrorRuleDigestMismatch:         {},
		ErrorRuleBudgetExceeded:         {},
		ErrorStoreSchemaInvalid:         {},
		ErrorStoreReferenceInvalid:      {},
		ErrorStoreIDConflict:            {},
		ErrorJobCleanupFailed:           {},
		ErrorStoreIO:                    {},
		ErrorAITLSVerificationDisabled:  {},
		ErrorAIAuthFailed:               {},
		ErrorAICredentialInvalid:        {},
		ErrorAIInputRejected:            {},
		ErrorAIRateLimited:              {},
		ErrorAINetwork:                  {},
		ErrorAIProviderInvalid:          {},
		ErrorAIProviderRefused:          {},
		ErrorAIBudgetExceeded:           {},
		ErrorAIOutputTruncated:          {},
		ErrorAIOutputRejected:           {},
		ErrorAITimeout:                  {},
		ErrorAISchemaInvalid:            {},
		ErrorReportSchemaInvalid:        {},
		ErrorReportAtomicWriteFailed:    {},
		ErrorReportNotAvailable:         {},
	}
)

type structuredError struct {
	code    ErrorCode
	message string
	details map[string]any
	cause   error
}

// NewError creates a structured error with redacted, defensively copied details.
func NewError(code ErrorCode, message string, details map[string]any, cause error) error {
	return makeStructuredError(code, message, details, cause, true)
}

func makeStructuredError(code ErrorCode, message string, details map[string]any, cause error, redact bool) error {
	if err := validateErrorCode(code); err != nil {
		return err
	}
	message = sanitizeErrorMessage(message)
	if message == "" {
		return fmt.Errorf("common: structured error message is empty")
	}

	copied := cloneDetails(details)
	if redact {
		copied = redactDetailsMap(copied)
	}
	return &structuredError{code: code, message: message, details: copied, cause: cause}
}

func newSafeStructuredError(code ErrorCode, message string, details map[string]any, cause error) error {
	return makeStructuredError(code, message, details, cause, false)
}

func validateErrorCode(code ErrorCode) error {
	if !errorCodePattern.MatchString(string(code)) {
		return fmt.Errorf("common: invalid error code %q", string(code))
	}
	if _, ok := knownErrorCodes[code]; !ok {
		return fmt.Errorf("common: unknown error code %q", string(code))
	}
	return nil
}

// IsKnownErrorCode reports whether code is part of the frozen public registry.
func IsKnownErrorCode(code ErrorCode) bool {
	_, ok := knownErrorCodes[code]
	return ok
}

// Valid reports whether code is syntactically valid and known to this version.
func (c ErrorCode) Valid() bool {
	return IsKnownErrorCode(c)
}

func (e *structuredError) Error() string {
	return fmt.Sprintf("%s: %s", e.code, e.message)
}

func (e *structuredError) Code() ErrorCode {
	return e.code
}

func (e *structuredError) Details() map[string]any {
	return cloneDetails(e.details)
}

func (e *structuredError) Unwrap() error {
	return e.cause
}

// CodeOf extracts an ErrorCode through any wrapping chain preserving errors.As.
func CodeOf(err error) (ErrorCode, bool) {
	if err == nil {
		return "", false
	}
	var structured StructuredError
	if stderrors.As(err, &structured) {
		return structured.Code(), true
	}
	return "", false
}

func sanitizeErrorMessage(message string) string {
	message = strings.TrimSpace(message)
	if !utf8.ValidString(message) {
		return "invalid error message"
	}
	if containsSensitiveText(message) {
		return "redacted error message"
	}
	if len(message) > 1000 {
		message = message[:1000]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, message)
}

func cloneDetails(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	cloned, ok := cloneDetailMap(in, map[visit]bool{}, 0).(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return cloned
}

func cloneDetailMap(in map[string]any, seen map[visit]bool, depth int) any {
	if in == nil {
		return nil
	}
	if depth >= maxDetailCloneDepth {
		return redactionPreview(SecretGeneric)
	}
	mark := visit{typ: reflect.TypeOf(in), ptr: reflect.ValueOf(in).Pointer()}
	if seen[mark] {
		return redactionPreview(SecretGeneric)
	}
	seen[mark] = true
	defer delete(seen, mark)

	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneDetailValue(v, seen, depth+1)
	}
	return out
}

func cloneDetailValue(v any, seen map[visit]bool, depth int) any {
	if depth >= maxDetailCloneDepth {
		switch v.(type) {
		case nil, bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, ErrorCode:
			return v
		default:
			return redactionPreview(SecretGeneric)
		}
	}
	switch t := v.(type) {
	case nil, bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, ErrorCode:
		return t
	case map[string]any:
		return cloneDetailMap(t, seen, depth)
	case []any:
		if t == nil {
			return nil
		}
		if len(t) == 0 {
			return []any{}
		}
		mark := visit{typ: reflect.TypeOf(t), ptr: reflect.ValueOf(t).Pointer()}
		if seen[mark] {
			return redactionPreview(SecretGeneric)
		}
		seen[mark] = true
		defer delete(seen, mark)

		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneDetailValue(item, seen, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(t))
		copy(out, t)
		return out
	case []byte:
		out := make([]byte, len(t))
		copy(out, t)
		return out
	default:
		return t
	}
}
