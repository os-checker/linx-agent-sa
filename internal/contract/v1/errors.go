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

package v1

import (
	"fmt"
)

// CodedError is the concrete implementation used at capability boundaries.
// It intentionally keeps the public contract small while preserving a normal
// unwrap chain for callers that need the underlying I/O or parser error.
type CodedError struct {
	ErrCode ErrorCode
	Message string
	Fields  map[string]any
	Cause   error
}

func (e *CodedError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message == "" {
		return string(e.ErrCode)
	}
	return fmt.Sprintf("%s: %s", e.ErrCode, e.Message)
}

func (e *CodedError) Code() ErrorCode { return e.ErrCode }

func (e *CodedError) Details() map[string]any {
	if e == nil || len(e.Fields) == 0 {
		return nil
	}
	out := make(map[string]any, len(e.Fields))
	for k, v := range e.Fields {
		out[k] = v
	}
	return out
}

func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// NewError returns an error carrying the authoritative error code and
// structured details. Context cancellation and EOF remain direct errors.
func NewError(code ErrorCode, message string, details map[string]any, cause error) error {
	return &CodedError{ErrCode: code, Message: message, Fields: details, Cause: cause}
}
