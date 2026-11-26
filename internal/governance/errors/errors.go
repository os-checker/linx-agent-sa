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

package errors

import (
	"fmt"

	"example.com/linx-agent-sa/internal/common"
)

type Code = common.ErrorCode

const (
	CodeCLIInvalidArgument    Code = common.ErrorCLIInvalidArgument
	CodeInputNotFound         Code = common.ErrorInputNotFound
	CodeInputUnsupported      Code = common.ErrorInputUnsupported
	CodeArchivePathEscape     Code = common.ErrorArchivePathEscape
	CodeArchiveUnsafeLink     Code = common.ErrorArchiveUnsafeLink
	CodeArchiveQuotaExceeded  Code = common.ErrorArchiveQuotaExceeded
	CodeStoreSchemaInvalid    Code = common.ErrorStoreSchemaInvalid
	CodeStoreReferenceInvalid Code = common.ErrorStoreReferenceInvalid
	CodeInternal              Code = "INTERNAL_ERROR"
)

type Structured struct {
	ErrCode Code
	Message string
	Fields  map[string]any
	Cause   error
}

func (e *Structured) Error() string           { return fmt.Sprintf("%s: %s", e.ErrCode, e.Message) }
func (e *Structured) Code() Code              { return e.ErrCode }
func (e *Structured) Details() map[string]any { return e.Fields }
func (e *Structured) Unwrap() error           { return e.Cause }

func New(code Code, message string, fields map[string]any) error {
	return &Structured{ErrCode: code, Message: message, Fields: fields}
}
