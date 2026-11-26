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
	"context"
	"io"
	"sync"
	"unicode/utf8"
)

// Logger preserves the public no-return logging interface fixed by the contract.
type Logger interface {
	Log(context.Context, string, map[string]any)
}

type LogAck struct {
	Written         bool   `json:"written"`
	RedactedFields  uint32 `json:"redacted_fields"`
	RejectedFields  uint32 `json:"rejected_fields"`
	RejectionReason string `json:"rejection_reason,omitempty"`
}

type LogWriter interface {
	Write(context.Context, string, map[string]any) (LogAck, error)
}

type LoggerOptions struct {
	MaxFields     int
	MaxFieldBytes int
	MaxLineBytes  int
	MaxArrayItems int
}

type LogStats struct {
	Written        uint64
	RejectedEvents uint64
	RedactedFields uint64
	RejectedFields uint64
	WriteErrors    uint64
}

const (
	defaultLogMaxFields     = 64
	defaultLogMaxFieldBytes = 4096
	defaultLogMaxLineBytes  = 16384
	defaultLogMaxArrayItems = 128
)

type jsonLogWriter struct {
	writer  io.Writer
	options LoggerOptions
	mu      sync.Mutex
}

type jsonLogger struct {
	writer LogWriter
	mu     sync.Mutex
	stats  LogStats
}

func NewJSONLogWriter(writer io.Writer, options LoggerOptions) LogWriter {
	if writer == nil {
		writer = io.Discard
	}
	return &jsonLogWriter{writer: writer, options: normalizeLoggerOptions(options)}
}

func NewJSONLogger(writer io.Writer, options LoggerOptions) Logger {
	return &jsonLogger{writer: NewJSONLogWriter(writer, options)}
}

func (l *jsonLogger) Log(ctx context.Context, event string, fields map[string]any) {
	ack, err := l.writer.Write(ctx, event, fields)
	l.mu.Lock()
	defer l.mu.Unlock()
	if ack.Written {
		l.stats.Written++
	}
	if !ack.Written || err != nil {
		l.stats.RejectedEvents++
	}
	if err != nil {
		l.stats.WriteErrors++
	}
	l.stats.RedactedFields += uint64(ack.RedactedFields)
	l.stats.RejectedFields += uint64(ack.RejectedFields)
}

func (l *jsonLogger) Stats() LogStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

func (w *jsonLogWriter) Write(ctx context.Context, event string, fields map[string]any) (LogAck, error) {
	var ack LogAck
	if err := ctx.Err(); err != nil {
		ack.RejectionReason = "context_canceled"
		return ack, err
	}
	if err := validateLogEventName(event); err != nil {
		ack.RejectedFields = 1
		ack.RejectionReason = "invalid_event"
		return ack, err
	}
	if len(fields) > w.options.MaxFields {
		ack.RejectedFields = uint32(len(fields) - w.options.MaxFields)
		ack.RejectionReason = "too_many_fields"
		return ack, newSafeStructuredError(ErrorStoreSchemaInvalid, "log event has too many fields", map[string]any{"max_fields": w.options.MaxFields}, nil)
	}
	redacted, report, err := RedactFields(fields)
	ack.RedactedFields = report.RedactedFields
	ack.RejectedFields = report.RejectedFields
	if err != nil {
		ack.RejectionReason = "redaction_rejected"
		return ack, err
	}
	if err := w.validateFieldLimits(redacted); err != nil {
		ack.RejectedFields++
		ack.RejectionReason = "limit_exceeded"
		return ack, err
	}

	record := make(map[string]any, len(redacted)+1)
	for key, value := range redacted {
		record[key] = value
	}
	record["event"] = event
	if err := ctx.Err(); err != nil {
		ack.RejectionReason = "context_canceled"
		return ack, err
	}
	line, err := canonicalJSONNoWrap(record)
	if err != nil {
		ack.RejectionReason = "invalid_event"
		return ack, newSafeStructuredError(ErrorStoreSchemaInvalid, "log event cannot be encoded", nil, err)
	}
	if len(line) > w.options.MaxLineBytes {
		ack.RejectedFields++
		ack.RejectionReason = "line_too_large"
		return ack, newSafeStructuredError(ErrorStoreSchemaInvalid, "log event exceeds line size", map[string]any{"max_line_bytes": w.options.MaxLineBytes}, nil)
	}
	line = append(line, '\n')
	if err := ctx.Err(); err != nil {
		ack.RejectionReason = "context_canceled"
		return ack, err
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		ack.RejectionReason = "context_canceled"
		return ack, err
	}
	n, err := w.writer.Write(line)
	if err != nil {
		ack.RejectionReason = "write_failed"
		return ack, newSafeStructuredError(ErrorStoreIO, "log sink write failed", nil, err)
	}
	if n != len(line) {
		ack.RejectionReason = "short_write"
		return ack, newSafeStructuredError(ErrorStoreIO, "log sink short write", nil, io.ErrShortWrite)
	}
	ack.Written = true
	return ack, nil
}

func (w *jsonLogWriter) validateFieldLimits(fields map[string]any) error {
	for key, value := range fields {
		encoded, err := canonicalJSONNoWrap(value)
		if err != nil {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "log field cannot be encoded", map[string]any{"field": key}, err)
		}
		if len(encoded) > w.options.MaxFieldBytes {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "log field exceeds size limit", map[string]any{"field": key, "max_field_bytes": w.options.MaxFieldBytes}, nil)
		}
		if err := validateCollectionLimits(value, w.options); err != nil {
			return err
		}
	}
	return nil
}

func validateCollectionLimits(value any, options LoggerOptions) error {
	switch v := value.(type) {
	case []any:
		if len(v) > options.MaxArrayItems {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "log array exceeds item limit", map[string]any{"max_array_items": options.MaxArrayItems}, nil)
		}
		for _, item := range v {
			if err := validateCollectionLimits(item, options); err != nil {
				return err
			}
		}
	case map[string]any:
		if len(v) > options.MaxFields {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "log object exceeds field limit", map[string]any{"max_fields": options.MaxFields}, nil)
		}
		for _, item := range v {
			if err := validateCollectionLimits(item, options); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateLogEventName(event string) error {
	if event == "" {
		return newSafeStructuredError(ErrorStoreSchemaInvalid, "log event name is empty", nil, nil)
	}
	if len(event) > 120 || !utf8.ValidString(event) || containsSensitiveText(event) {
		return newSafeStructuredError(ErrorStoreSchemaInvalid, "log event name is invalid", nil, nil)
	}
	for _, r := range event {
		if r < 0x20 || r == 0x7f {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "log event name contains control character", nil, nil)
		}
	}
	return nil
}

func normalizeLoggerOptions(options LoggerOptions) LoggerOptions {
	if options.MaxFields <= 0 {
		options.MaxFields = defaultLogMaxFields
	}
	if options.MaxFieldBytes <= 0 {
		options.MaxFieldBytes = defaultLogMaxFieldBytes
	}
	if options.MaxLineBytes <= 0 {
		options.MaxLineBytes = defaultLogMaxLineBytes
	}
	if options.MaxArrayItems <= 0 {
		options.MaxArrayItems = defaultLogMaxArrayItems
	}
	return options
}
