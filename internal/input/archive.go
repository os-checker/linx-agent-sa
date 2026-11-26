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

package input

import (
	"context"
	"errors"
	"io"

	"example.com/linx-agent-sa/internal/common"
	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
)

type ArchiveFormat string

const (
	ArchiveZIP   ArchiveFormat = "zip"
	ArchiveTAR   ArchiveFormat = "tar"
	ArchiveTARGZ ArchiveFormat = "tar.gz"
	ArchiveTARXZ ArchiveFormat = "tar.xz"
	ArchiveDEB   ArchiveFormat = "deb"
	ArchiveRPM   ArchiveFormat = "rpm"
)

type ArchiveEntryKind string

const (
	ArchiveEntryRegular   ArchiveEntryKind = "regular"
	ArchiveEntryDirectory ArchiveEntryKind = "directory"
	ArchiveEntrySymlink   ArchiveEntryKind = "symlink"
	ArchiveEntryHardlink  ArchiveEntryKind = "hardlink"
	ArchiveEntrySpecial   ArchiveEntryKind = "special"
)

type ArchiveDecoder interface {
	Open(context.Context, io.ReaderAt, int64) (ArchiveCursor, error)
}

type ArchiveCursor interface {
	Next(context.Context) (ArchiveEntry, error)
	Close() error
}

type ArchiveEntry struct {
	Name           string
	Kind           ArchiveEntryKind
	Size           int64
	CompressedSize int64
	LinkName       string
	Mode           uint32
	Open           func(context.Context) (io.ReadCloser, error)
	Rejected       bool
	RejectCode     string
	RejectMessage  string
}

type archiveCompressedSizer interface {
	compressedSize() int64
}

func rejectedArchiveEntry(name string, kind ArchiveEntryKind, size, compressedSize int64, mode uint32, linkName string, err error) ArchiveEntry {
	code := string(governanceerrors.CodeInputUnsupported)
	message := "archive entry was rejected"
	var structured *governanceerrors.Structured
	if errors.As(err, &structured) {
		code = string(structured.Code())
		message = structured.Error()
	} else if err != nil {
		message = err.Error()
	}
	return ArchiveEntry{
		Name:           name,
		Kind:           kind,
		Size:           size,
		CompressedSize: compressedSize,
		LinkName:       linkName,
		Mode:           mode,
		Open:           unsupportedEntryOpen("rejected archive", name),
		Rejected:       true,
		RejectCode:     code,
		RejectMessage:  message,
	}
}

func archiveReadFailure(message string, err error) error {
	if err == nil {
		return unsupportedArchiveError(message)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if _, ok := common.CodeOf(err); ok {
		return err
	}
	return unsupportedArchiveError(message)
}
