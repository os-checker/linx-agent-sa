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
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"math"
	"strings"

	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
	"github.com/ulikunitz/xz"
)

type standardArchiveDecoder struct {
	format ArchiveFormat
}

func NewArchiveDecoder(format ArchiveFormat) (ArchiveDecoder, error) {
	switch format {
	case ArchiveZIP, ArchiveTAR, ArchiveTARGZ, ArchiveTARXZ, ArchiveDEB, ArchiveRPM:
		return standardArchiveDecoder{format: format}, nil
	default:
		return nil, unsupportedArchiveFormatError(format)
	}
}

func (d standardArchiveDecoder) Open(ctx context.Context, readerAt io.ReaderAt, size int64) (ArchiveCursor, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if readerAt == nil {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive reader is required",
			nil,
		)
	}
	if size < 0 {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive size must not be negative",
			nil,
		)
	}

	switch d.format {
	case ArchiveZIP:
		accounting := newArchiveAccounting(ctx)
		var directory zipDirectoryInfo
		if accounting != nil {
			var err error
			directory, err = inspectZIPDirectory(ctx, readerAt, size, accounting.limits)
			if err != nil {
				return nil, err
			}
			if err := accounting.add(directory.size); err != nil {
				return nil, err
			}
		}
		zr, err := zip.NewReader(readerAt, size)
		if err != nil {
			return nil, archiveReadFailure("open zip archive", err)
		}
		return &zipCursor{
			files:       zr.File,
			paths:       NewPathRegistry(),
			accounting:  accounting,
			archiveSize: size,
		}, nil
	case ArchiveTAR:
		accounting := newArchiveAccounting(ctx)
		source := accounting.wrapReader(ctx, io.NewSectionReader(readerAt, 0, size))
		cursor := newTarCursor(source, nil, source)
		cursor.archiveSize = size
		return cursor, nil
	case ArchiveTARGZ:
		gzr, err := gzip.NewReader(io.NewSectionReader(readerAt, 0, size))
		if err != nil {
			return nil, archiveReadFailure("open tar.gz archive", err)
		}
		accounted := newArchiveAccounting(ctx).wrapReader(ctx, gzr)
		cursor := newTarCursor(accounted, gzr, accounted)
		cursor.archiveSize = size
		return cursor, nil
	case ArchiveTARXZ:
		xzr, err := xz.NewReader(io.NewSectionReader(readerAt, 0, size))
		if err != nil {
			return nil, archiveReadFailure("open tar.xz archive", err)
		}
		accounted := newArchiveAccounting(ctx).wrapReader(ctx, xzr)
		cursor := newTarCursor(accounted, nil, accounted)
		cursor.archiveSize = size
		return cursor, nil
	case ArchiveDEB:
		return openDebArchive(ctx, readerAt, size)
	case ArchiveRPM:
		return openRPMArchive(ctx, readerAt, size)
	default:
		return nil, unsupportedArchiveFormatError(d.format)
	}
}

type zipCursor struct {
	files       []*zip.File
	index       int
	paths       *PathRegistry
	accounting  *archiveAccounting
	archiveSize int64
	closed      bool
}

func (c *zipCursor) compressedSize() int64 {
	if c == nil {
		return 0
	}
	return c.archiveSize
}

func (c *zipCursor) Next(ctx context.Context) (ArchiveEntry, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveEntry{}, err
	}
	if c.closed {
		return ArchiveEntry{}, cursorClosedError()
	}
	if c.index >= len(c.files) {
		return ArchiveEntry{}, io.EOF
	}

	file := c.files[c.index]
	c.index++
	return buildZIPEntry(c, file)
}

func (c *zipCursor) Close() error {
	c.closed = true
	return nil
}

func buildZIPEntry(c *zipCursor, file *zip.File) (ArchiveEntry, error) {
	if file == nil {
		return ArchiveEntry{}, unsupportedArchiveEntryError("zip entry is missing")
	}

	mode := file.Mode()
	if file.UncompressedSize64 > math.MaxInt64 {
		return rejectedArchiveEntry(file.Name, ArchiveEntrySpecial, 0, 0, uint32(mode), "", unsupportedArchiveEntryError("zip entry size exceeds supported range")), nil
	}
	size := int64(file.UncompressedSize64)
	compressedSize := int64(0)
	if file.CompressedSize64 <= math.MaxInt64 {
		compressedSize = int64(file.CompressedSize64)
	}
	switch {
	case mode&fs.ModeSymlink != 0:
		return rejectedArchiveEntry(file.Name, ArchiveEntrySymlink, size, compressedSize, uint32(mode), "", unsafeLinkError("zip symlink entries are rejected")), nil
	case mode.IsDir() || strings.HasSuffix(file.Name, "/"):
		path, err := c.paths.Register(file.Name)
		if err != nil {
			return rejectedArchiveEntry(file.Name, ArchiveEntryDirectory, 0, 0, uint32(mode), "", err), nil
		}
		return archiveDirectoryEntry(path, uint32(mode)), nil
	case mode&fs.ModeType != 0:
		return rejectedArchiveEntry(file.Name, ArchiveEntrySpecial, size, compressedSize, uint32(mode), "", unsupportedArchiveEntryError("zip special entries are not supported")), nil
	}

	path, err := c.paths.Register(file.Name)
	if err != nil {
		return rejectedArchiveEntry(file.Name, ArchiveEntryRegular, size, compressedSize, uint32(mode), "", err), nil
	}
	return ArchiveEntry{
		Name:           path.Normalized,
		Kind:           ArchiveEntryRegular,
		Size:           size,
		CompressedSize: compressedSize,
		Mode:           uint32(mode),
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if c.closed {
				return nil, cursorClosedError()
			}
			reader, err := file.Open()
			if err != nil {
				return nil, err
			}
			return c.accounting.wrapReadCloser(ctx, reader), nil
		},
	}, nil
}

type tarCursor struct {
	reader       *tar.Reader
	closer       io.Closer
	tail         io.Reader
	archiveSize  int64
	tailVerified bool
	paths        *PathRegistry
	seen         map[string]ArchivePath
	currentID    uint64
	currentOpen  bool
	closed       bool
}

func (c *tarCursor) compressedSize() int64 {
	if c == nil {
		return 0
	}
	return c.archiveSize
}

func newTarCursor(reader io.Reader, closer io.Closer, tail io.Reader) *tarCursor {
	return &tarCursor{
		reader: tar.NewReader(reader),
		closer: closer,
		tail:   tail,
		paths:  NewPathRegistry(),
		seen:   make(map[string]ArchivePath),
	}
}

func (c *tarCursor) Next(ctx context.Context) (ArchiveEntry, error) {
	if c.closed {
		return ArchiveEntry{}, cursorClosedError()
	}
	for {
		if err := ctx.Err(); err != nil {
			return ArchiveEntry{}, err
		}
		hdr, err := c.reader.Next()
		if err != nil {
			if err == io.EOF {
				if err := c.verifyTail(ctx); err != nil {
					return ArchiveEntry{}, err
				}
				return ArchiveEntry{}, io.EOF
			}
			return ArchiveEntry{}, archiveReadFailure("read tar archive", err)
		}
		c.currentID++
		c.currentOpen = false
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			// Go's tar.Reader exposes global PAX metadata as an entry. It is
			// metadata, not a source file or an unsupported special member.
			continue
		}
		return buildTAREntry(c, hdr)
	}
}

func (c *tarCursor) verifyTail(ctx context.Context) error {
	if c.tail == nil || c.tailVerified {
		return nil
	}
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := c.tail.Read(buf)
		for i := 0; i < n; i++ {
			if buf[i] != 0 {
				return unsupportedArchiveError("tar archive has non-zero trailing data")
			}
		}
		if err == io.EOF {
			c.tailVerified = true
			return nil
		}
		if err != nil {
			return archiveReadFailure("verify tar archive trailer", err)
		}
		if n == 0 {
			return archiveReadFailure("verify tar archive trailer", io.ErrNoProgress)
		}
	}
}

func (c *tarCursor) Close() error {
	c.closed = true
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

func buildTAREntry(c *tarCursor, hdr *tar.Header) (ArchiveEntry, error) {
	if hdr == nil {
		return ArchiveEntry{}, unsupportedArchiveEntryError("tar entry is missing")
	}
	if hdr.Format == tar.FormatUnknown {
		return rejectedArchiveEntry(hdr.Name, ArchiveEntrySpecial, hdr.Size, hdr.Size, uint32(hdr.Mode), hdr.Linkname, unsupportedArchiveError("tar entry has unknown format")), nil
	}
	if hasTarSparseMetadata(hdr) {
		return rejectedArchiveEntry(hdr.Name, ArchiveEntrySpecial, hdr.Size, hdr.Size, uint32(hdr.Mode), hdr.Linkname, unsupportedArchiveEntryError("tar sparse entries are not supported")), nil
	}

	kind, err := classifyTarEntry(hdr)
	if err != nil {
		return rejectedArchiveEntry(hdr.Name, tarEntryKind(hdr.Typeflag), hdr.Size, hdr.Size, uint32(hdr.Mode), hdr.Linkname, err), nil
	}

	path, err := c.paths.Register(hdr.Name)
	if err != nil {
		return rejectedArchiveEntry(hdr.Name, kind, hdr.Size, hdr.Size, uint32(hdr.Mode), hdr.Linkname, err), nil
	}

	switch kind {
	case ArchiveEntryRegular:
		size := hdr.Size
		mode := uint32(hdr.Mode)
		entryID := c.currentID
		c.seen[path.Normalized] = path
		return ArchiveEntry{
			Name:           path.Normalized,
			Kind:           ArchiveEntryRegular,
			Size:           size,
			CompressedSize: size,
			Mode:           mode,
			Open: func(ctx context.Context) (io.ReadCloser, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if c.closed || c.currentID != entryID {
					return nil, cursorClosedError()
				}
				if c.currentOpen {
					return nil, governanceerrors.New(
						governanceerrors.CodeInputUnsupported,
						"tar entry payload was already opened",
						nil,
					)
				}
				c.currentOpen = true
				return &tarPayloadReader{cursor: c, entryID: entryID, remaining: size}, nil
			},
		}, nil
	case ArchiveEntryDirectory:
		return archiveDirectoryEntry(path, uint32(hdr.Mode)), nil
	case ArchiveEntryHardlink:
		target, err := NormalizeArchivePath(hdr.Linkname)
		if err != nil {
			return rejectedArchiveEntry(hdr.Name, ArchiveEntryHardlink, 0, 0, uint32(hdr.Mode), hdr.Linkname, err), nil
		}
		if _, ok := c.seen[target.Normalized]; !ok {
			return rejectedArchiveEntry(hdr.Name, ArchiveEntryHardlink, 0, 0, uint32(hdr.Mode), target.Normalized, unsafeLinkError("tar hardlink must point to an earlier regular file")), nil
		}
		return ArchiveEntry{
			Name:           path.Normalized,
			Kind:           ArchiveEntryHardlink,
			Size:           0,
			CompressedSize: 0,
			LinkName:       target.Normalized,
			Mode:           uint32(hdr.Mode),
			Open:           unsupportedEntryOpen("tar hardlink", path.Normalized),
		}, nil
	default:
		return ArchiveEntry{}, unsupportedArchiveEntryError("tar entry type is not supported")
	}
}

type tarPayloadReader struct {
	cursor    *tarCursor
	entryID   uint64
	remaining int64
	closed    bool
}

func (r *tarPayloadReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.cursor == nil || r.cursor.closed || r.cursor.currentID != r.entryID {
		return 0, cursorClosedError()
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.cursor.reader.Read(p)
	r.remaining -= int64(n)
	if err == io.EOF && r.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (r *tarPayloadReader) Close() error {
	r.closed = true
	return nil
}

func tarEntryKind(typeflag byte) ArchiveEntryKind {
	switch typeflag {
	case tar.TypeReg, tar.TypeRegA:
		return ArchiveEntryRegular
	case tar.TypeDir:
		return ArchiveEntryDirectory
	case tar.TypeLink:
		return ArchiveEntryHardlink
	case tar.TypeSymlink:
		return ArchiveEntrySymlink
	default:
		return ArchiveEntrySpecial
	}
}

func classifyTarEntry(hdr *tar.Header) (ArchiveEntryKind, error) {
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeRegA:
		return ArchiveEntryRegular, nil
	case tar.TypeDir:
		return ArchiveEntryDirectory, nil
	case tar.TypeLink:
		return ArchiveEntryHardlink, nil
	case tar.TypeSymlink:
		return "", unsafeLinkError("tar symlink entries are rejected")
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeCont, tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNUSparse:
		return "", unsupportedArchiveEntryError("tar special entries are not supported")
	default:
		return "", unsupportedArchiveEntryError(fmt.Sprintf("tar entry type %q is not supported", hdr.Typeflag))
	}
}

func hasTarSparseMetadata(hdr *tar.Header) bool {
	if hdr == nil {
		return false
	}
	if hdr.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for key := range hdr.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return true
		}
	}
	return false
}

func archiveDirectoryEntry(path ArchivePath, mode uint32) ArchiveEntry {
	return ArchiveEntry{
		Name:     path.Normalized,
		Kind:     ArchiveEntryDirectory,
		Mode:     mode,
		Open:     unsupportedEntryOpen("directory", path.Normalized),
		Size:     0,
		LinkName: "",
	}
}

func unsupportedEntryOpen(kind, name string) func(context.Context) (io.ReadCloser, error) {
	return func(ctx context.Context) (io.ReadCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("%s entry %q does not expose a payload", kind, name),
			nil,
		)
	}
}

func unsupportedArchiveFormatError(format ArchiveFormat) error {
	return governanceerrors.New(
		governanceerrors.CodeInputUnsupported,
		fmt.Sprintf("archive format %q is not supported", format),
		nil,
	)
}

func unsupportedArchiveError(message string) error {
	return governanceerrors.New(governanceerrors.CodeInputUnsupported, message, nil)
}

func unsupportedArchiveEntryError(message string) error {
	return governanceerrors.New(governanceerrors.CodeInputUnsupported, message, nil)
}

func unsafeLinkError(message string) error {
	return governanceerrors.New(governanceerrors.CodeArchiveUnsafeLink, message, nil)
}

func cursorClosedError() error {
	return governanceerrors.New(
		governanceerrors.CodeInputUnsupported,
		"archive cursor has been closed",
		nil,
	)
}
