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
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"

	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const (
	arMagic              = "!<arch>\n"
	arHeaderSize         = 60
	rpmLeadSize          = 96
	rpmHeaderIntroSize   = 16
	maxRPMHeaderIndexes  = 1 << 20
	maxRPMHeaderDataSize = 64 << 20
	maxCPIONameSize      = 1 << 20
	maxZstdDecoderMemory = 64 << 20
	maxZstdDecoderWindow = 64 << 20
	cpioHeaderSize       = 110
	cpioModeMask         = 0o170000
	cpioModeRegular      = 0o100000
	cpioModeDirectory    = 0o040000
	cpioModeCharacter    = 0o020000
	cpioModeBlock        = 0o060000
	cpioModeFIFO         = 0o010000
	cpioModeSymlink      = 0o120000
	cpioModeSocket       = 0o140000
)

type debPayload struct {
	name   string
	offset int64
	size   int64
}

func openDebArchive(ctx context.Context, readerAt io.ReaderAt, size int64) (ArchiveCursor, error) {
	payload, err := findDebPayload(readerAt, size)
	if err != nil {
		return nil, err
	}

	accounting := newArchiveAccountingWithCompressedSize(ctx, payload.size)
	source := io.NewSectionReader(readerAt, payload.offset, payload.size)
	switch payload.name {
	case "data.tar":
		accounted := accounting.wrapReader(ctx, source)
		cursor := newTarCursor(accounted, nil, accounted)
		cursor.archiveSize = payload.size
		return cursor, nil
	case "data.tar.gz":
		reader, err := gzip.NewReader(source)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open deb data.tar.gz: %v", err))
		}
		accounted := accounting.wrapReader(ctx, reader)
		cursor := newTarCursor(accounted, reader, accounted)
		cursor.archiveSize = payload.size
		return cursor, nil
	case "data.tar.xz":
		reader, err := xz.NewReader(source)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open deb data.tar.xz: %v", err))
		}
		accounted := accounting.wrapReader(ctx, reader)
		cursor := newTarCursor(accounted, nil, accounted)
		cursor.archiveSize = payload.size
		return cursor, nil
	case "data.tar.zst":
		reader, closer, err := newZstdReader(source)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open deb data.tar.zst: %v", err))
		}
		accounted := accounting.wrapReader(ctx, reader)
		cursor := newTarCursor(accounted, closer, accounted)
		cursor.archiveSize = payload.size
		return cursor, nil
	default:
		return nil, unsupportedArchiveError("unsupported Debian data archive")
	}
}

func findDebPayload(readerAt io.ReaderAt, size int64) (debPayload, error) {
	if readerAt == nil || size < int64(len(arMagic)) {
		return debPayload{}, unsupportedArchiveError("Debian archive is truncated")
	}

	var magic [len(arMagic)]byte
	if err := readAtFull(readerAt, magic[:], 0); err != nil || string(magic[:]) != arMagic {
		return debPayload{}, unsupportedArchiveError("invalid Debian ar archive magic")
	}

	offset := int64(len(arMagic))
	foundDebianBinary := false
	var payload *debPayload
	memberIndex := 0
	for offset < size {
		if size-offset < arHeaderSize {
			return debPayload{}, unsupportedArchiveError("truncated Debian ar member header")
		}

		var header [arHeaderSize]byte
		if err := readAtFull(readerAt, header[:], offset); err != nil {
			return debPayload{}, unsupportedArchiveError("truncated Debian ar member header")
		}
		if header[58] != '`' || header[59] != '\n' {
			return debPayload{}, unsupportedArchiveError("invalid Debian ar member trailer")
		}

		name, err := parseArMemberName(header[:16])
		if err != nil {
			return debPayload{}, err
		}
		memberSize, err := parseDecimalField(header[48:58])
		if err != nil {
			return debPayload{}, unsupportedArchiveError("invalid Debian ar member size")
		}
		dataOffset := offset + arHeaderSize
		if memberSize > size-dataOffset {
			return debPayload{}, unsupportedArchiveError("truncated Debian ar member payload")
		}
		memberEnd := dataOffset + memberSize
		nextOffset := memberEnd
		if nextOffset%2 != 0 {
			var padding [1]byte
			if err := readAtFull(readerAt, padding[:], memberEnd); err != nil || padding[0] != '\n' {
				return debPayload{}, unsupportedArchiveError("invalid Debian ar member padding")
			}
			nextOffset++
		}
		if nextOffset > size {
			return debPayload{}, unsupportedArchiveError("truncated Debian ar member padding")
		}

		switch {
		case memberIndex == 0 && name == "debian-binary":
			if memberSize > 64 {
				return debPayload{}, unsupportedArchiveError("invalid Debian version member")
			}
			version := make([]byte, memberSize)
			if err := readAtFull(readerAt, version, dataOffset); err != nil || string(version) != "2.0\n" {
				return debPayload{}, unsupportedArchiveError("unsupported Debian package version")
			}
			foundDebianBinary = true
		case strings.HasPrefix(name, "data.tar"):
			if payload != nil {
				return debPayload{}, unsupportedArchiveError("Debian archive contains multiple data members")
			}
			if !isDebDataMember(name) {
				return debPayload{}, unsupportedArchiveError("unsupported Debian data archive compression")
			}
			payload = &debPayload{name: name, offset: dataOffset, size: memberSize}
		}

		offset = nextOffset
		memberIndex++
	}

	if offset != size {
		return debPayload{}, unsupportedArchiveError("Debian ar archive has trailing bytes")
	}
	if !foundDebianBinary {
		return debPayload{}, unsupportedArchiveError("Debian archive is missing debian-binary")
	}
	if payload == nil {
		return debPayload{}, unsupportedArchiveError("Debian archive is missing data.tar payload")
	}
	return *payload, nil
}

func parseArMemberName(raw []byte) (string, error) {
	name := strings.TrimSpace(string(raw))
	if name == "" {
		return "", unsupportedArchiveError("Debian ar member name is empty")
	}
	if strings.HasSuffix(name, "/") {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "#1/") {
		return "", unsupportedArchiveError("unsupported Debian ar member name")
	}
	return name, nil
}

func isDebDataMember(name string) bool {
	switch name {
	case "data.tar", "data.tar.gz", "data.tar.xz", "data.tar.zst":
		return true
	default:
		return false
	}
}

type rpmHeader struct {
	end int64
}

func openRPMArchive(ctx context.Context, readerAt io.ReaderAt, size int64) (ArchiveCursor, error) {
	if readerAt == nil || size < rpmLeadSize {
		return nil, unsupportedArchiveError("RPM package is truncated before the lead")
	}

	var lead [rpmLeadSize]byte
	if err := readAtFull(readerAt, lead[:], 0); err != nil {
		return nil, unsupportedArchiveError("RPM lead is truncated")
	}
	if !bytes.Equal(lead[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		return nil, unsupportedArchiveError("invalid RPM lead magic")
	}

	signature, err := parseRPMHeader(readerAt, rpmLeadSize, size)
	if err != nil {
		return nil, err
	}
	mainOffset, err := alignedOffset(readerAt, signature.end, 8, size)
	if err != nil {
		return nil, err
	}
	main, err := parseRPMHeader(readerAt, mainOffset, size)
	if err != nil {
		return nil, err
	}
	if main.end >= size {
		return nil, unsupportedArchiveError("RPM package is missing a payload")
	}

	payloadOffset := main.end
	payloadSize := size - payloadOffset
	source := io.NewSectionReader(readerAt, payloadOffset, payloadSize)
	reader := bufio.NewReader(source)
	accounting := newArchiveAccountingWithCompressedSize(ctx, payloadSize)
	magic, err := reader.Peek(6)
	if err != nil {
		return nil, unsupportedArchiveError("RPM payload is truncated")
	}

	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gzipReader, err := gzip.NewReader(reader)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open RPM gzip payload: %v", err))
		}
		cursor := newCPIOCursor(accounting.wrapReader(ctx, gzipReader), gzipReader)
		cursor.archiveSize = payloadSize
		return cursor, nil
	case bytes.Equal(magic, []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}):
		xzReader, err := xz.NewReader(reader)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open RPM xz payload: %v", err))
		}
		cursor := newCPIOCursor(accounting.wrapReader(ctx, xzReader), nil)
		cursor.archiveSize = payloadSize
		return cursor, nil
	case bytes.Equal(magic[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zstdReader, closer, err := newZstdReader(reader)
		if err != nil {
			return nil, unsupportedArchiveError(fmt.Sprintf("open RPM zstd payload: %v", err))
		}
		cursor := newCPIOCursor(accounting.wrapReader(ctx, zstdReader), closer)
		cursor.archiveSize = payloadSize
		return cursor, nil
	case bytes.Equal(magic, []byte("070701")), bytes.Equal(magic, []byte("070702")):
		cursor := newCPIOCursor(accounting.wrapReader(ctx, reader), nil)
		cursor.archiveSize = payloadSize
		return cursor, nil
	default:
		return nil, unsupportedArchiveError("unsupported RPM payload compression or format")
	}
}

func parseRPMHeader(readerAt io.ReaderAt, offset, size int64) (rpmHeader, error) {
	if offset < 0 || size-offset < rpmHeaderIntroSize {
		return rpmHeader{}, unsupportedArchiveError("RPM header is truncated")
	}

	var intro [rpmHeaderIntroSize]byte
	if err := readAtFull(readerAt, intro[:], offset); err != nil {
		return rpmHeader{}, unsupportedArchiveError("RPM header is truncated")
	}
	if !bytes.Equal(intro[:4], []byte{0x8e, 0xad, 0xe8, 0x01}) || !bytes.Equal(intro[4:8], []byte{0, 0, 0, 0}) {
		return rpmHeader{}, unsupportedArchiveError("invalid RPM header magic")
	}

	indexCount := binary.BigEndian.Uint32(intro[8:12])
	dataSize := binary.BigEndian.Uint32(intro[12:16])
	if uint64(indexCount) > maxRPMHeaderIndexes || uint64(dataSize) > maxRPMHeaderDataSize {
		return rpmHeader{}, unsupportedArchiveError("RPM header exceeds supported bounds")
	}

	indexBytes := uint64(indexCount) * 16
	total := uint64(rpmHeaderIntroSize) + indexBytes + uint64(dataSize)
	if total > uint64(size-offset) {
		return rpmHeader{}, unsupportedArchiveError("RPM header extends beyond package")
	}

	indexOffset := offset + rpmHeaderIntroSize
	for i := uint32(0); i < indexCount; i++ {
		var index [16]byte
		position := indexOffset + int64(i)*16
		if err := readAtFull(readerAt, index[:], position); err != nil {
			return rpmHeader{}, unsupportedArchiveError("RPM header index is truncated")
		}
		indexType := binary.BigEndian.Uint32(index[4:8])
		dataOffset := int64(int32(binary.BigEndian.Uint32(index[8:12])))
		count := uint64(binary.BigEndian.Uint32(index[12:16]))
		if indexType < 1 || indexType > 9 {
			return rpmHeader{}, unsupportedArchiveError("RPM header contains an unsupported field type")
		}
		if dataOffset < 0 || uint64(dataOffset) > uint64(dataSize) {
			return rpmHeader{}, unsupportedArchiveError("RPM header index points outside data")
		}
		width, ok := rpmTypeWidth(indexType)
		if !ok {
			if dataOffset == int64(dataSize) && count == 0 {
				continue
			}
			if uint64(dataOffset) >= uint64(dataSize) {
				return rpmHeader{}, unsupportedArchiveError("RPM header string points outside data")
			}
			continue
		}
		if count > math.MaxUint64/uint64(width) || uint64(dataOffset)+count*uint64(width) > uint64(dataSize) {
			return rpmHeader{}, unsupportedArchiveError("RPM header field exceeds data")
		}
	}

	return rpmHeader{end: offset + int64(total)}, nil
}

func rpmTypeWidth(indexType uint32) (uint64, bool) {
	switch indexType {
	case 1, 2, 7:
		return 1, true
	case 3:
		return 2, true
	case 4:
		return 4, true
	case 5:
		return 8, true
	default:
		return 0, false
	}
}

func alignedOffset(readerAt io.ReaderAt, offset, alignment, size int64) (int64, error) {
	if alignment <= 0 {
		return 0, unsupportedArchiveError("invalid alignment")
	}
	remainder := offset % alignment
	if remainder == 0 {
		return offset, nil
	}
	next := offset + alignment - remainder
	if next < offset || next > size {
		return 0, unsupportedArchiveError("RPM header alignment exceeds package")
	}
	padding := make([]byte, alignment-remainder)
	if err := readAtFull(readerAt, padding, offset); err != nil {
		return 0, unsupportedArchiveError("RPM header alignment padding is truncated")
	}
	for _, b := range padding {
		if b != 0 {
			return 0, unsupportedArchiveError("RPM header alignment padding is invalid")
		}
	}
	return next, nil
}

type cpioInode struct {
	devMajor uint32
	devMinor uint32
	ino      uint32
}

type cpioCursor struct {
	reader      io.Reader
	closer      io.Closer
	paths       *PathRegistry
	inodes      map[cpioInode]string
	archiveSize int64

	remaining       int64
	padding         int64
	currentID       uint64
	currentOpen     bool
	currentChecksum bool
	crcEnabled      bool
	crcExpected     uint32
	crcActual       uint32

	closed bool
	ended  bool
}

func (c *cpioCursor) compressedSize() int64 {
	if c == nil {
		return 0
	}
	return c.archiveSize
}

func newCPIOCursor(reader io.Reader, closer io.Closer) *cpioCursor {
	return &cpioCursor{
		reader: reader,
		closer: closer,
		paths:  NewPathRegistry(),
		inodes: make(map[cpioInode]string),
	}
}

func (c *cpioCursor) Next(ctx context.Context) (ArchiveEntry, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveEntry{}, err
	}
	if c.closed {
		return ArchiveEntry{}, cursorClosedError()
	}
	if c.ended {
		return ArchiveEntry{}, io.EOF
	}
	if err := c.finishCurrent(ctx); err != nil {
		return ArchiveEntry{}, err
	}

	var header [cpioHeaderSize]byte
	if err := readFull(c.reader, header[:]); err != nil {
		return ArchiveEntry{}, archiveReadFailure("truncated cpio header", err)
	}
	magic := string(header[:6])
	if magic != "070701" && magic != "070702" {
		return ArchiveEntry{}, unsupportedArchiveError("unsupported cpio format")
	}

	fields, err := parseCPIOFields(header[6:])
	if err != nil {
		return ArchiveEntry{}, unsupportedArchiveError("invalid cpio header field")
	}
	nameSize := uint64(fields[11])
	if nameSize == 0 || nameSize > maxCPIONameSize {
		return ArchiveEntry{}, unsupportedArchiveError("cpio entry name exceeds supported bounds")
	}

	nameBytes := make([]byte, nameSize)
	if err := readFull(c.reader, nameBytes); err != nil {
		return ArchiveEntry{}, archiveReadFailure("truncated cpio entry name", err)
	}
	if nameBytes[len(nameBytes)-1] != 0 || bytes.IndexByte(nameBytes[:len(nameBytes)-1], 0) >= 0 {
		return ArchiveEntry{}, unsupportedArchiveError("cpio entry name is not NUL terminated")
	}
	name := string(nameBytes[:len(nameBytes)-1])
	if err := c.skipZeroExact(ctx, cpioPadding(cpioHeaderSize+int64(nameSize))); err != nil {
		return ArchiveEntry{}, archiveReadFailure("truncated cpio name padding", err)
	}

	fileSize := int64(fields[6])
	if name == "TRAILER!!!" {
		if fileSize != 0 {
			return ArchiveEntry{}, unsupportedArchiveError("cpio trailer contains payload")
		}
		if err := c.consumeTrailing(ctx); err != nil {
			return ArchiveEntry{}, err
		}
		c.ended = true
		return ArchiveEntry{}, io.EOF
	}

	mode := fields[1]
	entryType := mode & cpioModeMask
	c.currentID++
	c.currentChecksum = false
	c.crcEnabled = magic == "070702"
	c.crcExpected = fields[12]
	c.crcActual = 0
	c.remaining = fileSize
	c.padding = cpioPadding(fileSize)
	c.currentOpen = false
	path, err := c.paths.Register(name)
	if err != nil {
		return rejectedArchiveEntry(name, cpioEntryKind(entryType), fileSize, fileSize, mode, "", err), nil
	}

	switch entryType {
	case cpioModeRegular:
		inode := cpioInode{devMajor: fields[7], devMinor: fields[8], ino: fields[0]}
		if fields[4] > 1 && fileSize == 0 {
			target, ok := c.inodes[inode]
			if !ok {
				return rejectedArchiveEntry(path.Normalized, ArchiveEntryHardlink, 0, 0, mode, "", unsafeLinkError("cpio hardlink must point to an earlier regular file")), nil
			}
			return ArchiveEntry{
				Name:     path.Normalized,
				Kind:     ArchiveEntryHardlink,
				LinkName: target,
				Mode:     mode,
				Open:     unsupportedEntryOpen("cpio hardlink", path.Normalized),
			}, nil
		}
		if fields[4] > 1 {
			if _, exists := c.inodes[inode]; exists {
				return rejectedArchiveEntry(path.Normalized, ArchiveEntryRegular, fileSize, fileSize, mode, "", unsupportedArchiveEntryError("cpio hardlinked inode has multiple payloads")), nil
			}
			c.inodes[inode] = path.Normalized
		}
		return c.cpioRegularEntry(path, mode, fileSize), nil
	case cpioModeDirectory:
		if fileSize != 0 {
			return rejectedArchiveEntry(path.Normalized, ArchiveEntryDirectory, fileSize, fileSize, mode, "", unsupportedArchiveEntryError("cpio directory contains payload")), nil
		}
		return archiveDirectoryEntry(path, mode), nil
	case cpioModeSymlink:
		return rejectedArchiveEntry(path.Normalized, ArchiveEntrySymlink, fileSize, fileSize, mode, "", unsafeLinkError("cpio symlink entries are rejected")), nil
	case cpioModeCharacter, cpioModeBlock, cpioModeFIFO, cpioModeSocket:
		return rejectedArchiveEntry(path.Normalized, ArchiveEntrySpecial, fileSize, fileSize, mode, "", unsupportedArchiveEntryError("cpio special entries are not supported")), nil
	default:
		return rejectedArchiveEntry(path.Normalized, ArchiveEntrySpecial, fileSize, fileSize, mode, "", unsupportedArchiveEntryError("cpio entry type is not supported")), nil
	}
}

func cpioEntryKind(entryType uint32) ArchiveEntryKind {
	switch entryType {
	case cpioModeRegular:
		return ArchiveEntryRegular
	case cpioModeDirectory:
		return ArchiveEntryDirectory
	case cpioModeSymlink:
		return ArchiveEntrySymlink
	default:
		return ArchiveEntrySpecial
	}
}

func (c *cpioCursor) cpioRegularEntry(path ArchivePath, mode uint32, size int64) ArchiveEntry {
	entryID := c.currentID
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
			if c.closed {
				return nil, cursorClosedError()
			}
			if c.currentID != entryID || c.remaining < 0 {
				return nil, governanceerrors.New(
					governanceerrors.CodeInputUnsupported,
					"cpio entry payload is no longer current",
					nil,
				)
			}
			if c.currentOpen {
				return nil, governanceerrors.New(
					governanceerrors.CodeInputUnsupported,
					"cpio entry payload was already opened",
					nil,
				)
			}
			c.currentOpen = true
			return &cpioPayloadReader{cursor: c, entryID: entryID, ctx: ctx}, nil
		},
	}
}

func (c *cpioCursor) finishCurrent(ctx context.Context) error {
	if c.currentID == 0 {
		return nil
	}
	buf := make([]byte, 32*1024)
	for c.remaining > 0 {
		n, err := c.readPayload(ctx, buf)
		if err != nil {
			if c.remaining > 0 || err != io.EOF {
				return err
			}
		}
		if n == 0 {
			return unsupportedArchiveError("cpio entry payload made no progress")
		}
	}
	if err := c.verifyChecksum(); err != nil {
		return err
	}
	if err := c.skipZeroExact(ctx, c.padding); err != nil {
		return archiveReadFailure("truncated cpio payload padding", err)
	}
	c.remaining = 0
	c.padding = 0
	c.currentOpen = false
	return nil
}

func (c *cpioCursor) readPayload(ctx context.Context, p []byte) (int, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	if c.remaining == 0 {
		if err := c.verifyChecksum(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.reader.Read(p)
	if n > 0 {
		c.remaining -= int64(n)
		for _, b := range p[:n] {
			c.crcActual += uint32(b)
		}
	}
	if err == io.EOF && c.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	if n == 0 && err == nil {
		return 0, io.ErrNoProgress
	}
	if c.remaining == 0 {
		if err != nil && err != io.EOF {
			return n, err
		}
		if checksumErr := c.verifyChecksum(); checksumErr != nil {
			return n, checksumErr
		}
		if ctx != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return n, ctxErr
			}
		}
		return n, nil
	}
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return n, ctxErr
		}
	}
	return n, err
}

func (c *cpioCursor) verifyChecksum() error {
	if c.currentChecksum {
		return nil
	}
	c.currentChecksum = true
	if c.crcEnabled && c.crcActual != c.crcExpected {
		return unsupportedArchiveError("cpio entry checksum mismatch")
	}
	return nil
}

func (c *cpioCursor) skipZeroExact(ctx context.Context, size int64) error {
	if size < 0 {
		return io.ErrUnexpectedEOF
	}
	buf := make([]byte, 32*1024)
	for size > 0 {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		want := int64(len(buf))
		if want > size {
			want = size
		}
		if err := readFull(c.reader, buf[:want]); err != nil {
			return err
		}
		for _, b := range buf[:want] {
			if b != 0 {
				return unsupportedArchiveError("cpio padding is not zero")
			}
		}
		size -= want
	}
	return nil
}

func (c *cpioCursor) consumeTrailing(ctx context.Context) error {
	buf := make([]byte, 32*1024)
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		n, err := c.reader.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return unsupportedArchiveError("cpio archive has non-zero trailing data")
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return archiveReadFailure("read cpio trailer", err)
		}
		if n == 0 {
			return unsupportedArchiveError("cpio trailer made no progress")
		}
	}
}

func (c *cpioCursor) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

type cpioPayloadReader struct {
	cursor  *cpioCursor
	entryID uint64
	ctx     context.Context
	closed  bool
}

func (r *cpioPayloadReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.cursor.closed || r.cursor.currentID != r.entryID {
		return 0, cursorClosedError()
	}
	return r.cursor.readPayload(r.ctx, p)
}

func (r *cpioPayloadReader) Close() error {
	r.closed = true
	return nil
}

func parseCPIOFields(raw []byte) ([13]uint32, error) {
	var fields [13]uint32
	if len(raw) != cpioHeaderSize-6 {
		return fields, io.ErrUnexpectedEOF
	}
	for i := range fields {
		value, err := parseHexField(raw[i*8 : (i+1)*8])
		if err != nil {
			return fields, err
		}
		fields[i] = value
	}
	return fields, nil
}

func parseHexField(raw []byte) (uint32, error) {
	var value uint32
	for _, b := range raw {
		value <<= 4
		switch {
		case b >= '0' && b <= '9':
			value += uint32(b - '0')
		case b >= 'a' && b <= 'f':
			value += uint32(b-'a') + 10
		case b >= 'A' && b <= 'F':
			value += uint32(b-'A') + 10
		default:
			return 0, io.ErrUnexpectedEOF
		}
	}
	return value, nil
}

func cpioPadding(size int64) int64 {
	return (4 - size%4) % 4
}

func newZstdReader(source io.Reader) (io.Reader, io.Closer, error) {
	reader, err := zstd.NewReader(
		source,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(maxZstdDecoderMemory),
		zstd.WithDecoderMaxWindow(maxZstdDecoderWindow),
	)
	if err != nil {
		return nil, nil, err
	}
	return reader, zstdCloser{reader}, nil
}

type zstdCloser struct {
	reader *zstd.Decoder
}

func (c zstdCloser) Close() error {
	c.reader.Close()
	return nil
}

func readAtFull(readerAt io.ReaderAt, buffer []byte, offset int64) error {
	if readerAt == nil {
		return io.ErrUnexpectedEOF
	}
	read, err := io.ReadFull(io.NewSectionReader(readerAt, offset, int64(len(buffer))), buffer)
	if err != nil {
		return err
	}
	if read != len(buffer) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func readFull(reader io.Reader, buffer []byte) error {
	if reader == nil {
		return io.ErrUnexpectedEOF
	}
	read, err := io.ReadFull(reader, buffer)
	if err != nil {
		return err
	}
	if read != len(buffer) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func readPrefix(reader io.Reader, size int) ([]byte, error) {
	buffer := make([]byte, size)
	if err := readFull(reader, buffer); err != nil {
		return nil, err
	}
	return buffer, nil
}

func parseDecimalField(raw []byte) (int64, error) {
	value := int64(0)
	seenDigit := false
	for _, b := range raw {
		switch {
		case b == ' ' || b == '\t':
			continue
		case b >= '0' && b <= '9':
			seenDigit = true
			if value > (math.MaxInt64-int64(b-'0'))/10 {
				return 0, fmt.Errorf("decimal field overflows int64")
			}
			value = value*10 + int64(b-'0')
		default:
			return 0, fmt.Errorf("invalid decimal field")
		}
	}
	if !seenDigit {
		return 0, fmt.Errorf("empty decimal field")
	}
	return value, nil
}
