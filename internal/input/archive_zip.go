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
	"encoding/binary"
	"io"
	"math"
)

const (
	zipEndOfCentralDirectoryLen = 22
	zipEndOfCentralDirectorySig = 0x06054b50
	zip64LocatorLen             = 20
	zip64LocatorSig             = 0x07064b50
	zip64EndLen                 = 56
	zip64EndSig                 = 0x06064b50
	zipCentralHeaderLen         = 46
	zipCentralHeaderSig         = 0x02014b50
	zipEndSearchLen             = 65 * 1024
)

type zipDirectoryInfo struct {
	start   int64
	end     int64
	size    int64
	records uint64
}

// Preserve the existing central-directory safety allowance.
const maxZIPMetadataEntries = 10000

// inspectZIPDirectory bounds the metadata that archive/zip will parse before
// handing the bytes to the standard library. The standard reader does not
// expose the central-directory count or size before allocating File entries.
func inspectZIPDirectory(ctx context.Context, readerAt io.ReaderAt, size int64, limits ExpansionLimits) (zipDirectoryInfo, error) {
	if readerAt == nil || size < zipEndOfCentralDirectoryLen {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP archive is truncated")
	}

	searchLen := int64(zipEndSearchLen)
	if searchLen > size {
		searchLen = size
	}
	search := make([]byte, searchLen)
	n, err := readerAt.ReadAt(search, size-searchLen)
	if err != nil && err != io.EOF {
		return zipDirectoryInfo{}, archiveReadFailure("read ZIP end record", err)
	}
	if n < zipEndOfCentralDirectoryLen {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP archive is truncated")
	}
	search = search[:n]

	endIndex := findZIPEndRecord(search)
	if endIndex < 0 {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP archive is missing the end record")
	}
	endOffset := size - searchLen + int64(endIndex)

	records := uint64(binary.LittleEndian.Uint16(search[endIndex+10 : endIndex+12]))
	directorySize := uint64(binary.LittleEndian.Uint32(search[endIndex+12 : endIndex+16]))
	directoryOffset := uint64(binary.LittleEndian.Uint32(search[endIndex+16 : endIndex+20]))
	if records == math.MaxUint16 || directorySize == math.MaxUint32 || directoryOffset == math.MaxUint32 {
		var err error
		records, directorySize, directoryOffset, endOffset, err = readZIP64DirectoryInfo(readerAt, endOffset)
		if err != nil {
			return zipDirectoryInfo{}, err
		}
	}

	// ZIP metadata slack is independent of mutation batch capacity.
	maxEntries := uint64(maxZIPMetadataEntries)
	if limits.MaxFiles > 0 && uint64(limits.MaxFiles) <= ^uint64(0)-maxEntries {
		maxEntries += uint64(limits.MaxFiles)
	}
	if records > maxEntries {
		return zipDirectoryInfo{}, quotaError("ZIP central directory exceeds maximum entry count")
	}
	if directorySize > math.MaxInt64 || directoryOffset > math.MaxInt64 || endOffset < 0 {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP central directory exceeds supported bounds")
	}
	if uint64(endOffset) < directorySize {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP central directory offset is invalid")
	}

	start := endOffset - int64(directorySize)
	if start < 0 || start > size || int64(directorySize) > size-start {
		return zipDirectoryInfo{}, unsupportedArchiveError("ZIP central directory is outside the archive")
	}
	if directorySize > uint64(limits.MaxTotalBytes) ||
		directorySize > uint64(maxRatioBytes(size, limits.MaxRatio)) {
		return zipDirectoryInfo{}, quotaError("ZIP central directory exceeds expansion quota")
	}

	// Match archive/zip's compatibility handling for archives with a prefix
	// whose central-directory offset was recorded without that prefix.
	if size >= zipCentralHeaderLen &&
		directoryOffset <= math.MaxInt64 &&
		directoryOffset != uint64(start) &&
		directorySize >= zipCentralHeaderLen &&
		directoryOffset <= uint64(size-zipCentralHeaderLen) {
		var header [zipCentralHeaderLen]byte
		if err := readAtFull(readerAt, header[:], int64(directoryOffset)); err == nil &&
			binary.LittleEndian.Uint32(header[:4]) == zipCentralHeaderSig &&
			directorySize <= uint64(size)-directoryOffset {
			start = int64(directoryOffset)
			endOffset = start + int64(directorySize)
		}
	}

	if err := scanZIPCentralDirectory(ctx, readerAt, start, endOffset, records); err != nil {
		return zipDirectoryInfo{}, err
	}
	return zipDirectoryInfo{
		start:   start,
		end:     endOffset,
		size:    int64(directorySize),
		records: records,
	}, nil
}

func findZIPEndRecord(data []byte) int {
	for index := len(data) - zipEndOfCentralDirectoryLen; index >= 0; index-- {
		if binary.LittleEndian.Uint32(data[index:index+4]) != zipEndOfCentralDirectorySig {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(data[index+20 : index+22]))
		if commentLen <= len(data)-index-zipEndOfCentralDirectoryLen {
			return index
		}
	}
	return -1
}

func readZIP64DirectoryInfo(readerAt io.ReaderAt, endOffset int64) (records, directorySize, directoryOffset uint64, directoryEnd int64, err error) {
	locatorOffset := endOffset - zip64LocatorLen
	if locatorOffset < 0 {
		return 0, 0, 0, 0, unsupportedArchiveError("ZIP64 locator is truncated")
	}
	var locator [zip64LocatorLen]byte
	if err := readAtFull(readerAt, locator[:], locatorOffset); err != nil {
		return 0, 0, 0, 0, unsupportedArchiveError("ZIP64 locator is truncated")
	}
	if binary.LittleEndian.Uint32(locator[:4]) != zip64LocatorSig ||
		binary.LittleEndian.Uint32(locator[4:8]) != 0 ||
		binary.LittleEndian.Uint32(locator[16:20]) != 1 {
		return 0, 0, 0, 0, unsupportedArchiveError("invalid ZIP64 locator")
	}
	zip64Offset := binary.LittleEndian.Uint64(locator[8:16])
	if zip64Offset > math.MaxInt64 {
		return 0, 0, 0, 0, unsupportedArchiveError("ZIP64 end record offset exceeds supported bounds")
	}

	var end [zip64EndLen]byte
	if err := readAtFull(readerAt, end[:], int64(zip64Offset)); err != nil {
		return 0, 0, 0, 0, unsupportedArchiveError("ZIP64 end record is truncated")
	}
	if binary.LittleEndian.Uint32(end[:4]) != zip64EndSig {
		return 0, 0, 0, 0, unsupportedArchiveError("invalid ZIP64 end record")
	}
	recordSize := binary.LittleEndian.Uint64(end[4:12])
	if recordSize < 44 {
		return 0, 0, 0, 0, unsupportedArchiveError("invalid ZIP64 end record size")
	}
	return binary.LittleEndian.Uint64(end[32:40]),
		binary.LittleEndian.Uint64(end[40:48]),
		binary.LittleEndian.Uint64(end[48:56]),
		int64(zip64Offset),
		nil
}

func scanZIPCentralDirectory(ctx context.Context, readerAt io.ReaderAt, start, end int64, records uint64) error {
	position := start
	for index := uint64(0); index < records; index++ {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if position < 0 || end-position < zipCentralHeaderLen {
			return unsupportedArchiveError("ZIP central directory entry is truncated")
		}
		var header [zipCentralHeaderLen]byte
		if err := readAtFull(readerAt, header[:], position); err != nil {
			return archiveReadFailure("read ZIP central directory entry", err)
		}
		if binary.LittleEndian.Uint32(header[:4]) != zipCentralHeaderSig {
			return unsupportedArchiveError("invalid ZIP central directory entry")
		}
		nameLen := int64(binary.LittleEndian.Uint16(header[28:30]))
		extraLen := int64(binary.LittleEndian.Uint16(header[30:32]))
		commentLen := int64(binary.LittleEndian.Uint16(header[32:34]))
		entrySize := int64(zipCentralHeaderLen) + nameLen + extraLen + commentLen
		if entrySize < zipCentralHeaderLen || entrySize > end-position {
			return unsupportedArchiveError("ZIP central directory entry exceeds its bounds")
		}
		position += entrySize
	}
	if position != end {
		return unsupportedArchiveError("ZIP central directory size does not match its entries")
	}
	return nil
}
