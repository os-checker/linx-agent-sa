//go:build linux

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

package schemas

import (
	"runtime"
	"syscall"
	"unsafe"
)

// Linux renameat2(RENAME_NOREPLACE) protects both directory and file publication.
// Unsupported architectures/kernels fail closed rather than using clobbering rename.
func publishRulesDirectory(parentFD int, source, target string) error {
	var number uintptr
	switch runtime.GOARCH {
	case "amd64":
		number = 316
	case "arm64":
		number = 276
	default:
		return syscall.ENOSYS
	}
	oldPath, err := syscall.BytePtrFromString(source)
	if err != nil {
		return err
	}
	newPath, err := syscall.BytePtrFromString(target)
	if err != nil {
		return err
	}
	directoryFD := uintptr(parentFD)
	_, _, errno := syscall.Syscall6(number, directoryFD, uintptr(unsafe.Pointer(oldPath)), directoryFD, uintptr(unsafe.Pointer(newPath)), 1, 0)
	runtime.KeepAlive(oldPath)
	runtime.KeepAlive(newPath)
	if errno != 0 {
		return errno
	}
	return nil
}
