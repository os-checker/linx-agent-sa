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
	"encoding/json"
	"errors"
	"os"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// CheckNewOutputTarget rejects a known conflict before a new scan starts.
// Single-format callers must pass the actual report file, not its parent.
// Empty paths are Job-owned defaults, allocated exclusively later.
func CheckNewOutputTarget(path string) error {
	if path == "" {
		return nil
	}
	target, err := validateOutputTarget(path)
	if err != nil {
		return err
	}
	_, err = os.Lstat(target)
	if err == nil {
		return outputConflict("output target already exists", nil)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return atomicWriteError("output target inspection failed", err)
	}
	return nil
}

func outputConflict(message string, cause error) error {
	return common.NewError(common.ErrorCLIOutputExists, message, nil, cause)
}

func verifyReplaceableOutputDirectory(target string, job contract.FrozenJob) error {
	if err := rejectSymlinkComponents(target); err != nil {
		return err
	}
	data, err := os.ReadFile(target + string(os.PathSeparator) + "output-manifest.json")
	if errors.Is(err, os.ErrNotExist) {
		return outputConflict("existing output has no ownership manifest", nil)
	}
	if err != nil {
		return atomicWriteError("existing output manifest is unavailable", err)
	}
	var manifest diskManifest
	if json.Unmarshal(data, &manifest) != nil || manifest.JobID != job.JobID {
		return outputConflict("existing output belongs to another owner", nil)
	}
	// Once the owner is identified, corruption stays a report-integrity failure.
	return verifyOwnedOutputDirectory(target, job)
}

// Never overwrite a target that appeared since inspection, including during
// rollback. If restoring fails, the backup is retained for recovery.
func publishRename(source, target string) error {
	if err := renameNoReplace(source, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return outputConflict("output target appeared during publication", err)
		}
		return atomicWriteError("atomic output rename failed", err)
	}
	return nil
}
