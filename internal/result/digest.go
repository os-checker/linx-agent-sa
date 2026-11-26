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
	"crypto/subtle"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

func CanonicalDigest(report Report) (string, error) {
	projection, err := ProjectBase(report)
	if err != nil {
		return "", err
	}
	return common.CanonicalDigest(projection)
}

func ComputeCanonicalDigest(report Report) (string, error) {
	return CanonicalDigest(report)
}

func VerifyCanonicalDigest(report Report) error {
	digest, err := CanonicalDigest(report)
	if err != nil {
		return err
	}
	provided := strings.ToLower(report.CanonicalDigest)
	if len(provided) != len(digest) || subtle.ConstantTimeCompare([]byte(provided), []byte(digest)) != 1 {
		return resultError(common.ErrorReportSchemaInvalid, "canonical digest mismatch", nil)
	}
	return nil
}
