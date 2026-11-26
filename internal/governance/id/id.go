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

package id

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Stable returns the documented type-prefixed SHA-256 identity. Callers must
// pass a normalized projection whose fields do not contain runtime metadata.
func Stable(objectType string, projection any) (string, error) {
	b, err := json.Marshal(projection)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return objectType + ":" + hex.EncodeToString(sum[:]), nil
}
