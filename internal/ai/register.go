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

package ai

import (
	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func Builtin(options CapabilityOptions) (*Capability, contract.CapabilityDescriptor, error) {
	capability, err := NewCapability(options)
	if err != nil {
		return nil, contract.CapabilityDescriptor{}, err
	}
	return capability, capability.Descriptor(), nil
}

func Descriptor(schema *common.SchemaValidator) (contract.CapabilityDescriptor, error) {
	capability, err := NewCapability(CapabilityOptions{Schema: schema})
	if err != nil {
		return contract.CapabilityDescriptor{}, err
	}
	return capability.Descriptor(), nil
}
