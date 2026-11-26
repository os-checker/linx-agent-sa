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
	"sync"

	"example.com/linx-agent-sa/internal/common"
)

type JobBudgetLimits struct {
	MaxRequests     int
	MaxConcurrency  int
	MaxInputChars   int
	MaxOutputTokens int
}

type JobBudget struct {
	mu           sync.Mutex
	limits       JobBudgetLimits
	requests     int
	inputChars   int
	outputTokens int
	inFlight     int
}

type BudgetReservation struct {
	InputChars   int
	OutputTokens int
}

func NewJobBudget(limits JobBudgetLimits) (*JobBudget, error) {
	if limits.MaxRequests <= 0 || limits.MaxConcurrency <= 0 || limits.MaxInputChars <= 0 || limits.MaxOutputTokens <= 0 {
		return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI Job budget limits are invalid", nil, nil)
	}
	return &JobBudget{limits: limits}, nil
}

func (b *JobBudget) Reserve(inputChars, outputTokens int) (BudgetReservation, error) {
	if b == nil {
		return BudgetReservation{}, moduleError(common.ErrorStoreSchemaInvalid, "AI Job budget is missing", nil, nil)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if inputChars < 0 || outputTokens < 0 || b.requests >= b.limits.MaxRequests || b.inFlight >= b.limits.MaxConcurrency || b.inputChars+inputChars > b.limits.MaxInputChars || b.outputTokens+outputTokens > b.limits.MaxOutputTokens {
		return BudgetReservation{}, moduleError(common.ErrorAIBudgetExceeded, "AI Job budget was exhausted", nil, nil)
	}
	b.requests++
	b.inFlight++
	b.inputChars += inputChars
	b.outputTokens += outputTokens
	return BudgetReservation{InputChars: inputChars, OutputTokens: outputTokens}, nil
}

func (b *JobBudget) Finish(BudgetReservation) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.inFlight > 0 {
		b.inFlight--
	}
	b.mu.Unlock()
}

func (b *JobBudget) Usage() (requests, inputChars, outputTokens, inFlight int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.requests, b.inputChars, b.outputTokens, b.inFlight
}
