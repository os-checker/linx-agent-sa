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

package skill

import (
	"context"
	"errors"
)

const (
	maxMarkdownParseWork      = MaxMarkdownTotal * 12
	parseContextCheckInterval = 256
)

var errParseWorkBudget = errors.New("skill Markdown parse work budget exceeded")

type parseWorkBudget struct {
	ctx        context.Context
	remaining  int
	untilCheck int
}

func newParseWorkBudget(ctx context.Context, limit int) *parseWorkBudget {
	return &parseWorkBudget{ctx: ctx, remaining: limit, untilCheck: parseContextCheckInterval}
}

func (budget *parseWorkBudget) check() error {
	return budget.ctx.Err()
}

func (budget *parseWorkBudget) consume(steps int) error {
	if steps <= 0 {
		return budget.check()
	}
	if steps > budget.remaining {
		if err := budget.check(); err != nil {
			return err
		}
		return errParseWorkBudget
	}
	if steps >= budget.untilCheck {
		if err := budget.check(); err != nil {
			return err
		}
	}
	budget.remaining -= steps
	budget.untilCheck -= steps
	if budget.untilCheck <= 0 {
		budget.untilCheck = parseContextCheckInterval - (-budget.untilCheck % parseContextCheckInterval)
	}
	return nil
}
