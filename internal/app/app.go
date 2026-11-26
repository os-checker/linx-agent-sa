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

// Package app owns production CLI dependency composition.
package app

import (
	"context"
	"fmt"
	"io"

	"example.com/linx-agent-sa/internal/cli"
)

type Runtime struct {
	Version  string
	Services cli.Services
	Config   cli.ConfigLoader
}

func New(version string) Runtime {
	return Runtime{Version: version, Services: cli.Services{Outputs: cli.ResultPublisher{}, Scanner: production{toolVersion: version}, Jobs: production{}, Capabilities: production{}, Datasets: datasetService{}, Rules: production{}}}
}

func (r Runtime) Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	return cli.Run(ctx, cli.Request{Args: args, Version: r.Version, Out: out, ErrOut: errOut, Services: r.Services, Config: r.Config})
}
func (r Runtime) String() string { return fmt.Sprintf("linx-agent-sa %s", r.Version) }
