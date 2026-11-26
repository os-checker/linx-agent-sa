# Copyright (c) 2026 Linx Software, Inc.
#
# linx-agent-sa is licensed under Mulan PSL v2.
#
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#
# http://license.coscl.org.cn/MulanPSL2
#
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

SHELL := /bin/sh

BIN ?= dist/linx-agent-sa

.PHONY: fmt fmt-check vet build clean

fmt:
	go fmt ./...

fmt-check:
	@test -z "$$(gofmt -l cmd internal schemas)"

vet:
	go vet ./...

build:
	mkdir -p $$(dirname "$(BIN)")
	CGO_ENABLED=1 go build -trimpath -buildvcs=false -o "$(BIN)" ./cmd/linx-agent-sa

clean:
	rm -rf dist
