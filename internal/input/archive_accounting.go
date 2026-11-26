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
	"io"
	"math"
	"math/big"
)

type archiveAccountingContextKey struct{}

type archiveAccountingConfig struct {
	limits         ExpansionLimits
	compressedSize int64
}

func withArchiveAccounting(ctx context.Context, limits ExpansionLimits, compressedSize int64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, archiveAccountingContextKey{}, archiveAccountingConfig{
		limits:         limits,
		compressedSize: compressedSize,
	})
}

func newArchiveAccounting(ctx context.Context) *archiveAccounting {
	if ctx == nil {
		return nil
	}
	config, ok := ctx.Value(archiveAccountingContextKey{}).(archiveAccountingConfig)
	if !ok {
		return nil
	}
	return newArchiveAccountingFromConfig(config)
}

func newArchiveAccountingWithCompressedSize(ctx context.Context, compressedSize int64) *archiveAccounting {
	if ctx == nil {
		return nil
	}
	config, ok := ctx.Value(archiveAccountingContextKey{}).(archiveAccountingConfig)
	if !ok {
		return nil
	}
	config.compressedSize = compressedSize
	return newArchiveAccountingFromConfig(config)
}

func newArchiveAccountingFromConfig(config archiveAccountingConfig) *archiveAccounting {
	return &archiveAccounting{
		limits:         config.limits,
		compressedSize: config.compressedSize,
		ratioBytes:     maxRatioBytes(config.compressedSize, config.limits.MaxRatio),
	}
}

type archiveAccounting struct {
	limits         ExpansionLimits
	compressedSize int64
	ratioBytes     int64
	decodedBytes   int64
}

func (a *archiveAccounting) wrapReader(ctx context.Context, reader io.Reader) io.Reader {
	if a == nil || reader == nil {
		return reader
	}
	return &archiveAccountingReader{
		ctx:        ctx,
		reader:     reader,
		accounting: a,
	}
}

func (a *archiveAccounting) wrapReadCloser(ctx context.Context, reader io.ReadCloser) io.ReadCloser {
	if a == nil || reader == nil {
		return reader
	}
	return &archiveAccountingReadCloser{
		ReadCloser: reader,
		reader:     a.wrapReader(ctx, reader),
	}
}

func (a *archiveAccounting) checkTotal(total int64) error {
	if total > a.limits.MaxTotalBytes {
		return quotaError("archive expansion exceeds maximum total size")
	}
	if total == 0 {
		return nil
	}
	if a.compressedSize <= 0 {
		return quotaError("archive expansion has no compressed-size metadata")
	}
	if total > a.ratioBytes {
		return quotaError("archive expansion exceeds maximum compression ratio")
	}
	return nil
}

func (a *archiveAccounting) add(size int64) error {
	if a == nil || size == 0 {
		return nil
	}
	if size < 0 || a.decodedBytes > math.MaxInt64-size {
		return quotaError("archive expansion decoded size overflows")
	}
	next := a.decodedBytes + size
	if err := a.checkTotal(next); err != nil {
		return err
	}
	a.decodedBytes = next
	return nil
}

func (a *archiveAccounting) remainingReadable() int64 {
	if a == nil {
		return math.MaxInt64
	}
	remaining := a.limits.MaxTotalBytes - a.decodedBytes
	if remaining <= 0 || a.compressedSize <= 0 {
		return 0
	}
	ratioRemaining := a.ratioBytes - a.decodedBytes
	if ratioRemaining < remaining {
		if ratioRemaining <= 0 {
			return 0
		}
		remaining = ratioRemaining
	}
	return remaining
}

// maxRatioBytes calculates floor(compressedSize*maxRatio) using the exact
// binary64 value received from the decoded configuration. The total expansion
// limit is much smaller than MaxInt64, but keeping this result saturated makes
// the accounting safe for all valid input sizes.
func maxRatioBytes(compressedSize int64, maxRatio float64) int64 {
	if compressedSize <= 0 || maxRatio <= 0 || math.IsNaN(maxRatio) {
		return 0
	}
	ratio := new(big.Rat).SetFloat64(maxRatio)
	if ratio == nil {
		return 0
	}
	product := new(big.Int).Mul(big.NewInt(compressedSize), ratio.Num())
	product.Quo(product, ratio.Denom())
	if product.Sign() < 0 {
		return 0
	}
	if product.BitLen() > 63 {
		return math.MaxInt64
	}
	return product.Int64()
}

type archiveAccountingReader struct {
	ctx        context.Context
	reader     io.Reader
	accounting *archiveAccounting
}

func (r *archiveAccountingReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	allowed := r.accounting.remainingReadable()
	if allowed <= 0 {
		var probe [1]byte
		n, err := r.reader.Read(probe[:])
		if n > 0 {
			return 0, quotaError("archive expansion exceeds maximum output quota")
		}
		if err != nil {
			return 0, err
		}
		return 0, io.ErrNoProgress
	}
	if int64(len(p)) > allowed {
		p = p[:allowed]
	}
	n, err := r.reader.Read(p)
	if n > 0 {
		if accountingErr := r.accounting.add(int64(n)); accountingErr != nil {
			return n, accountingErr
		}
	}
	if r.ctx != nil {
		if ctxErr := r.ctx.Err(); ctxErr != nil {
			return n, ctxErr
		}
	}
	if err != nil && err != io.EOF {
		return n, archiveReadFailure("read archive payload", err)
	}
	return n, err
}

type archiveAccountingReadCloser struct {
	io.ReadCloser
	reader io.Reader
}

func (r *archiveAccountingReadCloser) Read(p []byte) (int, error) {
	return r.reader.Read(p)
}
