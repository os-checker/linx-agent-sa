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

package dependency

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// recordReference retains only identity and a bounded reader, never the full
// record set. JSON envelopes use a private spool; ZIPs keep one open descriptor.
// Every subsequent read verifies the original bytes before normalization.
type recordReference struct {
	name, id, digest string
	read             func() ([]byte, error)
}

func (r recordReference) load(ctx context.Context) (osvRecord, error) {
	if err := ctx.Err(); err != nil {
		return osvRecord{}, err
	}
	raw, err := r.read()
	if err != nil {
		return osvRecord{}, err
	}
	if sumBytes(raw) != r.digest {
		return osvRecord{}, fmt.Errorf("dependency: advisory %s changed during import", r.name)
	}
	return osvRecord{Name: r.name, ID: r.id, Raw: raw}, nil
}

type contextDatasetReader struct {
	ctx context.Context
	io.Reader
}

func (r contextDatasetReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func readDatasetMember(ctx context.Context, reader io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(contextDatasetReader{ctx, reader}, maxDatasetEntryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDatasetEntryBytes {
		return nil, fmt.Errorf("dependency: dataset entry exceeds size limit")
	}
	return raw, nil
}

// openDatasetRecords validates and indexes one package. Normalization is then
// performed in two bounded passes in advisory-ID order, matching the historical
// canonical digest byte for byte. The input is never reopened via active state.
func openDatasetRecords(ctx context.Context, path string) (man OSVPackageManifest, refs []recordReference, closeInput func(), err error) {
	closeInput = func() {}
	defer func() {
		if err != nil {
			closeInput()
		}
	}()
	info, err := os.Lstat(path)
	if err != nil {
		return man, nil, closeInput, err
	}
	if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
		return man, nil, closeInput, fmt.Errorf("dependency: dataset must be a regular file or directory")
	}
	native := OSVPackageManifest{SchemaVersion: "1.0", Ecosystem: EcosystemPyPI, GeneratedAt: "1970-01-01T00:00:00Z", SHA256: map[string]string{}}
	latest := time.Unix(0, 0)
	var nativeErr error
	ecosystems := map[string]int{}
	ids := map[string]bool{}
	var total int64
	add := func(name string, raw []byte, read func() ([]byte, error)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		total += int64(len(raw))
		if total > maxDatasetTotalBytes || len(refs) >= 100000 {
			return fmt.Errorf("dependency: dataset exceeds total size or entry count limit")
		}
		if err := validateUniqueJSON(raw); err != nil {
			return err
		}
		var doc struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if err := validateRecordName(name, doc.ID); err != nil {
			return err
		}
		if ids[doc.ID] {
			return fmt.Errorf("dependency: duplicate advisory id %s", doc.ID)
		}
		ids[doc.ID] = true
		digest := sumBytes(raw)
		refs = append(refs, recordReference{name: name, id: doc.ID, digest: digest, read: read})
		native.SHA256[name] = digest
		native.RecordCount++
		modified, e := time.Parse(time.RFC3339, doc.Modified)
		if e != nil && nativeErr == nil {
			nativeErr = e
		}
		if modified.After(latest) {
			latest = modified
			native.GeneratedAt = modified.UTC().Format(time.RFC3339Nano)
		}
		ecos, e := recordEcosystems(osvRecord{Raw: raw})
		if e != nil {
			return e
		}
		for _, eco := range ecos {
			ecosystems[eco]++
		}
		return nil
	}
	readFile := func(name string) func() ([]byte, error) {
		return func() ([]byte, error) {
			stat, e := os.Lstat(name)
			if e != nil {
				return nil, e
			}
			if !stat.Mode().IsRegular() {
				return nil, fmt.Errorf("dependency: dataset entry must be a regular file")
			}
			f, e := os.Open(name)
			if e != nil {
				return nil, e
			}
			defer f.Close()
			opened, e := f.Stat()
			if e != nil {
				return nil, e
			}
			if !os.SameFile(stat, opened) {
				return nil, fmt.Errorf("dependency: dataset entry changed while opening")
			}
			return readDatasetMember(ctx, f)
		}
	}
	var explicit bool
	var unexpectedNativeName string
	if info.IsDir() {
		man, err = loadFromDir(path)
		if err != nil {
			return man, nil, closeInput, err
		}
		explicit = true
		entries, e := os.ReadDir(path)
		if e != nil {
			return man, nil, closeInput, e
		}
		folded := map[string]bool{}
		for _, entry := range entries {
			if err = ctx.Err(); err != nil {
				return man, nil, closeInput, err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return man, nil, closeInput, fmt.Errorf("dependency: symlink dataset entry is forbidden")
			}
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
				continue
			}
			key := foldDatasetEntryName(entry.Name())
			if folded[key] {
				return man, nil, closeInput, fmt.Errorf("dependency: case-insensitive duplicate dataset entry")
			}
			folded[key] = true
			if entry.Name() == "manifest.json" || entry.Name() == "osv.dev-metadata.json" {
				continue
			}
			read := readFile(filepath.Join(path, entry.Name()))
			raw, e := read()
			if e != nil {
				return man, nil, closeInput, e
			}
			if err = add(entry.Name(), raw, read); err != nil {
				return man, nil, closeInput, err
			}
		}
	} else if strings.EqualFold(filepath.Ext(path), ".zip") {
		archive, e := zip.OpenReader(path)
		if e != nil {
			return man, nil, closeInput, e
		}
		closeInput = func() { _ = archive.Close() }
		if len(archive.File) > 100000 {
			return man, nil, closeInput, fmt.Errorf("dependency: dataset entry count exceeds limit")
		}
		folded := map[string]bool{}
		var archiveTotal int64
		for _, entry := range archive.File {
			if err = ctx.Err(); err != nil {
				return man, nil, closeInput, err
			}
			if entry.FileInfo().IsDir() {
				if err = validateArchiveEntryName(strings.TrimSuffix(entry.Name, "/")); err != nil {
					return man, nil, closeInput, err
				}
				continue
			}
			if err = validateArchiveEntryName(entry.Name); err != nil {
				return man, nil, closeInput, err
			}
			if entry.Mode()&os.ModeSymlink != 0 || entry.UncompressedSize64 > maxDatasetEntryBytes {
				return man, nil, closeInput, fmt.Errorf("dependency: unsafe or oversized dataset entry")
			}
			key := foldDatasetEntryName(entry.Name)
			if folded[key] {
				return man, nil, closeInput, fmt.Errorf("dependency: duplicate dataset entry")
			}
			folded[key] = true
			read := func() ([]byte, error) {
				r, e := entry.Open()
				if e != nil {
					return nil, e
				}
				defer r.Close()
				return readDatasetMember(ctx, r)
			}
			raw, e := read()
			if e != nil {
				return man, nil, closeInput, e
			}
			archiveTotal += int64(len(raw))
			if archiveTotal > maxDatasetTotalBytes {
				return man, nil, closeInput, fmt.Errorf("dependency: dataset exceeds total size limit")
			}
			if entry.Name == "manifest.json" || entry.Name == "osv.dev-metadata.json" {
				if explicit {
					return man, nil, closeInput, fmt.Errorf("dependency: duplicate dataset manifest")
				}
				if e = validateUniqueJSON(raw); e != nil {
					return man, nil, closeInput, e
				}
				if e = json.Unmarshal(raw, &man); e != nil {
					return man, nil, closeInput, e
				}
				explicit = true
				continue
			}
			if !strings.HasSuffix(strings.ToLower(entry.Name), ".json") {
				unexpectedNativeName = entry.Name
				continue
			}
			if err = add(entry.Name, raw, read); err != nil {
				return man, nil, closeInput, err
			}
		}
	} else if strings.EqualFold(filepath.Ext(path), ".json") {
		// Envelope arrays are consumed one element at a time; the private spool
		// fixes the exact bytes used by both later passes, including whitespace.
		if info.Size() > maxDatasetTotalBytes {
			return man, nil, closeInput, fmt.Errorf("dependency: dataset JSON exceeds size limit")
		}
		dir, e := os.MkdirTemp("", "linx-osv-import-*")
		if e != nil {
			return man, nil, closeInput, e
		}
		closeInput = func() { _ = os.RemoveAll(dir) }
		file, e := os.Open(path)
		if e != nil {
			return man, nil, closeInput, e
		}
		defer file.Close()
		dec := json.NewDecoder(contextDatasetReader{ctx, io.LimitReader(file, maxDatasetTotalBytes+1)})
		token, e := dec.Token()
		if e != nil || token != json.Delim('{') {
			return man, nil, closeInput, fmt.Errorf("dependency: dataset JSON must be an object")
		}
		fields := map[string]json.RawMessage{}
		seen := map[string]bool{}
		arrays := map[string][]recordReference{}
		sequence := 0
		for dec.More() {
			keyToken, e := dec.Token()
			if e != nil {
				return man, nil, closeInput, e
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return man, nil, closeInput, fmt.Errorf("dependency: duplicate dataset JSON key")
			}
			seen[key] = true
			if key == "advisories" || key == "records" {
				token, e = dec.Token()
				if e != nil {
					return man, nil, closeInput, e
				}
				if token == nil {
					continue
				}
				if token != json.Delim('[') {
					return man, nil, closeInput, fmt.Errorf("dependency: advisory collection must be an array")
				}
				for dec.More() {
					var raw json.RawMessage
					if e = dec.Decode(&raw); e != nil {
						return man, nil, closeInput, e
					}
					if len(raw) > maxDatasetEntryBytes {
						return man, nil, closeInput, fmt.Errorf("dependency: advisory exceeds size limit")
					}
					if e = validateUniqueJSON(raw); e != nil {
						return man, nil, closeInput, e
					}
					var identity struct {
						ID string `json:"id"`
					}
					if e = json.Unmarshal(raw, &identity); e != nil {
						return man, nil, closeInput, e
					}
					spool := filepath.Join(dir, fmt.Sprint(sequence))
					sequence++
					if e = os.WriteFile(spool, raw, 0600); e != nil {
						return man, nil, closeInput, e
					}
					// Keep separate array indexes to retain advisories-over-records precedence.
					arrays[key] = append(arrays[key], recordReference{name: identity.ID + ".json", id: identity.ID, digest: sumBytes(raw), read: readFile(spool)})
					if sequence > 100000 {
						return man, nil, closeInput, fmt.Errorf("dependency: dataset entry count exceeds limit")
					}
				}
				if _, e = dec.Token(); e != nil {
					return man, nil, closeInput, e
				}
			} else {
				var raw json.RawMessage
				if e = dec.Decode(&raw); e != nil {
					return man, nil, closeInput, e
				}
				if e = validateUniqueJSON(raw); e != nil {
					return man, nil, closeInput, e
				}
				fields[key] = raw
			}
		}
		if _, e = dec.Token(); e != nil {
			return man, nil, closeInput, e
		}
		if _, e = dec.Token(); e != io.EOF {
			return man, nil, closeInput, fmt.Errorf("dependency: trailing dataset JSON")
		}
		var singleID string
		_ = json.Unmarshal(fields["id"], &singleID)
		if singleID != "" {
			read := readFile(path)
			raw, e := read()
			if e != nil {
				return man, nil, closeInput, e
			}
			spool := filepath.Join(dir, "single")
			if e = os.WriteFile(spool, raw, 0600); e != nil {
				return man, nil, closeInput, e
			}
			if err = add(singleID+".json", raw, readFile(spool)); err != nil {
				return man, nil, closeInput, err
			}
		} else {
			raw, e := json.Marshal(fields)
			if e != nil {
				return man, nil, closeInput, e
			}
			if manifest, ok := fields["manifest"]; ok && string(manifest) != "null" {
				raw = manifest
			}
			if e = json.Unmarshal(raw, &man); e != nil {
				return man, nil, closeInput, e
			}
			explicit = true
			selected := arrays["advisories"]
			if len(selected) == 0 {
				selected = arrays["records"]
			}
			for _, ref := range selected {
				raw, e := ref.read()
				if e != nil {
					return man, nil, closeInput, e
				}
				if err = add(ref.name, raw, ref.read); err != nil {
					return man, nil, closeInput, err
				}
			}
		}
	} else {
		return man, nil, closeInput, fmt.Errorf("dependency: unsupported dataset path")
	}
	if !explicit {
		if unexpectedNativeName != "" {
			return man, nil, closeInput, fmt.Errorf("dependency: unexpected native OSV member %q", unexpectedNativeName)
		}
		if nativeErr != nil {
			return man, nil, closeInput, nativeErr
		}
		if native.RecordCount == 0 {
			return man, nil, closeInput, fmt.Errorf("dependency: empty native OSV dataset")
		}
		if ecosystems[EcosystemNPM] > ecosystems[EcosystemPyPI] {
			native.Ecosystem = EcosystemNPM
		}
		man = native
	}
	if int64(len(refs)) != man.RecordCount || len(man.SHA256) != len(refs) {
		return man, nil, closeInput, fmt.Errorf("dependency: manifest record count or sha256 coverage mismatch")
	}
	for _, ref := range refs {
		if want, ok := man.SHA256[ref.name]; !ok || !strings.EqualFold(want, ref.digest) {
			return man, nil, closeInput, fmt.Errorf("dependency: advisory %s sha256 mismatch or missing manifest entry", ref.name)
		}
	}
	if err = validateManifest(man); err != nil {
		return man, nil, closeInput, err
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].id < refs[j].id })
	return man, refs, closeInput, nil
}
