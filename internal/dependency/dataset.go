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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// DatasetAdapterMetadata identifies the versioned ecosystem adapter used to
// build a published index. It is kept in the D-owned metadata DTO so the
// scanner can reproduce the version semantics used at import time.
type DatasetAdapterMetadata struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// DatasetMetadata is returned by ImportDataset and InspectDataset.
type DatasetMetadata struct {
	DatasetID         string                            `json:"dataset_id"`
	SchemaVersion     string                            `json:"schema_version"`
	CreatedAt         string                            `json:"created_at"`
	Ecosystems        map[string]int64                  `json:"ecosystems"` // ecosystem -> record count
	Adapters          map[string]DatasetAdapterMetadata `json:"adapters"`
	RecordCount       int64                             `json:"record_count"`
	ManifestDigest    string                            `json:"manifest_digest"`
	DatabaseDigest    string                            `json:"database_digest"`
	QualityIssueCount int64                             `json:"quality_issue_count"`
	QualityIssues     []DatasetQualityIssue             `json:"quality_issues"`
}

// DatasetQualityIssue identifies a severity source retained without a usable score.
type DatasetQualityIssue struct {
	Code       string `json:"code"`
	AdvisoryID string `json:"advisory_id"`
	SourcePath string `json:"source_path"`
}

const maxDatasetQualityIssues = 100

// SeverityQualityIssue reports invalid severity syntax without exposing raw data.
func SeverityQualityIssue(advisoryID string, source SeveritySource) (DatasetQualityIssue, bool) {
	if validateSeverityInput(source.Type, source.RawValue) == nil {
		return DatasetQualityIssue{}, false
	}
	return DatasetQualityIssue{Code: "OSV_SEVERITY_INVALID", AdvisoryID: advisoryID, SourcePath: source.SourcePath}, true
}

// RecordSeverityQualityIssue keeps a bounded, deterministic sample and total count.
func RecordSeverityQualityIssue(meta *DatasetMetadata, advisoryID string, source SeveritySource) {
	if issue, invalid := SeverityQualityIssue(advisoryID, source); invalid {
		meta.QualityIssueCount++
		meta.QualityIssues = append(meta.QualityIssues, issue)
		sort.Slice(meta.QualityIssues, func(i, j int) bool {
			if meta.QualityIssues[i].AdvisoryID != meta.QualityIssues[j].AdvisoryID {
				return meta.QualityIssues[i].AdvisoryID < meta.QualityIssues[j].AdvisoryID
			}
			return meta.QualityIssues[i].SourcePath < meta.QualityIssues[j].SourcePath
		})
		if len(meta.QualityIssues) > maxDatasetQualityIssues {
			meta.QualityIssues = meta.QualityIssues[:maxDatasetQualityIssues]
		}
	}
}

// OSVPackageManifest is the shape of an OSV data package manifest
// (the dependency analysis datasets import input along with JSON/ZIP records).
type OSVPackageManifest struct {
	SchemaVersion string            `json:"database_schema_version"`
	Ecosystem     string            `json:"ecosystem"` // PyPI | npm
	GeneratedAt   string            `json:"generated_at"`
	RecordCount   int64             `json:"record_count"`
	SHA256        map[string]string `json:"sha256,omitempty"` // filename -> sha256
}

// VulnerabilityStoreWriter defines the storage boundary used by dataset imports.
// Implementations must publish completed datasets atomically.
type VulnerabilityStoreWriter interface {
	// StartBuild opens a restricted temporary database for a new dataset.
	StartBuild(ctx context.Context, meta DatasetMetadata) error
	// InsertAdvisory inserts one OSV advisory (raw JSON + parsed rows).
	InsertAdvisory(ctx context.Context, advisory []byte, rows VulnerabilityRows) error
	// PublishAtomically fsyncs and atomically renames the temp DB to its final
	// immutable dataset_id directory and updates the active pointer.
	PublishAtomically(ctx context.Context) (DatasetMetadata, error)
	// Abort discards the in-progress build.
	Abort(ctx context.Context) error
	// Verify runs foreign_key_check, integrity_check, counts, index stats and
	// sample matches after all inserts.
	Verify(ctx context.Context) error
	// SetManifestDigest records the validated manifest digest before publish.
	SetManifestDigest(ctx context.Context, digest string) error
}

// VulnerabilityStoreInspector is the read-only dataset boundary used by
// InspectDatasetWith. Storage owns the published SQLite lifecycle; dependency
// only validates the requested immutable identity.
type VulnerabilityStoreInspector interface {
	InspectDataset(context.Context, string) (DatasetMetadata, error)
}

var datasetInspectorRegistry struct {
	sync.RWMutex
	inspector VulnerabilityStoreInspector
}

// ConfigureDatasetInspector installs the read-only Storage adapter used by
// InspectDataset. Passing nil clears the binding, which is useful when an
// application shuts down or replaces its dataset store. Storage retains
// ownership of SQLite connections and published dataset lifetimes.
func ConfigureDatasetInspector(inspector VulnerabilityStoreInspector) {
	datasetInspectorRegistry.Lock()
	datasetInspectorRegistry.inspector = inspector
	datasetInspectorRegistry.Unlock()
}

// VulnerabilityRows is the normalized set of rows derived from one OSV
// advisory for insertion (columns mirror vulnerability-schema-v1.sql).
type VulnerabilityRows struct {
	// RecordName is the manifest/ZIP member name used to derive the
	// deterministic database digest. It is intentionally provenance only and
	// is not persisted as a separate SQLite column.
	RecordName string `json:"record_name,omitempty"`
	Advisory   struct {
		VulnID    string  `json:"vuln_id"`
		Modified  string  `json:"modified"`
		Published *string `json:"published,omitempty"`
		Withdrawn *string `json:"withdrawn,omitempty"`
		RawJSON   []byte  `json:"raw_json"`
		RawDigest string  `json:"raw_digest"`
	} `json:"advisory"`
	Aliases         []string             `json:"aliases"`
	SeveritySources []SeveritySource     `json:"severity_sources,omitempty"`
	Affected        []AffectedPackageRow `json:"affected"`
}

// AffectedPackageRow mirrors affected_packages + affected_ranges +
// range_events + affected_versions + severity_sources.
type AffectedPackageRow struct {
	AffectedID        string               `json:"affected_id"`
	Ecosystem         string               `json:"ecosystem"`
	PackageName       string               `json:"package_name"`
	NormalizedName    string               `json:"normalized_name"`
	PURL              string               `json:"purl,omitempty"`
	Versions          []string             `json:"versions,omitempty"`
	AffectedVersions  []AffectedVersionRow `json:"affected_versions,omitempty"`
	Ranges            []RangeInfo          `json:"ranges,omitempty"`
	SeveritySources   []SeveritySource     `json:"severity_sources,omitempty"`
	DatabaseSpecific  json.RawMessage      `json:"database_specific,omitempty"`
	EcosystemSpecific json.RawMessage      `json:"ecosystem_specific,omitempty"`
}

// AffectedVersionRow is the insertion shape for affected_versions. The
// normalized value is used for matching and the raw value remains available
// for provenance and round-tripping the imported OSV record.
type AffectedVersionRow struct {
	NormalizedVersion string `json:"normalized_version"`
	RawVersion        string `json:"raw_version"`
}

// ImportDataset validates the OSV data package, builds per-ecosystem indexes
// in a restricted temporary directory through the store writer, then atomically
// publishes. On any failure the currently active dataset is unchanged.
func ImportDataset(ctx context.Context, path string, store VulnerabilityStoreWriter) (meta DatasetMetadata, err error) {
	defer func() {
		err = ensureDependencyError(err, contract.ErrorStoreSchemaInvalid, "OSV dataset import failed")
	}()
	if store == nil {
		return DatasetMetadata{}, fmt.Errorf("dependency: nil dataset store")
	}
	if ctx == nil {
		return DatasetMetadata{}, fmt.Errorf("dependency: nil dataset import context")
	}
	if err := ctx.Err(); err != nil {
		return DatasetMetadata{}, err
	}
	man, records, closeInput, err := openDatasetRecords(ctx, path)
	if err != nil {
		return DatasetMetadata{}, err
	}
	defer closeInput()
	meta = DatasetMetadata{
		SchemaVersion:  man.SchemaVersion,
		CreatedAt:      man.GeneratedAt,
		Ecosystems:     map[string]int64{},
		Adapters:       map[string]DatasetAdapterMetadata{},
		QualityIssues:  []DatasetQualityIssue{},
		ManifestDigest: sumBytes(mustMarshal(man)),
		DatabaseDigest: "",
	}
	manifestEcosystem := normalizeEcosystemName(man.Ecosystem)
	if manifestEcosystem == EcosystemPyPI || manifestEcosystem == EcosystemNPM {
		adapterID, adapterVersion := adapterProvenance(manifestEcosystem)
		meta.Ecosystems[manifestEcosystem] = 0
		meta.Adapters[manifestEcosystem] = DatasetAdapterMetadata{ID: adapterID, Version: adapterVersion}
	}
	meta.RecordCount = int64(len(records))
	digest := sha256.New()
	_, _ = io.WriteString(digest, "[")
	for i, reference := range records {
		record, err := reference.load(ctx)
		if err != nil {
			return DatasetMetadata{}, err
		}
		rows, err := normalizeOSV(record)
		if err != nil {
			return DatasetMetadata{}, err
		}
		canonical, err := canonicalDatasetRow(rows)
		if err != nil {
			return DatasetMetadata{}, err
		}
		if i > 0 {
			_, _ = io.WriteString(digest, ",")
		}
		_, _ = digest.Write(canonical)
		for _, source := range rows.SeveritySources {
			RecordSeverityQualityIssue(&meta, rows.Advisory.VulnID, source)
		}
		seen := map[string]bool{}
		for _, affected := range rows.Affected {
			for _, source := range affected.SeveritySources {
				RecordSeverityQualityIssue(&meta, rows.Advisory.VulnID, source)
			}
			seen[affected.Ecosystem] = true
		}
		for eco := range seen {
			meta.Ecosystems[eco]++
			id, version := adapterProvenance(eco)
			meta.Adapters[eco] = DatasetAdapterMetadata{ID: id, Version: version}
		}
	}
	_, _ = io.WriteString(digest, "]")
	meta.DatabaseDigest = hex.EncodeToString(digest.Sum(nil))
	meta.DatasetID = datasetID(meta)
	if err := store.StartBuild(ctx, meta); err != nil {
		return DatasetMetadata{}, err
	}
	committed := false
	defer func() {
		if !committed {
			abortCtx := context.Background()
			if ctx != nil {
				abortCtx = context.WithoutCancel(ctx)
			}
			_ = store.Abort(abortCtx)
		}
	}()
	for _, reference := range records {
		record, err := reference.load(ctx)
		if err != nil {
			return DatasetMetadata{}, err
		}
		rows, err := normalizeOSV(record)
		if err != nil {
			return DatasetMetadata{}, err
		}
		if err := store.InsertAdvisory(ctx, rows.Advisory.RawJSON, rows); err != nil {
			return DatasetMetadata{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return DatasetMetadata{}, err
	}
	if err := store.SetManifestDigest(ctx, meta.ManifestDigest); err != nil {
		return DatasetMetadata{}, err
	}
	if err := store.Verify(ctx); err != nil {
		return DatasetMetadata{}, err
	}
	if err := ctx.Err(); err != nil {
		return DatasetMetadata{}, err
	}
	published, err := store.PublishAtomically(ctx)
	if err != nil {
		return DatasetMetadata{}, err
	}
	committed = true
	return published, nil
}

// InspectDataset calls the configured read-only Storage adapter. The
// dependency package never opens or owns a SQLite connection itself.
func InspectDataset(ctx context.Context, datasetID string) (meta DatasetMetadata, err error) {
	defer func() {
		err = ensureDependencyError(err, contract.ErrorStoreReferenceInvalid, "dataset inspection failed")
	}()
	if err := validateInspectionInput(ctx, datasetID); err != nil {
		return DatasetMetadata{}, err
	}
	datasetInspectorRegistry.RLock()
	inspector := datasetInspectorRegistry.inspector
	datasetInspectorRegistry.RUnlock()
	if inspector == nil {
		return DatasetMetadata{}, fmt.Errorf("dependency: no dataset inspector configured for %q", datasetID)
	}
	return inspectDatasetWith(ctx, datasetID, inspector)
}

// InspectDatasetWith validates the public read-only inspection boundary while
// keeping the published SQLite implementation in the storage module.
func InspectDatasetWith(ctx context.Context, datasetID string, inspector VulnerabilityStoreInspector) (meta DatasetMetadata, err error) {
	defer func() {
		err = ensureDependencyError(err, contract.ErrorStoreReferenceInvalid, "dataset inspection failed")
	}()
	if err := validateInspectionInput(ctx, datasetID); err != nil {
		return DatasetMetadata{}, err
	}
	if inspector == nil {
		return DatasetMetadata{}, fmt.Errorf("dependency: nil dataset inspector")
	}
	return inspectDatasetWith(ctx, datasetID, inspector)
}

func validateInspectionInput(ctx context.Context, datasetID string) error {
	if ctx == nil {
		return fmt.Errorf("dependency: nil inspection context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(datasetID) == "" {
		return fmt.Errorf("dependency: empty dataset_id")
	}
	return nil
}

func inspectDatasetWith(ctx context.Context, datasetID string, inspector VulnerabilityStoreInspector) (DatasetMetadata, error) {
	meta, err := inspector.InspectDataset(ctx, datasetID)
	if err != nil {
		return DatasetMetadata{}, err
	}
	if err := ctx.Err(); err != nil {
		return DatasetMetadata{}, err
	}
	if err := validateInspectedMetadata(datasetID, meta); err != nil {
		return DatasetMetadata{}, err
	}
	return meta, nil
}

func validateInspectedMetadata(datasetID string, meta DatasetMetadata) error {
	if meta.DatasetID != datasetID {
		return fmt.Errorf("dependency: inspected dataset_id %q does not match requested %q", meta.DatasetID, datasetID)
	}
	if meta.SchemaVersion == "" || meta.CreatedAt == "" {
		return fmt.Errorf("dependency: inspected dataset metadata is incomplete")
	}
	if meta.RecordCount < 0 {
		return fmt.Errorf("dependency: inspected dataset has negative record_count")
	}
	if !validSHA256(meta.ManifestDigest) || !validSHA256(meta.DatabaseDigest) {
		return fmt.Errorf("dependency: inspected dataset has invalid digest")
	}
	for ecosystem, count := range meta.Ecosystems {
		if ecosystem != EcosystemPyPI && ecosystem != EcosystemNPM {
			return fmt.Errorf("dependency: inspected dataset has unsupported ecosystem %q", ecosystem)
		}
		if count < 0 {
			return fmt.Errorf("dependency: inspected dataset has negative count for %q", ecosystem)
		}
	}
	// An advisory may occur in multiple or no supported ecosystems.
	for _, count := range meta.Ecosystems {
		if count > meta.RecordCount {
			return fmt.Errorf("dependency: ecosystem count exceeds advisory count")
		}
	}
	for ecosystem, adapter := range meta.Adapters {
		if ecosystem != EcosystemPyPI && ecosystem != EcosystemNPM {
			return fmt.Errorf("dependency: inspected dataset has adapter for unsupported ecosystem %q", ecosystem)
		}
		if adapter.ID == "" || adapter.Version == "" {
			return fmt.Errorf("dependency: inspected dataset has incomplete adapter metadata for %q", ecosystem)
		}
		if _, ok := meta.Ecosystems[ecosystem]; !ok {
			return fmt.Errorf("dependency: inspected dataset has adapter without ecosystem metadata for %q", ecosystem)
		}
	}
	for ecosystem := range meta.Ecosystems {
		if _, ok := meta.Adapters[ecosystem]; !ok {
			return fmt.Errorf("dependency: inspected dataset is missing adapter metadata for %q", ecosystem)
		}
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, c := range value {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// OSV package loading (offline JSON/ZIP)
// ---------------------------------------------------------------------------

type osvRecord struct {
	Name string `json:"-"`
	ID   string `json:"id"`
	Raw  []byte
	Eco  string `json:"-"`
}

// loadOSVPackage reads a manifest + JSON/ZIP bundle from path.
func loadOSVPackage(path string) (OSVPackageManifest, []osvRecord, error) {
	rootInfo, err := os.Lstat(path)
	if err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: open dataset: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset path must not be a symlink")
	}
	info, err := os.Stat(path)
	if err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: open dataset: %w", err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset must be a regular file or directory")
	}
	var man OSVPackageManifest
	if info.IsDir() {
		man, err = loadFromDir(path)
		if err != nil {
			return OSVPackageManifest{}, nil, err
		}
		records, err := loadAdvisories(path, man)
		if err != nil {
			return OSVPackageManifest{}, nil, err
		}
		return man, records, nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".zip":
		return loadFromZip(path)
	case ".json":
		return loadFromJSONFile(path)
	default:
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: unsupported dataset path (expected directory, JSON, or ZIP)")
	}
}

// loadAdvisories collects advisory JSON files from the dataset directory.
// Files listed in the manifest sha256 map are verified against their digest;
// extraneous .json files (other than the manifest) cause an error so the
// imported index exactly matches the declared record set.
func loadAdvisories(dir string, man OSVPackageManifest) ([]osvRecord, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	seenFolded := map[string]string{}
	var totalBytes int64
	var out []osvRecord
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("dependency: symlink dataset entry %s is forbidden", e.Name())
		}
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if previous, exists := seenFolded[strings.ToLower(e.Name())]; exists {
			return nil, fmt.Errorf("dependency: case-insensitive duplicate dataset entry %s (conflicts with %s)", e.Name(), previous)
		}
		seenFolded[strings.ToLower(e.Name())] = e.Name()
		if e.Name() == "manifest.json" || e.Name() == "osv.dev-metadata.json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("dependency: read advisory %s: %w", e.Name(), err)
		}
		if int64(len(b)) > maxDatasetEntryBytes {
			return nil, fmt.Errorf("dependency: advisory %s exceeds size limit", e.Name())
		}
		totalBytes += int64(len(b))
		if totalBytes > maxDatasetTotalBytes {
			return nil, fmt.Errorf("dependency: dataset exceeds total size limit")
		}
		if want, ok := man.SHA256[e.Name()]; ok {
			got := sumBytes(b)
			if !strings.EqualFold(got, want) {
				return nil, fmt.Errorf("dependency: advisory %s sha256 mismatch (declared %s, got %s)", e.Name(), want, got)
			}
		}
		if err := validateUniqueJSON(b); err != nil {
			return nil, fmt.Errorf("dependency: advisory %s contains invalid JSON: %w", e.Name(), err)
		}
		var rec osvRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return nil, fmt.Errorf("dependency: parse advisory %s: %w", e.Name(), err)
		}
		if rec.ID == "" {
			return nil, fmt.Errorf("dependency: advisory %s has empty id", e.Name())
		}
		if err := validateRecordName(e.Name(), rec.ID); err != nil {
			return nil, err
		}
		if _, ok := man.SHA256[e.Name()]; !ok {
			return nil, fmt.Errorf("dependency: advisory %s is missing from manifest sha256", e.Name())
		}
		rec.Name = e.Name()
		rec.Raw = b
		seen[e.Name()] = true
		out = append(out, rec)
	}
	// Declared-but-missing advisories are an inconsistency.
	for name := range man.SHA256 {
		if !seen[name] {
			return nil, fmt.Errorf("dependency: declared advisory %s not found in dataset", name)
		}
	}
	if len(seen) != len(man.SHA256) {
		return nil, fmt.Errorf("dependency: manifest sha256 does not exactly cover advisory files")
	}
	return out, nil
}

const (
	maxDatasetEntryBytes = 64 << 20
	maxDatasetTotalBytes = 512 << 20
)

func loadFromZip(path string) (OSVPackageManifest, []osvRecord, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: open dataset zip: %w", err)
	}
	defer zr.Close()

	files := make(map[string][]byte)
	foldedNames := map[string]bool{}
	var total int64
	if len(zr.File) > 100000 {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset entry count exceeds limit")
	}
	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() {
			if err := validateArchiveEntryName(strings.TrimSuffix(entry.Name, "/")); err != nil {
				return OSVPackageManifest{}, nil, err
			}
			continue
		}
		if entry.FileInfo().Mode()&os.ModeSymlink != 0 {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: symlink dataset entry %s is forbidden", entry.Name)
		}
		if err := validateArchiveEntryName(entry.Name); err != nil {
			return OSVPackageManifest{}, nil, err
		}
		if entry.UncompressedSize64 > maxDatasetEntryBytes {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset entry %s exceeds size limit", entry.Name)
		}
		rc, err := entry.Open()
		if err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: open dataset entry %s: %w", entry.Name, err)
		}
		b, readErr := io.ReadAll(io.LimitReader(rc, maxDatasetEntryBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: read dataset entry %s: %w", entry.Name, readErr)
		}
		if closeErr != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: close dataset entry %s: %w", entry.Name, closeErr)
		}
		if int64(len(b)) > maxDatasetEntryBytes {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset entry %s exceeds size limit", entry.Name)
		}
		total += int64(len(b))
		if total > maxDatasetTotalBytes {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset exceeds total size limit")
		}
		if _, exists := files[entry.Name]; exists {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: duplicate dataset entry %s", entry.Name)
		}
		folded := foldDatasetEntryName(entry.Name)
		if foldedNames[folded] {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: case-insensitive duplicate dataset entry %s", entry.Name)
		}
		foldedNames[folded] = true
		files[entry.Name] = b
	}
	man, manName, err := manifestFromFiles(files)
	if err != nil {
		return OSVPackageManifest{}, nil, err
	}
	var records []osvRecord
	seen := map[string]bool{}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == manName || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		if err := validateUniqueJSON(files[name]); err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse advisory %s: %w", name, err)
		}
		var rec osvRecord
		if err := json.Unmarshal(files[name], &rec); err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse advisory %s: %w", name, err)
		}
		if rec.ID == "" {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: advisory %s has empty id", name)
		}
		if err := validateRecordName(name, rec.ID); err != nil {
			return OSVPackageManifest{}, nil, err
		}
		if seen[name] {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: duplicate advisory %s", name)
		}
		seen[name] = true
		if want, ok := man.SHA256[name]; !ok {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: advisory %s is missing from manifest sha256", name)
		} else if !strings.EqualFold(sumBytes(files[name]), want) {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: advisory %s sha256 mismatch", name)
		}
		rec.Name, rec.Raw = name, files[name]
		records = append(records, rec)
	}
	for name := range man.SHA256 {
		if !seen[name] {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: declared advisory %s not found in dataset", name)
		}
	}
	return man, records, nil
}

func loadFromJSONFile(path string) (OSVPackageManifest, []osvRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return OSVPackageManifest{}, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDatasetTotalBytes+1))
	if err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: read dataset JSON: %w", err)
	}
	if len(b) > maxDatasetTotalBytes {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: dataset JSON exceeds size limit")
	}
	if err := validateUniqueJSON(b); err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse dataset JSON: %w", err)
	}
	var single osvRecord
	if err := json.Unmarshal(b, &single); err == nil && single.ID != "" {
		single.Name, single.Raw = single.ID+".json", b
		if err := validateRecordName(single.Name, single.ID); err != nil {
			return OSVPackageManifest{}, nil, err
		}
		man, err := nativeOSVManifest(map[string][]byte{single.Name: b})
		return man, []osvRecord{single}, err
	}
	var envelope struct {
		Manifest   *OSVPackageManifest `json:"manifest"`
		Advisories []json.RawMessage   `json:"advisories"`
		Records    []json.RawMessage   `json:"records"`
	}
	if err := json.Unmarshal(b, &envelope); err != nil {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse dataset JSON: %w", err)
	}
	var man OSVPackageManifest
	if envelope.Manifest != nil {
		man = *envelope.Manifest
	} else {
		if err := json.Unmarshal(b, &man); err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse dataset manifest: %w", err)
		}
	}
	rawRecords := envelope.Advisories
	if len(rawRecords) == 0 {
		rawRecords = envelope.Records
	}
	if len(rawRecords) == 0 {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: JSON dataset has no advisories or records")
	}
	records := make([]osvRecord, 0, len(rawRecords))
	seen := map[string]bool{}
	for i, raw := range rawRecords {
		if err := validateUniqueJSON(raw); err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse JSON advisory %d: %w", i, err)
		}
		var rec osvRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: parse JSON advisory %d: %w", i, err)
		}
		if rec.ID == "" {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: JSON advisory %d has empty id", i)
		}
		name := rec.ID + ".json"
		if seen[name] {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: duplicate advisory id %s", rec.ID)
		}
		seen[name] = true
		rec.Name, rec.Raw = name, raw
		records = append(records, rec)
	}
	for name, want := range man.SHA256 {
		if !seen[name] {
			return OSVPackageManifest{}, nil, fmt.Errorf("dependency: declared advisory %s not found in JSON dataset", name)
		}
		for _, rec := range records {
			if rec.Name == name && !strings.EqualFold(sumBytes(rec.Raw), want) {
				return OSVPackageManifest{}, nil, fmt.Errorf("dependency: advisory %s sha256 mismatch", name)
			}
		}
	}
	if len(man.SHA256) != len(records) {
		return OSVPackageManifest{}, nil, fmt.Errorf("dependency: JSON manifest sha256 does not exactly cover advisories")
	}
	return man, records, nil
}

func manifestFromFiles(files map[string][]byte) (OSVPackageManifest, string, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		if name == "manifest.json" || name == "osv.dev-metadata.json" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var man OSVPackageManifest
		if err := validateUniqueJSON(files[name]); err != nil {
			return OSVPackageManifest{}, "", fmt.Errorf("dependency: dataset manifest parse: %w", err)
		}
		if err := json.Unmarshal(files[name], &man); err != nil {
			return OSVPackageManifest{}, "", fmt.Errorf("dependency: dataset manifest parse: %w", err)
		}
		return man, name, nil
	}
	man, err := nativeOSVManifest(files)
	return man, "", err
}

func validateArchiveEntryName(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "\\") {
		return fmt.Errorf("dependency: unsafe dataset entry %q", name)
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean == "." || clean != name || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") ||
		strings.Contains(clean, "/../") || strings.Contains(clean, "//") {
		return fmt.Errorf("dependency: unsafe dataset entry %q", name)
	}
	return nil
}

func validateRecordName(name, advisoryID string) error {
	if filepath.Base(name) != name || !strings.HasSuffix(name, ".json") {
		return fmt.Errorf("dependency: advisory record %q must be a root-level .json file", name)
	}
	if advisoryID == "" || name != advisoryID+".json" {
		return fmt.Errorf("dependency: advisory record %q does not match id %q", name, advisoryID)
	}
	return nil
}

// collectAndVerifyRecords groups records by ecosystem and verifies count
// against the manifest's declared record count.
func collectAndVerifyRecords(man OSVPackageManifest, records []osvRecord) (map[string][]osvRecord, error) {
	grouped := map[string][]osvRecord{}
	manifestEco := normalizeEcosystemName(man.Ecosystem)
	seenIDs := map[string]bool{}
	for _, rec := range records {
		// Group exactly once for deterministic insertion. All supported affected
		// rows are indexed below, including other ecosystems in the same advisory.
		eco := manifestEco
		if rec.ID == "" {
			return nil, fmt.Errorf("dependency: advisory has empty id")
		}
		if seenIDs[rec.ID] {
			return nil, fmt.Errorf("dependency: duplicate advisory id %s", rec.ID)
		}
		seenIDs[rec.ID] = true
		rec.Eco = eco
		grouped[eco] = append(grouped[eco], rec)
	}
	total := int64(0)
	for _, recs := range grouped {
		total += int64(len(recs))
	}
	if total != man.RecordCount {
		return nil, fmt.Errorf("dependency: record count mismatch (declared %d, found %d)", man.RecordCount, total)
	}
	for _, recs := range grouped {
		sort.SliceStable(recs, func(i, j int) bool {
			if recs[i].ID != recs[j].ID {
				return recs[i].ID < recs[j].ID
			}
			return recs[i].Name < recs[j].Name
		})
	}
	return grouped, nil
}

// recordEcosystems returns the distinct normalized ecosystems declared by an
// advisory's affected package rows. Lifecycle-only records may have none.
func recordEcosystems(rec osvRecord) ([]string, error) {
	var doc struct {
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(rec.Raw, &doc); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range doc.Affected {
		eco := normalizeEcosystemName(a.Package.Ecosystem)
		if eco == "" {
			continue
		}
		if !seen[eco] {
			seen[eco] = true
			out = append(out, eco)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeEcosystemName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pypi", "pip", "python":
		return EcosystemPyPI
	case "npm", "n":
		return EcosystemNPM
	default:
		return s
	}
}

func loadFromDir(dir string) (OSVPackageManifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return OSVPackageManifest{}, err
	}
	var manifestName string
	var manifestBytes []byte
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return OSVPackageManifest{}, fmt.Errorf("dependency: symlink dataset entry %s is forbidden", e.Name())
		}
		lowerName := strings.ToLower(e.Name())
		if lowerName == "manifest.json" || lowerName == "osv.dev-metadata.json" {
			if e.Name() != "manifest.json" && e.Name() != "osv.dev-metadata.json" {
				return OSVPackageManifest{}, fmt.Errorf("dependency: dataset manifest name must use canonical casing")
			}
			if manifestName != "" && strings.EqualFold(manifestName, e.Name()) {
				return OSVPackageManifest{}, fmt.Errorf("dependency: duplicate dataset manifest %s", e.Name())
			}
			manifestName = e.Name()
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return OSVPackageManifest{}, err
			}
			if int64(len(b)) > maxDatasetEntryBytes {
				return OSVPackageManifest{}, fmt.Errorf("dependency: dataset manifest exceeds size limit")
			}
			if manifestBytes != nil {
				return OSVPackageManifest{}, fmt.Errorf("dependency: duplicate dataset manifest %s", e.Name())
			}
			manifestBytes = b
		}
	}
	if manifestBytes == nil {
		return OSVPackageManifest{}, fmt.Errorf("dependency: dataset manifest.json not found")
	}
	var man OSVPackageManifest
	if err := validateUniqueJSON(manifestBytes); err != nil {
		return OSVPackageManifest{}, fmt.Errorf("dependency: dataset manifest parse: %w", err)
	}
	if err := json.Unmarshal(manifestBytes, &man); err != nil {
		return OSVPackageManifest{}, fmt.Errorf("dependency: dataset manifest parse: %w", err)
	}
	return man, nil
}

func validateManifest(man OSVPackageManifest) error {
	if man.Ecosystem == "" {
		return fmt.Errorf("dependency: dataset manifest missing ecosystem")
	}
	man.Ecosystem = normalizeEcosystemName(man.Ecosystem)
	if man.Ecosystem != EcosystemPyPI && man.Ecosystem != EcosystemNPM {
		return fmt.Errorf("dependency: unsupported ecosystem %q", man.Ecosystem)
	}
	if man.RecordCount < 0 {
		return fmt.Errorf("dependency: negative record count")
	}
	if man.SchemaVersion == "" {
		return fmt.Errorf("dependency: missing database_schema_version")
	}
	if man.SchemaVersion != "1.0" {
		return fmt.Errorf("dependency: unsupported database_schema_version %q", man.SchemaVersion)
	}
	if man.GeneratedAt == "" {
		return fmt.Errorf("dependency: missing generated_at")
	}
	generated, err := time.Parse(time.RFC3339, man.GeneratedAt)
	if err != nil {
		return fmt.Errorf("dependency: invalid generated_at: %w", err)
	}
	if generated.After(time.Now().UTC().Add(5 * time.Minute)) {
		return fmt.Errorf("dependency: generated_at is in the future")
	}
	if man.SHA256 == nil {
		return fmt.Errorf("dependency: missing sha256 manifest")
	}
	for name, digest := range man.SHA256 {
		if name == "" || name == "manifest.json" || name == "osv.dev-metadata.json" {
			return fmt.Errorf("dependency: invalid sha256 entry %q", name)
		}
		if filepath.Base(name) != name || !strings.HasSuffix(name, ".json") {
			return fmt.Errorf("dependency: sha256 entry %q must be a root-level .json advisory", name)
		}
		if err := validateArchiveEntryName(name); err != nil {
			return fmt.Errorf("dependency: invalid sha256 entry %q: %w", name, err)
		}
		if len(digest) != 64 {
			return fmt.Errorf("dependency: invalid sha256 digest for %q", name)
		}
		for _, c := range digest {
			if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
				return fmt.Errorf("dependency: invalid sha256 digest for %q", name)
			}
		}
	}
	return nil
}

func normalizeOSV(rec osvRecord) (VulnerabilityRows, error) {
	if err := validateUniqueJSON(rec.Raw); err != nil {
		return VulnerabilityRows{}, fmt.Errorf("invalid advisory JSON: %w", err)
	}
	var doc struct {
		ID        string   `json:"id"`
		Modified  string   `json:"modified"`
		Published string   `json:"published"`
		Withdrawn string   `json:"withdrawn"`
		Aliases   []string `json:"aliases"`
		Severity  []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
				PURL      string `json:"purl"`
			} `json:"package"`
			Severity []struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			} `json:"severity"`
			Versions []string `json:"versions"`
			Ranges   []struct {
				Type   string `json:"type"`
				Repo   string `json:"repo"`
				Events []struct {
					Introduced   string `json:"introduced"`
					Fixed        string `json:"fixed"`
					LastAffected string `json:"last_affected"`
					Limit        string `json:"limit"`
				} `json:"events"`
			} `json:"ranges"`
			DatabaseSpecific  map[string]any `json:"database_specific"`
			EcosystemSpecific map[string]any `json:"ecosystem_specific"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(rec.Raw, &doc); err != nil {
		return VulnerabilityRows{}, err
	}
	if doc.ID == "" {
		return VulnerabilityRows{}, fmt.Errorf("empty osv id")
	}
	if rec.ID != "" && rec.ID != doc.ID {
		return VulnerabilityRows{}, fmt.Errorf("record id %q does not match advisory id %q", rec.ID, doc.ID)
	}
	if strings.IndexFunc(doc.ID, func(r rune) bool {
		return r < 0x21 || r == 0x7f || strings.ContainsRune(`/\`, r)
	}) >= 0 {
		return VulnerabilityRows{}, fmt.Errorf("osv %s has invalid id", doc.ID)
	}
	if doc.Modified == "" {
		return VulnerabilityRows{}, fmt.Errorf("osv %s has empty modified timestamp", doc.ID)
	}
	if err := validateOSVTimestamp("modified", doc.Modified); err != nil {
		return VulnerabilityRows{}, fmt.Errorf("osv %s: %w", doc.ID, err)
	}
	modifiedAt, _ := time.Parse(time.RFC3339, doc.Modified)
	if doc.Published != "" {
		if err := validateOSVTimestamp("published", doc.Published); err != nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s: %w", doc.ID, err)
		}
		publishedAt, _ := time.Parse(time.RFC3339, doc.Published)
		if publishedAt.After(modifiedAt) {
			return VulnerabilityRows{}, fmt.Errorf("osv %s published timestamp is after modified", doc.ID)
		}
	}
	if doc.Withdrawn != "" {
		if err := validateOSVTimestamp("withdrawn", doc.Withdrawn); err != nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s: %w", doc.ID, err)
		}
	}
	var rows VulnerabilityRows
	rows.RecordName = rec.Name
	rows.Advisory.VulnID = doc.ID
	rows.Advisory.Modified = doc.Modified
	rows.Advisory.RawJSON = rec.Raw
	rows.Advisory.RawDigest = sumBytes(rec.Raw)
	if doc.Published != "" {
		p := doc.Published
		rows.Advisory.Published = &p
	}
	if doc.Withdrawn != "" {
		w := doc.Withdrawn
		rows.Advisory.Withdrawn = &w
	}
	rows.Aliases = sortedUniqueStrings(doc.Aliases)
	for _, alias := range rows.Aliases {
		if strings.TrimSpace(alias) == "" || strings.IndexFunc(alias, func(r rune) bool {
			return r < 0x21 || r == 0x7f || strings.ContainsRune(`/\`, r)
		}) >= 0 {
			return VulnerabilityRows{}, fmt.Errorf("osv %s has invalid alias", doc.ID)
		}
	}
	for i, source := range doc.Severity {
		rows.SeveritySources = append(rows.SeveritySources, normalizeImportedSeveritySource(
			fmt.Sprintf("/severity/%d", i), source.Type, source.Score,
		))
	}
	// Withdrawn advisories remain in raw storage, never in matching indexes.
	if doc.Withdrawn != "" {
		return rows, nil
	}
	for i, a := range doc.Affected {
		affectedID := fmt.Sprintf("affected:%s:%d", doc.ID, i)
		row := AffectedPackageRow{
			AffectedID:     affectedID,
			Ecosystem:      normalizeEcosystemName(a.Package.Ecosystem),
			PackageName:    a.Package.Name,
			NormalizedName: normalizePackageName(normalizeEcosystemName(a.Package.Ecosystem), a.Package.Name),
			PURL:           a.Package.PURL,
			Versions:       a.Versions,
		}
		if row.Ecosystem != EcosystemPyPI && row.Ecosystem != EcosystemNPM {
			// Retain the original advisory, but never match an unsupported ecosystem.
			continue
		}
		if strings.TrimSpace(row.PackageName) == "" || row.NormalizedName == "" {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has empty package name", doc.ID, i)
		}
		if row.Ecosystem == EcosystemNPM && !validNPMName(row.PackageName) {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has invalid npm package name %q", doc.ID, i, row.PackageName)
		}
		adapter := adapterFor(row.Ecosystem)
		if adapter == nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has no version adapter for %q", doc.ID, i, row.Ecosystem)
		}
		versions, versionRows, err := normalizeAffectedVersions(adapter, a.Versions)
		opaqueVersions := errors.Is(err, errUninterpretableOSVVersion)
		if err != nil && !opaqueVersions {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d: %w", doc.ID, i, err)
		}
		row.Versions = versions
		row.AffectedVersions = versionRows
		if len(a.DatabaseSpecific) > 0 {
			row.DatabaseSpecific = mustMarshal(a.DatabaseSpecific)
		}
		if len(a.EcosystemSpecific) > 0 {
			row.EcosystemSpecific = mustMarshal(a.EcosystemSpecific)
		}
		if row.PURL == "" && row.NormalizedName != "" {
			switch row.Ecosystem {
			case EcosystemPyPI:
				row.PURL = pypiPURL(row.NormalizedName, "")
			case EcosystemNPM:
				row.PURL = npmPURL(row.NormalizedName, "")
			}
		}
		if err := validatePackagePURL(row.Ecosystem, row.NormalizedName, row.PURL); err != nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d: %w", doc.ID, i, err)
		}
		for _, r := range a.Ranges {
			rangeType := strings.ToUpper(strings.TrimSpace(r.Type))
			if rangeType != "SEMVER" && rangeType != "ECOSYSTEM" && rangeType != "GIT" {
				return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has unsupported range type %q", doc.ID, i, r.Type)
			}
			if rangeType == "GIT" && strings.TrimSpace(r.Repo) == "" {
				return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has GIT range without repo", doc.ID, i)
			}
			if len(r.Events) == 0 {
				return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d has empty range events", doc.ID, i)
			}
			ri := RangeInfo{RangeID: fmt.Sprintf("%s:%d", affectedID, len(row.Ranges)), RangeType: rangeType, Repo: r.Repo}
			for k, ev := range r.Events {
				ri.Events = append(ri.Events, RangeEvent{
					Sequence: int64(k), Introduced: ev.Introduced, Fixed: ev.Fixed,
					LastAffected: ev.LastAffected, Limit: ev.Limit,
				})
			}
			hasIntroduced := false
			for _, event := range ri.Events {
				count := 0
				for _, value := range []string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
					if value != "" {
						count++
					}
				}
				if count != 1 {
					return VulnerabilityRows{}, fmt.Errorf("osv %s range event must have exactly one boundary", doc.ID)
				}
				hasIntroduced = hasIntroduced || event.Introduced != ""
			}
			if !hasIntroduced {
				return VulnerabilityRows{}, fmt.Errorf("osv %s range has no introduced event", doc.ID)
			}

			if err := ValidateRangeInfo(row.Ecosystem, ri); err != nil {
				// A structurally valid external range can use historical versions
				// or boundaries this adapter cannot safely order. Quarantine its
				// matching constraints, keeping the package queryable as UNKNOWN.
				opaqueVersions = true
			}
			row.Ranges = append(row.Ranges, ri)
		}
		for j, source := range a.Severity {
			row.SeveritySources = append(row.SeveritySources, normalizeImportedSeveritySource(fmt.Sprintf("/affected/%d/severity/%d", i, j), source.Type, source.Score))
		}
		scoped, err := normalizeScopedSeverity(fmt.Sprintf("/affected/%d/database_specific", i), a.DatabaseSpecific, "vendor")
		if err != nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d: %w", doc.ID, i, err)
		}
		row.SeveritySources = append(row.SeveritySources, scoped...)
		scoped, err = normalizeScopedSeverity(fmt.Sprintf("/affected/%d/ecosystem_specific", i), a.EcosystemSpecific, "vendor")
		if err != nil {
			return VulnerabilityRows{}, fmt.Errorf("osv %s affected package %d: %w", doc.ID, i, err)
		}
		row.SeveritySources = append(row.SeveritySources, scoped...)
		if opaqueVersions {
			// Retain the raw advisory and package identity. With no interpretable
			// matching constraints the matcher reports UNKNOWN, never clean.
			row.Versions, row.AffectedVersions, row.Ranges = nil, nil, nil
		}
		rows.Affected = append(rows.Affected, row)
	}
	return rows, nil
}

var errUninterpretableOSVVersion = errors.New("uninterpretable OSV version")

func normalizeAffectedVersions(adapter VersionAdapter, rawVersions []string) ([]string, []AffectedVersionRow, error) {
	if len(rawVersions) == 0 {
		return nil, nil, nil
	}
	// affected_versions has (affected_id, normalized_version) as its key.
	// Equivalent spellings share a normalized index entry; raw JSON is retained.
	byNormalized := make(map[string]string, len(rawVersions))
	for _, raw := range rawVersions {
		normalized, err := adapter.NormalizeExact(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid affected version %q: %v", errUninterpretableOSVVersion, raw, err)
		}
		if previous, exists := byNormalized[normalized]; exists {
			// OSV versions are a set. Preserve every spelling in RawJSON and
			// choose the lexical minimum for the normalized SQLite key.
			if raw < previous {
				byNormalized[normalized] = raw
			}
			continue
		}
		byNormalized[normalized] = raw
	}
	normalizedVersions := make([]string, 0, len(byNormalized))
	for normalized := range byNormalized {
		normalizedVersions = append(normalizedVersions, normalized)
	}
	sort.Strings(normalizedVersions)
	rows := make([]AffectedVersionRow, 0, len(normalizedVersions))
	for _, normalized := range normalizedVersions {
		rows = append(rows, AffectedVersionRow{
			NormalizedVersion: normalized,
			RawVersion:        byNormalized[normalized],
		})
	}
	return normalizedVersions, rows, nil
}

func normalizeSeveritySource(path, typ, raw string) SeveritySource {
	source := SeveritySource{
		SourcePath: path,
		Type:       typ,
		RawValue:   raw,
		Level:      severityLevelFromRawType(raw, typ),
	}
	if score, ok := parseSeverityScore(raw, typ); ok {
		source.Score = &score
	}
	return source
}

func normalizeImportedSeveritySource(path, typ, raw string) SeveritySource {
	source := normalizeSeveritySource(path, typ, raw)
	if validateSeverityInput(typ, raw) != nil {
		source.Level = SevUnknown
		source.Score = nil
	}
	return source
}

func validateSeverityInput(typ, raw string) error {
	typ = normalizeSeverityType(typ)
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("severity source has empty value")
	}
	if typ == "CVSS_V4" {
		if score, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil {
			if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10 {
				return fmt.Errorf("severity score is outside 0..10")
			}
		} else if err := validateCVSSV4Vector(raw); err != nil {
			return err
		}
	} else if isStandardCVSS(typ) {
		if _, ok := parseSeverityScore(raw, typ); !ok {
			return fmt.Errorf("invalid %s score or vector", typ)
		}
	}
	if score, ok := parseSeverityScore(raw, typ); ok && (score < 0 || score > 10) {
		return fmt.Errorf("severity score is outside 0..10")
	}
	return nil
}

func validateCVSSV4Vector(raw string) error {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) < 12 || parts[0] != "CVSS:4.0" {
		return fmt.Errorf("invalid CVSS_V4 vector")
	}
	type metricSpec struct {
		name      string
		values    string
		mandatory bool
	}
	specs := []metricSpec{
		{"AV", "NALP", true}, {"AC", "LH", true}, {"AT", "NP", true},
		{"PR", "NLH", true}, {"UI", "NPA", true},
		{"VC", "HLN", true}, {"VI", "HLN", true}, {"VA", "HLN", true},
		{"SC", "HLN", true}, {"SI", "HLN", true}, {"SA", "HLN", true},
		{"E", "APUX", false},
		{"CR", "HMLX", false}, {"IR", "HMLX", false}, {"AR", "HMLX", false},
		{"MAV", "XNALP", false}, {"MAC", "XLH", false}, {"MAT", "XNP", false},
		{"MPR", "XNLH", false}, {"MUI", "XNPA", false},
		{"MVC", "XNLH", false}, {"MVI", "XNLH", false}, {"MVA", "XNLH", false},
		{"MSC", "XNLH", false}, {"MSI", "XNLHS", false}, {"MSA", "XNLHS", false},
		{"S", "XNP", false}, {"AU", "XNY", false}, {"R", "XAUI", false},
		{"V", "XDC", false}, {"RE", "XLMH", false},
		// Provider Urgency uses words, not one-letter values.
		{"U", "X", false},
	}
	index := make(map[string]int, len(specs))
	for i, spec := range specs {
		index[spec.name] = i
	}
	seen := make(map[string]bool, len(parts)-1)
	lastIndex := -1
	for _, part := range parts[1:] {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return fmt.Errorf("invalid CVSS_V4 metric")
		}
		key, value := kv[0], kv[1]
		if seen[key] {
			return fmt.Errorf("duplicate CVSS_V4 metric %q", key)
		}
		specIndex, ok := index[key]
		if !ok || specIndex <= lastIndex {
			return fmt.Errorf("invalid CVSS_V4 metric ordering or name %q", key)
		}
		seen[key] = true
		spec := specs[specIndex]
		if key == "U" {
			switch value {
			case "X", "Clear", "Green", "Amber", "Red":
			default:
				return fmt.Errorf("invalid CVSS_V4 metric value for %q", key)
			}
		} else if len(value) != 1 || !strings.ContainsRune(spec.values, rune(value[0])) {
			return fmt.Errorf("invalid CVSS_V4 metric value for %q", key)
		}
		lastIndex = specIndex
	}
	for _, spec := range specs {
		if spec.mandatory && !seen[spec.name] {
			return fmt.Errorf("missing CVSS_V4 metric %q", spec.name)
		}
	}
	return nil
}

func severityLevelFromRaw(raw string) SeverityLevel {
	return severityLevelFromRawType(raw, "")
}

func severityLevelFromRawType(raw, typ string) SeverityLevel {
	if score, ok := parseSeverityScore(raw, typ); ok {
		if level, ok := severityFromScore(score); ok {
			return level
		}
	}
	if isStandardCVSS(typ) && strings.TrimSpace(raw) != "" {
		// A standard CVSS source must be backed by a valid score/vector. A
		// qualitative label in a CVSS field is not a valid fallback.
		return SevUnknown
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(SevCritical):
		return SevCritical
	case string(SevHigh):
		return SevHigh
	case string(SevMedium):
		return SevMedium
	case string(SevLow):
		return SevLow
	default:
		return SevUnknown
	}
}

func validateOSVTimestamp(field, value string) error {
	if _, err := time.Parse(time.RFC3339, value); err != nil {
		return fmt.Errorf("invalid %s timestamp %q: %w", field, value, err)
	}
	return nil
}

func validatePackagePURL(ecosystem, normalizedName, purl string) error {
	if purl == "" {
		return fmt.Errorf("package purl is empty")
	}
	if strings.IndexFunc(purl, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == 0
	}) >= 0 {
		return fmt.Errorf("package purl contains whitespace or NUL")
	}
	if strings.ContainsAny(purl, "?#") {
		return fmt.Errorf("package purl must not contain query or fragment")
	}
	var prefix string
	switch ecosystem {
	case EcosystemPyPI:
		prefix = "pkg:pypi/"
	case EcosystemNPM:
		prefix = "pkg:npm/"
	default:
		return fmt.Errorf("unsupported package ecosystem %q", ecosystem)
	}
	if !strings.HasPrefix(purl, prefix) {
		return fmt.Errorf("%s package purl has invalid prefix", ecosystem)
	}
	rest := strings.TrimPrefix(purl, prefix)
	if rest == "" || strings.Contains(rest, "/@") {
		return fmt.Errorf("package purl has empty or malformed name")
	}
	if strings.HasPrefix(rest, "@") {
		return fmt.Errorf("package purl must percent-encode a leading @")
	}
	namePart, versionPart := rest, ""
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		if at == 0 || at == len(rest)-1 {
			return fmt.Errorf("package purl has malformed version")
		}
		namePart, versionPart = rest[:at], rest[at+1:]
	}
	decodedName, err := url.PathUnescape(namePart)
	if err != nil || decodedName != normalizedName {
		return fmt.Errorf("package purl does not match normalized package name")
	}
	if ecosystem == EcosystemNPM {
		if strings.HasPrefix(normalizedName, "@") {
			parts := strings.SplitN(strings.TrimPrefix(normalizedName, "@"), "/", 2)
			if len(parts) != 2 || namePart != "%40"+parts[0]+"/"+parts[1] {
				return fmt.Errorf("scoped npm package purl is not canonical")
			}
		} else if namePart != normalizedName {
			return fmt.Errorf("npm package purl name is not canonical")
		} else if strings.Contains(namePart, "%") {
			return fmt.Errorf("npm package purl contains unnecessary escaping")
		}
	} else if namePart != normalizedName {
		return fmt.Errorf("PyPI package purl name is not canonical")
	}
	if versionPart != "" {
		decodedVersion, err := url.PathUnescape(versionPart)
		if err != nil {
			return fmt.Errorf("package purl has invalid version escaping")
		}
		normalizedVersion, err := adapterFor(ecosystem).NormalizeExact(decodedVersion)
		if err != nil {
			return fmt.Errorf("package purl has invalid exact version")
		}
		canonical := pypiPURL(normalizedName, normalizedVersion)
		if ecosystem == EcosystemNPM {
			canonical = npmPURL(normalizedName, normalizedVersion)
		}
		if purl != canonical {
			return fmt.Errorf("package purl is not canonical")
		}
	} else {
		canonical := pypiPURL(normalizedName, "")
		if ecosystem == EcosystemNPM {
			canonical = npmPURL(normalizedName, "")
		}
		if purl != canonical {
			return fmt.Errorf("package purl is not canonical")
		}
	}
	return nil
}

// ValidatePackagePURL is the shared validation boundary used by Storage
// before a normalized package row is persisted.
func ValidatePackagePURL(ecosystem, normalizedName, purl string) error {
	return validatePackagePURL(ecosystem, normalizedName, purl)
}

func validateRangeInfoEvents(adapter VersionAdapter, rangeType string, events []RangeEvent) error {
	if len(events) == 0 {
		return fmt.Errorf("range has no events")
	}
	var previous int64 = -1
	open := false
	var lower any
	for _, event := range events {
		if event.Sequence < 0 || event.Sequence <= previous {
			return fmt.Errorf("range event sequence is not strictly increasing")
		}
		previous = event.Sequence
		count := 0
		if event.Introduced != "" {
			count++
		}
		if event.Fixed != "" {
			count++
		}
		if event.LastAffected != "" {
			count++
		}
		if event.Limit != "" {
			count++
		}
		if count != 1 {
			return fmt.Errorf("range event must contain exactly one boundary")
		}
		if event.Introduced != "" {
			if open {
				return fmt.Errorf("range has consecutive introduced events")
			}
			if rangeType != "GIT" {
				var err error
				lower, err = adapter.NormalizeLowerBound(event.Introduced)
				if err != nil {
					return fmt.Errorf("invalid introduced boundary %q: %w", event.Introduced, err)
				}
			}
			open = true
			continue
		}
		if !open {
			return fmt.Errorf("range closes before introduced")
		}
		if rangeType != "GIT" {
			var upper any
			var err error
			switch {
			case event.Fixed != "":
				upper, err = adapter.NormalizeBound(event.Fixed)
			case event.LastAffected != "":
				upper, err = adapter.NormalizeBound(event.LastAffected)
			case event.Limit != "":
				upper, err = adapter.NormalizeBound(event.Limit)
			}
			if err != nil {
				return fmt.Errorf("invalid range boundary: %w", err)
			}
			if upper == nil {
				return fmt.Errorf("empty range boundary")
			}
			if adapter.Compare(upper, lower) < 0 {
				return fmt.Errorf("range boundary precedes introduced")
			}
		}
		open = false
	}
	return nil
}

func validateGitRangeEvents(events []RangeEvent) error {
	if len(events) == 0 {
		return fmt.Errorf("range has no events")
	}
	previous := int64(-1)
	for i, event := range events {
		if event.Sequence < 0 || event.Sequence <= previous {
			return fmt.Errorf("range event sequence is not strictly increasing")
		}
		previous = event.Sequence
		count := 0
		for _, value := range []string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
			if value != "" {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("range event must contain exactly one boundary")
		}
		if i == 0 && event.Introduced == "" {
			return fmt.Errorf("GIT range must start with introduced")
		}
	}
	return nil
}

func normalizeScopedSeverity(prefix string, values map[string]any, defaultType string) ([]SeveritySource, error) {
	if len(values) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []SeveritySource
	for _, key := range keys {
		typ, ok := severityTypeForKey(key, defaultType)
		if !ok {
			continue
		}
		raw, ok := severityValueString(values[key])
		if !ok {
			continue
		}
		if err := validateSeverityInput(typ, raw); err != nil {
			return nil, fmt.Errorf("invalid severity at %s: %w", prefix+"/"+escapeJSONPtr(key), err)
		}
		out = append(out, normalizeSeveritySource(prefix+"/"+escapeJSONPtr(key), typ, raw))
	}
	return out, nil
}

func severityTypeForKey(key, defaultType string) (string, bool) {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(key), "-", "_"), ".", "_"))
	switch {
	case strings.Contains(normalized, "cvss_v2"), strings.Contains(normalized, "cvss2"):
		return "CVSS_V2", true
	case strings.Contains(normalized, "cvss_v3"), strings.Contains(normalized, "cvss3"):
		return "CVSS_V3", true
	case strings.Contains(normalized, "cvss_v4"), strings.Contains(normalized, "cvss4"):
		return "CVSS_V4", true
	case normalized == "severity" || strings.HasSuffix(normalized, "_severity"):
		return defaultType, true
	default:
		return "", false
	}
}

func severityValueString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case float64:
		return strconv.FormatFloat(typed, 'g', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(typed), 'g', -1, 32), true
	case int:
		return strconv.Itoa(typed), true
	case int64:
		return strconv.FormatInt(typed, 10), true
	case map[string]any:
		for _, key := range []string{"score", "vector", "value", "severity"} {
			if nested, ok := typed[key]; ok {
				if raw, ok := severityValueString(nested); ok {
					return raw, true
				}
			}
		}
	}
	return "", false
}

// normalizePackageName normalizes per ecosystem (PEP 503 for PyPI, lowercase
// for npm).
func normalizePackageName(ecosystem, name string) string {
	switch ecosystem {
	case EcosystemPyPI:
		return normalizePyPIName(name)
	case EcosystemNPM:
		return normalizeNPMName(name)
	default:
		return strings.ToLower(strings.TrimSpace(name))
	}
}

func datasetID(meta DatasetMetadata) string {
	raw, err := canonicalDependencyJSON(map[string]any{
		"schema_version": meta.SchemaVersion, "ecosystems": meta.Ecosystems,
		"adapters":        meta.Adapters,
		"manifest_digest": meta.ManifestDigest, "database_digest": meta.DatabaseDigest,
	})
	if err != nil {
		return ""
	}
	return "dataset:" + sumBytes(raw)
}

func databaseDigest(records []osvRecord) string {
	items := make([]AdvisoryDigest, 0, len(records))
	for _, rec := range records {
		items = append(items, AdvisoryDigest{RecordName: rec.Name, ID: rec.ID, RawDigest: sumBytes(rec.Raw)})
	}
	return DatabaseDigestFromAdvisoryDigests(items)
}

// AdvisoryDigest is the persisted identity material for one imported
// advisory. RecordName is included because the input manifest binds the
// advisory ID to its canonical root-level <id>.json record.
type AdvisoryDigest struct {
	RecordName string `json:"name"`
	ID         string `json:"id"`
	RawDigest  string `json:"raw_digest"`
}

// DatabaseDigestFromAdvisoryDigests computes the canonical digest used by the
// published dataset metadata from persisted advisory identities.
func DatabaseDigestFromAdvisoryDigests(records []AdvisoryDigest) string {
	items := append([]AdvisoryDigest(nil), records...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].RecordName != items[j].RecordName {
			return items[i].RecordName < items[j].RecordName
		}
		return items[i].ID < items[j].ID
	})
	raw, err := canonicalDependencyJSON(items)
	if err != nil {
		return ""
	}
	return sumBytes(raw)
}

// DatabaseDigestFromRows computes the canonical digest for rows already
// normalized by ImportDataset. Storage uses this to verify that the SQLite
// build contains exactly the records that were declared by the input package.
func DatabaseDigestFromRows(records []VulnerabilityRows) string {
	rows := append([]VulnerabilityRows(nil), records...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Advisory.VulnID < rows[j].Advisory.VulnID })
	digest := sha256.New()
	_, _ = io.WriteString(digest, "[")
	for i, row := range rows {
		canonical, err := canonicalDatasetRow(row)
		if err != nil {
			return ""
		}
		if i > 0 {
			_, _ = io.WriteString(digest, ",")
		}
		_, _ = digest.Write(canonical)
	}
	_, _ = io.WriteString(digest, "]")
	return hex.EncodeToString(digest.Sum(nil))
}

func canonicalDatasetRow(row VulnerabilityRows) ([]byte, error) {
	type digestRow struct {
		RecordName string               `json:"record_name"`
		Advisory   any                  `json:"advisory"`
		Aliases    []string             `json:"aliases"`
		Severity   []SeveritySource     `json:"severity_sources,omitempty"`
		Affected   []AffectedPackageRow `json:"affected"`
	}
	name := row.RecordName
	if name == "" {
		name = row.Advisory.VulnID + ".json"
	}
	aliases := append([]string(nil), row.Aliases...)
	sort.Strings(aliases)
	severity := append([]SeveritySource(nil), row.SeveritySources...)
	sort.Slice(severity, func(i, j int) bool { return severity[i].SourcePath < severity[j].SourcePath })
	affected := append([]AffectedPackageRow(nil), row.Affected...)
	sort.Slice(affected, func(i, j int) bool { return affected[i].AffectedID < affected[j].AffectedID })
	for i := range affected {
		sort.Strings(affected[i].Versions)
		sort.Slice(affected[i].AffectedVersions, func(a, b int) bool {
			return affected[i].AffectedVersions[a].NormalizedVersion < affected[i].AffectedVersions[b].NormalizedVersion
		})
		sort.Slice(affected[i].Ranges, func(a, b int) bool { return affected[i].Ranges[a].RangeID < affected[i].Ranges[b].RangeID })
		for j := range affected[i].Ranges {
			sort.Slice(affected[i].Ranges[j].Events, func(a, b int) bool {
				return affected[i].Ranges[j].Events[a].Sequence < affected[i].Ranges[j].Events[b].Sequence
			})
		}
		sort.Slice(affected[i].SeveritySources, func(a, b int) bool {
			return affected[i].SeveritySources[a].SourcePath < affected[i].SeveritySources[b].SourcePath
		})
	}
	return canonicalDependencyJSON(digestRow{
		RecordName: name,
		Advisory: map[string]any{
			"vuln_id": row.Advisory.VulnID, "modified": row.Advisory.Modified,
			"published": row.Advisory.Published, "withdrawn": row.Advisory.Withdrawn,
			"raw_digest": row.Advisory.RawDigest,
		},
		Aliases: aliases, Severity: severity, Affected: affected,
	})
}

func sumBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func sortedEco(m map[string][]osvRecord) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// nativeOSVManifest derives immutable local provenance from the original bytes.
// modified is data time, not a guessed download time or authenticated origin.
func nativeOSVManifest(files map[string][]byte) (OSVPackageManifest, error) {
	man := OSVPackageManifest{SchemaVersion: "1.0", Ecosystem: EcosystemPyPI, GeneratedAt: "1970-01-01T00:00:00Z", SHA256: map[string]string{}}
	latest := time.Unix(0, 0)
	ecosystems := map[string]int{}
	for name, raw := range files {
		if !strings.HasSuffix(name, ".json") {
			return OSVPackageManifest{}, fmt.Errorf("dependency: unexpected native OSV member %q", name)
		}
		if err := validateUniqueJSON(raw); err != nil {
			return OSVPackageManifest{}, err
		}
		var doc struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return OSVPackageManifest{}, err
		}
		if err := validateRecordName(name, doc.ID); err != nil {
			return OSVPackageManifest{}, err
		}
		modified, err := time.Parse(time.RFC3339, doc.Modified)
		if err != nil {
			return OSVPackageManifest{}, err
		}
		if modified.After(latest) {
			latest = modified
			man.GeneratedAt = modified.UTC().Format(time.RFC3339Nano)
		}
		ecos, err := recordEcosystems(osvRecord{Raw: raw})
		if err != nil {
			return OSVPackageManifest{}, err
		}
		for _, eco := range ecos {
			ecosystems[eco]++
		}
		man.SHA256[name] = sumBytes(raw)
		man.RecordCount++
	}
	if man.RecordCount == 0 {
		return OSVPackageManifest{}, fmt.Errorf("dependency: empty native OSV dataset")
	}
	if ecosystems[EcosystemNPM] > ecosystems[EcosystemPyPI] {
		man.Ecosystem = EcosystemNPM
	}
	return man, nil
}

// Preserve EqualFold semantics, including Unicode simple-fold aliases, without
// comparing each ZIP member against every preceding member.
func foldDatasetEntryName(name string) string {
	return strings.Map(func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}, name)
}
