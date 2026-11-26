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

package storage

const (
	// GraphSchemaComponent is the frozen schema_info.component value for the
	// single-Job graph database with a versioned schema.
	GraphSchemaComponent = "graphstore"
	GraphSchemaVersion   = "graph-schema-v2"
	GraphSchemaDigest    = "2d92a07ef554ade13ab5b9f189c2fc62511a6cac33296eb3b4a87a3317d6be96"

	graphSchemaInfoDDL = `CREATE TABLE IF NOT EXISTS schema_info (
  component TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  schema_digest TEXT NOT NULL CHECK(length(schema_digest)=64),
  created_at TEXT NOT NULL
) STRICT;`

	graphJobsDDL = `CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK(status IN ('CREATED','VALIDATING','READY','RUNNING','REPORTING','SUCCEEDED','PARTIAL','FAILED')),
  planned_terminal_status TEXT CHECK(planned_terminal_status IN ('SUCCEEDED','PARTIAL','FAILED')),
  input_digest TEXT NOT NULL CHECK(length(input_digest)=64),
  config_digest TEXT NOT NULL CHECK(length(config_digest)=64),
  semantic_config_digest TEXT NOT NULL CHECK(length(semantic_config_digest)=64),
  started_at TEXT,
  completed_at TEXT,
  report_error_code TEXT
) STRICT;`

	GraphDBFilename      = "graph.sqlite"
	GraphBlobsDir        = "blobs"
	GraphLocksDir        = "locks"
	GraphLockFilename    = "graph.lock"
	GraphLockPath        = GraphLocksDir + "/" + GraphLockFilename
	GraphTempGraphDir    = "tmp/graph"
	GraphTempSnapshotDir = "tmp/snapshot"
	GraphMetaDir         = "meta"
	GraphStateFilename   = "graph-state.json"
	GraphStatePath       = GraphMetaDir + "/" + GraphStateFilename
	GraphDirectoryMode   = 0o700
	GraphFileMode        = 0o600
)
