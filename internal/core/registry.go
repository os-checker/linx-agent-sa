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

package core

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"sync"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// SchedulerOptions contains installation-owned resources. ConfigSchemas is keyed
// by the canonical SHA-256 digest of the complete local JSON Schema document.
// Capability.Validate validates its configuration; Core preflight validates the
// complete config/v1 document. Neither boundary may resolve schemas over network.
type SchedulerOptions struct {
	Schema        *common.SchemaValidator
	Builtins      []contract.Capability
	ConfigSchemas map[string]json.RawMessage
	OpenJob       func(context.Context, string, ExecutionPlan) (SchedulerJob, error)
	Events        PhaseEvents
	Now           func() time.Time
}

type PhaseEvents interface {
	Publish(context.Context, contract.Event) (DeliveryResult, error)
}

// BuiltinScheduler implements the existing Core Scheduler port. Builtins must
// honor cancellation and support concurrent Execute calls over read-only input.
// A scheduler serializes jobs, including calls into builtin Validate/Plan, while
// allowing bounded task execution within a job. All retained DTOs are copies.
type BuiltinScheduler struct {
	options    SchedulerOptions
	gate       chan struct{}
	mu         sync.RWMutex
	registered []contract.CapabilityDescriptor
	instances  map[string]contract.Capability
}

func NewBuiltinScheduler(o SchedulerOptions) (*BuiltinScheduler, error) {
	if o.Schema == nil || o.OpenJob == nil || o.Events == nil {
		return nil, capConfig("missing scheduler dependency")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	schemas := make(map[string]json.RawMessage, len(o.ConfigSchemas))
	for digest, raw := range o.ConfigSchemas {
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil || obj == nil {
			return nil, capConfig("invalid local configuration schema")
		}
		actual, err := common.CanonicalDigest(json.RawMessage(raw))
		if err != nil || digest != actual {
			return nil, capConfig("configuration schema digest mismatch")
		}
		schemas[digest] = append(json.RawMessage{}, raw...)
	}
	o.ConfigSchemas = schemas
	instances := map[string]contract.Capability{}
	for _, c := range o.Builtins {
		if nilCapability(c) {
			return nil, capConfig("nil builtin implementation")
		}
		var d contract.CapabilityDescriptor
		if err := capGuard(func() error { d = c.Descriptor(); return nil }); err != nil {
			return nil, err
		}
		if _, exists := instances[d.ID]; exists {
			return nil, capConfig("duplicate builtin implementation")
		}
		instances[d.ID] = c
	}
	o.Builtins = nil
	return &BuiltinScheduler{options: o, gate: make(chan struct{}, 1), instances: instances}, nil
}

func nilCapability(c contract.Capability) bool {
	if c == nil {
		return true
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return v.IsNil()
	}
	return false
}
func (s *BuiltinScheduler) enter(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *BuiltinScheduler) leave() { <-s.gate }

func (s *BuiltinScheduler) RegisterBuiltins(ctx context.Context, descriptors []contract.CapabilityDescriptor) error {
	if err := s.enter(ctx); err != nil {
		return err
	}
	defer s.leave()
	if len(descriptors) == 0 {
		return capConfig("no builtin capabilities installed")
	}
	ds := cloneDescriptors(descriptors)
	seen := map[string]bool{}
	for _, d := range ds {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !s.options.Schema.Validate(common.SchemaCapabilityDescriptor, d).Valid || seen[d.ID] || d.ID == SchedulerProducer {
			return capConfig("invalid or duplicate builtin descriptor")
		}
		seen[d.ID] = true
		c, ok := s.instances[d.ID]
		if !ok {
			return capConfig("builtin implementation is missing")
		}
		var actual contract.CapabilityDescriptor
		if err := capGuard(func() error { actual = c.Descriptor(); return nil }); err != nil {
			return err
		}
		if !descriptorsEqual(actual, d) {
			return capConfig("builtin descriptor differs from implementation")
		}
		if _, ok := s.options.ConfigSchemas[d.ConfigSchemaDigest]; !ok {
			return capConfig("configuration schema is not installed for capability " + d.ID + " (" + d.ConfigSchemaDigest + ")")
		}
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].ID < ds[j].ID })
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.registered = ds
	s.mu.Unlock()
	return nil
}
func descriptorsEqual(a, b contract.CapabilityDescriptor) bool {
	ds := cloneDescriptors([]contract.CapabilityDescriptor{a, b})
	for _, d := range ds {
		for _, list := range [][]string{d.Requires, d.Optional, d.Consumes, d.Emits, d.Conflicts} {
			sort.Strings(list)
		}
	}
	return reflect.DeepEqual(ds[0], ds[1])
}
func (s *BuiltinScheduler) snapshot() []contract.CapabilityDescriptor {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneDescriptors(s.registered)
}
func capConfig(message string) error {
	return common.NewError(common.ErrorCFGSchemaInvalid, message, nil, nil)
}
func capGuard(f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &localTaskFailure{common.NewError(common.ErrorStoreIO, "builtin callback panicked", nil, nil)}
		}
	}()
	return f()
}

var _ Scheduler = (*BuiltinScheduler)(nil)
