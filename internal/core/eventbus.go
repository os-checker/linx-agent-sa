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
	"math"
	"sort"
	"sync"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const DefaultEventLimit = 64 * 1024

type EventHandler func(context.Context, contract.Event) error
type Acknowledgement struct {
	SubscriberID string
	Delivered    bool
}
type DeliveryResult struct {
	Event            contract.Event
	Acknowledgements []Acknowledgement
	Diagnostics      []contract.Diagnostic
}
type eventStream struct {
	gate     chan struct{}
	sequence uint64
}

// EventBus synchronously delivers a bounded snapshot to subscribers in ID order.
// Handlers must honor context cancellation and must not recursively publish to
// the same Job. No goroutines are abandoned to simulate handler cancellation.
type EventBus struct {
	schema      *common.SchemaValidator
	limit       int
	mu          sync.Mutex
	subscribers map[string]map[string]EventHandler
	streams     map[string]*eventStream
}
type eventDeliveryKey struct{}
type eventDelivery struct {
	bus    *EventBus
	job    string
	parent *eventDelivery
}

func NewEventBus(schema *common.SchemaValidator, limit int) (*EventBus, error) {
	if schema == nil || limit < 0 {
		return nil, evtError(common.ErrorStoreSchemaInvalid, "invalid event bus configuration", -1, nil)
	}
	if limit == 0 {
		limit = DefaultEventLimit
	}
	return &EventBus{schema: schema, limit: limit, subscribers: map[string]map[string]EventHandler{}, streams: map[string]*eventStream{}}, nil
}
func (b *EventBus) Subscribe(eventType, subscriberID string, handler EventHandler) error {
	if eventType == "" || subscriberID == "" || handler == nil {
		return evtError(common.ErrorStoreSchemaInvalid, "invalid subscription", -1, nil)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subscribers[eventType] == nil {
		b.subscribers[eventType] = map[string]EventHandler{}
	}
	if _, ok := b.subscribers[eventType][subscriberID]; ok {
		return evtError(common.ErrorStoreIDConflict, "duplicate subscription", -1, nil)
	}
	b.subscribers[eventType][subscriberID] = handler
	return nil
}
func (b *EventBus) Publish(ctx context.Context, event contract.Event) (DeliveryResult, error) {
	result := DeliveryResult{Acknowledgements: []Acknowledgement{}, Diagnostics: []contract.Diagnostic{}}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	parent, _ := ctx.Value(eventDeliveryKey{}).(*eventDelivery)
	for p := parent; p != nil; p = p.parent {
		if p.bus == b && p.job == event.JobID {
			return result, evtError(common.ErrorStoreSchemaInvalid, "recursive event delivery", -1, nil)
		}
	}
	if event.JobID == "" || event.Type == "" || event.Producer == "" {
		return result, evtError(common.ErrorStoreSchemaInvalid, "missing event identity", -1, nil)
	}
	if event.SubjectIDs == nil {
		event.SubjectIDs = []string{}
	} else {
		event.SubjectIDs = append([]string{}, event.SubjectIDs...)
	}
	sort.Strings(event.SubjectIDs)
	// Validate before decoding to preserve unknown fields and malformed JSON errors.
	if !b.schema.Validate(common.SchemaEvent, event).Valid {
		return result, evtError(common.ErrorStoreSchemaInvalid, "invalid event schema", -1, nil)
	}
	raw, err := common.CanonicalJSON(event)
	if err != nil || len(raw) > b.limit {
		return result, evtError(common.ErrorStoreSchemaInvalid, "event exceeds metadata limit or is invalid", -1, err)
	}
	original := event
	safe, err := safeObject(raw)
	if err != nil {
		return result, err
	}
	raw, err = common.CanonicalJSON(safe)
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(raw, &event); err != nil {
		return result, evtError(common.ErrorStoreSchemaInvalid, "invalid redacted event", -1, err)
	}
	if event.JobID != original.JobID || event.Type != original.Type || event.Producer != original.Producer || event.Phase != original.Phase || !sameStrings(event.SubjectIDs, original.SubjectIDs) {
		return result, schemaFailure("event routing metadata requires redaction")
	}
	b.mu.Lock()
	stream := b.streams[event.JobID]
	if stream == nil {
		stream = &eventStream{gate: make(chan struct{}, 1)}
		b.streams[event.JobID] = stream
	}
	handlers := map[string]EventHandler{}
	ids := []string{}
	for id, h := range b.subscribers[event.Type] {
		ids = append(ids, id)
		handlers[id] = h
	}
	b.mu.Unlock()
	sort.Strings(ids)
	select {
	case stream.gate <- struct{}{}:
	case <-ctx.Done():
		return result, ctx.Err()
	}
	defer func() { <-stream.gate }()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if stream.sequence == math.MaxUint64 {
		return result, evtError(common.ErrorStoreIDConflict, "event sequence exhausted", -1, nil)
	}
	event.Sequence = stream.sequence + 1
	event.ID, err = common.StableID("event", map[string]any{"job_id": event.JobID, "type": event.Type, "phase": event.Phase, "subject_ids": event.SubjectIDs, "producer": event.Producer, "sequence": event.Sequence, "summary": event.Summary})
	if err != nil {
		return result, err
	}
	raw, err = common.CanonicalJSON(event)
	if err != nil || len(raw) > b.limit || !b.schema.Validate(common.SchemaEvent, event).Valid {
		return result, evtError(common.ErrorStoreSchemaInvalid, "invalid normalized event", -1, err)
	}
	stream.sequence = event.Sequence
	result.Event = cloneEvent(event)
	ctx = context.WithValue(ctx, eventDeliveryKey{}, &eventDelivery{b, event.JobID, parent})
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		err := deliverEvent(ctx, handlers[id], cloneEvent(event))
		result.Acknowledgements = append(result.Acknowledgements, Acknowledgement{id, err == nil})
		if err != nil {
			// Never retain arbitrary callback error text, panic values or source material.
			details, _ := common.CanonicalJSON(map[string]any{"event_id": event.ID, "subscriber_id": id})
			d := contract.Diagnostic{Code: string(common.ErrorStoreIO), Level: "WARN", Phase: diagnosticPhase(event.Phase), Producer: "core.eventbus", Message: "event subscriber delivery failed", Details: details}
			safeDetails, e := safeObject(details)
			if e != nil {
				d.Details = json.RawMessage(`{}`)
			} else {
				d.Details, _ = common.CanonicalJSON(safeDetails)
			}
			// Hash the same complete redacted DTO as Committer. Event/subscriber
			// identity is retained in details, not used as a separate projection.
			diagnosticJSON, e := common.CanonicalJSON(d)
			if e != nil {
				return result, e
			}
			diagnosticObject, e := safeObject(diagnosticJSON)
			if e != nil {
				return result, e
			}
			d.ID, _, e = MutationIdentity("put_diagnostic", diagnosticObject)
			if e != nil {
				return result, e
			}
			result.Diagnostics = append(result.Diagnostics, d)
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}
func cloneEvent(e contract.Event) contract.Event {
	e.SubjectIDs = append([]string{}, e.SubjectIDs...)
	e.Summary = append(json.RawMessage{}, e.Summary...)
	return e
}
func deliverEvent(ctx context.Context, h EventHandler, e contract.Event) (err error) {
	defer func() {
		if recover() != nil {
			err = evtError(common.ErrorStoreIO, "event subscriber panicked", -1, nil)
		}
	}()
	return h(ctx, e)
}
func diagnosticPhase(p contract.Phase) contract.Phase {
	switch p {
	case contract.PhaseInput, contract.PhaseProfile, contract.PhaseFacts, contract.PhaseRisk, contract.PhaseAI, contract.PhaseAggregate, contract.PhaseReport:
		return p
	}
	return contract.PhaseReport
}

// StateEventObserver bridges the existing no-error lifecycle observer. Observe
// is required so validation/delivery failures cannot silently disappear. It may
// write a lifecycle sidecar after graph freeze; it must not mutate the Job.
type StateEventObserver struct {
	bus     *EventBus
	observe func(context.Context, DeliveryResult, error)
}

func NewStateEventObserver(bus *EventBus, observe func(context.Context, DeliveryResult, error)) (*StateEventObserver, error) {
	if bus == nil || observe == nil {
		return nil, evtError(common.ErrorStoreSchemaInvalid, "missing state event dependency", -1, nil)
	}
	return &StateEventObserver{bus, observe}, nil
}
func (a *StateEventObserver) Publish(ctx context.Context, e StateEvent) {
	summary, _ := common.CanonicalJSON(map[string]any{"previous": e.Previous, "status": e.Job.Status})
	r, err := a.bus.Publish(ctx, contract.Event{SchemaVersion: "event/v1", Type: "job.state_changed", JobID: e.Job.ID, Phase: contract.PhaseReport, Producer: "core", SubjectIDs: []string{}, Summary: summary})
	a.observe(ctx, r, err)
}

var _ StateEvents = (*StateEventObserver)(nil)

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
