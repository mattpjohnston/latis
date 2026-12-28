package migrate

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// EventSchemaVersion identifies the versioned NDJSON event envelope emitted by migrate and fleet.
const EventSchemaVersion = "latis-event/v1"

// EventType enumerates lifecycle events emitted on the structured NDJSON stream.
type EventType string

// Supported EventType values.
const (
	EventRunStarted       EventType = "run_started"
	EventStepStarted      EventType = "step_started"
	EventAttemptStarted   EventType = "attempt_started"
	EventCheckResult      EventType = "check_result"
	EventChallengerResult EventType = "challenger_result"
	EventReceiptWritten   EventType = "receipt_written"
	EventRolloutVerified  EventType = "rollout_verified"
	EventStepCompleted    EventType = "step_completed"
	EventRunCompleted     EventType = "run_completed"
)

// Event is one NDJSON line emitted during migrate or fleet execution.
type Event struct {
	Schema    string    `json:"schema"`
	Seq       int       `json:"seq"`
	Timestamp string    `json:"ts"`
	Event     EventType `json:"event"`
	RunID     string    `json:"run_id,omitempty"`
	Repo      string    `json:"repo,omitempty"`
	Step      string    `json:"step,omitempty"`
	Attempt   int       `json:"attempt,omitempty"`
	Payload   any       `json:"payload,omitempty"`
}

// EventEmitter writes monotonically sequenced NDJSON events to an io.Writer.
// A nil EventEmitter or nil writer is a safe no-op.
type EventEmitter struct {
	mu    sync.Mutex
	w     io.Writer
	runID string
	seq   int
	nowFn func() time.Time
}

// NewEventEmitter returns an EventEmitter writing NDJSON lines to w, or nil when w is nil.
func NewEventEmitter(w io.Writer, runID string) *EventEmitter {
	if w == nil {
		return nil
	}
	return &EventEmitter{
		w:     w,
		runID: runID,
		nowFn: time.Now,
	}
}

// Emit serializes and writes one event line. Write errors are ignored so observability
// never breaks deterministic verification or remediation execution.
func (e *EventEmitter) Emit(evType EventType, repo, step string, attempt int, payload any) {
	if e == nil || e.w == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seq++
	ev := Event{
		Schema:    EventSchemaVersion,
		Seq:       e.seq,
		Timestamp: e.nowFn().UTC().Format(time.RFC3339Nano),
		Event:     evType,
		RunID:     e.runID,
		Repo:      repo,
		Step:      step,
		Attempt:   attempt,
		Payload:   payload,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = e.w.Write(b)
}
