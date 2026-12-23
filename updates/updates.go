package updates

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultQueueSize = 64
	DefaultRetention = 2 * time.Minute
	DefaultMaxEvents = 2048
)

// Kind identifies the change represented by a streamed event.
type Kind string

const (
	KindSnapshot Kind = "SNAPSHOT"
	KindUpdated  Kind = "UPDATED"
	KindDeleted  Kind = "DELETED"
	KindReset    Kind = "RESET"
)

// Event is one item emitted by a Hub subscription.
type Event[T any] struct {
	Kind   Kind
	Scope  string
	Item   T
	Cursor string
	seq    uint64
	at     time.Time
}

// Hub fans out bounded, cursor-resumable live updates over SSE subscriptions.
type Hub[T any] struct {
	mu        sync.Mutex
	epoch     string
	secret    []byte
	seq       uint64
	retention time.Duration
	maxEvents int
	queueSize int
	history   []Event[T]
	subs      map[uint64]*subscriber[T]
	nextSub   uint64
}

type subscriber[T any] struct {
	scope string
	ch    chan Event[T]
}

// NewHub constructs a Hub whose cursors are signed with secret.
func NewHub[T any](secret string) *Hub[T] {
	return &Hub[T]{
		epoch:     strconv.FormatInt(time.Now().UnixNano(), 36),
		secret:    []byte(secret),
		retention: DefaultRetention,
		maxEvents: DefaultMaxEvents,
		queueSize: DefaultQueueSize,
		subs:      map[uint64]*subscriber[T]{},
	}
}

// Publish appends an event for scope (e.g. an organization ID) and notifies matching subscribers.
func (h *Hub[T]) Publish(scope string, kind Kind, item T) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	h.seq++
	cursor := h.signCursor(scope, h.seq)
	ev := Event[T]{Kind: kind, Scope: scope, Item: item, Cursor: cursor, seq: h.seq, at: now}
	h.history = append(h.history, ev)
	h.pruneLocked(now)
	for id, sub := range h.subs {
		if sub.scope != "" && sub.scope != scope {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Queue overflow: close channel after best-effort RESET so client reloads cleanly.
			delete(h.subs, id)
			close(sub.ch)
		}
	}
	return cursor
}

// Cursor returns the current signed cursor for scope.
func (h *Hub[T]) Cursor(scope string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.signCursor(scope, h.seq)
}

// Subscribe opens a channel receiving events for scope after the optional cursor.
// If after is empty, emits a SNAPSHOT cursor immediately; if after is expired or invalid, emits RESET.
func (h *Hub[T]) Subscribe(ctx context.Context, scope, after string) <-chan Event[T] {
	out := make(chan Event[T], h.queueSize)
	h.mu.Lock()
	now := time.Now()
	h.pruneLocked(now)

	var replay []Event[T]
	reset := false
	if after == "" {
		replay = append(replay, Event[T]{Kind: KindSnapshot, Scope: scope, Cursor: h.signCursor(scope, h.seq)})
	} else if afterSeq, ok := h.verifyCursor(scope, after); !ok {
		reset = true
	} else if len(h.history) > 0 && afterSeq < h.history[0].seq-1 {
		reset = true
	} else if afterSeq > h.seq {
		reset = true
	} else {
		for _, ev := range h.history {
			if ev.seq > afterSeq && (scope == "" || ev.Scope == scope) {
				replay = append(replay, ev)
			}
		}
	}

	if reset {
		out <- Event[T]{Kind: KindReset, Scope: scope, Cursor: h.signCursor(scope, h.seq)}
		close(out)
		h.mu.Unlock()
		return out
	}

	internal := make(chan Event[T], h.queueSize)
	h.nextSub++
	subID := h.nextSub
	h.subs[subID] = &subscriber[T]{scope: scope, ch: internal}
	h.mu.Unlock()

	go func() {
		defer func() {
			h.mu.Lock()
			delete(h.subs, subID)
			h.mu.Unlock()
			close(out)
		}()
		for _, ev := range replay {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-internal:
				if !ok {
					select {
					case out <- Event[T]{Kind: KindReset, Scope: scope, Cursor: h.Cursor(scope)}:
					case <-ctx.Done():
					}
					return
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}

func (h *Hub[T]) pruneLocked(now time.Time) {
	cutoff := now.Add(-h.retention)
	drop := 0
	for drop < len(h.history) && (h.history[drop].at.Before(cutoff) || len(h.history)-drop > h.maxEvents) {
		drop++
	}
	if drop > 0 {
		h.history = append([]Event[T](nil), h.history[drop:]...)
	}
}

type cursorPayload struct {
	Epoch string `json:"e"`
	Scope string `json:"s"`
	Seq   uint64 `json:"n"`
}

func (h *Hub[T]) signCursor(scope string, seq uint64) string {
	raw, _ := json.Marshal(cursorPayload{Epoch: h.epoch, Scope: scope, Seq: seq})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Hub[T]) verifyCursor(scope, cursor string) (uint64, bool) {
	payload, sig, ok := strings.Cut(cursor, ".")
	if !ok || payload == "" || sig == "" {
		return 0, false
	}
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(payload))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return 0, false
	}
	var parsed cursorPayload
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, false
	}
	if parsed.Epoch != h.epoch || parsed.Scope != scope {
		return 0, false
	}
	return parsed.Seq, true
}
