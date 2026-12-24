package dnsintel

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Default entry caps for in-memory detector state. With every table full and
// every beacon window full, the three together hold about 70 MiB of heap, which
// keeps Core inside the constitution's 200 MB target on a Raspberry Pi 4. The
// measurements are in specs/011-ingestion-integrity/plan.md and can be repeated
// with BenchmarkDetectorStateMemory.
const (
	defaultMaxBeaconPairs      = 50_000
	defaultMaxRebindingDomains = 25_000
	defaultMaxFirewallKeys     = 25_000
)

// maxStateKeyBytes bounds what one key can hold in memory. Ordinary names and
// firewall tuples are far shorter; longer keys are kept as a digest, which still
// tells them apart.
const maxStateKeyBytes = 256

func stateKey(key string) string {
	if len(key) <= maxStateKeyBytes {
		return key
	}
	digest := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// StateEvent returns event with the domain replaced by the key that the detectors
// keep it under. BeginEventState takes it to know which entries to save, so that a
// rollback also finds the entry of a very long name. Do not enrich or store it.
func StateEvent(event models.Event) models.Event {
	event.Domain = stateKey(event.Domain)
	return event
}

// stateBound keeps a detector's state map at or below a fixed number of entries
// by evicting the least recently used key. Every operation is O(1).
//
// The detector owns the map and its lock; stateBound only tracks order. Event
// rollback (event_state.go) writes to the map directly, so the bound does not
// assume that it sees every change. It remembers the last key it was asked
// about: if that key is gone by the next call, the event was rolled back, and
// the entry evicted to make room for it is put back.
//
// With repeatLimit > 0, up to that many keys used more than once are kept apart
// and evicted only after every key used once. This keeps a run of one-off keys
// from displacing entries that have built up history.
type stateBound[K comparable, V any] struct {
	state       map[K]V
	limit       int
	repeatLimit int

	nodes  map[K]*boundNode[K]
	once   boundList[K]
	repeat boundList[K]

	evictions uint64

	// The most recent use call, until settle decides whether it stood.
	last      K
	hasLast   bool
	victim    K
	victimVal V
	hasVictim bool
}

type boundNode[K comparable] struct {
	key        K
	prev, next *boundNode[K]
	repeated   bool
}

func newStateBound[K comparable, V any](state map[K]V, limit, repeatLimit int) *stateBound[K, V] {
	return &stateBound[K, V]{
		state:       state,
		limit:       limit,
		repeatLimit: repeatLimit,
		nodes:       make(map[K]*boundNode[K]),
	}
}

// use marks key as the most recently used and, when key is about to be added to
// a full map, evicts one entry first. Call it before writing the entry.
func (b *stateBound[K, V]) use(key K) {
	b.settle()
	if _, exists := b.state[key]; !exists {
		for len(b.state) >= b.limit && len(b.state) > 0 {
			b.evictOne()
		}
	}
	b.last, b.hasLast = key, true

	node, tracked := b.nodes[key]
	if !tracked {
		node = &boundNode[K]{key: key}
		b.nodes[key] = node
		b.once.pushBack(node)
		return
	}
	b.listOf(node).remove(node)
	if b.repeatLimit <= 0 {
		b.once.pushBack(node)
		return
	}
	node.repeated = true
	b.repeat.pushBack(node)
	if b.repeat.size > b.repeatLimit {
		demoted := b.repeat.front
		b.repeat.remove(demoted)
		demoted.repeated = false
		b.once.pushBack(demoted)
	}
}

// settle resolves the previous use call. It must not run while an event is
// between enrichment and commit, so read-only accessors do not call it.
func (b *stateBound[K, V]) settle() {
	if b.hasLast {
		if _, kept := b.state[b.last]; !kept {
			b.untrack(b.last)
			if b.hasVictim {
				b.reinstate()
			}
		}
	}
	var noKey K
	var noValue V
	b.last, b.hasLast = noKey, false
	b.victim, b.victimVal, b.hasVictim = noKey, noValue, false
}

// forget removes key from the map and from the order, for expiry by age.
func (b *stateBound[K, V]) forget(key K) {
	delete(b.state, key)
	b.untrack(key)
}

// oldest returns the next key to be evicted.
func (b *stateBound[K, V]) oldest() (key K, ok bool) {
	if b.once.front != nil {
		return b.once.front.key, true
	}
	if b.repeat.front != nil {
		return b.repeat.front.key, true
	}
	return key, false
}

func (b *stateBound[K, V]) evictOne() {
	key, ok := b.oldest()
	if !ok {
		// Entries the order never saw still count against the limit.
		for key = range b.state {
			break
		}
	}
	if value, present := b.state[key]; present {
		b.victim, b.victimVal, b.hasVictim = key, value, true
		b.evictions++
	}
	b.forget(key)
}

func (b *stateBound[K, V]) reinstate() {
	b.evictions--
	b.state[b.victim] = b.victimVal
	node := &boundNode[K]{key: b.victim}
	b.nodes[b.victim] = node
	b.once.pushFront(node)
}

func (b *stateBound[K, V]) untrack(key K) {
	if node, ok := b.nodes[key]; ok {
		b.listOf(node).remove(node)
		delete(b.nodes, key)
	}
}

func (b *stateBound[K, V]) listOf(node *boundNode[K]) *boundList[K] {
	if node.repeated {
		return &b.repeat
	}
	return &b.once
}

// boundList is a doubly linked list, front = least recently used.
type boundList[K comparable] struct {
	front, back *boundNode[K]
	size        int
}

func (l *boundList[K]) pushBack(n *boundNode[K]) {
	n.prev, n.next = l.back, nil
	if l.back != nil {
		l.back.next = n
	} else {
		l.front = n
	}
	l.back = n
	l.size++
}

func (l *boundList[K]) pushFront(n *boundNode[K]) {
	n.prev, n.next = nil, l.front
	if l.front != nil {
		l.front.prev = n
	} else {
		l.back = n
	}
	l.front = n
	l.size++
}

func (l *boundList[K]) remove(n *boundNode[K]) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		l.front = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		l.back = n.prev
	}
	n.prev, n.next = nil, nil
	l.size--
}
