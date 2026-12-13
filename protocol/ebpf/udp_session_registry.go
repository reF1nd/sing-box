//go:build with_ebpf && (linux || android)

package ebpf

import "sync"

const udpSessionShardCount = 16

type udpSessionRegistry[S comparable] struct {
	shards [udpSessionShardCount]udpSessionShard[S]
}

type udpSessionShard[S comparable] struct {
	access   sync.RWMutex
	sessions map[udpSessionKey]S
}

func (r *udpSessionRegistry[S]) load(key udpSessionKey) (S, bool) {
	shard := r.shard(key)
	shard.access.RLock()
	state, loaded := shard.sessions[key]
	shard.access.RUnlock()
	return state, loaded
}

func (r *udpSessionRegistry[S]) current(key udpSessionKey, expected S) bool {
	state, loaded := r.load(key)
	return loaded && state == expected
}

func (r *udpSessionRegistry[S]) loadOrCreate(key udpSessionKey, create func() S) S {
	if state, loaded := r.load(key); loaded {
		return state
	}
	shard := r.shard(key)
	shard.access.Lock()
	defer shard.access.Unlock()
	return shard.loadOrCreateLocked(key, create)
}

func (s *udpSessionShard[S]) loadOrCreateLocked(key udpSessionKey, create func() S) S {
	if state, loaded := s.sessions[key]; loaded {
		return state
	}
	if s.sessions == nil {
		s.sessions = make(map[udpSessionKey]S)
	}
	state := create()
	s.sessions[key] = state
	return state
}

// withCurrent keeps the generation stable while apply mutates its payload.
// The registry lock must always be acquired before a payload lock.
func (r *udpSessionRegistry[S]) withCurrent(key udpSessionKey, expected S, apply func() bool) bool {
	shard := r.shard(key)
	shard.access.RLock()
	defer shard.access.RUnlock()
	if shard.sessions[key] != expected {
		return false
	}
	return apply()
}

// apply creates a missing generation and keeps it current for the duration of
// the callback. Existing sessions use a shared registry lock; only insertion
// takes the exclusive path.
func (r *udpSessionRegistry[S]) apply(key udpSessionKey, create func() S, apply func(S)) {
	shard := r.shard(key)
	shard.access.RLock()
	state, loaded := shard.sessions[key]
	if loaded {
		apply(state)
		shard.access.RUnlock()
		return
	}
	shard.access.RUnlock()
	shard.access.Lock()
	state = shard.loadOrCreateLocked(key, create)
	apply(state)
	shard.access.Unlock()
}

// claim lets the payload decide whether the current generation can be owned
// or must be replaced. onReplace runs while the registry generation is stable.
func (r *udpSessionRegistry[S]) claim(
	key udpSessionKey,
	create func() S,
	claim func(current S) (next S, replace bool),
	onReplace func(previous, next S),
) S {
	shard := r.shard(key)
	shard.access.Lock()
	defer shard.access.Unlock()
	if shard.sessions == nil {
		shard.sessions = make(map[udpSessionKey]S)
	}
	current, loaded := shard.sessions[key]
	if !loaded {
		state := create()
		shard.sessions[key] = state
		return state
	}
	next, replace := claim(current)
	if !replace {
		return current
	}
	shard.sessions[key] = next
	if onReplace != nil {
		onReplace(current, next)
	}
	return next
}

// remove serializes retirement with generation claiming. Retiring an old
// generation must not race with a claimant transferring its payload.
func (r *udpSessionRegistry[S]) remove(key udpSessionKey, expected S, retire func()) {
	shard := r.shard(key)
	shard.access.Lock()
	defer shard.access.Unlock()
	if shard.sessions[key] == expected {
		delete(shard.sessions, key)
	}
	retire()
}

func (r *udpSessionRegistry[S]) count() int {
	total := 0
	for index := range r.shards {
		shard := &r.shards[index]
		shard.access.RLock()
		total += len(shard.sessions)
		shard.access.RUnlock()
	}
	return total
}

func (r *udpSessionRegistry[S]) shard(key udpSessionKey) *udpSessionShard[S] {
	return &r.shards[shardIndexForAddrPort(key.Source, udpSessionShardCount)]
}
