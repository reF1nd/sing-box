//go:build with_ebpf && (linux || android)

package ebpf

import "iter"

// inlineMap avoids allocating a Go map for the common one-destination UDP
// session. It is protected by the owning session lock, like a regular map.
type inlineMap[K comparable, V any] struct {
	firstKey   K
	firstValue V
	hasFirst   bool
	rest       map[K]V
}

func (m *inlineMap[K, V]) get(key K) (V, bool) {
	if m.hasFirst && m.firstKey == key {
		return m.firstValue, true
	}
	value, loaded := m.rest[key]
	return value, loaded
}

func (m *inlineMap[K, V]) set(key K, value V) {
	if m.hasFirst && m.firstKey == key {
		m.firstValue = value
		return
	}
	if _, loaded := m.rest[key]; loaded || m.hasFirst {
		if m.rest == nil {
			m.rest = make(map[K]V)
		}
		m.rest[key] = value
		return
	}
	m.firstKey, m.firstValue, m.hasFirst = key, value, true
}

func (m *inlineMap[K, V]) remove(key K) {
	if m.hasFirst && m.firstKey == key {
		var keyZero K
		var valueZero V
		m.firstKey, m.firstValue, m.hasFirst = keyZero, valueZero, false
		return
	}
	delete(m.rest, key)
}

func (m *inlineMap[K, V]) len() int {
	if m.hasFirst {
		return len(m.rest) + 1
	}
	return len(m.rest)
}

func (m *inlineMap[K, V]) all() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		if m.hasFirst && !yield(m.firstKey, m.firstValue) {
			return
		}
		for key, value := range m.rest {
			if !yield(key, value) {
				return
			}
		}
	}
}

func (m *inlineMap[K, V]) clear() { *m = inlineMap[K, V]{} }
