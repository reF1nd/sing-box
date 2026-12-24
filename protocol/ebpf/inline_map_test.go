//go:build with_ebpf && (linux || android)

package ebpf

import (
	"maps"
	"testing"
)

func TestInlineMapMatchesAGoMap(t *testing.T) {
	var subject inlineMap[int, string]
	reference := map[int]string{}
	check := func(step string) {
		t.Helper()
		if subject.len() != len(reference) {
			t.Fatalf("%s: len %d, want %d", step, subject.len(), len(reference))
		}
		got := maps.Collect(subject.all())
		if !maps.Equal(got, reference) {
			t.Fatalf("%s: entries %v, want %v", step, got, reference)
		}
		for key, want := range reference {
			if value, loaded := subject.get(key); !loaded || value != want {
				t.Fatalf("%s: get(%d) = %q %v, want %q", step, key, value, loaded, want)
			}
		}
		if _, loaded := subject.get(-1); loaded {
			t.Fatalf("%s: found a key never set", step)
		}
	}
	operations := []struct {
		set    bool
		key    int
		value  string
		reason string
	}{
		{true, 1, "a", "first entry inline"},
		{true, 1, "b", "update inline"},
		{true, 2, "c", "second entry"},
		{true, 3, "d", "third entry"},
		{false, 1, "", "remove inline"},
		{true, 2, "e", "update a spilled entry while inline is empty"},
		{true, 4, "f", "new entry fills inline"},
		{false, 3, "", "remove spilled"},
		{false, 4, "", "remove inline again"},
		{false, 2, "", "remove last"},
		{true, 5, "g", "reuse after emptying"},
	}
	for _, operation := range operations {
		if operation.set {
			subject.set(operation.key, operation.value)
			reference[operation.key] = operation.value
		} else {
			subject.remove(operation.key)
			delete(reference, operation.key)
		}
		check(operation.reason)
	}
	subject.clear()
	clear(reference)
	check("clear")
}

func TestInlineMapAllowsUpdatesWhileRanging(t *testing.T) {
	var subject inlineMap[int, int]
	for key := range 5 {
		subject.set(key, key)
	}
	for key, value := range subject.all() {
		subject.set(key, value*10)
	}
	for key := range 5 {
		if value, _ := subject.get(key); value != key*10 {
			t.Fatalf("key %d = %d after updating while ranging", key, value)
		}
	}
}

func TestInlineMapSingleEntryDoesNotAllocate(t *testing.T) {
	allocations := testing.AllocsPerRun(100, func() {
		var subject inlineMap[int, [64]byte]
		subject.set(1, [64]byte{})
		_, _ = subject.get(1)
		subject.remove(1)
	})
	if allocations != 0 {
		t.Fatalf("a single entry allocated %v times", allocations)
	}
}
