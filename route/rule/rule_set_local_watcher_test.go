package rule

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func renameAtomicForTest(t *testing.T, tmp, dst string) {
	t.Helper()
	err := os.Rename(tmp, dst)
	if err != nil && runtime.GOOS == "windows" {
		// Windows rejects renaming over a file currently open for reading by a concurrent reload.
		for range 200 {
			time.Sleep(5 * time.Millisecond)
			if err = os.Rename(tmp, dst); err == nil {
				return
			}
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuleSetUpdaterWatchesUnreferencedLocalRuleSet(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	fileA := filepath.Join(dirA, "rules.json")
	fileB := filepath.Join(dirB, "rules.json")

	writeRules := func(path string, domains ...string) {
		t.Helper()
		content := `{"version":3,"rules":[{"domain":[`
		for i, d := range domains {
			if i > 0 {
				content += ","
			}
			content += `"` + d + `"`
		}
		content += `]}]}`
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		renameAtomicForTest(t, tmp, path)
	}

	writeRules(fileA, "one.example")
	writeRules(fileB, "b.example")

	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("rule-set")
	rsA1, err := NewLocalRuleSet(ctx, logger, "a1", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   fileA,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet a1: %v", err)
	}
	rsA2, err := NewLocalRuleSet(ctx, logger, "a2", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   fileA,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet a2: %v", err)
	}
	rsB, err := NewLocalRuleSet(ctx, logger, "b1", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   fileB,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet b1: %v", err)
	}

	// Keep a1 unreferenced (refs == 0), reference a2 (refs == 1).
	rsA2.IncRef()
	rsA1.Cleanup()
	if rsA1.RuleCount() != 1 {
		t.Fatalf("initial a1 RuleCount = %d, want 1", rsA1.RuleCount())
	}
	if len(rsA1.loadContent().rules) != 0 {
		t.Fatalf("expected unreferenced a1 rules cleared after Cleanup")
	}

	updater := NewRuleSetUpdater(ctx, logger, []adapter.RuleSet{rsA1, rsA2, rsB})
	if updater == nil {
		t.Fatal("expected non-nil RuleSetUpdater")
	}
	updater.Start()
	defer updater.Close()

	time.Sleep(150 * time.Millisecond)
	writeRules(fileA, "one.example", "two.example", "three.example")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rsA1.RuleCount() == 3 && rsA2.RuleCount() == 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rsA1.RuleCount() != 3 || rsA2.RuleCount() != 3 {
		t.Fatalf("fanout reload failed: a1=%d, a2=%d, want 3", rsA1.RuleCount(), rsA2.RuleCount())
	}
	if len(rsA1.loadContent().rules) != 0 {
		t.Fatalf("expected unreferenced a1 content cleaned up after reload, got %d rules", len(rsA1.loadContent().rules))
	}
	if len(rsA2.loadContent().rules) == 0 {
		t.Fatal("expected referenced a2 content kept after reload")
	}
	if rsB.RuleCount() != 1 {
		t.Fatalf("b1 unexpectedly changed: RuleCount=%d, want 1", rsB.RuleCount())
	}

	if err := updater.Close(); err != nil {
		t.Fatalf("updater.Close: %v", err)
	}
	writeRules(fileB, "b1.example", "b2.example")
	time.Sleep(300 * time.Millisecond)
	if rsB.RuleCount() != 1 {
		t.Fatalf("b1 reloaded after Close: RuleCount=%d, want 1", rsB.RuleCount())
	}
}

func TestRuleSetUpdaterCatchesPreStartToStartReplacement(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "rules.json")

	writeRules := func(content string, modTime time.Time) {
		t.Helper()
		tmp := filePath + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(tmp, modTime, modTime); err != nil {
			t.Fatal(err)
		}
		renameAtomicForTest(t, tmp, filePath)
	}

	t1 := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	t2 := time.Now().Truncate(time.Second)
	writeRules(`{"version":3,"rules":[{"domain":["old.example"]}]}`, t1)

	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("rule-set")
	referenced, err := NewLocalRuleSet(ctx, logger, "referenced", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   filePath,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet referenced: %v", err)
	}
	unreferenced, err := NewLocalRuleSet(ctx, logger, "unreferenced", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   filePath,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet unreferenced: %v", err)
	}

	referenced.IncRef()
	if err := referenced.StartContext(ctx, nil); err != nil {
		t.Fatalf("StartContext referenced: %v", err)
	}
	if err := unreferenced.StartContext(ctx, nil); err != nil {
		t.Fatalf("StartContext unreferenced: %v", err)
	}
	unreferenced.Cleanup()

	// Replace the file between PreStart (New/StartContext) and Start (RuleSetUpdater.Start).
	writeRules(`{"version":3,"rules":[{"domain":["new1.example","new2.example"]}]}`, t2)

	updater := NewRuleSetUpdater(ctx, logger, []adapter.RuleSet{referenced, unreferenced})
	if updater == nil {
		t.Fatal("expected non-nil RuleSetUpdater")
	}
	updater.Start()
	defer updater.Close()

	if !referenced.Match(&adapter.InboundContext{Domain: "new1.example"}) {
		t.Fatal("expected referenced rule-set to match new1.example after Start")
	}
	if referenced.Match(&adapter.InboundContext{Domain: "old.example"}) {
		t.Fatal("expected referenced rule-set to stop matching old.example after Start")
	}
	if got := unreferenced.RuleCount(); got != 2 {
		t.Fatalf("unreferenced RuleCount = %d, want 2", got)
	}
	if !unreferenced.UpdatedTime().Equal(t2) {
		t.Fatalf("unreferenced UpdatedTime = %v, want %v", unreferenced.UpdatedTime(), t2)
	}
	if len(unreferenced.loadContent().rules) != 0 {
		t.Fatalf("expected unreferenced rule-set content cleaned up, got %d rules", len(unreferenced.loadContent().rules))
	}

	// Same bytes with newer mtime must refresh UpdatedTime while keeping unreferenced content empty.
	t3 := t2.Add(5 * time.Second)
	writeRules(`{"version":3,"rules":[{"domain":["new1.example","new2.example"]}]}`, t3)
	unreferenced.reloadIfChanged()
	if !unreferenced.UpdatedTime().Equal(t3) {
		t.Fatalf("unreferenced UpdatedTime after same-content touch = %v, want %v", unreferenced.UpdatedTime(), t3)
	}
	if len(unreferenced.loadContent().rules) != 0 {
		t.Fatalf("expected unreferenced content still empty after same-content reloadIfChanged")
	}
}

func TestLocalRuleSetSerializesReloadIfChangedAndUpdateOnce(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "rules.json")

	writeAtomic := func(content string) {
		t.Helper()
		tmp := filePath + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		renameAtomicForTest(t, tmp, filePath)
	}

	var largeB strings.Builder
	largeB.WriteString(`{"version":3,"rules":[{"domain":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			largeB.WriteByte(',')
		}
		fmt.Fprintf(&largeB, `"b%d.example"`, i)
	}
	largeB.WriteString(`]}]}`)
	contentB := largeB.String()
	contentC := `{"version":3,"rules":[{"domain":["c.example"]}]}`

	writeAtomic(`{"version":3,"rules":[{"domain":["a.example"]}]}`)
	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("rule-set")
	rs, err := NewLocalRuleSet(ctx, logger, "serialized", option.RuleSet{
		Type:   C.RuleSetTypeLocal,
		Format: C.RuleSetFormatSource,
		Path:   filePath,
	})
	if err != nil {
		t.Fatalf("NewLocalRuleSet: %v", err)
	}
	rs.IncRef()

	for round := 0; round < 5; round++ {
		writeAtomic(contentB)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs.reloadIfChanged()
		}()
		writeAtomic(contentC)
		rs.updateOnce()
		wg.Wait()
		if !rs.Match(&adapter.InboundContext{Domain: "c.example"}) {
			t.Fatalf("round %d: expected c.example to match after serialized reloads", round)
		}
		if rs.Match(&adapter.InboundContext{Domain: "b0.example"}) {
			t.Fatalf("round %d: stale b0.example overwrote c.example", round)
		}
	}
}
