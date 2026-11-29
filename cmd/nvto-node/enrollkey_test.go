package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestEnrollKeyIsMadeOnceAndKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	if _, ok, err := loadEnrollKey(dir); ok || err != nil {
		t.Fatalf("before: %v %v", ok, err)
	}
	var wg sync.WaitGroup
	keys := make([]string, 8)
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			priv, err := enrollKey(dir)
			if err != nil {
				t.Error(err)
				return
			}
			keys[i] = string(priv.Seed())
		}()
	}
	wg.Wait()
	for _, k := range keys {
		if k != keys[0] || k == "" {
			t.Fatal("not the same key each time")
		}
	}
	priv, ok, err := loadEnrollKey(dir)
	if !ok || err != nil || string(priv.Seed()) != keys[0] {
		t.Fatalf("loaded: %v %v", ok, err)
	}
	fi, err := os.Stat(enrollKeyPath(dir))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", fi.Mode(), err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
	os.WriteFile(enrollKeyPath(dir), []byte(`{"private_key":"short"}`), 0o600)
	if _, _, err := loadEnrollKey(dir); err == nil {
		t.Error("a corrupt key was read")
	}
	if _, err := enrollKey(dir); err == nil {
		t.Error("a corrupt key was replaced silently")
	}
}
