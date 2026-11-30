package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestForgetRemovesOnlyTheEnrollment(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"identity.json", "overlay.json", "pretest.json", "node.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "overlay", "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := forget(dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "node.log" {
		t.Fatalf("left %v, want only node.log", entries)
	}
	if _, err := loadIdentity(dir); err == nil {
		t.Fatal("still enrolled")
	}
}

func TestUnpairVerdicts(t *testing.T) {
	answer := func(err error) poster {
		return func(context.Context, string, string, any, any) error { return err }
	}
	cases := []struct {
		name string
		err  error
		code int // 0: done
	}{
		{"done", nil, 0},
		{"already retired", &statusError{http.StatusGone, "node_retired", ""}, 0},
		{"leased", &statusError{http.StatusConflict, "node_leased", ""}, exitNodeLeased},
		{"refused", &statusError{http.StatusForbidden, "bad_signature", ""}, exitRefused},
		{"unreachable", errors.New("dial tcp: no route"), exitFailed},
	}
	for _, c := range cases {
		err := unpair(context.Background(), answer(c.err), "n")
		got := 0
		if err != nil {
			got = exitCode(err)
		}
		if got != c.code {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.code)
		}
	}
}
