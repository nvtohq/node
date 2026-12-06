package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestTorrentDays(t *testing.T) {
	var l torrentLog
	if d, v := l.days(); len(d) != 0 || v != 0 {
		t.Fatalf("before any frame: %v, version %d", d, v)
	}
	day := func(s string, h int) time.Time {
		d, _ := time.Parse(time.DateOnly, s)
		return d.Add(time.Duration(h) * time.Hour)
	}
	l.note(torrentDHT, day("2026-12-04", 1))
	l.note(torrentHandshake, day("2026-12-04", 23))
	// The UTC day counts, not the local one: 23:30 in UTC-5 is the next
	// day in UTC.
	l.note(torrentTracker, time.Date(2026, 12, 4, 23, 30, 0, 0, time.FixedZone("EST", -5*3600)))
	l.note(torrentDHT, day("2026-12-06", 0))
	got, v := l.days()
	want := map[string]uint64{"2026-12-04": 2, "2026-12-05": 1, "2026-12-06": 1}
	if !reflect.DeepEqual(got, want) || v != 4 {
		t.Errorf("got %v version %d, want %v version 4", got, v, want)
	}
	// A fourth day pushes out the oldest.
	l.note(torrentDHT, day("2026-12-07", 0))
	l.note(torrentDHT, day("2026-12-07", 1))
	got, _ = l.days()
	want = map[string]uint64{"2026-12-05": 1, "2026-12-06": 1, "2026-12-07": 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after a fourth day: %v, want %v", got, want)
	}
	// A clock set back to a day already gone does not push out a newer one.
	l.note(torrentDHT, day("2026-12-01", 0))
	if got, _ = l.days(); !reflect.DeepEqual(got, want) {
		t.Errorf("after a day gone: %v, want %v", got, want)
	}
	// The totals by kind are as before.
	if tot := l.total(); tot[torrentDHT] != 5 || tot[torrentHandshake] != 1 || tot[torrentTracker] != 1 {
		t.Errorf("totals %v", tot)
	}
	// The copy is a copy.
	got["2026-12-07"] = 99
	if again, _ := l.days(); again["2026-12-07"] != 2 {
		t.Error("days handed out its own map")
	}
}

func readStats(t *testing.T, path string) (since string, days map[string]uint64) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Since       string            `json:"since"`
		TorrentDays map[string]uint64 `json:"torrent_days"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return f.Since, f.TorrentDays
}

func TestStatsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network-stats.json")
	started := time.Date(2026, 12, 6, 9, 0, 0, 0, time.FixedZone("CET", 3600))
	s := newStatsFile(path, started)
	var l torrentLog

	// Nothing dropped: no file.
	s.flush(&l)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a file before any frame was dropped: %v", err)
	}

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	l.note(torrentDHT, now)
	l.note(torrentDHT, now)
	s.flush(&l)
	since, days := readStats(t, path)
	if since != "2026-12-06T08:00:00Z" {
		t.Errorf("since %q", since)
	}
	if !reflect.DeepEqual(days, map[string]uint64{"2026-12-06": 2}) {
		t.Errorf("days %v", days)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}

	// Unchanged: not written again. Removing the file shows it.
	os.Remove(path)
	s.flush(&l)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("written again with nothing changed")
	}
	l.note(torrentTracker, now)
	s.flush(&l)
	if _, days = readStats(t, path); days["2026-12-06"] != 3 {
		t.Errorf("days %v", days)
	}

	// No temporary files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("%d files in the directory", len(entries))
	}
}

func TestStatsFileUnwritable(t *testing.T) {
	s := newStatsFile(filepath.Join(t.TempDir(), "missing", "stats.json"), time.Now())
	var l torrentLog
	l.note(torrentDHT, time.Now())
	s.flush(&l)
	if s.written != 0 || !s.failed {
		t.Errorf("written %d failed %v", s.written, s.failed)
	}
}

func TestWriteStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	s := newStatsFile(path, time.Now())
	var l torrentLog
	tick, stop, done := make(chan time.Time), make(chan struct{}), make(chan struct{})
	go func() {
		writeStats(s, &l, tick, stop)
		close(done)
	}()

	// Frames between ticks are written only at the tick.
	l.note(torrentDHT, time.Now())
	time.Sleep(20 * time.Millisecond)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("written before a tick")
	}
	tick <- time.Now()
	tick <- time.Now() // the first tick's flush is done once this is taken
	if _, days := readStats(t, path); sum(days) != 1 {
		t.Errorf("after a tick: %v", days)
	}

	// What came after the last tick is written on the way out.
	l.note(torrentDHT, time.Now())
	close(stop)
	<-done
	if _, days := readStats(t, path); sum(days) != 2 {
		t.Errorf("after stopping: %v", days)
	}
}

func sum(m map[string]uint64) (n uint64) {
	for _, v := range m {
		n += v
	}
	return n
}
