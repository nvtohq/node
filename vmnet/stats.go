package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

// The stats file.
//
// How many BitTorrent frames the machine had dropped on each of the last
// few UTC days, for the node core to read on every heartbeat and pass to
// the platform, which can warn a renter who keeps trying and later freeze
// one who does not stop. A file, like the bandwidth limits the other way,
// because it is the core, not the app that runs this helper, that talks to
// the platform; the app only tells both where it is.
//
// since is when this helper started, so that the platform can tell a
// count that started again (a new helper, for a restarted machine) from
// one that went down. Only counts; nothing about what was sent or where.
// For example:
//
//	{"since":"2026-12-06T08:00:00Z","torrent_days":{"2026-12-06":123}}
//
// There is no file until the first frame is dropped, it is written at most
// once every statsEvery and only when the counts changed, and it replaces
// the last one whole, so that a reader never sees half of it.

const statsEvery = 10 * time.Second

type statsFile struct {
	path  string
	since string
	// The torrentLog version last written; 0 is none.
	written uint64
	failed  bool
}

func newStatsFile(path string, started time.Time) *statsFile {
	return &statsFile{path: path, since: started.UTC().Format(time.RFC3339)}
}

// flush writes the counts if they changed since the last write.
func (s *statsFile) flush(t *torrentLog) {
	days, version := t.days()
	if version == s.written {
		return
	}
	body, err := json.Marshal(struct {
		Since       string            `json:"since"`
		TorrentDays map[string]uint64 `json:"torrent_days"`
	}{s.since, days})
	if err == nil {
		err = writeAtomic(s.path, body)
	}
	if err != nil {
		// Tried again at the next tick; said once, not every ten seconds.
		if !s.failed {
			s.failed = true
			log.Printf("stats file: %v", err)
		}
		return
	}
	s.failed = false
	s.written = version
}

// writeAtomic replaces path with body through a temporary file in the same
// directory, which CreateTemp makes readable by this user alone.
func writeAtomic(path string, body []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// writeStats flushes on every tick, off the frame path, and once more when
// stop is closed, so that what the last seconds dropped is not lost. It
// returns when that is done.
func writeStats(s *statsFile, t *torrentLog, tick <-chan time.Time, stop <-chan struct{}) {
	for {
		select {
		case <-tick:
			s.flush(t)
		case <-stop:
			s.flush(t)
			return
		}
	}
}
