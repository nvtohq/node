package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeWorker is the probe Worker's protocol without its signatures.
type fakeWorker struct {
	parts int // 0 for a Worker from before parts
	size  int64
	// fail is how many times to refuse part 1; slow holds parts back from
	// the given one on until the client gives up.
	fail int
	slow int

	mu    sync.Mutex
	conns map[string]bool
	got   map[string]int // direction -> parts proven at the end
	whole int
}

func (f *fakeWorker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	part, _ := strconv.Atoi(q.Get("part"))
	tail := strings.Repeat("t", 32)
	switch {
	case r.URL.Path == "/begin":
		json.NewEncoder(w).Encode(map[string]any{"stamp": "s", "bytes": f.size, "parts": f.parts, "part_bytes": f.size})
	case r.URL.Path == "/done" && q.Has("dir"):
		var body struct{ Parts []partProof }
		json.NewDecoder(r.Body).Decode(&body)
		seen := map[int]bool{}
		for _, p := range body.Parts {
			if (q.Get("dir") == "up" && p.MAC == "m"+strconv.Itoa(p.Part)) || p.Tail != "" {
				seen[p.Part] = true
			}
		}
		f.got[q.Get("dir")] = len(seen)
		json.NewEncoder(w).Encode(map[string]any{q.Get("dir") + "link_mbps": 100})
	case r.URL.Path == "/done":
		f.whole++
		io.WriteString(w, `{"downlink_mbps":10}`)
	case r.URL.Path == "/upload" || r.URL.Path == "/download":
		if q.Has("part") {
			f.conns[r.RemoteAddr] = true
			if part == 1 && f.fail > 0 {
				f.fail--
				http.Error(w, "no", http.StatusBadGateway)
				return
			}
			if f.slow > 0 && part >= f.slow {
				f.mu.Unlock()
				io.Copy(io.Discard, r.Body)
				<-r.Context().Done()
				f.mu.Lock()
				return
			}
		}
		if r.Method == "PUT" {
			if n, _ := io.Copy(io.Discard, r.Body); n != f.size {
				http.Error(w, "size", http.StatusBadRequest)
				return
			}
			if !q.Has("part") {
				f.whole++
			}
			json.NewEncoder(w).Encode(map[string]any{"part": part, "end": 1, "mac": "m" + strconv.Itoa(part), "uplink_mbps": 10})
			return
		}
		io.WriteString(w, strings.Repeat("x", int(f.size)-32)+tail)
	}
}

func startWorker(t *testing.T, f *fakeWorker) string {
	f.conns, f.got = map[string]bool{}, map[string]int{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestProbeInParts(t *testing.T) {
	f := &fakeWorker{parts: 16, size: 100_000, fail: 1} // one failure is retried
	got, err := probeWorker(context.Background(), probeTicket{Ticket: "t", ProbeURL: startWorker(t, f)})
	if err != nil || got != "uplink 100.0 Mbps, downlink 100.0 Mbps" {
		t.Fatalf("%q, %v", got, err)
	}
	if f.got["up"] != 16 || f.got["down"] != 16 || f.whole != 0 {
		t.Errorf("proven parts %v, whole transfers %d", f.got, f.whole)
	}
	if len(f.conns) < 2 || len(f.conns) > probeStreams {
		t.Errorf("parts came over %d connections", len(f.conns))
	}
}

func TestProbeOlderWorker(t *testing.T) {
	f := &fakeWorker{size: 100_000}
	got, err := probeWorker(context.Background(), probeTicket{Ticket: "t", ProbeURL: startWorker(t, f)})
	if err != nil || got != "uplink 10.0 Mbps, downlink 10.0 Mbps" || f.whole != 2 {
		t.Fatalf("%q, %v, %d whole transfers", got, err, f.whole)
	}
}

func TestProbePartFailing(t *testing.T) {
	f := &fakeWorker{parts: 16, size: 100_000, fail: 2}
	if got, err := probeWorker(context.Background(), probeTicket{Ticket: "t", ProbeURL: startWorker(t, f)}); err == nil {
		t.Fatalf("a broken transfer was measured: %q", got)
	}
	if len(f.got) != 0 {
		t.Errorf("a broken transfer was reported: %v", f.got)
	}
}

func TestProbeSlowLink(t *testing.T) {
	old := probePartsTime
	probePartsTime = 500 * time.Millisecond
	defer func() { probePartsTime = old }()
	f := &fakeWorker{parts: 16, size: 1000, slow: 4}
	if _, err := probeWorker(context.Background(), probeTicket{Ticket: "t", ProbeURL: startWorker(t, f)}); err != nil {
		t.Fatal(err)
	}
	if f.got["up"] != 4 || f.got["down"] != 4 {
		t.Errorf("measured on %v parts, want the 4 that arrived", f.got)
	}
}
