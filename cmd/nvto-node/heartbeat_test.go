package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHeartbeatRemeasure(t *testing.T) {
	for _, c := range []struct {
		body string
		want bool
	}{
		{`{"status":"active","lease":null}`, false},
		{`{"status":"active","lease":null,"remeasure":true}`, true},
	} {
		var res heartbeatResponse
		if err := json.Unmarshal([]byte(c.body), &res); err != nil {
			t.Fatalf("%s: %v", c.body, err)
		}
		if res.Remeasure != c.want {
			t.Errorf("%s: remeasure = %v, want %v", c.body, res.Remeasure, c.want)
		}
	}
}

func TestHeartbeatUpdate(t *testing.T) {
	var res heartbeatResponse
	if err := json.Unmarshal([]byte(`{"status":"active","lease":null,"update":{"min_version":"0.1.28","urgent":true}}`), &res); err != nil {
		t.Fatal(err)
	}
	if res.Update == nil || res.Update.MinVersion != "0.1.28" || !res.Update.Urgent {
		t.Errorf("update = %+v", res.Update)
	}
	res = heartbeatResponse{}
	if err := json.Unmarshal([]byte(`{"status":"active","lease":null}`), &res); err != nil || res.Update != nil {
		t.Errorf("no update asked: %+v %v", res.Update, err)
	}
}

func TestMachineTorrent(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Nothing to tell, and nothing wrong.
	for _, path := range []string{
		"",
		filepath.Join(dir, "missing.json"),
		write("empty-days.json", `{"since":"2026-12-06T08:00:00Z","torrent_days":{}}`),
		write("no-days.json", `{"since":"2026-12-06T08:00:00Z"}`),
	} {
		got, err := machineTorrent(path)
		if got != nil || err != nil {
			t.Errorf("%q: %v, %v", path, got, err)
		}
	}
	if got, err := machineTorrent(write("bad.json", `{"since":`)); got != nil || err == nil {
		t.Errorf("unparseable: %v, %v", got, err)
	}

	got, err := machineTorrent(write("stats.json", `{"since":"2026-12-06T08:00:00Z","torrent_days":{"2026-12-06":123,"2026-12-07":4}}`))
	if err != nil {
		t.Fatal(err)
	}
	// As the platform receives it, inside the heartbeat's status.
	b, err := json.Marshal(map[string]any{"status": map[string]any{"torrent": got}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"status":{"torrent":{"days":{"2026-12-06":123,"2026-12-07":4},"since":"2026-12-06T08:00:00Z"}}}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}
