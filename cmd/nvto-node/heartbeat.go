package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

type heartbeatLease struct {
	ID      string    `json:"id"`
	EndsAt  time.Time `json:"ends_at"`
	SSHKeys []string  `json:"ssh_keys"`
}

type heartbeatResponse struct {
	Status string
	Lease  *heartbeatLease
	// What the rented machine's internet traffic may use; nil when the
	// platform gives no limit (the line is not measured yet).
	Bandwidth *machineBandwidth
	// Remeasure is the platform asking for the link to be measured now
	// rather than at the next scheduled probe.
	Remeasure bool
	// Update is the platform asking for the app to update now: this
	// release is older than its minimum, raised for a security fix.
	Update *updateRequest
}

type updateRequest struct {
	MinVersion string `json:"min_version"`
	Urgent     bool   `json:"urgent"`
}

type machineBandwidth struct {
	UpMbps   float64 `json:"up_mbps,omitempty"`
	DownMbps float64 `json:"down_mbps,omitempty"`
}

// Missing fields are not an idle confirmation: treating a partial reply as
// lease:null would destroy the renter's disk. Only explicit null means idle.
func (r *heartbeatResponse) UnmarshalJSON(data []byte) error {
	var wire struct {
		Status    string            `json:"status"`
		Lease     json.RawMessage   `json:"lease"`
		Bandwidth *machineBandwidth `json:"machine_bandwidth"`
		Remeasure bool              `json:"remeasure"`
		Update    *updateRequest    `json:"update"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Status == "" || len(wire.Lease) == 0 {
		return errors.New("incomplete heartbeat response")
	}
	var lease *heartbeatLease
	if err := json.Unmarshal(wire.Lease, &lease); err != nil {
		return err
	}
	if lease != nil && (lease.ID == "" || lease.EndsAt.IsZero()) {
		return errors.New("incomplete heartbeat lease")
	}
	r.Status, r.Lease, r.Bandwidth, r.Remeasure, r.Update = wire.Status, lease, wire.Bandwidth, wire.Remeasure, wire.Update
	return nil
}

// machineTorrent reads the stats file the machine's network helper writes
// (vmnet/stats.go) into what the heartbeat tells the platform about
// BitTorrent the machine tried: {"since": ..., "days": {day: frames}}. nil
// when there is nothing to tell: no file given, none written yet (nothing
// was dropped) or no days in it. An error only for a file that is there but
// cannot be read or parsed.
func machineTorrent(path string) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Since       string            `json:"since"`
		TorrentDays map[string]uint64 `json:"torrent_days"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(f.TorrentDays) == 0 {
		return nil, nil
	}
	return map[string]any{"since": f.Since, "days": f.TorrentDays}, nil
}
