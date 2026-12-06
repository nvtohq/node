package main

import (
	"bytes"
	"encoding/binary"
	"log"
	"sync"
	"time"
)

// BitTorrent.
//
// File sharing over BitTorrent is the commonest reason a home line gets a
// complaint: rights holders join swarms, note the addresses in them and
// write to the provider, who writes to the owner. A rented machine shares
// the owner's address, so what it can be recognised doing in a swarm is
// dropped here, quietly: the machine is not cut off. The helper's log keeps
// how many frames of each kind were dropped, so that an owner who gets a
// complaint can tell whether a machine tried; and how many were dropped on
// each day goes to the platform, through the stats file (stats.go) that the
// node's heartbeat reads, so that it can warn a renter who keeps trying and
// stop one who will not.
//
// Recognised, from what the machine sends:
//
//   - the peer handshake, "\x13BitTorrent protocol", at the start of a TCP
//     segment or of a uTP packet's payload;
//   - the DHT, bencoded KRPC queries and replies over UDP, which is how
//     clients find peers without a tracker;
//   - a UDP tracker's connect request, with its fixed protocol number;
//   - an HTTP tracker's announce, a GET carrying info_hash and peer_id.
//
// Clients that encrypt the peer protocol and use HTTPS trackers are not
// recognised. With the DHT, UDP trackers and plain handshakes gone they find
// and keep far fewer peers, but some still connect; this lowers the chance of
// a complaint, it does not remove it. Local peer discovery uses multicast,
// which policy.go refuses already.
//
// Frames are only matched against these patterns; nothing of their content
// is kept, logged or reported, nor where they were going: only how many.

const (
	torrentHandshake = "handshake"
	torrentDHT       = "dht"
	torrentTracker   = "tracker"
)

var (
	btProtocol = []byte("\x13BitTorrent protocol")
	// The protocol number of a UDP tracker's connect request (BEP 15).
	udpTrackerMagic = []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}
	krpcID          = []byte("2:id20:")
)

// bitTorrent returns the kind of BitTorrent traffic an IPv4 frame the
// machine sends is, or "" for none.
func bitTorrent(frame []byte) string {
	if len(frame) < 14+20 || binary.BigEndian.Uint16(frame[12:14]) != etherIPv4 {
		return ""
	}
	ip := frame[14:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || len(ip) < ihl || binary.BigEndian.Uint16(ip[6:8])&0x1fff != 0 {
		return ""
	}
	// The IP header's total length, not the frame's: a frame may be padded.
	if total := int(binary.BigEndian.Uint16(ip[2:4])); total >= ihl && total < len(ip) {
		ip = ip[:total]
	}
	t := ip[ihl:]
	switch ip[9] {
	case protoTCP:
		if len(t) < 20 {
			return ""
		}
		off := int(t[12]>>4) * 4
		if off < 20 || len(t) < off {
			return ""
		}
		return torrentTCP(t[off:])
	case protoUDP:
		if len(t) < 8 {
			return ""
		}
		return torrentUDP(t[8:])
	}
	return ""
}

func torrentTCP(p []byte) string {
	switch {
	case len(p) == 0:
		return ""
	case bytes.HasPrefix(p, btProtocol):
		return torrentHandshake
	case bytes.HasPrefix(p, []byte("GET ")):
		line := p
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		if bytes.Contains(line, []byte("info_hash=")) && bytes.Contains(line, []byte("peer_id=")) {
			return torrentTracker
		}
	}
	return ""
}

func torrentUDP(p []byte) string {
	switch {
	case len(p) >= 16 && bytes.Equal(p[:8], udpTrackerMagic) && binary.BigEndian.Uint32(p[8:12]) == 0:
		return torrentTracker
	case len(p) >= 20+len(btProtocol) && bytes.HasPrefix(p[20:], btProtocol):
		// uTP: a 20-byte header (version 1 in the low nibble), then the
		// peer protocol.
		if p[0]&0x0f == 1 {
			return torrentHandshake
		}
	case len(p) >= 2 && p[0] == 'd' && p[len(p)-1] == 'e' && isKRPC(p):
		return torrentDHT
	}
	return ""
}

// isKRPC reports whether a bencoded dictionary is a DHT query or reply:
// it has a message type ("1:y" then "1:q" or "1:r") and a node id.
func isKRPC(p []byte) bool {
	return (bytes.Contains(p, []byte("1:y1:q")) || bytes.Contains(p, []byte("1:y1:r"))) && bytes.Contains(p, krpcID)
}

// torrentLog counts the BitTorrent frames dropped, and logs the first of
// each kind in every ten minutes, so that a client retrying all day does
// not fill the log. It also counts them by UTC day, all kinds together, for
// the stats file (stats.go): only the last torrentDaysKept days, which is
// what the platform looks at, so that a helper running for weeks does not
// grow.
type torrentLog struct {
	mu     sync.Mutex
	counts map[string]uint64
	logged map[string]time.Time
	byDay  map[string]uint64
	// version goes up with every frame counted, so that the stats writer
	// can tell whether anything changed since it last wrote; 0 is nothing
	// dropped yet.
	version uint64
}

const torrentDaysKept = 3

func (l *torrentLog) note(kind string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts, l.logged, l.byDay = map[string]uint64{}, map[string]time.Time{}, map[string]uint64{}
	}
	l.counts[kind]++
	l.version++
	l.byDay[now.UTC().Format(time.DateOnly)]++
	// The keys sort as dates; past the limit, which happens only when a
	// new day begins, the oldest goes. (A clock set back to a day already
	// gone adds that day and loses it again here.)
	for len(l.byDay) > torrentDaysKept {
		oldest := ""
		for d := range l.byDay {
			if oldest == "" || d < oldest {
				oldest = d
			}
		}
		delete(l.byDay, oldest)
	}
	if now.Sub(l.logged[kind]) >= 10*time.Minute {
		l.logged[kind] = now
		log.Printf("BitTorrent: dropping %s traffic from the machine (%d frames so far)", kind, l.counts[kind])
	}
}

func (l *torrentLog) total() map[string]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range l.counts {
		out[k] = v
	}
	return out
}

// days returns a copy of the counts by day, and the version they are at.
func (l *torrentLog) days() (map[string]uint64, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]uint64, len(l.byDay))
	for k, v := range l.byDay {
		out[k] = v
	}
	return out, l.version
}
