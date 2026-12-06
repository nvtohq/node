package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// withPayload builds a frame of proto carrying payload, with the IP total
// length set and a few bytes of Ethernet padding after it.
func withPayload(proto byte, dport uint16, payload []byte) []byte {
	hdr := 8
	if proto == protoTCP {
		hdr = 20
	}
	f := packet(guestIP, 51413, "203.0.113.9", dport, proto, 14+20+hdr+len(payload)+6)
	ip := f[14:]
	binary.BigEndian.PutUint16(ip[2:], uint16(20+hdr+len(payload)))
	if proto == protoTCP {
		ip[20+12] = 5 << 4
		ip[20+13] = tcpACK | 0x08
	}
	copy(ip[20+hdr:], payload)
	return f
}

func utp(payload []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x01 // ST_DATA, version 1
	return append(h, payload...)
}

func TestBitTorrentRecognised(t *testing.T) {
	handshake := append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...)
	connect := append(append([]byte{}, udpTrackerMagic...), 0, 0, 0, 0, 1, 2, 3, 4)
	for _, c := range []struct {
		name  string
		frame []byte
		want  string
	}{
		{"TCP handshake", withPayload(protoTCP, 6881, handshake), torrentHandshake},
		{"uTP handshake", withPayload(protoUDP, 6881, utp(handshake)), torrentHandshake},
		{"DHT ping", withPayload(protoUDP, 6881, []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")), torrentDHT},
		{"DHT get_peers", withPayload(protoUDP, 6881, []byte("d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe")), torrentDHT},
		{"DHT reply", withPayload(protoUDP, 6881, []byte("d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re")), torrentDHT},
		{"UDP tracker", withPayload(protoUDP, 1337, connect), torrentTracker},
		{"HTTP tracker", withPayload(protoTCP, 80, []byte("GET /announce?info_hash=%12%34&peer_id=-qB4650-abcdefghijkl&port=6881 HTTP/1.1\r\nHost: tracker.example\r\n\r\n")), torrentTracker},
	} {
		if got := bitTorrent(c.frame); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOtherTrafficIsNotBitTorrent(t *testing.T) {
	for _, c := range []struct {
		name  string
		frame []byte
	}{
		{"TLS ClientHello", withPayload(protoTCP, 443, []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01})},
		{"HTTP GET", withPayload(protoTCP, 80, []byte("GET /search?q=info_hash%3D HTTP/1.1\r\nHost: example.com\r\n\r\n"))},
		{"handshake not at the start", withPayload(protoTCP, 443, append([]byte("xx"), []byte("\x13BitTorrent protocol")...))},
		{"a page about BitTorrent", withPayload(protoTCP, 80, []byte("HTTP/1.1 200 OK\r\n\r\n\x13BitTorrent protocol"))},
		{"DNS query", withPayload(protoUDP, 53, []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1})},
		{"QUIC", withPayload(protoUDP, 443, append([]byte{0xc3, 0, 0, 0, 1}, make([]byte, 1200)...))},
		{"bencode that is not KRPC", withPayload(protoUDP, 9000, []byte("d4:name5:hello4:sizei42ee"))},
		{"a datagram starting with d", withPayload(protoUDP, 9000, []byte("data that happens to end in e"))},
		{"a SYN", tcpFrame(guestIP, 50000, "203.0.113.9", 6881, tcpSYN)},
		{"too short", []byte{1, 2, 3}},
	} {
		if got := bitTorrent(c.frame); got != "" {
			t.Errorf("%s: recognised as %q", c.name, got)
		}
	}
}

// A swarm's frames are dropped quietly, before the abuse watch: a DHT
// crawl reaching thousands of hosts is not cut off for fan-out, and other
// traffic still goes.
func TestBitTorrentDroppedQuietly(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	gw := netip.MustParseAddr(gatewayIP)
	guard := newAbuseGuard(gw.As4(), nil)
	c := &filteredConn{Conn: a, guestNet: mustCIDR(subnet), home: knownHome(), gateway: gw, abuse: guard}
	out := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			out <- append([]byte(nil), buf[:n]...)
		}
	}()
	ping := []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
	for i := range 3000 {
		f := withPayload(protoUDP, 6881, ping)
		d := netip.MustParseAddr(host(i)).As4()
		copy(f[14+16:], d[:])
		b.Write(f)
	}
	normal := withPayload(protoTCP, 443, []byte{0x16, 0x03, 0x01})
	b.Write(normal)
	select {
	case got := <-out:
		if bitTorrent(got) != "" || len(got) != len(normal) {
			t.Errorf("let through %d bytes, a BitTorrent frame", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("other traffic stopped")
	}
	if guard.isTripped() {
		t.Error("cut off for abuse")
	}
	if n := c.torrent.total()[torrentDHT]; n != 3000 {
		t.Errorf("%d DHT frames counted", n)
	}
}
