package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"image/jpeg"
	"io"
	"net"
	"testing"
	"time"
)

func TestCompactLength(t *testing.T) {
	for n, want := range map[int][]byte{
		0: {0}, 0x7f: {0x7f}, 0x80: {0x80, 0x01}, 0x3fff: {0xff, 0x7f}, 0x4000: {0x80, 0x80, 0x01}, tightMaxLength: {0xff, 0xff, 0xff},
	} {
		if got := compactLength(n); !bytes.Equal(got, want) {
			t.Errorf("compactLength(%#x) = % x, want % x", n, got, want)
		}
	}
}

// serverFormat is a common 32-bit format: little-endian, red in bits 16-23.
var serverFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}

// rawPixels is w×h pixels of one colour in serverFormat.
func rawPixels(w, h int, r, g, b byte) []byte {
	px := []byte{b, g, r, 0}
	return bytes.Repeat(px, w*h)
}

// fakeServer plays the host's desktop server: an RFB 3.8 handshake with VNC
// authentication, then it records what it is sent and sends frames.
type fakeServer struct {
	conn     net.Conn
	received chan []byte
}

func startFakeServer(t *testing.T, conn net.Conn) *fakeServer {
	f := &fakeServer{conn: conn, received: make(chan []byte, 16)}
	go func() {
		conn.Write([]byte("RFB 003.008\n"))
		conn.Write([]byte{1, 2})                   // VNC authentication only
		conn.Write(bytes.Repeat([]byte{0x11}, 16)) // challenge
		conn.Write([]byte{0, 0, 0, 0})             // OK
		init := []byte{0, 4, 0, 2}                 // 4×2
		init = append(init, serverFormat...)       // pixel format
		init = append(init, 0, 0, 0, 2, 'v', 'm')  // name
		conn.Write(init)
		r := bufio.NewReader(conn)
		io.ReadFull(r, make([]byte, 12+1+16+1)) // version, type, answer, ClientInit
		for {
			kind, err := r.ReadByte()
			if err != nil {
				return
			}
			var msg []byte
			switch kind {
			case 0:
				msg = make([]byte, 19)
			case 2:
				head := make([]byte, 3)
				io.ReadFull(r, head)
				msg = append(head, make([]byte, 4*int(binary.BigEndian.Uint16(head[1:])))...)
				io.ReadFull(r, msg[3:])
				f.received <- append([]byte{kind}, msg...)
				continue
			case 3:
				msg = make([]byte, 9)
			default:
				t.Errorf("server got message %d", kind)
				return
			}
			io.ReadFull(r, msg)
			f.received <- append([]byte{kind}, msg...)
		}
	}()
	return f
}

// viewer connects through the filter to a fake server, sends the handshake
// and msgs, and returns its end and the server.
func viewer(t *testing.T, msgs ...[]byte) (*bufio.Reader, *fakeServer) {
	t.Helper()
	viewerEnd, filterFront := net.Pipe()
	filterBack, serverEnd := net.Pipe()
	t.Cleanup(func() { viewerEnd.Close(); filterFront.Close(); filterBack.Close(); serverEnd.Close() })
	srv := startFakeServer(t, serverEnd)
	s := newDesktopSession(true)
	go filterViewerFor(filterBack, filterFront, s)
	go serverToViewer(filterFront, filterBack, s)
	r := bufio.NewReader(viewerEnd)
	go viewerEnd.Write(handshake("RFB 003.008\n"))
	// The server's handshake and ServerInit reach the viewer unchanged;
	// a viewer sends its messages after ServerInit.
	if _, err := io.ReadFull(r, make([]byte, 12+2+16+4+24+2)); err != nil {
		t.Fatal(err)
	}
	go func() {
		for _, m := range msgs {
			viewerEnd.Write(m)
		}
	}()
	return r, srv
}

func next(t *testing.T, srv *fakeServer) []byte {
	t.Helper()
	select {
	case m := <-srv.received:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("the server got nothing")
		return nil
	}
}

func TestTightViewerGetsJPEG(t *testing.T) {
	pixel := append([]byte{0, 0, 0, 0}, make([]byte, 16)...)
	request := []byte{3, 0, 0, 0, 0, 0, 0, 4, 0, 2}
	r, srv := viewer(t, pixel, encodings(encodingTight, encodingDesktopSize, encodingQualityLowest+8), request)

	// The server is asked for Raw and DesktopSize only, and never sees the
	// viewer's pixel format.
	if got := next(t, srv); !bytes.Equal(got, rawEncodings()) {
		t.Fatalf("server asked for % x", got)
	}
	if got := next(t, srv); !bytes.Equal(got, request) {
		t.Fatalf("server got % x, want the update request", got)
	}
	update := []byte{0, 0, 0, 2}
	update = append(update, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0) // Raw 4×2 at 0,0
	update = append(update, rawPixels(4, 2, 200, 30, 30)...)
	update = append(update, 0, 0, 0, 0, 0, 8, 0, 4, 0xff, 0xff, 0xff, 0x21) // DesktopSize 8×4
	srv.conn.Write(update)

	head := make([]byte, 4+12+1)
	if _, err := io.ReadFull(r, head); err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint16(head[2:]); n != 2 {
		t.Fatalf("%d rectangles", n)
	}
	if enc := int32(binary.BigEndian.Uint32(head[12:])); enc != encodingTight || head[16] != tightJPEG {
		t.Fatalf("rectangle encoding %d, control %#x", enc, head[16])
	}
	n, err := tightLength(r)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		t.Fatal(err)
	}
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 4 || b.Dy() != 2 {
		t.Fatalf("JPEG of %v", b)
	}
	cr, cg, cb, _ := img.At(1, 1).RGBA()
	if cr>>8 < 170 || cg>>8 > 70 || cb>>8 > 70 {
		t.Errorf("colour %d,%d,%d, want about 200,30,30", cr>>8, cg>>8, cb>>8)
	}
	size := make([]byte, 12)
	if _, err := io.ReadFull(r, size); err != nil {
		t.Fatal(err)
	}
	if int32(binary.BigEndian.Uint32(size[8:])) != encodingDesktopSize {
		t.Errorf("DesktopSize became % x", size)
	}
}

func TestViewerWithoutTightPassesThrough(t *testing.T) {
	pixel := append([]byte{0, 0, 0, 0}, make([]byte, 16)...)
	request := []byte{3, 0, 0, 0, 0, 0, 0, 4, 0, 2}
	r, srv := viewer(t, pixel, encodings(16, encodingDesktopSize), request) // ZRLE

	// The held pixel format goes first, then the encodings as asked.
	if got := next(t, srv); !bytes.Equal(got, pixel) {
		t.Fatalf("server got % x first, want the pixel format", got)
	}
	if got := next(t, srv); !bytes.Equal(got, encodings(16, encodingDesktopSize)) {
		t.Fatalf("server asked for % x", got)
	}
	next(t, srv)
	frame := []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 16, 0, 0, 0, 3, 1, 2, 3}
	srv.conn.Write(frame)
	got := make([]byte, len(frame))
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, frame) {
		t.Errorf("viewer got % x, want the server's bytes unchanged", got)
	}
}

// tightLength reads a Tight compact length.
func tightLength(r io.ByteReader) (int, error) {
	n := 0
	for i := 0; i < 3; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		if i == 2 {
			return n | int(b)<<14, nil
		}
		n |= int(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return n, nil
		}
	}
	return n, nil
}
