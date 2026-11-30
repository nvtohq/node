package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"sync"
	"sync/atomic"
)

// The host's remote desktop server speaks only Raw, Zlib and ZRLE, which
// are lossless: a photo or a web page full of images costs megabytes a
// screen, too slow for a browser on an ordinary line. A viewer that knows
// Tight (noVNC does) is sent JPEG instead: the server is asked for Raw
// rectangles, which cost nothing on the loopback interface, and each is
// encoded here as a Tight JPEG rectangle. A viewer that does not know Tight
// gets the server's own encodings, passed through as before.
//
// Which it is gets decided at the viewer's first SetEncodings (or its first
// FramebufferUpdateRequest, if it sends no SetEncodings: then pass
// through). Until then the server's handshake is copied, and its messages
// wait.

const (
	encodingRaw   int32 = 0
	encodingTight int32 = 7
	// encodingCursor is the Cursor pseudo-encoding: the pointer's shape,
	// which the viewer draws itself. The host's server sends it and does
	// not draw the pointer into the frame, so without it a viewer shows
	// none.
	encodingCursor int32 = -239
	// encodingVMwareCursor is VMware's cursor pseudo-encoding, which noVNC
	// prefers: a type byte, a padding byte, then AND and XOR images in the
	// viewer's pixel format (type 0) or RGBA (type 1).
	encodingVMwareCursor int32 = 0x574d5664
	// Tight JPEG quality levels, -32 (0, lowest) to -23 (9, best).
	encodingQualityLowest int32 = -32
	encodingQualityBest   int32 = -23
	// tightJPEG is the Tight compression control byte of a JPEG rectangle.
	tightJPEG = 0x90
	// tightMaxLength is the most a Tight compact length can say.
	tightMaxLength = 1<<22 - 1
	// defaultQuality is the JPEG quality for a viewer that names no level.
	defaultQuality = 75
)

// desktopSession is what the two directions of one viewer's connection
// share.
type desktopSession struct {
	// jpeg allows transcoding at all.
	jpeg    bool
	once    sync.Once
	decided chan struct{}
	// transcode is set before decided is closed and never changes after.
	transcode bool
	// quality is the JPEG quality, which a later SetEncodings may change.
	quality atomic.Int32
	// cursors are the cursor pseudo-encodings the viewer asked for, in
	// its order, passed on to the server.
	cursors atomic.Pointer[[]int32]
	// viewerFormat is the pixel format the viewer last asked for (nil for
	// none: the server's), which a cursor's pixels are sent in.
	viewerFormat atomic.Pointer[pixelFormat]
	// serverOK is set when the server's pixel format can be read as Raw
	// here (true colour, 16 or 32 bits a pixel); without it, pass through.
	serverOK atomic.Bool
	// heldPixel is a SetPixelFormat that came before the decision: sent
	// on when passing through, dropped when transcoding (the server keeps
	// its own format, which this reads; JPEG does not depend on the
	// viewer's).
	heldPixel []byte
}

func newDesktopSession(jpeg bool) *desktopSession {
	s := &desktopSession{jpeg: jpeg, decided: make(chan struct{})}
	s.quality.Store(defaultQuality)
	return s
}

func (s *desktopSession) decide(transcode bool) {
	s.once.Do(func() {
		s.transcode = transcode
		close(s.decided)
	})
}

func (s *desktopSession) isDecided() bool {
	select {
	case <-s.decided:
		return true
	default:
		return false
	}
}

// passThrough decides to pass the server's encodings through, sending on a
// SetPixelFormat held until now.
func (s *desktopSession) passThrough(dst io.Writer) error {
	held := s.heldPixel
	s.heldPixel = nil
	s.decide(false)
	if held != nil {
		_, err := dst.Write(held)
		return err
	}
	return nil
}

// jpegQuality maps a Tight quality level, 0 to 9, to a JPEG quality.
func jpegQuality(level int32) int32 {
	return []int32{15, 25, 35, 45, 55, 65, 75, 82, 90, 95}[level]
}

// viewerEncodings reads what a SetEncodings list asks: whether the viewer
// knows Tight, and the JPEG quality it wants (defaultQuality for none).
func viewerEncodings(list []int32) (tight bool, cursors []int32, quality int32) {
	quality = defaultQuality
	for _, e := range list {
		switch {
		case e == encodingTight:
			tight = true
		case e == encodingCursor || e == encodingVMwareCursor:
			cursors = append(cursors, e)
		case e >= encodingQualityLowest && e <= encodingQualityBest:
			quality = jpegQuality(e - encodingQualityLowest)
		}
	}
	return tight, cursors, quality
}

// rawEncodings is the SetEncodings sent to the server when transcoding:
// Raw, DesktopSize, and the cursor encodings the viewer asked for.
func rawEncodings(cursors []int32) []byte {
	list := append([]int32{encodingRaw, encodingDesktopSize}, cursors...)
	msg := []byte{2, 0, 0, byte(len(list))}
	for _, e := range list {
		msg = binary.BigEndian.AppendUint32(msg, uint32(e))
	}
	return msg
}

// pixelFormat is RFB's PIXEL_FORMAT, the server's.
type pixelFormat struct {
	bpp                    int
	bigEndian, trueColour  bool
	rMax, gMax, bMax       uint32
	rShift, gShift, bShift uint
}

func readPixelFormat(b []byte) pixelFormat {
	return pixelFormat{
		bpp: int(b[0]), bigEndian: b[2] != 0, trueColour: b[3] != 0,
		rMax: uint32(binary.BigEndian.Uint16(b[4:])), gMax: uint32(binary.BigEndian.Uint16(b[6:])), bMax: uint32(binary.BigEndian.Uint16(b[8:])),
		rShift: uint(b[10]), gShift: uint(b[11]), bShift: uint(b[12]),
	}
}

func (p pixelFormat) usable() bool {
	return p.trueColour && (p.bpp == 32 || p.bpp == 16) && p.rMax > 0 && p.gMax > 0 && p.bMax > 0
}

// rgb reads the pixel at the start of b.
func (p pixelFormat) rgb(b []byte) (r, g, bl uint8) {
	var v uint32
	switch {
	case p.bpp == 32 && p.bigEndian:
		v = binary.BigEndian.Uint32(b)
	case p.bpp == 32:
		v = binary.LittleEndian.Uint32(b)
	case p.bigEndian:
		v = uint32(binary.BigEndian.Uint16(b))
	default:
		v = uint32(binary.LittleEndian.Uint16(b))
	}
	scale := func(x, max uint32) uint8 { return uint8(x * 255 / max) }
	return scale(v>>p.rShift&p.rMax, p.rMax), scale(v>>p.gShift&p.gMax, p.gMax), scale(v>>p.bShift&p.bMax, p.bMax)
}

// put writes a pixel at the start of b.
func (p pixelFormat) put(b []byte, r, g, bl uint8) {
	v := uint32(r)*p.rMax/255<<p.rShift | uint32(g)*p.gMax/255<<p.gShift | uint32(bl)*p.bMax/255<<p.bShift
	switch {
	case p.bpp == 32 && p.bigEndian:
		binary.BigEndian.PutUint32(b, v)
	case p.bpp == 32:
		binary.LittleEndian.PutUint32(b, v)
	case p.bigEndian:
		binary.BigEndian.PutUint16(b, uint16(v))
	default:
		binary.LittleEndian.PutUint16(b, uint16(v))
	}
}

// convert rewrites n pixels from format p to format to.
func (p pixelFormat) convert(data []byte, n int, to pixelFormat) []byte {
	if p == to {
		return data
	}
	from, size := p.bpp/8, to.bpp/8
	out := make([]byte, n*size)
	for i := 0; i < n && (i+1)*from <= len(data); i++ {
		r, g, b := p.rgb(data[i*from:])
		to.put(out[i*size:], r, g, b)
	}
	return out
}

// image reads w×h pixels of Raw data in this format.
func (p pixelFormat) image(data []byte, w, h int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	n := p.bpp / 8
	scale := func(v, max uint32) uint8 {
		if max == 255 {
			return uint8(v)
		}
		return uint8(v * 255 / max)
	}
	for i, o := 0, 0; i+n <= len(data) && o+3 < len(img.Pix); i, o = i+n, o+4 {
		var v uint32
		switch {
		case n == 4 && p.bigEndian:
			v = binary.BigEndian.Uint32(data[i:])
		case n == 4:
			v = binary.LittleEndian.Uint32(data[i:])
		case p.bigEndian:
			v = uint32(binary.BigEndian.Uint16(data[i:]))
		default:
			v = uint32(binary.LittleEndian.Uint16(data[i:]))
		}
		img.Pix[o] = scale(v>>p.rShift&p.rMax, p.rMax)
		img.Pix[o+1] = scale(v>>p.gShift&p.gMax, p.gMax)
		img.Pix[o+2] = scale(v>>p.bShift&p.bMax, p.bMax)
		img.Pix[o+3] = 0xff
	}
	return img
}

// compactLength is Tight's 1 to 3 byte length.
func compactLength(n int) []byte {
	b := []byte{byte(n & 0x7f)}
	if n > 0x7f {
		b[0] |= 0x80
		b = append(b, byte(n>>7&0x7f))
		if n > 0x3fff {
			b[1] |= 0x80
			b = append(b, byte(n>>14&0xff))
		}
	}
	return b
}

// tightRect encodes a Raw rectangle's pixels as a Tight JPEG rectangle's
// body (after its header): the control byte, the length, the JPEG.
func tightRect(p pixelFormat, data []byte, w, h int, quality int32) ([]byte, error) {
	img := p.image(data, w, h)
	for q := int(quality); ; q = q * 2 / 3 {
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: max(q, 1)}); err != nil {
			return nil, err
		}
		if buf.Len() <= tightMaxLength {
			return append(append([]byte{tightJPEG}, compactLength(buf.Len())...), buf.Bytes()...), nil
		}
		if q <= 1 {
			return nil, fmt.Errorf("a %d×%d rectangle does not fit a Tight JPEG", w, h)
		}
	}
}

// serverToViewer copies the server's half of RFB from src to the viewer at
// dst: the handshake as it is, then, once the viewer has chosen, its
// messages as they are or with Raw rectangles made Tight JPEG.
func serverToViewer(dst io.Writer, src io.Reader, s *desktopSession) error {
	r := bufio.NewReaderSize(src, 1<<16)
	copyN := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		_, err := dst.Write(b)
		return b, err
	}
	passRest := func() error {
		_, err := io.Copy(dst, r)
		return err
	}
	version, err := copyN(12)
	if err != nil {
		return err
	}
	// Security: only VNC authentication (2) is followed; anything else is
	// passed through unread, as before.
	if string(version) == "RFB 003.003\n" {
		t, err := copyN(4)
		if err != nil {
			return err
		}
		if binary.BigEndian.Uint32(t) != 2 {
			return passRest()
		}
	} else {
		count, err := copyN(1)
		if err != nil {
			return err
		}
		types, err := copyN(int(count[0]))
		if err != nil {
			return err
		}
		if len(types) != 1 || types[0] != 2 {
			return passRest()
		}
	}
	if _, err := copyN(16); err != nil { // the challenge
		return err
	}
	result, err := copyN(4)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint32(result) != 0 {
		return passRest() // refused; a reason may follow
	}
	// Known before the viewer, which waits for ServerInit, can choose.
	init := make([]byte, 24)
	if _, err := io.ReadFull(r, init); err != nil {
		return err
	}
	pf := readPixelFormat(init[4:20])
	s.serverOK.Store(pf.usable())
	if _, err := dst.Write(init); err != nil {
		return err
	}
	if _, err := copyN(int(binary.BigEndian.Uint32(init[20:24]))); err != nil { // the name
		return err
	}
	<-s.decided
	if !s.transcode {
		return passRest()
	}
	return transcode(dst, r, pf, s)
}

// transcode passes the server's messages on, each Raw rectangle of a
// FramebufferUpdate as a Tight JPEG one. The server was asked for Raw and
// DesktopSize only.
func transcode(dst io.Writer, r *bufio.Reader, pf pixelFormat, s *desktopSession) error {
	bytesPerPixel := pf.bpp / 8
	for {
		kind, err := r.ReadByte()
		if err != nil {
			return err
		}
		var out []byte
		switch kind {
		case 0: // FramebufferUpdate
			var head [3]byte
			if _, err := io.ReadFull(r, head[:]); err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(head[1:]))
			out = append([]byte{kind}, head[:]...)
			for i := 0; i < n; i++ {
				var rh [12]byte
				if _, err := io.ReadFull(r, rh[:]); err != nil {
					return err
				}
				w, h := int(binary.BigEndian.Uint16(rh[4:])), int(binary.BigEndian.Uint16(rh[6:]))
				switch enc := int32(binary.BigEndian.Uint32(rh[8:])); enc {
				case encodingRaw:
					data := make([]byte, w*h*bytesPerPixel)
					if _, err := io.ReadFull(r, data); err != nil {
						return err
					}
					if w == 0 || h == 0 {
						out = append(out, rh[:]...)
						continue
					}
					body, err := tightRect(pf, data, w, h, s.quality.Load())
					if err != nil {
						return err
					}
					binary.BigEndian.PutUint32(rh[8:], uint32(encodingTight))
					out = append(append(out, rh[:]...), body...)
				case encodingDesktopSize:
					out = append(out, rh[:]...)
				case encodingCursor:
					// The shape's pixels, in the server's format, then a
					// bitmask, a row of whole bytes per row.
					pixels := make([]byte, w*h*bytesPerPixel)
					mask := make([]byte, (w+7)/8*h)
					if _, err := io.ReadFull(r, pixels); err != nil {
						return err
					}
					if _, err := io.ReadFull(r, mask); err != nil {
						return err
					}
					if vf := s.viewerFormat.Load(); vf != nil && vf.usable() {
						pixels = pf.convert(pixels, w*h, *vf)
					}
					out = append(append(append(out, rh[:]...), pixels...), mask...)
				case encodingVMwareCursor:
					var kind [2]byte
					if _, err := io.ReadFull(r, kind[:]); err != nil {
						return err
					}
					out = append(append(out, rh[:]...), kind[:]...)
					switch kind[0] {
					case 0: // AND and XOR images in the server's format
						for range 2 {
							img := make([]byte, w*h*bytesPerPixel)
							if _, err := io.ReadFull(r, img); err != nil {
								return err
							}
							if vf := s.viewerFormat.Load(); vf != nil && vf.usable() {
								img = pf.convert(img, w*h, *vf)
							}
							out = append(out, img...)
						}
					case 1: // RGBA, whatever the formats
						img := make([]byte, w*h*4)
						if _, err := io.ReadFull(r, img); err != nil {
							return err
						}
						out = append(out, img...)
					default:
						return fmt.Errorf("unknown VMware cursor type %d", kind[0])
					}
				default:
					return fmt.Errorf("server sent encoding %d, which was not asked for", enc)
				}
			}
		case 1: // SetColourMapEntries
			var head [5]byte
			if _, err := io.ReadFull(r, head[:]); err != nil {
				return err
			}
			rest := make([]byte, 6*int(binary.BigEndian.Uint16(head[3:])))
			if _, err := io.ReadFull(r, rest); err != nil {
				return err
			}
			out = append(append([]byte{kind}, head[:]...), rest...)
		case 2: // Bell
			out = []byte{kind}
		case 3: // ServerCutText
			var head [7]byte
			if _, err := io.ReadFull(r, head[:]); err != nil {
				return err
			}
			n := int64(int32(binary.BigEndian.Uint32(head[3:])))
			if n < 0 {
				n = -n
			}
			if n > 1<<24 {
				return fmt.Errorf("clipboard text of %d bytes", n)
			}
			rest := make([]byte, n)
			if _, err := io.ReadFull(r, rest); err != nil {
				return err
			}
			out = append(append([]byte{kind}, head[:]...), rest...)
		default:
			return fmt.Errorf("unknown server message type %d", kind)
		}
		if _, err := dst.Write(out); err != nil {
			return err
		}
	}
}
