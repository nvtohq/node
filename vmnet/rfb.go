package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// The host's remote desktop (Virtualization's own VNC server, which the
// app runs; see HostDesktop there) ends the whole app, machine and all,
// when a viewer sends SetEncodings without the DesktopSize pseudo-encoding:
// it stops on an internal assertion ("It is unclear if we can support
// clients that don't support this pseudo encoding"). A viewer that sends
// no SetEncodings at all is fine. So no viewer talks to it directly: each
// connection passes through here, and every SetEncodings is made to
// include DesktopSize. The display's size does not change, so a viewer
// that does not know DesktopSize is not sent one in practice.
//
// Only the viewer's half of RFB is read; the server's is copied as it is.
// A message this does not know the length of ends the connection: passing
// it on unread would lose track of where the next one starts. It knows the
// messages of the core protocol and the extensions a viewer such as noVNC
// (the console's remote desktop in a browser) sends once the server says
// it supports them. The one extension whose messages cannot be told apart
// without following the server's half, ExtendedMouseButtons (a
// PointerEvent one byte longer, marked by a bit that otherwise means the
// eighth button), is taken out of every SetEncodings, so it is never
// turned on.

// encodingDesktopSize is a variable, not a constant, so that it can be
// converted to the unsigned number it is sent as.
var (
	encodingDesktopSize          int32 = -223
	encodingExtendedMouseButtons int32 = -316
)

// serverLinger is how long the connection to the server stays open after
// its viewer has gone. The server also ends the whole app when a viewer's
// connection closes while the machine's display is being torn down and made
// again, as when the guest restarts its user space or logs out: not then,
// but at the next viewer's connection (in -[_VZVirtualMachineAccessor
// addAccessorObserver:], as for a second server). A viewer that reaches the
// machine through the guest (the browser's, over SSH into it) loses its
// connection exactly then. Closed after the display has settled, the same
// connection does no harm (tried on macOS 27.2, node 0.1.24: a restart of
// the guest's user space takes well under a minute). Nothing is sent on it
// meanwhile, so the server sends nothing either.
var serverLinger = 2 * time.Minute

// desktopGate keeps viewers off the host's remote desktop while the
// machine's network is held (the app's SIGUSR1), as the held network keeps
// SSH off. The app no longer stops the desktop itself for a hold: giving
// the machine to a new VNC server after stopping one ends the whole app.
type desktopGate struct {
	mu    sync.Mutex
	held  bool
	conns map[net.Conn]struct{}
}

// hold holds or lets go; holding cuts off every viewer connected.
func (g *desktopGate) hold(held bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = held
	if held {
		for c := range g.conns {
			c.Close()
		}
	}
}

// admit records a viewer's connection, or refuses it while held.
func (g *desktopGate) admit(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held {
		return false
	}
	if g.conns == nil {
		g.conns = map[net.Conn]struct{}{}
	}
	g.conns[c] = struct{}{}
	return true
}

func (g *desktopGate) done(c net.Conn) {
	g.mu.Lock()
	delete(g.conns, c)
	g.mu.Unlock()
}

// serveHostDesktop joins each connection accepted on ln with a new one to
// target, the host's remote desktop, through filterViewer, until ctx ends.
// gate, if not nil, keeps viewers out while the network is held.
// With jpeg, a viewer that knows Tight is sent JPEG (tight.go).
// jpeg lets a viewer that knows Tight be sent JPEG (tight.go).
func serveHostDesktop(ctx context.Context, ln net.Listener, target string, gate *desktopGate, jpeg bool) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("remote desktop: %v", err)
			}
			return
		}
		go func() {
			defer c.Close()
			if gate != nil {
				if !gate.admit(c) {
					return
				}
				defer gate.done(c)
			}
			h, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", target)
			if err != nil {
				log.Printf("remote desktop: %v", err)
				return
			}
			// The connection to the server outlives the viewer's by
			// serverLinger (see there), unless the machine is stopping.
			defer func() {
				go func() {
					t := time.NewTimer(serverLinger)
					defer t.Stop()
					select {
					case <-t.C:
					case <-ctx.Done():
					}
					h.Close()
				}()
			}()
			done := make(chan struct{}, 2)
			s := newDesktopSession(jpeg)
			go func() {
				if err := filterViewerFor(h, c, s); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					log.Printf("remote desktop: viewer cut off: %v", err)
				}
				done <- struct{}{}
			}()
			go func() {
				if err := serverToViewer(c, h, s); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					log.Printf("remote desktop: server's half stopped: %v", err)
				}
				done <- struct{}{}
			}()
			select {
			case <-done:
			case <-ctx.Done():
			}
		}()
	}
}

// filterViewer copies what a viewer sends from src to the server at dst,
// message by message, adding DesktopSize to each SetEncodings without it.
func filterViewer(dst io.Writer, src io.Reader) error { return filterViewerFor(dst, src, nil) }

// filterViewerFor is filterViewer for a session (nil for none) that may
// turn the server's Raw into Tight JPEG for the viewer (tight.go): it
// decides which at the first SetEncodings, holds a SetPixelFormat sent
// before then, and while transcoding asks the server for Raw only.
func filterViewerFor(dst io.Writer, src io.Reader, s *desktopSession) error {
	if s != nil {
		// A viewer gone before choosing lets the server's half go on.
		defer s.decide(false)
	}
	r := bufio.NewReader(src)
	pass := func(n int) error {
		_, err := io.CopyN(dst, r, int64(n))
		return err
	}
	// The handshake: the viewer's version, its choice of security type
	// (not sent by RFB 3.3, where the server decides), the 16-byte answer
	// to VNC authentication, the only type the server offers, and
	// ClientInit.
	version := make([]byte, 12)
	if _, err := io.ReadFull(r, version); err != nil {
		return err
	}
	if _, err := dst.Write(version); err != nil {
		return err
	}
	handshake := 16 + 1
	if string(version) != "RFB 003.003\n" {
		handshake++
	}
	if err := pass(handshake); err != nil {
		return err
	}
	for {
		kind, err := r.ReadByte()
		if err != nil {
			return err
		}
		switch kind {
		case 0: // SetPixelFormat
			if s == nil {
				err = passWith(dst, r, kind, 19)
				break
			}
			b := make([]byte, 20)
			b[0] = kind
			if _, err = io.ReadFull(r, b[1:]); err != nil {
				return err
			}
			switch {
			case !s.isDecided():
				s.heldPixel = b
			case !s.transcode:
				_, err = dst.Write(b)
			default:
				// The server keeps its own format; a cursor is sent on in
				// this one.
				vf := readPixelFormat(b[4:])
				s.viewerFormat.Store(&vf)
			}
		case 2: // SetEncodings
			err = setEncodings(dst, r, s)
		case 3: // FramebufferUpdateRequest
			if s != nil && !s.isDecided() {
				if err = s.passThrough(dst); err != nil {
					return err
				}
			}
			err = passWith(dst, r, kind, 9)
		case 4: // KeyEvent
			err = passWith(dst, r, kind, 7)
		case 5: // PointerEvent
			err = passWith(dst, r, kind, 5)
		case 6: // ClientCutText
			var head [7]byte
			if _, err = io.ReadFull(r, head[:]); err != nil {
				return err
			}
			// A negative length is the Extended Clipboard extension's:
			// its absolute value is the length.
			n := int64(int32(binary.BigEndian.Uint32(head[3:])))
			if n < 0 {
				n = -n
			}
			if n > 1<<24 {
				return fmt.Errorf("clipboard text of %d bytes", n)
			}
			if _, err = dst.Write(append([]byte{kind}, head[:]...)); err == nil {
				_, err = io.CopyN(dst, r, n)
			}
		case 150: // EnableContinuousUpdates
			err = passWith(dst, r, kind, 9)
		case 248: // ClientFence: padding, flags, and up to 64 bytes
			var head [8]byte
			if _, err = io.ReadFull(r, head[:]); err != nil {
				return err
			}
			if head[7] > 64 {
				return fmt.Errorf("fence of %d bytes", head[7])
			}
			if _, err = dst.Write(append([]byte{kind}, head[:]...)); err == nil {
				_, err = io.CopyN(dst, r, int64(head[7]))
			}
		case 250: // xvp
			err = passWith(dst, r, kind, 3)
		case 251: // SetDesktopSize: a 16-byte entry for each screen
			var head [7]byte
			if _, err = io.ReadFull(r, head[:]); err != nil {
				return err
			}
			if _, err = dst.Write(append([]byte{kind}, head[:]...)); err == nil {
				_, err = io.CopyN(dst, r, 16*int64(head[5]))
			}
		case 255: // QEMU: only its extended key event (subtype 0)
			var sub byte
			if sub, err = r.ReadByte(); err != nil {
				return err
			}
			if sub != 0 {
				return fmt.Errorf("unknown QEMU message %d", sub)
			}
			b := make([]byte, 12)
			b[0], b[1] = kind, sub
			if _, err = io.ReadFull(r, b[2:]); err == nil {
				_, err = dst.Write(b)
			}
		default:
			return fmt.Errorf("unknown message type %d", kind)
		}
		if err != nil {
			return err
		}
	}
}

func passWith(dst io.Writer, r io.Reader, kind byte, n int) error {
	b := make([]byte, 1+n)
	b[0] = kind
	if _, err := io.ReadFull(r, b[1:]); err != nil {
		return err
	}
	_, err := dst.Write(b)
	return err
}

func setEncodings(dst io.Writer, r io.Reader, s *desktopSession) error {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(head[1:]))
	list := make([]byte, 4*n)
	if _, err := io.ReadFull(r, list); err != nil {
		return err
	}
	if s != nil {
		asked := make([]int32, n)
		for i := range asked {
			asked[i] = int32(binary.BigEndian.Uint32(list[4*i:]))
		}
		tight, cursors, quality := viewerEncodings(asked)
		if !s.isDecided() {
			if tight && s.jpeg && s.serverOK.Load() {
				if held := s.heldPixel; held != nil {
					vf := readPixelFormat(held[4:])
					s.viewerFormat.Store(&vf)
				}
				s.heldPixel = nil
				s.decide(true)
			} else if err := s.passThrough(dst); err != nil {
				return err
			}
		}
		if s.transcode {
			s.quality.Store(quality)
			s.cursors.Store(&cursors)
			_, err := dst.Write(rawEncodings(cursors))
			return err
		}
	}
	has := false
	kept := list[:0]
	for i := 0; i < n; i++ {
		e := int32(binary.BigEndian.Uint32(list[4*i:]))
		if e == encodingExtendedMouseButtons {
			continue
		}
		if e == encodingDesktopSize {
			has = true
		}
		kept = binary.BigEndian.AppendUint32(kept, uint32(e))
	}
	if !has {
		kept = binary.BigEndian.AppendUint32(kept, uint32(encodingDesktopSize))
	}
	msg := []byte{2, 0, 0, 0}
	binary.BigEndian.PutUint16(msg[2:], uint16(len(kept)/4))
	_, err := dst.Write(append(msg, kept...))
	return err
}
