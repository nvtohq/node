package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// probeStreams is how many connections a probe moves its payload over. One
// connection often gets only a fraction of a line: a Mac mini's uplink
// measured 23 Mbit/s over one and 157 over several. Renters' machines are
// held to a share of the measured speed, so a low figure slows them down.
const probeStreams = 8

// probePartsTime is how long parts may take in one direction. A link that
// has not moved them all by then is measured on those it did move.
var probePartsTime = 45 * time.Second

// probeConns is a probe's connections to the Worker, one per client: over
// HTTP/2 all the requests would share a single connection.
type probeConns struct {
	base    string
	clients []*http.Client
}

// newProbeConns opens the connections ahead of the measurement, so that the
// time to set them up is not counted.
func newProbeConns(ctx context.Context, base string) *probeConns {
	c := &probeConns{base: base}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range probeStreams {
		client := &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			// Not nil, and empty: HTTP/1.1 only.
			TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
			TLSHandshakeTimeout: 10 * time.Second,
			MaxConnsPerHost:     1,
			WriteBufferSize:     64 << 10,
			ReadBufferSize:      64 << 10,
		}}
		c.clients = append(c.clients, client)
		wg.Go(func() {
			// A failure here shows again, and is reported, in the probe.
			req, err := http.NewRequestWithContext(ctx, "GET", base+"/", nil)
			if err != nil {
				return
			}
			if res, err := client.Do(req); err == nil {
				io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
				res.Body.Close()
			}
		})
	}
	wg.Wait()
	return c
}

func (c *probeConns) close() {
	for _, client := range c.clients {
		client.CloseIdleConnections()
	}
}

// partProof shows the Worker that a part arrived: its own signed receipt
// for an uploaded part, the final bytes of a downloaded one.
type partProof struct {
	Part int    `json:"part"`
	End  int64  `json:"end,omitempty"`
	MAC  string `json:"mac,omitempty"`
	Tail string `json:"tail,omitempty"`
}

// move runs the parts over the connections and returns the proofs of those
// that finished in time. A part that fails is tried once more; failing
// again ends the probe, since a figure from a broken transfer would be low.
func (c *probeConns) move(ctx context.Context, parts int, one func(ctx context.Context, client *http.Client, part int) (partProof, error)) ([]partProof, error) {
	tctx, cancel := context.WithTimeout(ctx, probePartsTime)
	defer cancel()
	next := make(chan int, parts)
	for i := range parts {
		next <- i
	}
	close(next)
	var (
		mu     sync.Mutex
		proofs []partProof
		failed error
		wg     sync.WaitGroup
	)
	for _, client := range c.clients {
		wg.Go(func() {
			for part := range next {
				if tctx.Err() != nil {
					return
				}
				p, err := one(tctx, client, part)
				if err != nil && tctx.Err() == nil {
					p, err = one(tctx, client, part)
				}
				mu.Lock()
				if err == nil {
					proofs = append(proofs, p)
				} else if tctx.Err() == nil {
					failed = fmt.Errorf("part %d: %w", part, err)
					cancel()
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	switch {
	case failed != nil:
		return nil, failed
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case len(proofs) == 0:
		return nil, errors.New("the link is too slow to measure")
	}
	return proofs, nil
}

// finish hands the proofs to the Worker, which works out the speed.
func (c *probeConns) finish(ctx context.Context, ticket, stamp, dir string, proofs []partProof) (float64, error) {
	body, err := json.Marshal(map[string]any{"parts": proofs})
	if err != nil {
		return 0, err
	}
	var res struct {
		Up   float64 `json:"uplink_mbps"`
		Down float64 `json:"downlink_mbps"`
	}
	// On an open connection: for the downlink the clock is still running.
	err = workerCallOn(ctx, c.clients[0], "POST", c.base+"/done?dir="+dir, ticket, stamp, bytes.NewReader(body), int64(len(body)), &res)
	return max(res.Up, res.Down), err
}

func (c *probeConns) uplink(ctx context.Context, ticket, stamp string, parts int, size int64, block []byte) (float64, error) {
	proofs, err := c.move(ctx, parts, func(ctx context.Context, client *http.Client, part int) (partProof, error) {
		var p partProof
		err := workerCallOn(ctx, client, "PUT", fmt.Sprintf("%s/upload?part=%d", c.base, part), ticket, stamp,
			io.LimitReader(&repeatReader{block: block}, size), size, &p)
		return p, err
	})
	if err != nil {
		return 0, err
	}
	return c.finish(ctx, ticket, stamp, "up", proofs)
}

func (c *probeConns) downlink(ctx context.Context, ticket, stamp string, parts int) (float64, error) {
	proofs, err := c.move(ctx, parts, func(ctx context.Context, client *http.Client, part int) (partProof, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/download?part=%d", c.base, part), nil)
		if err != nil {
			return partProof{}, err
		}
		req.Header.Set("X-Probe-Ticket", ticket)
		req.Header.Set("X-Probe-Stamp", stamp)
		res, err := client.Do(req)
		if err != nil {
			return partProof{}, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return partProof{}, fmt.Errorf("HTTP %d", res.StatusCode)
		}
		tail, err := lastBytes(res.Body, 32)
		return partProof{Part: part, Tail: hex.EncodeToString(tail)}, err
	})
	if err != nil {
		return 0, err
	}
	return c.finish(ctx, ticket, stamp, "down", proofs)
}
