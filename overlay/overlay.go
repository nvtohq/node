// Package overlay wraps tsnet so the node and Connect prototypes join the
// Headscale-coordinated network the same way.
package overlay

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/wgengine/netstack"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Config is the common overlay configuration, registered as flags.
type Config struct {
	ControlURL string
	AuthKey    string
	Hostname   string
	StateDir   string
	Verbose    bool
}

// RegisterFlags binds the overlay flags. The auth key defaults to
// $NVTO_AUTHKEY so it stays out of shell history.
func (c *Config) RegisterFlags(fs *flag.FlagSet, defaultHostname, defaultStateDir string) {
	fs.StringVar(&c.ControlURL, "control-url", os.Getenv("NVTO_CONTROL_URL"), "Headscale URL (or $NVTO_CONTROL_URL)")
	fs.StringVar(&c.AuthKey, "auth-key", os.Getenv("NVTO_AUTHKEY"), "Headscale pre-auth key (or $NVTO_AUTHKEY)")
	fs.StringVar(&c.Hostname, "hostname", defaultHostname, "node name on the overlay network")
	fs.StringVar(&c.StateDir, "state-dir", defaultStateDir, "directory for overlay identity and state")
	fs.BoolVar(&c.Verbose, "verbose", false, "log tsnet internals")
}

// Start joins the overlay and blocks until the node is up.
func Start(ctx context.Context, c Config, logf func(string, ...any)) (*tsnet.Server, error) {
	if c.ControlURL == "" {
		return nil, errors.New("missing -control-url")
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	srv := &tsnet.Server{
		Hostname:   c.Hostname,
		Dir:        c.StateDir,
		ControlURL: c.ControlURL,
		AuthKey:    c.AuthKey,
		UserLogf:   logf,
	}
	if c.Verbose {
		srv.Logf = logf
	}
	if err := srv.Start(); err != nil {
		srv.Close()
		return nil, fmt.Errorf("start overlay: %w", err)
	}
	cc := CongestionControl()
	if err := SetCongestionControl(srv, cc); err != nil {
		srv.Close()
		return nil, err
	}
	logf("overlay TCP congestion control: %s", cc)
	st, err := srv.Up(ctx)
	if err != nil {
		srv.Close()
		return nil, fmt.Errorf("join overlay: %w", err)
	}
	logf("overlay up: %s %v", c.Hostname, st.TailscaleIPs)
	return srv, nil
}

// DefaultCongestionControl is the TCP congestion control the overlay's
// network stack uses. The sender's choice is the one that counts, and both
// ends send: the node most of all, since the remote desktop's picture flows
// from it.
//
// Reno, not the stack's own CUBIC. On an emulated Wi-Fi line
// (tunnel/impaired_test.go: 50 Mbit/s, 10 ms round trip) with 1% loss and
// 0.5% reordering, one flow carries about 10.5 Mbit/s with Reno against
// 6.5 with CUBIC, and four flows 40 against 26; without loss the two are
// level, at 43 to 45. On a loss-free 80 ms line Reno was ahead from the
// node (22 against 12) and behind towards it (23 against 33). On a real
// line (docs/Test_Log_2026-11-18_MacMini.md in the platform) Reno was
// about a fifth faster from the node. An earlier emulated run had Reno at
// half CUBIC's rate without loss; a later one did not reproduce that.
const DefaultCongestionControl = "reno"

// CongestionControl is the algorithm to use: $NVTO_TCP_CC ("reno" or
// "cubic"), else DefaultCongestionControl.
func CongestionControl() string {
	if cc := os.Getenv("NVTO_TCP_CC"); cc != "" {
		return cc
	}
	return DefaultCongestionControl
}

// SetCongestionControl sets the TCP congestion control of a started
// server's network stack. Connections opened before keep theirs.
func SetCongestionControl(srv *tsnet.Server, cc string) error {
	ns, ok := srv.Sys().Netstack.Get().(*netstack.Impl)
	if !ok {
		return errors.New("overlay: no network stack to set TCP congestion control on")
	}
	opt := tcpip.CongestionControlOption(cc)
	if err := ns.SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
		return fmt.Errorf("overlay: TCP congestion control %q: %v", cc, err)
	}
	return nil
}

// FindPeer returns the overlay address of the peer named host.
func FindPeer(ctx context.Context, srv *tsnet.Server, host string) (netip.Addr, error) {
	lc, err := srv.LocalClient()
	if err != nil {
		return netip.Addr{}, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, p := range st.Peer {
		name, _, _ := strings.Cut(p.DNSName, ".")
		if !strings.EqualFold(p.HostName, host) && !strings.EqualFold(name, host) {
			continue
		}
		if len(p.TailscaleIPs) == 0 {
			return netip.Addr{}, fmt.Errorf("peer %q has no address", host)
		}
		return p.TailscaleIPs[0], nil
	}
	return netip.Addr{}, fmt.Errorf("peer %q not found (not registered, or blocked by ACL)", host)
}

// Path describes how traffic currently reaches a peer.
type Path struct {
	Direct   bool
	Endpoint string // peer's UDP endpoint when direct
	Relay    string // DERP region code when relayed
	Latency  float64
}

func (p Path) String() string {
	if p.Direct {
		return fmt.Sprintf("direct via %s, %.1f ms", p.Endpoint, p.Latency*1000)
	}
	return fmt.Sprintf("relayed via DERP %q, %.1f ms", p.Relay, p.Latency*1000)
}

// Probe pings the peer over the overlay and reports the path taken.
func Probe(ctx context.Context, srv *tsnet.Server, peer netip.Addr) (Path, error) {
	lc, err := srv.LocalClient()
	if err != nil {
		return Path{}, err
	}
	res, err := lc.Ping(ctx, peer, tailcfg.PingDisco)
	if err != nil {
		return Path{}, err
	}
	return pathFromPing(res)
}

func pathFromPing(res *ipnstate.PingResult) (Path, error) {
	if res.Err != "" {
		return Path{}, errors.New(res.Err)
	}
	return Path{
		Direct:   res.Endpoint != "",
		Endpoint: res.Endpoint,
		Relay:    res.DERPRegionCode,
		Latency:  res.LatencySeconds,
	}, nil
}
