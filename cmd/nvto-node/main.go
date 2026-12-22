// nvto-node is the node-side agent. It enrolls this machine with the
// platform and then keeps it reported and online.
//
//	nvto-node check
//	nvto-node key [-dir DIR]
//	nvto-node enroll -api URL -token TOKEN [-name NAME] [-dir DIR]
//	nvto-node run [-dir DIR]
//	nvto-node status [-dir DIR]
//	nvto-node service <install|uninstall|status> [-dir DIR] [-- run flags]
//	nvto-node abuse -lease ID -reason REASON [-detail TEXT] [-dir DIR]
//	nvto-node stop-lease -lease ID [-reason TEXT] [-dir DIR]
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/tsnet"

	"github.com/nvtohq/node/internal/devicesig"
	"github.com/nvtohq/node/internal/hostinfo"
	"github.com/nvtohq/node/internal/hostspec"
	"github.com/nvtohq/node/internal/requirements"
	"github.com/nvtohq/node/pretest"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	// The heartbeat is also how the node learns a lease was ended early, so
	// this bounds how long a terminated renter stays connected.
	heartbeatInterval = 15 * time.Second
	// How often a node without remote access tries again to join the
	// overlay.
	gateRetryInterval = 5 * time.Minute
	// isolationLimit is how long the node may be unable to reach the
	// platform before it stops serving its lease. It matches the point at
	// which the platform starts treating the node as offline.
	isolationLimit = 3 * time.Minute
	reportInterval = time.Hour
)

// identity is the node's persistent state. The private key never leaves
// this machine.
type identity struct {
	API        string `json:"api"`
	NodeID     string `json:"node_id"`
	PrivateKey string `json:"private_key"` // base64 Ed25519 seed
	// PlatformKey is the platform's lease-token key, pinned at enrollment.
	// Lease tokens are only ever checked against this pinned copy, so a
	// later compromise of the API transport cannot swap it.
	PlatformKey string `json:"platform_key"`
}

func (id identity) key() (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("identity file has a corrupt private key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func identityPath(dir string) string { return filepath.Join(dir, "identity.json") }

func loadIdentity(dir string) (identity, error) {
	var id identity
	b, err := os.ReadFile(identityPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return id, errors.New("this machine is not enrolled; run `nvto-node enroll` first")
	}
	if err != nil {
		return id, err
	}
	return id, json.Unmarshal(b, &id)
}

func defaultDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "NVTO", "node")
	}
	return "nvto-node"
}

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "check":
		err = cmdCheck()
	case "key":
		err = cmdKey(os.Args[2:])
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "service":
		err = cmdService(os.Args[2:])
	case "abuse":
		err = cmdAbuse(os.Args[2:])
	case "stop-lease":
		err = cmdStopLease(os.Args[2:])
	case "unpair":
		err = cmdUnpair(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nvto-node:", err)
		os.Exit(exitCode(err))
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: nvto-node <check|key|enroll|run|status|service|abuse|stop-lease|unpair|version> [flags]")
	os.Exit(2)
}

// statusError is a request that got an HTTP answer, just not a successful
// one. Getting any answer at all means the far end was reached over TLS.
type statusError struct {
	Status int
	// Code is the platform's error code ("lease_not_current"), when it
	// gave one.
	Code string
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// answered reports whether a failed request nevertheless reached the
// platform's front door. A refusal, or an error page from the edge when the
// platform itself is down, both count: this machine's link to the platform
// is fine. A failure to connect at all does not.
func answered(err error) bool {
	var se *statusError
	return errors.As(err, &se)
}

// call sends a device-signed JSON request and decodes a JSON response.
func call(ctx context.Context, api string, priv ed25519.PrivateKey, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, api+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts, sig := devicesig.Sign(priv, method, path, body, time.Now())
	req.Header.Set(devicesig.HeaderTimestamp, ts)
	req.Header.Set(devicesig.HeaderSignature, sig)
	req.Header.Set("Content-Type", "application/json")

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error.Code != "" {
			return &statusError{res.StatusCode, e.Error.Code, fmt.Sprintf("%s %s: %s (%s)", method, path, e.Error.Message, e.Error.Code)}
		}
		return &statusError{res.StatusCode, "", fmt.Sprintf("%s %s: HTTP %d", method, path, res.StatusCode)}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func describe(h hostspec.HostSpecs) string {
	kind := "desktop"
	if h.HasBattery {
		kind = "laptop"
	}
	return fmt.Sprintf("%s (%s, %s), %d cores, %d GB memory, %d GB disk (%d GB free), macOS %s",
		h.Chip, h.Arch, kind, h.CPUCores, h.MemoryGB, h.DiskTotalGB, h.DiskFreeGB, h.MacOS)
}

// printCheck reports whether this machine meets the minimum hardware and
// returns false if it does not.
func printCheck(h hostspec.HostSpecs) bool {
	fmt.Println("this machine:", describe(h))
	failed := requirements.Check(h)
	if len(failed) == 0 {
		fmt.Println("meets the minimum requirements to be an NVTO node")
		return true
	}
	fmt.Println("does NOT meet the minimum requirements:")
	for _, f := range failed {
		fmt.Println("  -", f.Message)
	}
	return false
}

func cmdCheck() error {
	if !printCheck(hostinfo.Collect()) {
		os.Exit(1)
	}
	return nil
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	api := fs.String("api", os.Getenv("NVTO_API"), "platform API URL (or $NVTO_API)")
	token := fs.String("token", os.Getenv("NVTO_ENROLL_TOKEN"), "enrollment token from the provider console (or $NVTO_ENROLL_TOKEN)")
	host, _ := os.Hostname()
	name := fs.String("name", host, "display name for this node")
	dir := fs.String("dir", defaultDir(), "state directory")
	force := fs.Bool("force", false, "try to enroll even if this machine is below the minimum requirements (the platform may still refuse)")
	fs.Parse(args)

	if *api == "" || *token == "" {
		return errors.New("enroll needs -api and -token")
	}
	if _, err := os.Stat(identityPath(*dir)); err == nil {
		return fmt.Errorf("already enrolled (%s exists); remove it to enroll again", identityPath(*dir))
	}
	// Check before spending the single-use token on an enrollment the
	// platform would refuse anyway.
	if !printCheck(hostinfo.Collect()) && !*force {
		return errors.New("not enrolling")
	}

	// The key `nvto-node key` made, if it did: an enroll token the platform
	// gave for that key enrolls no other. Otherwise a key of its own.
	priv, made, err := loadEnrollKey(*dir)
	if err != nil {
		return err
	}
	if !made {
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
	}
	pub := priv.Public().(ed25519.PublicKey)
	specs := hostinfo.Collect()
	req := map[string]any{
		"enroll_token": *token,
		"public_key":   base64.StdEncoding.EncodeToString(pub),
		"name":         *name,
		"node_version": version,
		"host":         specs,
	}
	// Which Mac this is, so that pairing it again replaces its old
	// enrollment instead of leaving it behind, offline.
	if m := hostinfo.Machine(); m != "" {
		req["machine"] = m
	}
	var res struct {
		NodeID string `json:"node_id"`
		Status string `json:"status"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var keys struct {
		LeaseTokenKey string `json:"lease_token_key"`
	}
	if err := call(ctx, *api, priv, "GET", "/v1/platform/keys", nil, &keys); err != nil {
		return err
	}
	if k, err := base64.StdEncoding.DecodeString(keys.LeaseTokenKey); err != nil || len(k) != ed25519.PublicKeySize {
		return errors.New("platform returned an invalid lease token key")
	}
	if err := call(ctx, *api, priv, "POST", "/v1/nodes/enroll", req, &res); err != nil {
		return err
	}

	id := identity{
		API: *api, NodeID: res.NodeID,
		PrivateKey:  base64.StdEncoding.EncodeToString(priv.Seed()),
		PlatformKey: keys.LeaseTokenKey,
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(identityPath(*dir), b, 0o600); err != nil {
		return fmt.Errorf("enrolled as %s but could not save identity: %w", res.NodeID, err)
	}
	// identity.json holds the key now.
	os.Remove(enrollKeyPath(*dir))
	fmt.Printf("enrolled: node %s (%s)\n", res.NodeID, res.Status)
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "state directory")
	fs.Parse(args)
	id, err := loadIdentity(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("node:  %s\napi:   %s\nstate: %s\n", id.NodeID, id.API, *dir)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "state directory")
	paused := fs.Bool("paused", false, "stay online but do not accept new leases")
	sshTarget := fs.String("ssh-target", "127.0.0.1:22", "where renters' SSH connections are forwarded")
	vncTarget := fs.String("vnc-target", "127.0.0.1:5900", "where renters' remote desktop connections are forwarded")
	machineCPU := fs.Int("machine-cpus", 0, "cores of the virtual machine each lease is given (with -machine-memory-gb and -machine-disk-gb)")
	machineMemory := fs.Int("machine-memory-gb", 0, "memory of that machine")
	machineDisk := fs.Int("machine-disk-gb", 0, "disk of that machine")
	events := fs.Bool("events", false, "write state changes to standard output as JSON lines, for a program that supervises nvto-node")
	machineStats := fs.String("machine-stats", "", "stats file the machine's network helper writes (BitTorrent it dropped), passed on with each heartbeat")
	fs.Parse(args)
	emit := eventWriter(*events)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *events {
		// Supervised: if the supervisor dies, so does the machine it was
		// running, and an agent left behind would report a node that can
		// serve nobody. Leave with it.
		parent := os.Getppid()
		go func() {
			for range time.Tick(time.Second) {
				if os.Getppid() != parent {
					log.Printf("the supervising program is gone; stopping")
					cancel()
					return
				}
			}
		}()
	}

	id, err := loadIdentity(*dir)
	if err != nil {
		return err
	}
	priv, err := id.key()
	if err != nil {
		return err
	}
	machine := hostinfo.Machine()
	report := func() {
		req := struct {
			NodeVersion     string             `json:"node_version"`
			AcceptingLeases bool               `json:"accepting_leases"`
			Host            hostspec.HostSpecs `json:"host"`
			// Machine also tells the platform which Mac a node enrolled
			// before it was sent at enrollment runs on.
			Machine string `json:"machine,omitempty"`
		}{version, !*paused, hostinfo.Collect(), machine}
		// The market describes what a renter gets, so a node that gives
		// each lease its own machine says how large that machine is.
		if *machineCPU > 0 && *machineMemory > 0 && *machineDisk > 0 {
			req.Host.MachineCPUCores, req.Host.MachineMemoryGB, req.Host.MachineDiskGB = *machineCPU, *machineMemory, *machineDisk
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := call(cctx, id.API, priv, "POST", "/v1/nodes/"+id.NodeID+"/reports", req, nil); err != nil {
			log.Printf("report failed: %v", err)
			return
		}
		log.Printf("report sent")
	}
	// Join the overlay and open the gate. The platform gives a join key only
	// to an approved node, and may have no overlay configured at all, so
	// this can fail: the node then still reports and heartbeats, nobody can
	// connect to it, and it tries again from the main loop.
	state := &leaseState{}
	// Connection tests a renter runs before ordering. Which tokens were
	// used is kept beside the identity, so a restart cannot replay one.
	tests, err := pretest.OpenGuard(filepath.Join(*dir, "pretest.json"), state.leased, nil)
	if err != nil {
		log.Printf("connection tests: %v", err)
	}
	myAddr := ""
	var srv *tsnet.Server
	defer func() {
		if srv != nil {
			srv.Close()
		}
	}()
	lastJoin := time.Time{}
	openGate := func() error {
		lastJoin = time.Now()
		jctx, jcancel := context.WithTimeout(ctx, 60*time.Second)
		joined, key, err := joinOverlay(jctx, id, priv, *dir)
		jcancel()
		if err != nil {
			return err
		}
		addr, err := overlayAddr(ctx, joined)
		if err != nil {
			joined.Close()
			return err
		}
		ln, err := gateListen(joined, key.GatePort)
		if err != nil {
			joined.Close()
			return err
		}
		srv, myAddr = joined, addr
		log.Printf("gate listening on %s:%d (ssh -> %s, vnc -> %s)", myAddr, key.GatePort, *sshTarget, *vncTarget)
		emit(event{Event: "gate", State: "open", Addr: myAddr})
		go func() {
			if err := serveGate(ctx, ln, id, state, gateTargets(*sshTarget, *vncTarget), tests); err != nil {
				log.Printf("gate stopped: %v", err)
				cancel()
			}
		}()
		return nil
	}
	if err := openGate(); err != nil {
		log.Printf("overlay unavailable, running without remote access for now: %v", err)
	}

	lastStatus := ""
	// The machine's limits, sent once and then whenever they change.
	var lastBandwidth machineBandwidth
	sentBandwidth := false
	lastSessions := -1
	lastKeys := ""
	started := time.Now()
	lastReached := time.Now()
	isolated := false
	// One probe at a time. A probe the platform asks for (the heartbeat's
	// remeasure) starts at most once per remeasureMinGap, so a request that
	// stays set while a probe fails does not have the link measured on
	// every heartbeat.
	var probing atomic.Bool
	var lastAsked time.Time
	// The last update request passed on to the app, and when.
	var lastUpdate string
	var lastUpdateAt time.Time
	// Set when the platform said this node was retired.
	gone := false
	probe := func() {
		if !probing.CompareAndSwap(false, true) {
			return
		}
		defer probing.Store(false)
		summary, err := runProbe(ctx, id, priv)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("speed probe skipped: %v", err)
			}
			return
		}
		log.Printf("speed probe: %s", summary)
	}

	var statsWarned atomic.Bool
	heartbeat := func() {
		var res heartbeatResponse
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// Every heartbeat carries the node's own account of how it is
		// running, for the owner's dashboard and for operators.
		sessions, suspended := state.snapshot()
		if sessions != lastSessions {
			lastSessions = sessions
			n := sessions
			emit(event{Event: "sessions", Sessions: &n})
		}
		gate := "open"
		switch {
		case srv == nil:
			gate = "off"
		case suspended:
			gate = "suspended"
		}
		status := map[string]any{
			"node_version":   version,
			"uptime_seconds": int64(time.Since(started).Seconds()),
			"load1":          hostinfo.Load1(),
			"disk_free_gb":   hostinfo.Collect().DiskFreeGB,
			"sessions":       sessions,
			"gate":           gate,
		}
		// What the machine's network dropped as BitTorrent, by day, for the
		// platform to warn or stop a renter who keeps trying. Never a reason
		// to miss a heartbeat; a bad file is said once in the log.
		if torrent, err := machineTorrent(*machineStats); err != nil {
			if !statsWarned.Swap(true) {
				log.Printf("machine stats ignored: %v", err)
			}
		} else if torrent != nil {
			status["torrent"] = torrent
		}
		req := map[string]any{"overlay_addr": myAddr, "status": status}
		if err := call(cctx, id.API, priv, "POST", "/v1/nodes/"+id.NodeID+"/heartbeat", req, &res); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("heartbeat failed: %v", err)
			// Removed from the owner's account: this enrollment is spent.
			// Forget it so the app can pair the Mac again, and stop.
			if retired(err) {
				log.Printf("this Mac was removed from its owner's account; forgetting its enrollment")
				if ferr := forget(*dir); ferr != nil {
					log.Printf("could not forget the enrollment: %v", ferr)
				}
				emit(event{Event: "retired", Node: id.NodeID})
				gone = true
				cancel()
				return
			}
			// If the platform answered, even with an error, it is the
			// platform that is in trouble: keep serving the lease we know
			// about, whose end time is enforced locally, so its outage
			// does not cut off a paying renter.
			if answered(err) {
				lastReached = time.Now()
				return
			}
			// If this machine cannot reach the platform at all, the
			// platform will soon record it as offline and stop charging
			// the renter. It must then really be out of service: without
			// this, someone with control of the machine could block the
			// platform's address alone and go on using it for free.
			if time.Since(lastReached) > isolationLimit && state.suspend() {
				isolated = true
				log.Printf("no contact with the platform for %s; remote access is suspended until it returns", isolationLimit)
				emit(event{Event: "gate", State: "suspended", Addr: myAddr})
			}
			return
		}
		lastReached = time.Now()
		if isolated {
			isolated = false
			log.Printf("contact with the platform restored; remote access resumes")
			emit(event{Event: "gate", State: "open", Addr: myAddr})
		}
		changed := res.Status != lastStatus
		if changed {
			log.Printf("node status: %s", res.Status)
			emit(event{Event: "node", State: res.Status, Node: id.NodeID})
			lastStatus = res.Status
		}
		lease, endsAt := "", time.Time{}
		var keys []string
		if res.Lease != nil {
			lease, endsAt, keys = res.Lease.ID, res.Lease.EndsAt, res.Lease.SSHKeys
		}
		// Publish before joining the overlay, which may take a while. The
		// VM's own network (including third-party remote desktops) is governed
		// by this snapshot, independently of whether the gate is available.
		emit(leaseEvent(lease, endsAt, keys, time.Now()))
		var bw machineBandwidth
		if res.Bandwidth != nil {
			bw = *res.Bandwidth
		}
		if !sentBandwidth || bw != lastBandwidth {
			up, down := bw.UpMbps, bw.DownMbps
			emit(event{Event: "bandwidth", UpMbps: &up, DownMbps: &down})
			lastBandwidth, sentBandwidth = bw, true
		}
		if previous := state.set(lease, endsAt); previous != lease {
			if previous != "" {
				log.Printf("lease %s ended; its connections are closed", previous)
				emit(event{Event: "lease_ended", Lease: previous})
			}
			if lease != "" {
				log.Printf("lease %s started, ends %s", lease, endsAt.Local().Format(time.DateTime))
				emit(event{Event: "lease_started", Lease: lease, EndsAt: &endsAt})
			}
			lastKeys = ""
		}
		// The renter's keys can arrive, or change, after the lease starts.
		if joined := strings.Join(keys, "\n"); lease != "" && joined != lastKeys {
			lastKeys = joined
			emit(event{Event: "lease_keys", Lease: lease, SSHKeys: append([]string{}, keys...)})
		}
		// Passed on every ten minutes while it stands, so that the app
		// checks again if a check found nothing yet (the feed is updated a
		// few minutes after a release).
		if u := res.Update; u != nil && (u.MinVersion != lastUpdate || time.Since(lastUpdateAt) >= 10*time.Minute) {
			lastUpdate, lastUpdateAt = u.MinVersion, time.Now()
			log.Printf("the platform asks for NVTO Node %s or later now", u.MinVersion)
			emit(event{Event: "update_required", MinVersion: u.MinVersion, Urgent: u.Urgent})
		}
		if res.Remeasure && !probing.Load() && time.Since(lastAsked) >= remeasureMinGap {
			lastAsked = time.Now()
			log.Printf("the platform asked for a fresh speed measurement")
			go probe()
		}
		// A pending node may have been approved since the last attempt.
		if srv == nil && ctx.Err() == nil && (changed && res.Status == "active" || time.Since(lastJoin) > gateRetryInterval) {
			if err := openGate(); err != nil {
				log.Printf("overlay still unavailable: %v", err)
			}
		}
	}

	log.Printf("nvto-node %s running as node %s", version, id.NodeID)
	report()
	heartbeat()
	// Off the main loop: a probe can take half a minute and must not
	// delay heartbeats.
	go probe()
	hb := time.NewTicker(heartbeatInterval)
	defer hb.Stop()
	rp := time.NewTicker(reportInterval)
	defer rp.Stop()
	expiry := time.NewTicker(time.Second)
	defer expiry.Stop()
	pr := time.NewTicker(probeInterval)
	defer pr.Stop()
	for {
		select {
		case <-pr.C:
			go probe()
		case <-expiry.C:
			state.enforceExpiry()
		case <-ctx.Done():
			log.Printf("stopping")
			if gone {
				return &exitError{exitRetired, errors.New("this Mac was removed from its owner's account; pair it again to use it")}
			}
			return nil
		case <-hb.C:
			heartbeat()
		case <-rp.C:
			report()
		}
	}
}
