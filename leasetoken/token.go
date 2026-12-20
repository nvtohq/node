// Package leasetoken issues and verifies the short-lived tokens that let a
// renter's Connect client open connections on a leased node. The platform
// signs them; nodes verify them offline against the platform's public key.
package leasetoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// TTL is how long the platform makes a lease token last, and never past
// the lease's end. Connect refreshes tokens while a lease is active, so a
// leaked token is useful for half an hour at most; long enough that a
// platform outage of a few minutes does not stop a renter opening new
// connections.
const TTL = 30 * time.Minute

// MaxTTL is the longest a lease token may live, exp - iat, for a node to
// accept it. It is above TTL so that a node and the platform can be
// updated in either order when TTL changes.
const MaxTTL = time.Hour

const prefix = "NVTO-LEASE-V1."

// Services a token may grant.
const (
	ServiceSSH = "ssh"
	ServiceVNC = "vnc"
)

type Claims struct {
	LeaseID   string   `json:"lease_id"`
	NodeID    string   `json:"node_id"`
	Services  []string `json:"services"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`

	// The fields below are set on test tokens only (see test.go); a lease
	// token leaves them out.
	Scope         string      `json:"scope,omitempty"`
	TokenID       string      `json:"jti,omitempty"`
	ReservationID string      `json:"reservation_id,omitempty"`
	Account       string      `json:"acct,omitempty"`
	Test          *TestLimits `json:"test,omitempty"`
}

var (
	ErrMalformed = errors.New("leasetoken: malformed token")
	ErrSignature = errors.New("leasetoken: signature does not verify")
	ErrExpired   = errors.New("leasetoken: token expired")
	ErrWrongNode = errors.New("leasetoken: token was issued for a different node")
	ErrService   = errors.New("leasetoken: token does not grant this service")
	// ErrScope: a test token presented for a lease service, or a lease
	// token for the test service.
	ErrScope = errors.New("leasetoken: token is not of the kind this service takes")
	// ErrLifetime: a lease token that lives longer than MaxTTL, or ends
	// before it was issued.
	ErrLifetime = errors.New("leasetoken: token lives longer than a lease token may")
)

var enc = base64.RawURLEncoding

// Issue signs claims and returns the token string.
func Issue(priv ed25519.PrivateKey, c Claims) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	p := enc.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(prefix+p))
	return p + "." + enc.EncodeToString(sig), nil
}

// Verify checks the token's signature and expiry, and that it grants service
// on nodeID. Callers must additionally check Claims.LeaseID against the
// lease they currently hold. A test token only verifies for ServiceTest, and
// a lease token never does; use VerifyTest for test tokens.
func Verify(pub ed25519.PublicKey, token, nodeID, service string, now time.Time) (Claims, error) {
	c, err := verify(pub, token, nodeID, service, now)
	if err == nil && (c.Scope == ScopeTest) != (service == ServiceTest) {
		return c, ErrScope
	}
	if err == nil && c.Scope != ScopeTest &&
		(c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > int64(MaxTTL/time.Second)) {
		return c, ErrLifetime
	}
	return c, err
}

func verify(pub ed25519.PublicKey, token, nodeID, service string, now time.Time) (Claims, error) {
	var c Claims
	p, s, ok := strings.Cut(token, ".")
	if !ok {
		return c, ErrMalformed
	}
	sig, err := enc.DecodeString(s)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return c, ErrMalformed
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(prefix+p), sig) {
		return c, ErrSignature
	}
	payload, err := enc.DecodeString(p)
	if err != nil || json.Unmarshal(payload, &c) != nil {
		return c, ErrMalformed
	}
	if now.Unix() >= c.ExpiresAt {
		return c, ErrExpired
	}
	if c.NodeID != nodeID {
		return c, ErrWrongNode
	}
	if !slices.Contains(c.Services, service) {
		return c, ErrService
	}
	return c, nil
}
