package leasetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestIssueVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	claims := Claims{LeaseID: "lease-1", NodeID: "node-1", Services: []string{ServiceSSH}, IssuedAt: now.Unix(), ExpiresAt: now.Add(TTL).Unix()}
	tok, err := Issue(priv, claims)
	if err != nil {
		t.Fatal(err)
	}

	got, err := Verify(pub, tok, "node-1", ServiceSSH, now)
	if err != nil || got.LeaseID != "lease-1" {
		t.Fatalf("valid token: %+v, %v", got, err)
	}

	forged, _ := Issue(otherPriv, claims)
	payload, sig, _ := strings.Cut(tok, ".")
	otherPayload, _, _ := strings.Cut(mustIssue(t, priv, Claims{LeaseID: "lease-2", NodeID: "node-1", Services: []string{ServiceSSH, ServiceVNC}, ExpiresAt: now.Add(TTL).Unix()}), ".")

	cases := []struct {
		name    string
		pub     ed25519.PublicKey
		token   string
		node    string
		service string
		at      time.Time
		want    error
	}{
		{"other platform key", otherPub, tok, "node-1", ServiceSSH, now, ErrSignature},
		{"signed by someone else", pub, forged, "node-1", ServiceSSH, now, ErrSignature},
		{"payload swapped under old signature", pub, otherPayload + "." + sig, "node-1", ServiceSSH, now, ErrSignature},
		{"expired", pub, tok, "node-1", ServiceSSH, now.Add(TTL), ErrExpired},
		{"other node", pub, tok, "node-2", ServiceSSH, now, ErrWrongNode},
		{"service not granted", pub, tok, "node-1", ServiceVNC, now, ErrService},
		{"no dot", pub, "garbage", "node-1", ServiceSSH, now, ErrMalformed},
		{"bad signature encoding", pub, payload + ".!!!", "node-1", ServiceSSH, now, ErrMalformed},
		{"empty", pub, "", "node-1", ServiceSSH, now, ErrMalformed},
	}
	for _, c := range cases {
		if _, err := Verify(c.pub, c.token, c.node, c.service, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestLeaseTokenLifetime(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	issue := func(iat, exp time.Time) string {
		c := Claims{LeaseID: "lease-1", NodeID: "node-1", Services: []string{ServiceSSH}, ExpiresAt: exp.Unix()}
		if !iat.IsZero() {
			c.IssuedAt = iat.Unix()
		}
		return mustIssue(t, priv, c)
	}
	cases := []struct {
		name string
		tok  string
		want error
	}{
		{"TTL", issue(now, now.Add(TTL)), nil},
		{"MaxTTL", issue(now, now.Add(MaxTTL)), nil},
		{"longer than MaxTTL", issue(now, now.Add(MaxTTL+time.Second)), ErrLifetime},
		{"no issue time", issue(time.Time{}, now.Add(TTL)), ErrLifetime},
		{"ends before issued", issue(now.Add(time.Minute), now.Add(30*time.Second)), ErrLifetime},
	}
	for _, c := range cases {
		if _, err := Verify(pub, c.tok, "node-1", ServiceSSH, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if MaxTTL <= TTL {
		t.Errorf("MaxTTL %v must exceed TTL %v, so node and platform can change TTL in either order", MaxTTL, TTL)
	}
}

func mustIssue(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	tok, err := Issue(priv, c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
