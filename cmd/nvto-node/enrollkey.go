package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// The enroll key is the device key this machine will enroll with, made
// before it enrolls, so that the Node app can name it when it confirms a
// pairing and the platform can bind the enroll token it gives to that key
// alone. `nvto-node key` makes it (or reads it) and prints its public half;
// `nvto-node enroll` enrolls with it when there is one, as with a key of
// its own otherwise, and then keeps it in identity.json in its stead.
//
// Like identity.json it holds the private key, and is written 0600.

type enrollKeyFile struct {
	PrivateKey string `json:"private_key"` // base64 Ed25519 seed
}

func enrollKeyPath(dir string) string { return filepath.Join(dir, "enroll-key.json") }

// loadEnrollKey reads the enroll key; ok is false when there is none.
func loadEnrollKey(dir string) (priv ed25519.PrivateKey, ok bool, err error) {
	b, err := os.ReadFile(enrollKeyPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var f enrollKeyFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, false, fmt.Errorf("%s is corrupt; remove it", enrollKeyPath(dir))
	}
	seed, err := base64.StdEncoding.DecodeString(f.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, false, fmt.Errorf("%s is corrupt; remove it", enrollKeyPath(dir))
	}
	return ed25519.NewKeyFromSeed(seed), true, nil
}

// enrollKey reads the enroll key, making it first if there is none. Two at
// once get the same key: it is written aside and linked into place.
func enrollKey(dir string) (ed25519.PrivateKey, error) {
	if priv, ok, err := loadEnrollKey(dir); ok || err != nil {
		return priv, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(enrollKeyFile{PrivateKey: base64.StdEncoding.EncodeToString(priv.Seed())})
	tmp, err := os.CreateTemp(dir, ".enroll-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), enrollKeyPath(dir)); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	priv, ok, err := loadEnrollKey(dir)
	if err == nil && !ok {
		err = errors.New("the enroll key could not be kept")
	}
	return priv, err
}

// cmdKey prints the public key this machine will enroll with, base64, and
// nothing else on standard output.
func cmdKey(args []string) error {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "state directory")
	fs.Parse(args)
	if _, err := os.Stat(identityPath(*dir)); err == nil {
		return fmt.Errorf("already enrolled (%s exists)", identityPath(*dir))
	}
	priv, err := enrollKey(*dir)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}
