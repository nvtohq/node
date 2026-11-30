package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
)

// Unpairing ends this Mac's enrollment, so that it can be paired again, with
// the same account or another: the owner sells it, gives it away, or moves it.
//
//	unpair  the owner chose Unpair in the app: the platform retires the node
//	        (POST /v1/nodes/{id}/unpair), then the enrollment here is forgotten
//
// A node the owner removed in the dashboard instead learns it from its next
// heartbeat (410 node_retired): run forgets the enrollment the same way and
// says so with a "retired" event.

// exitNodeLeased: the node has a lease in force; it can be unpaired when the
// lease ends.
const exitNodeLeased = 5

// exitRetired: run stopped because the node was retired, and its enrollment
// is forgotten. A supervisor should not start it again.
const exitRetired = 6

// retired reports whether the platform said this node was retired: its
// device key is refused for good.
func retired(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.Code == "node_retired"
}

// forget removes the enrollment from dir: the identity, the overlay's state
// and the used connection-test tokens, which belong to the node that was.
// Only these names are removed, whatever dir is.
func forget(dir string) error {
	var errs []error
	for _, name := range []string{"identity.json", "overlay", "overlay.json", "pretest.json", "enroll-key.json"} {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func cmdUnpair(args []string) error {
	fs := flag.NewFlagSet("unpair", flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "state directory")
	fs.Parse(args)
	id, err := loadIdentity(*dir)
	if err != nil {
		return err
	}
	post, err := devicePoster(id)
	if err != nil {
		return err
	}
	if err := unpair(context.Background(), post, id.NodeID); err != nil {
		return err
	}
	if err := forget(*dir); err != nil {
		return err
	}
	printJSON(map[string]string{"node_id": id.NodeID, "state": "unpaired"})
	return nil
}

// unpair asks the platform once. Already retired counts as done. Anything
// short of an answer leaves the enrollment as it is: the platform would
// still count the node as the owner's.
func unpair(ctx context.Context, post poster, nodeID string) error {
	err := post(ctx, "POST", "/v1/nodes/"+nodeID+"/unpair", nil, nil)
	var se *statusError
	switch {
	case err == nil, retired(err):
		return nil
	case errors.As(err, &se) && se.Code == "node_leased":
		return &exitError{exitNodeLeased, err}
	}
	return verdict(err)
}
