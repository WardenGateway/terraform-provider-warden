package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// errChanged is a write Warden refused because the object is not the version
// Terraform read: another write, or a delete, came in between.
var errChanged = errors.New("the object changed since Terraform read it")

// writeOver makes write, which sends hash as expected_hash, and reads the
// object's current hash with read when it must. Warden answers 404 for an
// object deleted since, and 409 for one with another hash. A 409 is also a
// namespace being created or deleted, so the object is read: gone or with
// another hash, it changed since Terraform read it; with the same hash, the
// 409 is the server's to explain. No text is matched.
func writeOver[T any](ctx context.Context, hash string, write func(context.Context) (T, error),
	read func(context.Context) (string, error)) (T, error) {
	var none T
	out, err := write(ctx)
	switch {
	case err == nil:
		return out, nil
	case diags.NotFound(err):
		return none, errChanged
	case !diags.Conflict(err):
		return none, err
	}
	current, rerr := read(ctx)
	switch {
	case diags.NotFound(rerr):
		return none, errChanged
	case rerr != nil:
		// The read failed: the write's refusal is still the answer.
		return none, err
	case current != hash:
		return none, errChanged
	}
	return none, err
}

// hashKey is the private-state key of the object's hash: the version the
// state's content is, which the next update must be over.
const hashKey = "hash"

// setHash keeps hash in private state, as a JSON string: private state holds
// JSON only.
func setHash(ctx context.Context, private privateSetter, hash string) diag.Diagnostics {
	b, err := json.Marshal(hash)
	if err != nil {
		var d diag.Diagnostics
		d.AddError("Can't keep the object's hash", err.Error())
		return d
	}
	return private.SetKey(ctx, hashKey, b)
}

// storedHash is the hash private state keeps. Create, Read and Update all set
// it, so it is missing only from a state no Read has seen since it was made
// by other means.
func storedHash(ctx context.Context, private privateGetter, o diags.Object) (string, diag.Diagnostics) {
	b, d := private.GetKey(ctx, hashKey)
	if d.HasError() {
		return "", d
	}
	var hash string
	if err := json.Unmarshal(b, &hash); err != nil || hash == "" {
		d.AddError(fmt.Sprintf("No version of %s %s to write over", o.Kind, o.Name),
			fmt.Sprintf("Terraform writes a %s only over the version it read, and the state has none for "+
				"%s %s. Run apply again without -refresh=false: the refresh reads it.", o.Kind, o.Kind, o.Name))
		return "", d
	}
	return hash, d
}
