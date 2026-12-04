// Package wardenapi sends the requests the api has no typed function for: a
// mount's config, a trust domain. Each answer keeps its status. A 404 stays
// an error that diags.NotFound reads, where the api's Operator turns a read's
// 404, and a write's or delete's with no body, into nothing: Read would then
// take an object that is gone for one with no fields.
package wardenapi

import (
	"context"
	"fmt"
	"net/http"

	"github.com/stephnangue/warden/api"
)

// ReadPath reads path, such as auth/ci/config. The client retries it, as
// every GET.
func ReadPath(ctx context.Context, c *api.Client, path string) (*api.Resource, error) {
	return do(ctx, c, http.MethodGet, path, nil)
}

// WritePath writes data to path with PUT, once.
func WritePath(ctx context.Context, c *api.Client, path string, data map[string]any) (*api.Resource, error) {
	if data == nil {
		data = map[string]any{}
	}
	return do(ctx, c, http.MethodPut, path, data)
}

// DeletePath deletes path, once. Warden's 404 is an error here too: the
// caller decides that an object already gone is a success.
func DeletePath(ctx context.Context, c *api.Client, path string) (*api.Resource, error) {
	return do(ctx, c, http.MethodDelete, path, nil)
}

// do sends one request and parses its answer. A body with nothing in it, as
// a 204's, is an empty resource, never nil.
func do(ctx context.Context, c *api.Client, method, path string, data map[string]any) (*api.Resource, error) {
	r := c.NewRequest(method, "/v1/"+path)
	if data != nil {
		if err := r.SetJSONBody(data); err != nil {
			return nil, fmt.Errorf("encoding the request to %s: %w", path, err)
		}
	}
	resp, err := c.RawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	res, err := api.ParseResource(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading Warden's answer to %s %s: %w", method, path, err)
	}
	if res == nil {
		res = &api.Resource{}
	}
	return res, nil
}
