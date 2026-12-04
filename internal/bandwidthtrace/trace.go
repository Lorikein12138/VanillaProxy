// Package bandwidthtrace selects the single account for temporary local diagnostics.
package bandwidthtrace

import (
	"os"
	"strconv"
	"time"
)

var (
	account  = os.Getenv("VANILLA_BANDWIDTH_TRACE_ACCOUNT")
	deadline = func() time.Time {
		value := os.Getenv("VANILLA_BANDWIDTH_TRACE_UNTIL")
		if value == "" {
			return time.Now().Add(30 * time.Minute)
		}
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return time.Time{}
		}
		return time.Unix(seconds, 0)
	}()
)

// Selected is cheap enough to call under the node's existing permit lock.
// The expiry is checked only when producing diagnostic output.
func Selected(id string) bool { return account != "" && account == id }
func Enabled() bool           { return account != "" && time.Now().Before(deadline) }
