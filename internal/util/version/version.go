// Package version compares upstream and VanillaProxy release versions.
package version

import (
	"strconv"
	"strings"
)

// Compare returns -1, 0 or 1 as a is older than, equal to or newer than b, and
// false when either side is not MAJOR.MINOR.PATCH with an optional -rN
// revision. An upstream release has revision zero.
func Compare(a, b string) (int, bool) {
	aParts, okA := parse(a)
	bParts, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range len(aParts) {
		if aParts[i] > bParts[i] {
			return 1, true
		}
		if aParts[i] < bParts[i] {
			return -1, true
		}
	}
	return 0, true
}

// Normalize strips surrounding space and a leading "v" from a version tag.
func Normalize(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func parse(v string) ([4]int, bool) {
	var result [4]int
	base, revision, hasRevision := strings.Cut(Normalize(v), "-r")
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return result, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || part[0] == '-' || part[0] == '+' {
			return result, false
		}
		result[i] = n
	}
	if hasRevision {
		n, err := strconv.Atoi(revision)
		if err != nil || n <= 0 || strconv.Itoa(n) != revision {
			return result, false
		}
		result[3] = n
	}
	return result, true
}
