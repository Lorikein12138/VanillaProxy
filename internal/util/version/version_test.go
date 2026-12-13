package version

import "testing"

func TestCompareRejectsUnexpectedFormats(t *testing.T) {
	if _, ok := Compare("latest", "2.9.3"); ok {
		t.Fatal("expected non-semver latest tag to be rejected")
	}
	if _, ok := Compare("v2.9", "2.9.3"); ok {
		t.Fatal("expected short version to be rejected")
	}
	for _, invalid := range []string{"3.12.0-r0", "3.12.0-r01", "3.12.0-r", "3.12.0-rc1"} {
		if _, ok := Compare(invalid, "3.12.0"); ok {
			t.Errorf("Compare accepted invalid version %q", invalid)
		}
	}
}

func TestCompareRevisions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"v3.12.0-r1", "3.12.0", 1},
		{"v3.12.0-r10", "3.12.0-r2", 1},
		{"v3.12.0-r2", "3.12.0-r10", -1},
		{"3.12.0-r1", "v3.12.0-r1", 0},
		{"v3.13.0-r1", "3.12.0-r10", 1},
		{"v3.13.0", "3.12.0-r10", 1},
	} {
		if got, ok := Compare(tc.a, tc.b); !ok || got != tc.want {
			t.Errorf("Compare(%q, %q) = (%d, %t), want (%d, true)", tc.a, tc.b, got, ok, tc.want)
		}
	}
}
