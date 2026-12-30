package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestMenuRefusesInPlaceUpdateInDockerImage(t *testing.T) {
	bash := requireBash(t)
	source, err := os.ReadFile("x-ui.sh")
	if err != nil {
		t.Fatal(err)
	}
	var guard string
	if strings.Contains(string(source), "\nrefuse_update_in_docker_image() {\n") {
		guard = scriptFunction(t, "x-ui.sh", "refuse_update_in_docker_image")
	}
	for _, fn := range []string{"update", "update_dev", "legacy_version"} {
		t.Run(fn, func(t *testing.T) {
			driver := `red= plain=
LOGE() { echo "$*"; }
LOGI() { echo "$*"; }
confirm() { return 0; }
before_show_menu() { :; }
curl() { printf 'echo "script ran"\n'; }
` + guard + scriptFunction(t, "x-ui.sh", fn) + fn + " 0\n"
			for _, tc := range []struct {
				name, inDocker, want, reject string
				wantFail                     bool
			}{
				{"image", "true", "docker compose pull", "script ran", true},
				{"host", "", "script ran", "docker compose pull", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, bash, "-c", driver)
					cmd.Stdin = strings.NewReader("2.4.0\n")
					cmd.Env = append(filterEnv(os.Environ(), "XUI_"), "XUI_IN_DOCKER="+tc.inDocker)
					out, err := cmd.CombinedOutput()
					if !strings.Contains(string(out), tc.want) || strings.Contains(string(out), tc.reject) {
						t.Fatalf("want %q and not %q in:\n%s", tc.want, tc.reject, out)
					}
					if (err != nil) != tc.wantFail {
						t.Fatalf("err = %v, want failure %v\n%s", err, tc.wantFail, out)
					}
				})
			}
		})
	}
}
