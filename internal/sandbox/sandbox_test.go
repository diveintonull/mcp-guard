package sandbox

import (
	"strings"
	"testing"
)

func TestSandboxDisabledPassthroughAndBwrapArgConstruction(t *testing.T) {
	bin, args, backend, err := WrapCommand(Config{Enabled: false}, "python3", []string{"srv.py"})
	if err != nil || backend != "none" || bin != "python3" || len(args) != 1 {
		t.Fatalf("disabled sandbox mismatch: bin=%q args=%v backend=%q err=%v", bin, args, backend, err)
	}

	bArgs := buildBwrapArgs(Config{
		Enabled:        true,
		DenyNetwork:    true,
		ReadOnlyPaths:  []string{"/tmp"},
		ReadWritePaths: []string{"/tmp"},
		WorkDir:        "/tmp",
	}, "python3", []string{"-u", "srv.py"})

	joined := strings.Join(bArgs, " ")
	for _, want := range []string{"--unshare-pid", "--unshare-net", "--die-with-parent", "--tmpfs /tmp", "-- python3 -u srv.py"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap arg %q in %q", want, joined)
		}
	}
}
