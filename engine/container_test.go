package engine

import (
	"strings"
	"testing"
)

func TestBuildDockerCreateArgsHardening(t *testing.T) {
	spec := ContainerSpec{
		Image:       "projectdiscovery/httpx@sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b",
		Command:     []string{"-json", "-silent", "-u", "https://example.com/"},
		NetworkMode: "container:pause-abc",
		Runtime:     "runsc",
		User:        "10001:10001",
		ReadOnly:    true,
		CapDrop:     []string{"ALL"},
		NoNewPrivs:  true,
		MemLimit:    512 * 1024 * 1024,
		CPULimit:    1.0,
		PidsLimit:   128,
		TmpfsSize:   "64m",
		Labels:      map[string]string{"orionweave.job": "job-1"},
	}

	args, err := buildDockerCreateArgs(spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, " -i ") {
		t.Fatalf("interactive stdin should be disabled without a payload: %q", joined)
	}
	for _, want := range []string{
		"--network container:pause-abc",
		"--security-opt no-new-privileges",
		"--runtime runsc",
		"--user 10001:10001",
		"--read-only",
		"--cap-drop ALL",
		"--pids-limit 128",
		"--tmpfs /tmp:size=64m",
		"--label orionweave.job=job-1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing hardened flag %q in %q", want, joined)
		}
	}

	withStdin := spec
	withStdin.Stdin = "target.example\n"
	stdinArgs, err := buildDockerCreateArgs(withStdin)
	if err != nil {
		t.Fatalf("unexpected error with stdin payload: %v", err)
	}
	if !strings.Contains(" "+strings.Join(stdinArgs, " ")+" ", " -i ") {
		t.Fatalf("interactive stdin should be enabled with a payload: %q", strings.Join(stdinArgs, " "))
	}

	// Reject unpinned image tag.
	bad := spec
	bad.Image = "projectdiscovery/httpx:latest"
	if _, err := buildDockerCreateArgs(bad); err == nil {
		t.Fatal("expected unpinned image tag to be rejected")
	}

	// Reject host/bridge network mode (must be container:<pauseID> or none).
	for _, netMode := range []string{"", "host", "bridge", "default"} {
		badNet := spec
		badNet.NetworkMode = netMode
		if _, err := buildDockerCreateArgs(badNet); err == nil {
			t.Errorf("expected disallowed NetworkMode %q to be rejected", netMode)
		}
	}
}
