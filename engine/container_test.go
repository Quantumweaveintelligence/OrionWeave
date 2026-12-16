package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

func TestProxyCACertificateIsMountedReadOnlyAndValidated(t *testing.T) {
	certPEM := testProxyCACertPEM(t)
	path, err := writeProxyCACertTempFile(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, certPEM) {
		t.Fatal("mounted CA temp file contents differ from the proxy CA")
	}
	if runtime.GOOS != "windows" {
		if runtimeMode := fileMode(path); runtimeMode.Perm() != 0o644 {
			t.Fatalf("proxy CA mode=%#o, want 0644 so the unprivileged tool can read it", runtimeMode.Perm())
		}
	}

	spec := ContainerSpec{
		Image:          "projectdiscovery/nuclei@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Command:        []string{"-silent", "-jsonl"},
		NetworkMode:    "container:pause-abc",
		ProxyCACertPEM: certPEM,
	}
	spec.Mounts = []ContainerMount{{Source: path, Target: "/etc/orionweave/ca.pem", ReadOnly: true}}
	args, err := buildDockerCreateArgs(spec)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "type=bind,src="+filepath.Clean(path)+",dst=/etc/orionweave/ca.pem,readonly") {
		t.Fatalf("proxy CA is not mounted read-only at the expected path: %q", joined)
	}

	for _, bad := range []ContainerMount{
		{Source: path, Target: "/etc/orionweave/ca.pem", ReadOnly: false},
		{Source: path, Target: "/etc/ssl/certs/ca.pem", ReadOnly: true},
	} {
		invalid := spec
		invalid.Mounts = []ContainerMount{bad}
		if _, err := buildDockerCreateArgs(invalid); err == nil {
			t.Fatalf("invalid proxy CA mount was accepted: %+v", bad)
		}
	}
	if err := validateProxyCACertPEM([]byte("not a certificate")); err == nil {
		t.Fatal("invalid proxy CA certificate was accepted")
	}

	// Verified local Docker .Id (bare sha256:<64 hex>) must be accepted as immutable.
	bare := spec
	bare.Image = "sha256:" + strings.Repeat("b", 64)
	if _, err := buildDockerCreateArgs(bare); err != nil {
		t.Fatalf("expected bare sha256 image ID to be accepted: %v", err)
	}

	// Unpinned tags, short hashes, and all-zero digests must fail closed.
	for _, badImg := range []string{
		"orionweave/nuclei:3.11.1",
		"orionweave/nuclei:latest",
		"orionweave/nuclei",
		"sha256:abcd",
		"sha256:" + strings.Repeat("0", 64),
		"orionweave/nuclei@sha256:" + strings.Repeat("0", 64),
	} {
		badSpec := spec
		badSpec.Image = badImg
		if _, err := buildDockerCreateArgs(badSpec); err == nil {
			t.Fatalf("expected unpinned/zero image %q to be rejected", badImg)
		}
	}
}

func fileMode(path string) os.FileMode {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Mode()
}

type failingWriter struct {
	n   int
	err error
}

func (f failingWriter) Write(_ []byte) (int, error) {
	return f.n, f.err
}

func TestLimitedWriter_ExactBoundary(t *testing.T) {
	t.Run("negative_limit_rejected", func(t *testing.T) {
		var buf bytes.Buffer
		if _, err := newLimitedWriter(&buf, -1); err == nil {
			t.Fatal("expected error for negative limit in newLimitedWriter")
		}
		lw := &limitedWriter{w: &buf, limit: -5}
		if _, err := lw.Write([]byte("a")); err == nil {
			t.Fatal("expected error for negative limit in Write")
		}
	})

	t.Run("zero_limit", func(t *testing.T) {
		var buf bytes.Buffer
		lw, err := newLimitedWriter(&buf, 0)
		if err != nil {
			t.Fatal(err)
		}
		n, err := lw.Write(nil)
		if err != nil || n != 0 || lw.truncated {
			t.Fatalf("empty write into limit=0: n=%d err=%v truncated=%v", n, err, lw.truncated)
		}
		n, err = lw.Write([]byte("x"))
		if err != nil || n != 1 || !lw.truncated || buf.Len() != 0 {
			t.Fatalf("1-byte write into limit=0: n=%d err=%v truncated=%v buf=%d", n, err, lw.truncated, buf.Len())
		}
	})

	t.Run("exact_limit_not_truncated", func(t *testing.T) {
		var buf bytes.Buffer
		lw, err := newLimitedWriter(&buf, 5)
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range []string{"ab", "cde"} {
			n, err := lw.Write([]byte(chunk))
			if err != nil || n != len(chunk) {
				t.Fatalf("write %q: n=%d err=%v", chunk, n, err)
			}
		}
		if lw.truncated || buf.String() != "abcde" {
			t.Fatalf("exact limit: truncated=%v buf=%q", lw.truncated, buf.String())
		}
		// Empty write at exact limit must not flip truncated.
		if n, err := lw.Write([]byte{}); err != nil || n != 0 || lw.truncated {
			t.Fatalf("empty write at limit: n=%d err=%v truncated=%v", n, err, lw.truncated)
		}
	})

	t.Run("partial_write_sets_truncated", func(t *testing.T) {
		var buf bytes.Buffer
		lw, err := newLimitedWriter(&buf, 5)
		if err != nil {
			t.Fatal(err)
		}
		n, err := lw.Write([]byte("abcdefg"))
		if err != nil || n != 7 || !lw.truncated || buf.String() != "abcde" {
			t.Fatalf("partial write: n=%d err=%v truncated=%v buf=%q", n, err, lw.truncated, buf.String())
		}
	})

	t.Run("discard_after_limit_sets_truncated", func(t *testing.T) {
		var buf bytes.Buffer
		lw, err := newLimitedWriter(&buf, 4)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lw.Write([]byte("abcd")); err != nil {
			t.Fatal(err)
		}
		if lw.truncated {
			t.Fatal("should not be truncated at exact limit")
		}
		n, err := lw.Write([]byte("e"))
		if err != nil || n != 1 || !lw.truncated || buf.String() != "abcd" {
			t.Fatalf("discard write: n=%d err=%v truncated=%v buf=%q", n, err, lw.truncated, buf.String())
		}
		// Empty write after truncation keeps truncated=true.
		if _, err := lw.Write(nil); err != nil || !lw.truncated {
			t.Fatalf("empty write after truncation cleared flag: err=%v truncated=%v", err, lw.truncated)
		}
	})

	t.Run("underlying_error_takes_precedence", func(t *testing.T) {
		wantErr := errors.New("disk full")
		lw, err := newLimitedWriter(failingWriter{n: 2, err: wantErr}, 5)
		if err != nil {
			t.Fatal(err)
		}
		n, err := lw.Write([]byte("abcdefgh"))
		if !errors.Is(err, wantErr) || n != 2 || lw.truncated {
			t.Fatalf("failing write: n=%d err=%v truncated=%v (want err=%v, truncated=false)", n, err, lw.truncated, wantErr)
		}
	})
}

func TestCaptureStdout_CachedPathTruncation(t *testing.T) {
	ctx := context.Background()

	t.Run("negative_maxBytes_rejected", func(t *testing.T) {
		r := NewDockerContainerRunner()
		if _, _, err := r.CaptureStdout(ctx, "cid", -1); err == nil {
			t.Fatal("expected error for negative maxBytes on logs path")
		}
		// Also verify cached path rejects negative maxBytes instead of slicing out[:-1].
		r.runOutputs["cached"] = capturedOutput{data: []byte("abc"), truncated: false}
		if _, _, err := r.CaptureStdout(ctx, "cached", -1); err == nil {
			t.Fatal("expected error for negative maxBytes on cached path")
		}
	})

	t.Run("zero_maxBytes_uses_default_limit", func(t *testing.T) {
		r := NewDockerContainerRunner()
		r.stdoutLimit = 4
		r.runOutputs["cid"] = capturedOutput{data: []byte("abcdef"), truncated: false}
		out, trunc, err := r.CaptureStdout(ctx, "cid", 0)
		if err != nil || !trunc || string(out) != "abcd" {
			t.Fatalf("got out=%q trunc=%v err=%v, want abcd/true/nil", out, trunc, err)
		}
	})

	t.Run("cached_exact_and_trimmed", func(t *testing.T) {
		r := NewDockerContainerRunner()
		r.runOutputs["exact"] = capturedOutput{data: []byte("0123456789"), truncated: false}
		out, trunc, err := r.CaptureStdout(ctx, "exact", 10)
		if err != nil || trunc || len(out) != 10 {
			t.Fatalf("exact: len=%d trunc=%v err=%v", len(out), trunc, err)
		}

		r.runOutputs["trim"] = capturedOutput{data: []byte("0123456789"), truncated: false}
		out, trunc, err = r.CaptureStdout(ctx, "trim", 5)
		if err != nil || !trunc || string(out) != "01234" {
			t.Fatalf("trim: out=%q trunc=%v err=%v", out, trunc, err)
		}
	})

	t.Run("cached_truncated_preserved_when_maxBytes_larger", func(t *testing.T) {
		r := NewDockerContainerRunner()
		r.runOutputs["clip"] = capturedOutput{data: []byte("0123456789"), truncated: true}
		out, trunc, err := r.CaptureStdout(ctx, "clip", 20)
		if err != nil || !trunc || len(out) != 10 {
			t.Fatalf("preserved: len=%d trunc=%v err=%v (want 10/true/nil)", len(out), trunc, err)
		}
	})
}

func TestFormatTruncatedStderr(t *testing.T) {
	if got := formatTruncatedStderr("boom\n", true); got != "boom [stderr truncated]" {
		t.Fatalf("got %q", got)
	}
	// Tool output containing the marker must not alter flag behavior.
	if got := formatTruncatedStderr("note [stderr truncated]\n", false); got != "note [stderr truncated]" {
		t.Fatalf("got %q", got)
	}
}
