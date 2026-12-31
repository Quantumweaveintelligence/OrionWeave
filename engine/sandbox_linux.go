//go:build linux

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/proxy"
)

const (
	defaultLockPath    = "/run/orionweave/job.lock"
	defaultJobSubnet   = "172.31.0.0/24"
	defaultGatewayIP   = "172.31.0.1"
	defaultPauseIP     = "172.31.0.3"
	defaultPauseImage  = "alpine:3.21"
	defaultDNSStubPort = 5353
	minProxyUID        = 10100
	maxProxyUID        = 10999
)

type jobState struct {
	jobID    string
	netName  string
	pauseID  string
	pausePID int
	spec     NftRuleSpec
	dnsStub  *proxy.PinnedDNSStub
	lock     *JobLock
}

// LinuxSandbox implements Sandbox using dedicated per-job Docker bridges,
// host-netns inet nftables, pinned pause containers, and flock single-job locking.
type LinuxSandbox struct {
	LockPath      string
	JobSubnet     string
	GatewayIP     netip.Addr
	PauseIP       netip.Addr
	PauseImage    string
	RequireGVisor bool

	mu   sync.Mutex
	jobs map[string]*jobState
}

// NewLinuxSandbox constructs a LinuxSandbox with safe defaults.
func NewLinuxSandbox() *LinuxSandbox {
	return &LinuxSandbox{
		LockPath:      defaultLockPath,
		JobSubnet:     defaultJobSubnet,
		GatewayIP:     netip.MustParseAddr(defaultGatewayIP),
		PauseIP:       netip.MustParseAddr(defaultPauseIP),
		PauseImage:    defaultPauseImage,
		RequireGVisor: true,
		jobs:          make(map[string]*jobState),
	}
}

func runCmdTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func (s *LinuxSandbox) preflightDeps() PreflightDeps {
	return PreflightDeps{
		KernelRelease: func() (string, error) {
			out, err := runCmdTimeout(5*time.Second, "uname", "-r")
			return strings.TrimSpace(string(out)), err
		},
		RunscVersion: func() (string, error) {
			out, err := runCmdTimeout(5*time.Second, "runsc", "--version")
			return strings.TrimSpace(string(out)), err
		},
		DockerFirewallBackend: func() (string, error) {
			out, err := runCmdTimeout(5*time.Second, "docker", "info", "--format", "{{json .}}")
			if err != nil {
				return "", err
			}
			var info struct {
				FirewallBackend *struct {
					Driver string `json:"Driver"`
				} `json:"FirewallBackend"`
			}
			if err := json.Unmarshal(out, &info); err != nil {
				return "", fmt.Errorf("parse docker info json: %w", err)
			}
			if info.FirewallBackend != nil {
				return strings.TrimSpace(info.FirewallBackend.Driver), nil
			}
			// Older Docker (<28) omits FirewallBackend: verify iptables is active rather than guessing.
			if _, err := runCmdTimeout(5*time.Second, "iptables", "-t", "nat", "-S"); err != nil {
				return "", fmt.Errorf("docker FirewallBackend absent and iptables probe failed: %w", err)
			}
			return "iptables", nil
		},
		ReadSysctl: func(key string) (string, error) {
			p := filepath.Join("/proc/sys", strings.ReplaceAll(key, ".", "/"))
			b, err := os.ReadFile(p)
			return strings.TrimSpace(string(b)), err
		},
		WriteSysctl: func(key, val string) error {
			p := filepath.Join("/proc/sys", strings.ReplaceAll(key, ".", "/"))
			return os.WriteFile(p, []byte(val+"\n"), 0o644)
		},
		Modprobe: func(mod string) error {
			_, err := runCmdTimeout(5*time.Second, "modprobe", mod)
			return err
		},
		HasStaleFlows: func(_ string) (bool, error) {
			out, err := runCmdTimeout(5*time.Second, "conntrack", "-L", "-s", s.PauseIP.String())
			if err != nil {
				return false, err
			}
			if strings.TrimSpace(string(out)) != "" {
				return true, nil
			}
			out2, err := runCmdTimeout(5*time.Second, "conntrack", "-L", "-d", s.PauseIP.String())
			if err != nil {
				return false, err
			}
			return strings.TrimSpace(string(out2)) != "", nil
		},
		ExpectedRunsc: ExpectedRunscVersion,
		JobSubnet:     s.JobSubnet,
		RequireGVisor: s.RequireGVisor,
	}
}

func allocateProxyUID(jobMark uint32) uint32 {
	span := uint32(maxProxyUID - minProxyUID + 1)
	uid := uint32(minProxyUID) + (jobMark % span)
	// Avoid collision with /etc/passwd UIDs if present.
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		used := make(map[uint32]bool)
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 3 {
				if v, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
					used[uint32(v)] = true
				}
			}
		}
		for i := uint32(0); i < span; i++ {
			cand := uint32(minProxyUID) + ((uid - uint32(minProxyUID) + i) % span)
			if !used[cand] {
				return cand
			}
		}
	}
	return uid
}

// CreateNetns runs preflight, acquires the single-job flock, creates the dedicated
// per-job Docker bridge, disables IPv6 on the bridge, and starts the pinned pause container.
func (s *LinuxSandbox) CreateNetns(ctx context.Context, jobID string) (string, error) {
	if err := Preflight(s.preflightDeps()); err != nil {
		return "", err
	}
	lock, err := AcquireJobLock(s.LockPath, jobID)
	if err != nil {
		return "", err
	}

	bridge, table, mark, err := JobNetworkIDs(jobID)
	if err != nil {
		_ = lock.Release()
		return "", err
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	proxyUID := allocateProxyUID(mark)

	if out, err := exec.CommandContext(ctx, "docker", "network", "create",
		"--driver", "bridge",
		"-o", "com.docker.network.bridge.name="+bridge,
		"--subnet", s.JobSubnet,
		netName,
	).CombinedOutput(); err != nil {
		_ = lock.Release()
		return "", fmt.Errorf("create job network %s: %w (%s)", netName, err, strings.TrimSpace(string(out)))
	}

	// Disable IPv6 on the job bridge.
	_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv6/conf", bridge, "disable_ipv6"), []byte("1\n"), 0o644)

	// Start pinned pause container with explicit IPv4 (--ip) on the dedicated job bridge.
	pauseName := "ow-pause-" + strings.TrimPrefix(bridge, "ow-br-")
	pauseID, err := s.startPauseContainer(ctx, pauseName, netName, jobID)
	if err != nil {
		_ = lock.Release()
		return "", err
	}

	pidOut, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Pid}}", pauseID).Output()
	pausePID := 0
	if err == nil {
		pausePID, _ = strconv.Atoi(strings.TrimSpace(string(pidOut)))
	}

	// Disable IPv6 inside pause netns and on its host-side veth.
	if pausePID > 0 {
		_ = exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(pausePID), "-n",
			"sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1").Run()
		if linkOut, err := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(pausePID), "-n",
			"ip", "-o", "link", "show", "eth0").Output(); err == nil {
			if idx := parseIfIndex(string(linkOut)); idx != "" {
				if veth := findHostVeth(idx); veth != "" {
					_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv6/conf", veth, "disable_ipv6"), []byte("1\n"), 0o644)
				}
			}
		}
	}

	s.mu.Lock()
	s.jobs[jobID] = &jobState{
		jobID:    jobID,
		netName:  netName,
		pauseID:  pauseID,
		pausePID: pausePID,
		lock:     lock,
		spec: NftRuleSpec{
			JobID:       jobID,
			BridgeName:  bridge,
			TableName:   table,
			PauseIP:     s.PauseIP,
			GatewayIP:   s.GatewayIP,
			ProxyUID:    proxyUID,
			JobMark:     mark,
			DNSStubIP:   s.GatewayIP,
			DNSStubPort: defaultDNSStubPort,
		},
	}
	s.mu.Unlock()
	return pauseID, nil
}

// SetupNftables starts the gateway-bound PinnedDNSStub, flushes any stale conntrack
// for PauseIP, and atomically loads the baseline nftables ruleset.
func (s *LinuxSandbox) SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedIPs map[string][]string) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown job %q", jobID)
	}

	exclCIDRs, err := parseExcludedCIDRs(scope.OutOfScope.CIDRs)
	if err != nil {
		return err
	}
	filteredPinned, droppedPinned, err := filterExcludedPinnedIPs(pinnedIPs, exclCIDRs)
	if err != nil {
		return err
	}
	if len(droppedPinned) > 0 {
		log.Printf("sandbox: dropped excluded pinned IPs for job %s: %v", jobID, droppedPinned)
	}

	stub := proxy.NewPinnedDNSStub(filteredPinned)
	// Bind explicitly to GatewayIP:5353, never 0.0.0.0:5353.
	if _, err := stub.Start(netip.AddrPortFrom(s.GatewayIP, defaultDNSStubPort).String()); err != nil {
		return fmt.Errorf("start pinned dns stub on %s:%d: %w", s.GatewayIP, defaultDNSStubPort, err)
	}
	st.dnsStub = stub

	st.spec.ExcludedCIDRs = exclCIDRs
	st.spec.AllowedDests = buildAllowedDests(filteredPinned, scope.InScope.Ports)
	st.spec.AllowIPv6 = false

	// Flush stale conntrack for PauseIP before loading ruleset.
	_ = exec.CommandContext(ctx, "conntrack", "-D", "-s", st.spec.PauseIP.String()).Run()
	_ = exec.CommandContext(ctx, "conntrack", "-D", "-d", st.spec.PauseIP.String()).Run()

	rules, err := RenderSetupRuleset(st.spec)
	if err != nil {
		return err
	}
	if err := applyNft(ctx, rules); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", st.spec.TableName).CombinedOutput(); err != nil {
		return fmt.Errorf("verify nft table %s: %w (%s)", st.spec.TableName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// AddToolRules updates the job's nftables table for a specific tool's SpeaksHTTP/passthrough/rate settings.
func (s *LinuxSandbox) AddToolRules(ctx context.Context, jobID string, manifest contracts.ToolManifest, proxyPort int, ratePerSec int) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown job %q", jobID)
	}
	st.spec.SpeaksHTTP = manifest.SpeaksHTTP
	st.spec.NeedsTLSPassthrough = manifest.NeedsTLSPassthrough
	st.spec.ProxyPort = proxyPort
	st.spec.RateLimitPerSec = ratePerSec

	// Atomically replace existing baseline/tool table in a single nft transaction (no fail-open gap).
	rules, err := RenderSetupRuleset(st.spec)
	if err != nil {
		return err
	}
	createLine := "create table inet " + st.spec.TableName + "\n"
	atomicSwap := fmt.Sprintf("add table inet %s\ndelete table inet %s\n%s",
		st.spec.TableName, st.spec.TableName, strings.TrimPrefix(rules, createLine))
	if err := applyNft(ctx, atomicSwap); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", st.spec.TableName).CombinedOutput(); err != nil {
		return fmt.Errorf("verify nft table %s: %w (%s)", st.spec.TableName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RemoveToolRules atomically swaps the job table back to drop-only abort rules
// (never leaving the pause container unfiltered before Teardown).
func (s *LinuxSandbox) RemoveToolRules(ctx context.Context, jobID string, _ string) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	s.mu.Unlock()
	if !ok {
		return nil
	}
	rules, err := RenderAbortRuleset(st.spec)
	if err != nil {
		return err
	}
	return applyNft(ctx, rules)
}

// Abort atomically swaps all 4 chains to drop-only (even if setup table was half torn down)
// and deletes conntrack entries by PauseIP and JobMark (never global -F).
func (s *LinuxSandbox) Abort(ctx context.Context, jobID string) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	var spec NftRuleSpec
	if ok {
		spec = st.spec
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	rules, err := RenderAbortRuleset(spec)
	if err != nil {
		return err
	}
	if err := applyNft(ctx, rules); err != nil {
		return err
	}
	delArgs, err := ConntrackDeleteArgs(spec.PauseIP, spec.JobMark)
	if err != nil {
		return err
	}
	for _, args := range delArgs {
		_ = exec.CommandContext(ctx, "conntrack", args...).Run()
	}
	return nil
}

// ReleaseLock releases the per-job flock without tearing down containers or nft tables.
// The job entry stays in the map so Abort and VerifyClean still work.
// Idempotent: safe to call after Teardown or after a previous ReleaseLock.
func (s *LinuxSandbox) ReleaseLock(jobID string) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	lock := st.lock
	st.lock = nil
	s.mu.Unlock()
	if lock != nil {
		return lock.Release()
	}
	return nil
}

// Teardown kills job containers, stops the DNS stub, removes nft table, deletes conntrack,
// removes the per-job Docker network, and releases the flock gate.
func (s *LinuxSandbox) Teardown(ctx context.Context, jobID string) error {
	s.mu.Lock()
	st, ok := s.jobs[jobID]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	delete(s.jobs, jobID)
	lock := st.lock
	st.lock = nil
	s.mu.Unlock()

	if cidsOut, err := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label=orionweave.job="+jobID).Output(); err == nil {
		for _, cid := range strings.Fields(string(cidsOut)) {
			_ = exec.CommandContext(ctx, "docker", "rm", "-f", cid).Run()
		}
	}
	if st.dnsStub != nil {
		_ = st.dnsStub.Close()
	}
	_ = exec.CommandContext(ctx, "nft", "delete", "table", "inet", st.spec.TableName).Run()
	if delArgs, err := ConntrackDeleteArgs(st.spec.PauseIP, st.spec.JobMark); err == nil {
		for _, args := range delArgs {
			_ = exec.CommandContext(ctx, "conntrack", args...).Run()
		}
	}
	_ = exec.CommandContext(ctx, "docker", "network", "rm", st.netName).Run()
	if lock != nil {
		_ = lock.Release()
	}
	return nil
}

// VerifyClean checks for leftover containers, nft tables, Docker networks, bridge interfaces,
// iptables MASQUERADE/FORWARD rules referencing ow-br-* or job subnet, and conntrack entries.
func (s *LinuxSandbox) VerifyClean(ctx context.Context, jobID string) error {
	bridge, table, mark, err := JobNetworkIDs(jobID)
	if err != nil {
		return err
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")

	out, err := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label=orionweave.job="+jobID).CombinedOutput()
	if err != nil {
		return fmt.Errorf("verify clean docker ps: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if strings.TrimSpace(string(out)) != "" {
		return fmt.Errorf("leftover containers for job %s: %s", jobID, strings.TrimSpace(string(out)))
	}

	nftOut, err := exec.CommandContext(ctx, "nft", "list", "tables").CombinedOutput()
	if err != nil {
		return fmt.Errorf("verify clean nft list tables: %w (%s)", err, strings.TrimSpace(string(nftOut)))
	}
	for _, line := range strings.Split(string(nftOut), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "table" && fields[1] == "inet" && fields[2] == table {
			return fmt.Errorf("leftover nft table inet %s", table)
		}
	}

	netOut, err := exec.CommandContext(ctx, "docker", "network", "ls", "--format", "{{.Name}}").CombinedOutput()
	if err != nil {
		return fmt.Errorf("verify clean docker network ls: %w (%s)", err, strings.TrimSpace(string(netOut)))
	}
	for _, line := range strings.Split(string(netOut), "\n") {
		if strings.TrimSpace(line) == netName {
			return fmt.Errorf("leftover docker network %s", netName)
		}
	}

	if _, err := os.Stat(filepath.Join("/sys/class/net", bridge)); err == nil {
		return fmt.Errorf("leftover bridge interface %s", bridge)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("verify clean stat bridge %s: %w", bridge, err)
	}

	for _, tbl := range []string{"nat", "filter"} {
		iptOut, err := exec.CommandContext(ctx, "iptables", "-t", tbl, "-S").CombinedOutput()
		if err != nil {
			return fmt.Errorf("verify clean iptables %s: %w (%s)", tbl, err, strings.TrimSpace(string(iptOut)))
		}
		txt := string(iptOut)
		if strings.Contains(txt, bridge) || strings.Contains(txt, s.JobSubnet) {
			return fmt.Errorf("leftover iptables %s rule referencing %s or %s", tbl, bridge, s.JobSubnet)
		}
	}

	var ctOut, ctErr bytes.Buffer
	ctCmd := exec.CommandContext(ctx, "conntrack", "-L", "-m", fmt.Sprintf("0x%08x", mark))
	ctCmd.Stdout = &ctOut
	ctCmd.Stderr = &ctErr
	if err := ctCmd.Run(); err != nil {
		return fmt.Errorf("verify clean conntrack: %w (%s)", err, strings.TrimSpace(ctErr.String()))
	}
	if strings.TrimSpace(ctOut.String()) != "" {
		return fmt.Errorf("leftover conntrack entries for mark 0x%08x", mark)
	}
	return nil
}

// conntrackDeleteErr returns nil when a conntrack -D command succeeded or exited 1
// with "0 flow entries have been deleted" (no matching flows — normal on clean start).
// Any other error is returned as-is.
func conntrackDeleteErr(runErr error, stderr string) error {
	if runErr == nil {
		return nil
	}
	if strings.Contains(stderr, "0 flow entries have been deleted") {
		return nil
	}
	return fmt.Errorf("%w (%s)", runErr, strings.TrimSpace(stderr))
}

// Reap sweeps stale orionweave.job=* containers, ow_job_* nft tables, ow-net-* networks,
// unheld flock files, and PauseIP conntrack entries. Fails closed on errors and holds the
// job lock during non-dry-run sweeps so concurrent restarts cannot destroy a live job.
func (s *LinuxSandbox) Reap(ctx context.Context, dryRun bool) ([]string, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}

	var swept []string
	var errs []error

	if !dryRun {
		lock, err := AcquireJobLock(s.LockPath, "reaper")
		if err != nil {
			return nil, fmt.Errorf("reap acquire lock: %w", err)
		}
		defer func() { _ = lock.Release() }()
	} else if reaped, err := ReapStaleLock(s.LockPath, true); err != nil {
		errs = append(errs, fmt.Errorf("reap check stale lock: %w", err))
	} else if reaped {
		swept = append(swept, "lock:"+s.LockPath)
	}

	var containerErr error
	if out, err := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label=orionweave.job").Output(); err != nil {
		containerErr = fmt.Errorf("reap list containers: %w", err)
		errs = append(errs, containerErr)
	} else {
		for _, cid := range strings.Fields(string(out)) {
			swept = append(swept, "container:"+cid)
			if !dryRun {
				if rmOut, err := exec.CommandContext(ctx, "docker", "rm", "-f", cid).CombinedOutput(); err != nil {
					rmErr := fmt.Errorf("reap remove container %s: %w (%s)", cid, err, strings.TrimSpace(string(rmOut)))
					containerErr = errors.Join(containerErr, rmErr)
					errs = append(errs, rmErr)
				}
			}
		}
	}

	// Only delete nft tables after all orphaned containers are confirmed dead.
	if out, err := exec.CommandContext(ctx, "nft", "list", "tables").Output(); err != nil {
		errs = append(errs, fmt.Errorf("reap list nft tables: %w", err))
	} else {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && fields[0] == "table" && fields[1] == "inet" && strings.HasPrefix(fields[2], "ow_job_") {
				swept = append(swept, "nft:"+fields[2])
				if !dryRun && containerErr == nil {
					if delOut, err := exec.CommandContext(ctx, "nft", "delete", "table", "inet", fields[2]).CombinedOutput(); err != nil {
						errs = append(errs, fmt.Errorf("reap delete nft table %s: %w (%s)", fields[2], err, strings.TrimSpace(string(delOut))))
					}
				}
			}
		}
	}

	if out, err := exec.CommandContext(ctx, "docker", "network", "ls", "--format", "{{.Name}}").Output(); err != nil {
		errs = append(errs, fmt.Errorf("reap list docker networks: %w", err))
	} else {
		for _, name := range strings.Split(string(out), "\n") {
			name = strings.TrimSpace(name)
			if strings.HasPrefix(name, "ow-net-") {
				swept = append(swept, "network:"+name)
				if !dryRun {
					if rmOut, err := exec.CommandContext(ctx, "docker", "network", "rm", name).CombinedOutput(); err != nil {
						errs = append(errs, fmt.Errorf("reap remove network %s: %w (%s)", name, err, strings.TrimSpace(string(rmOut))))
					}
				}
			}
		}
	}

	if !dryRun && containerErr == nil {
		s.mu.Lock()
		for jid, st := range s.jobs {
			if st.dnsStub != nil {
				_ = st.dnsStub.Close()
			}
			delete(s.jobs, jid)
		}
		s.mu.Unlock()
	}

	if !dryRun && s.PauseIP.IsValid() {
		if err := deleteConntrackFor(ctx, s.PauseIP); err != nil {
			errs = append(errs, err)
		}
	}

	return swept, errors.Join(errs...)
}

func deleteConntrackFor(ctx context.Context, ip netip.Addr) error {
	var errs []error
	for _, flag := range []string{"-s", "-d"} {
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "conntrack", "-D", flag, ip.String())
		cmd.Stderr = &stderr
		if err := conntrackDeleteErr(cmd.Run(), stderr.String()); err != nil {
			errs = append(errs, fmt.Errorf("conntrack -D %s %s: %w", flag, ip, err))
		}
	}
	return errors.Join(errs...)
}

func applyNft(ctx context.Context, rules string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f -: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func parseExcludedCIDRs(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, c := range raw {
		p, err := contracts.ParseStrictCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid out_of_scope.cidrs entry %q: %w", c, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func filterExcludedPinnedIPs(pinnedIPs map[string][]string, excludedCIDRs []netip.Prefix) (map[string][]string, map[string][]string, error) {
	filtered := make(map[string][]string, len(pinnedIPs))
	var dropped map[string][]string
	for host, ips := range pinnedIPs {
		if len(excludedCIDRs) == 0 {
			filtered[host] = append([]string(nil), ips...)
			continue
		}
		kept := make([]string, 0, len(ips))
		for _, raw := range ips {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			addr = addr.WithZone("").Unmap()
			excluded := false
			for _, p := range excludedCIDRs {
				if p.Contains(addr) {
					excluded = true
					break
				}
			}
			if excluded {
				if dropped == nil {
					dropped = make(map[string][]string)
				}
				dropped[host] = append(dropped[host], addr.String())
				continue
			}
			kept = append(kept, addr.String())
		}
		if len(ips) > 0 && len(kept) == 0 {
			return nil, dropped, fmt.Errorf("all pinned IPs for %q fall in out_of_scope.cidrs (%v)", host, dropped[host])
		}
		filtered[host] = kept
	}
	return filtered, dropped, nil
}

func buildAllowedDests(pinnedIPs map[string][]string, ports []int) []AllowedDest {
	seen := make(map[netip.Addr]struct{})
	var out []AllowedDest
	for _, ips := range pinnedIPs {
		for _, raw := range ips {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() {
				continue
			}
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, AllowedDest{IP: addr, Ports: ports})
		}
	}
	return out
}

func parseIfIndex(ipLinkLine string) string {
	idx := strings.Index(ipLinkLine, "eth0@if")
	if idx < 0 {
		return ""
	}
	rest := ipLinkLine[idx+len("eth0@if"):]
	for i, ch := range rest {
		if ch < '0' || ch > '9' {
			return rest[:i]
		}
	}
	return rest
}

func findHostVeth(ifIndex string) string {
	out, err := exec.Command("ip", "-o", "link").Output()
	if err != nil {
		return ""
	}
	prefix := ifIndex + ": "
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, prefix) {
			rest := strings.TrimPrefix(line, prefix)
			name := strings.SplitN(rest, ":", 2)[0]
			return strings.SplitN(name, "@", 2)[0]
		}
	}
	return ""
}

func (s *LinuxSandbox) startPauseContainer(ctx context.Context, pauseName, netName, jobID string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", "run", "-d", "--rm",
		"--name", pauseName,
		"--network", netName,
		"--ip", s.PauseIP.String(),
		"--label", "orionweave.job="+jobID,
		"--label", "orionweave.role=pause",
		s.PauseImage, "sleep", "3600",
	)
	var pauseStdout, pauseStderr bytes.Buffer
	cmd.Stdout = &pauseStdout
	cmd.Stderr = &pauseStderr
	if err := cmd.Run(); err != nil {
		_ = exec.Command("docker", "network", "rm", netName).Run()
		return "", fmt.Errorf("start pause container: %w (%s)", err, strings.TrimSpace(pauseStderr.String()))
	}
	// Keep stderr separate: docker run can pull the pause image here, and
	// CombinedOutput would append its progress text to the container ID.
	pauseID, err := parseContainerID(pauseStdout.String())
	if err != nil {
		_ = exec.Command("docker", "rm", "-f", pauseName).Run()
		_ = exec.Command("docker", "network", "rm", netName).Run()
		return "", fmt.Errorf("start pause container: %w", err)
	}
	return pauseID, nil
}

func parseContainerID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", errors.New("returned an empty container ID")
	}
	if len(id) < 12 || len(id) > 64 {
		return "", fmt.Errorf("returned invalid container ID length %d", len(id))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("returned non-hex container ID %q", id)
		}
	}
	return id, nil
}
