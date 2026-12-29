package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/engine"
	"github.com/quantumweave/orionweave/proxy"
)

const defaultGatewayIP = "172.31.0.1"

type startupReaper interface {
	ReapWithRetry(ctx context.Context) ([]string, error)
}

// cliDeps holds Go-internal dependency seams for tests; never exposed via CLI flags or env vars.
type cliDeps struct {
	sandbox   engine.Sandbox
	runner    engine.ContainerRunner
	listenFn  func(network, addr string) (net.Listener, error)
	serveFn   func(ctx context.Context, rawLn net.Listener, gw netip.Addr, tp *proxy.TransparentProxy, passthrough bool) (func() error, error)
	gatewayIP string
	onProxy   func(jobID string, tp *proxy.TransparentProxy, ln net.Listener)
}

func runStartup(ctx context.Context, r startupReaper) error {
	swept, err := r.ReapWithRetry(ctx)
	if err != nil {
		return fmt.Errorf("startup reap: %w", err)
	}
	if len(swept) > 0 {
		log.Printf("startup reap cleaned %d orphan(s): %v", len(swept), swept)
	}
	return nil
}

func parseScopeFile(path string) (contracts.ScopeRecord, error) {
	var scope contracts.ScopeRecord
	raw, err := os.ReadFile(path)
	if err != nil {
		return scope, fmt.Errorf("read scope file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&scope); err != nil {
		return scope, fmt.Errorf("decode scope file: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return scope, errors.New("decode scope file: trailing data")
	}
	if err := scope.Validate(); err != nil {
		return scope, fmt.Errorf("invalid scope: %w", err)
	}
	return scope, nil
}

func parseJobsFile(path string, scope contracts.ScopeRecord) ([]contracts.ScanJob, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read jobs file: %w", err)
	}
	var jobs []contracts.ScanJob
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&jobs); err != nil {
		return nil, fmt.Errorf("decode jobs file: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("decode jobs file: trailing data")
	}
	if len(jobs) == 0 {
		return nil, errors.New("jobs file must contain at least one job")
	}
	for i, j := range jobs {
		if strings.TrimSpace(j.JobID) == "" || strings.TrimSpace(j.Tool) == "" {
			return nil, fmt.Errorf("job[%d] missing job_id or tool", i)
		}
		if !slices.Contains(scope.TiersAllowed, j.Tier) {
			return nil, fmt.Errorf("job[%d] tier %q not in scope.tiers_allowed", i, j.Tier)
		}
	}
	return jobs, nil
}

func runScanJobs(
	ctx context.Context,
	ctrl *engine.JobController,
	loader *engine.ManifestLoader,
	regoSource string,
	scope contracts.ScopeRecord,
	jobs []contracts.ScanJob,
	deps cliDeps,
) error {
	if err := scope.Validate(); err != nil {
		return fmt.Errorf("invalid scope: %w", err)
	}
	listenFn := deps.listenFn
	if listenFn == nil {
		listenFn = net.Listen
	}
	serveFn := deps.serveFn
	if serveFn == nil {
		serveFn = startProxyListenerLoop
	}
	gwStr := deps.gatewayIP
	if gwStr == "" {
		gwStr = defaultGatewayIP
	}
	gwIP, err := netip.ParseAddr(gwStr)
	if err != nil {
		return fmt.Errorf("invalid gateway IP %q: %w", gwStr, err)
	}

	// SharedTargetLimiter is scoped to this single CLI run; concurrent CLI runs can still exceed MaxRPS.
	sharedLimiter := proxy.NewTargetRateLimiter(
		scope.Limits.MaxRPS,
		scope.Limits.MaxQueueDepth,
		time.Duration(scope.Limits.MaxWaitMS)*time.Millisecond,
	)

	for _, job := range jobs {
		if err := runSingleJob(ctx, ctrl, loader, regoSource, scope, job, sharedLimiter, listenFn, serveFn, gwIP, deps.onProxy); err != nil {
			return err
		}
	}
	return nil
}

func runSingleJob(
	ctx context.Context,
	ctrl *engine.JobController,
	loader *engine.ManifestLoader,
	regoSource string,
	scope contracts.ScopeRecord,
	job contracts.ScanJob,
	sharedLimiter *proxy.TargetRateLimiter,
	listenFn func(string, string) (net.Listener, error),
	serveFn func(context.Context, net.Listener, netip.Addr, *proxy.TransparentProxy, bool) (func() error, error),
	gwIP netip.Addr,
	onProxy func(string, *proxy.TransparentProxy, net.Listener),
) (retErr error) {
	if err := ctrl.ClearProxy(); err != nil {
		return fmt.Errorf("clear proxy before job %s: %w", job.JobID, err)
	}
	defer func() {
		if cerr := ctrl.ClearProxy(); cerr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("clear proxy after job %s: %w", job.JobID, cerr))
		}
	}()

	manifest, err := loader.Load(job.Tool)
	if err != nil {
		return fmt.Errorf("load manifest for %s: %w", job.Tool, err)
	}

	needsProxy := manifest.SpeaksHTTP || manifest.NeedsTLSPassthrough
	if needsProxy {
		rawLn, err := listenFn("tcp4", "0.0.0.0:0")
		if err != nil {
			return fmt.Errorf("bind proxy listener for %s: %w", job.JobID, err)
		}
		proxyPort := rawLn.Addr().(*net.TCPAddr).Port
		if err := ctrl.SetProxyPort(proxyPort); err != nil {
			_ = rawLn.Close()
			return fmt.Errorf("set proxy port for %s: %w", job.JobID, err)
		}

		passthrough := manifest.NeedsTLSPassthrough && !manifest.SpeaksHTTP
		tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
			JobID:               job.JobID,
			Tier:                job.Tier,
			Scope:               scope,
			PinnedDNS:           job.PinnedDNS,
			RegoSource:          regoSource,
			Passthrough:         passthrough,
			SharedTargetLimiter: sharedLimiter,
		})
		if err != nil {
			_ = rawLn.Close()
			return fmt.Errorf("create proxy for %s: %w", job.JobID, err)
		}
		closeFn, err := serveFn(ctx, rawLn, gwIP, tp, passthrough)
		if err != nil {
			tp.Abort()
			_ = rawLn.Close()
			return fmt.Errorf("start proxy loop for %s: %w", job.JobID, err)
		}
		defer func() {
			done := make(chan error, 1)
			go func() {
				tp.Abort()
				err := closeFn()
				if errors.Is(err, net.ErrClosed) {
					err = nil
				}
				done <- err
			}()
			select {
			case cerr := <-done:
				if cerr != nil {
					retErr = errors.Join(retErr, fmt.Errorf("close proxy listener for %s: %w", job.JobID, cerr))
				}
			case <-time.After(10 * time.Second):
				retErr = errors.Join(retErr, fmt.Errorf("proxy cleanup timed out after 10s for %s", job.JobID))
			}
		}()

		if err := ctrl.SetProxyTrafficMonitor(tp); err != nil {
			return fmt.Errorf("set proxy monitor for %s: %w", job.JobID, err)
		}
		if !passthrough {
			if err := ctrl.SetProxyCACertPEM(tp.CACertPEM()); err != nil {
				return fmt.Errorf("set proxy CA for %s: %w", job.JobID, err)
			}
		}
		if onProxy != nil {
			onProxy(job.JobID, tp, rawLn)
		}
	}

	if _, err := ctrl.RunJob(ctx, job, scope); err != nil {
		return fmt.Errorf("run job %s: %w", job.JobID, err)
	}
	return nil
}

func runCLI(ctx context.Context, args []string, deps cliDeps) error {
	fs := flag.NewFlagSet("orionweave", flag.ContinueOnError)
	scopePath := fs.String("scope", "", "path to ScopeRecord JSON file")
	jobsPath := fs.String("jobs", "", "path to ScanJob[] JSON file")
	policyPath := fs.String("policy", "policy/scope.rego", "path to OPA Rego scope policy")
	toolsDir := fs.String("tools-dir", os.Getenv("ORIONWEAVE_TOOLS_DIR"), "path to tools manifest directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dir := *toolsDir
	if dir == "" {
		dir = "tools"
	}
	loader := engine.NewManifestLoader(dir)
	ctrl := engine.NewJobController(deps.sandbox, deps.runner, loader, 0)
	if err := runStartup(ctx, ctrl); err != nil {
		return err
	}

	if *scopePath == "" && *jobsPath == "" {
		log.Println("orionweave engine ready")
		return nil
	}
	if *scopePath == "" || *jobsPath == "" {
		return errors.New("both --scope and --jobs are required when running jobs")
	}

	scope, err := parseScopeFile(*scopePath)
	if err != nil {
		return err
	}
	jobs, err := parseJobsFile(*jobsPath, scope)
	if err != nil {
		return err
	}
	regoBytes, err := os.ReadFile(*policyPath)
	if err != nil {
		return fmt.Errorf("read policy %s: %w", *policyPath, err)
	}

	return runScanJobs(ctx, ctrl, loader, string(regoBytes), scope, jobs, deps)
}

func main() {
	sb, err := newDefaultSandbox()
	if err != nil {
		log.Fatalf("init sandbox: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deps := cliDeps{
		sandbox: sb,
		runner:  engine.NewDockerContainerRunner(),
	}
	if err := runCLI(ctx, os.Args[1:], deps); err != nil {
		log.Fatalf("%v", err)
	}
}
