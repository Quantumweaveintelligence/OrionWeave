package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/quantumweave/orionweave/engine"
)

const defaultProxyPort = 8080

type startupReaper interface {
	ReapWithRetry(ctx context.Context) ([]string, error)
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

func main() {
	sb, err := newDefaultSandbox()
	if err != nil {
		log.Fatalf("init sandbox: %v", err)
	}

	toolsDir := os.Getenv("ORIONWEAVE_TOOLS_DIR")
	if toolsDir == "" {
		toolsDir = "tools"
	}
	loader := engine.NewManifestLoader(toolsDir)
	runner := engine.NewDockerContainerRunner()
	ctrl := engine.NewJobController(sb, runner, loader, defaultProxyPort)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runStartup(ctx, ctrl); err != nil {
		log.Fatalf("%v", err)
	}

	log.Println("orionweave engine ready")
}
