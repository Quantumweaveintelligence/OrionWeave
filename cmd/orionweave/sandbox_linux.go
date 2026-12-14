//go:build linux

package main

import "github.com/quantumweave/orionweave/engine"

func newDefaultSandbox() (engine.Sandbox, error) {
	return engine.NewLinuxSandbox(), nil
}
