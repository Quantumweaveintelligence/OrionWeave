//go:build !linux

package main

import (
	"fmt"

	"github.com/quantumweave/orionweave/engine"
)

func newDefaultSandbox() (engine.Sandbox, error) {
	return nil, fmt.Errorf("orionweave engine sandbox requires Linux")
}
