// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

// versionInfo describes implemented capabilities, not a security certification.
type versionInfo struct {
	Version         string `json:"version"`
	Protocol        string `json:"protocol"`
	Confirmation    string `json:"confirmation"`
	SigningBoundary string `json:"signing_boundary"`
	Storage         string `json:"private_storage"`
	PQAvailable     bool   `json:"pq_available"`
	GoVersion       string `json:"go_version"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Experimental    bool   `json:"experimental"`
}

func writeVersion(args []string, w io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprintf(w, banner, evagalaxy.Version)
		return err
	}
	if len(args) != 1 || args[0] != "-json" {
		return fmt.Errorf("version: expected no arguments or -json")
	}
	return json.NewEncoder(w).Encode(versionInfo{
		Version: evagalaxy.Version, Protocol: "eva-galaxy/0.2", Confirmation: "legacy-mac",
		SigningBoundary: "in-process", Storage: "optional-encrypted-file",
		PQAvailable: evagalaxy.PQAvailable(), GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH, Experimental: true,
	})
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
