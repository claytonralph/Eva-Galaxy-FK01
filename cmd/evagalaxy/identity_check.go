// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

func identityCheck(args []string) {
	fs := flag.NewFlagSet("identity-check", flag.ExitOnError)
	name := fs.String("name", "", "file name prefix")
	unlock := fs.String("unlock-key", "", "separate storage key file for protected identity")
	fs.Parse(args)
	if *name == "" || fs.NArg() != 0 {
		log.Fatal("identity-check: -name is required; no positional arguments")
	}
	var info evagalaxy.IdentityInfo
	var err error
	if *unlock != "" {
		info, err = evagalaxy.CheckProtectedIdentityPair(*name+".key", *name+".pub", *unlock)
	} else {
		info, err = evagalaxy.CheckIdentityPair(*name+".key", *name+".pub")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("identity pair matches\nEd25519 fingerprint %s\n", info.Classical)
	fmt.Printf("Ed25519 public key SHA-256 %s\n", info.EdSHA256)
	if info.PQSHA256 != "" {
		fmt.Printf("ML-DSA-65 public key SHA-256 %s\n", info.PQSHA256)
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
