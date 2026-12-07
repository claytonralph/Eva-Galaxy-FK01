//go:build echo_observe_lab && go1.27

package main

import (
	"flag"
	"fmt"
	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
	"log"
)

func init() { localEchoCommand = echoLocal }
func echoLocal(args []string) {
	fs := flag.NewFlagSet("echo-local", flag.ExitOnError)
	out := fs.String("out", "", "new directory for public laboratory evidence")
	exchange := fs.Bool("peer-exchange", false, "exchange sample receipts over the local confirmed-message connection")
	apex := fs.Bool("apex", false, "select experimental ML-DSA-65 opening for the fixed peer-exchange demonstration")
	fs.Parse(args)
	if *out == "" || fs.NArg() != 0 || (*apex && !*exchange) {
		log.Fatal("specify -out NEW_DIRECTORY; -apex requires -peer-exchange; explicit opt-in only")
	}
	run := evagalaxy.RunLocalEcho
	if *exchange {
		run = evagalaxy.RunLocalPeerEcho
	}
	if *apex {
		run = evagalaxy.RunLocalApexPeerEcho
	}
	if err := run(*out); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Saved chained local checkpoint receipts and separate sample public pins.")
	fmt.Println("Laboratory format only; no network negotiation or external identity assurance.")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
