//go:build go1.27

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
)

func run(args []string, output io.Writer) error {
	const usage = "usage: echo-receipt-review [-ledger|-ledger-v1|-compare] (trusted-pins.json | -pub CLIENT.pub SERVER.pub) INPUT [SECOND_EXPORT]"
	ledger := false
	compare := len(args) > 0 && args[0] == "-compare"
	if compare {
		args = args[1:]
	}
	format := echoreceipt.Format
	if !compare && len(args) > 0 && (args[0] == "-ledger" || args[0] == "-ledger-v1") {
		ledger = true
		if args[0] == "-ledger-v1" {
			format = echoreceipt.V1Format
		}
		args = args[1:]
	}
	var pins []echoreceipt.Pin
	var data echoreceipt.Export
	var path string
	var second string
	if compare {
		if len(args) != 3 && len(args) != 5 {
			return fmt.Errorf("%s", usage)
		}
		second = args[len(args)-1]
		args = args[:len(args)-1]
	}
	switch {
	case len(args) == 4 && args[0] == "-pub":
		for i, role := range []string{"client", "server"} {
			pin, err := echoreceipt.ReadPublicPin(role, args[i+1])
			if err != nil {
				return err
			}
			pins = append(pins, pin)
		}
		path = args[3]
	case len(args) == 2 && args[0] != "-pub":
		if err := echoreceipt.Read(args[0], &pins); err != nil {
			return err
		}
		path = args[1]
	default:
		return fmt.Errorf("%s", usage)
	}
	if ledger {
		var err error
		data, err = echoreceipt.ReadLedgerFor(format, path, pins)
		if err != nil {
			return err
		}
	} else if err := echoreceipt.Read(path, &data); err != nil {
		return err
	}
	if compare {
		var other echoreceipt.Export
		if err := echoreceipt.Read(second, &other); err != nil {
			return err
		}
		result, err := echoreceipt.CompareViews(pins, data, other)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(output)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	report, err := echoreceipt.Review(pins, data)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(output)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
func main() {
	if e := run(os.Args[1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
