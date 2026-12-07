// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"os"
	"testing"
)

// requireNative turns a silent skip into a failure when release CI sets
// EVA_REQUIRE_NATIVE=1, so signer-dependent LOCK-S tests cannot pass by
// not running. Local developer runs keep the existing skip behaviour.
func requireNative(t *testing.T) {
	t.Helper()
	if os.Getenv("EVA_REQUIRE_NATIVE") == "1" {
		t.Fatal("EVA_REQUIRE_NATIVE=1 but EVA_SIGNER_EXECUTABLE is not set")
	}
}
