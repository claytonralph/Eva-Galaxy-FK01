//go:build unix

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"errors"
	"os"
)

func checkPrivateMode(info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("evagalaxy: private identity must not grant group or other permissions")
	}
	return nil
}
