// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"errors"
	"os"
)

// openIdentityFile checks the named file and opened handle. A trusted parent
// directory is still required; these checks are not a race-proof sandbox.
func openIdentityFile(path string, private bool) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("evagalaxy: identity path must be a regular file")
	}
	if private {
		if err := checkPrivateMode(before); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err == nil && (!after.Mode().IsRegular() || !os.SameFile(before, after)) {
		err = errors.New("evagalaxy: identity file changed while opening")
	}
	if err == nil && private {
		err = checkPrivateMode(after)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}
