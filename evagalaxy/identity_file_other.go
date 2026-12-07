//go:build !unix

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import "os"

// Unix permission bits do not establish Windows ACL protection. The caller
// must use a trusted access-controlled directory on these platforms.
func checkPrivateMode(info os.FileInfo) error { return nil }
