//go:build unix

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockSignerAuditDirectoryPolicy(t *testing.T) {
	dir:=t.TempDir()
	if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
	if a,err:=NewSignerAudit(dir);err==nil{a.Close();t.Fatal("permissive audit directory accepted")}
	if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
	a,err:=NewSignerAudit(dir)
	if err!=nil{t.Fatal(err)}
	if err:=a.Close();err!=nil{t.Fatal(err)}
	link:=filepath.Join(t.TempDir(),"link")
	if err:=os.Symlink(dir,link);err!=nil{t.Fatal(err)}
	if a,err:=NewSignerAudit(link);err==nil{a.Close();t.Fatal("symlink audit directory accepted")}
}
