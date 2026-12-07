package sdk_smoke
import (
 "testing"
 "github.com/claytonralph/Eva-Galaxy-FK01/fk1"
 "github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)
func TestImports(t *testing.T) {
 if fk1.Version == 0 {t.Fatal("wire version missing")}
 var _ *fk1.Session
 var _ *evagalaxy.Conn
}
