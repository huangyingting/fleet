// Dump Coraza's engine test profiles (testing/engine, registered with
// testing/profile) as JSON, for wafi-modsec's runner of them
// (crates/wafi-modsec/tests/ext_coraza_engine.rs). Run by
// scripts/testdata/coraza-profiles.sh against a Coraza source tree.
package main

import (
	"encoding/json"
	"os"
	"sort"

	_ "github.com/corazawaf/coraza/v3/testing/engine"
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func main() {
	names := make([]string, 0, len(profile.Profiles))
	for name := range profile.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]profile.Profile, 0, len(names))
	for _, name := range names {
		out = append(out, profile.Profiles[name])
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
