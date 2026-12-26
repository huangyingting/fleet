// One engine of the WAF head-to-head: Coraza v3, the same lifecycle as
// crates/wafi-modsec/examples/waf_compare.rs (connection, URI, headers,
// phases 1-2, logging) and the same output.
//
//	go build -o coraza_bench . && ./coraza_bench <conf> <fixtures.json> <reps>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/pprof"
	"strconv"
	"time"

	"github.com/corazawaf/coraza/v3"
)

type fixture struct {
	Name    string      `json:"name"`
	Method  string      `json:"method"`
	URI     string      `json:"uri"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
}

func request(waf coraza.WAF, f *fixture) int {
	tx := waf.NewTransaction()
	tx.ProcessConnection("127.0.0.1", 40000, "127.0.0.1", 443)
	tx.ProcessURI(f.URI, f.Method, "HTTP/1.1")
	for _, h := range f.Headers {
		tx.AddRequestHeader(h[0], h[1])
	}
	if len(f.Body) > 0 {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(f.Body)))
	}
	status := 0
	if it := tx.ProcessRequestHeaders(); it != nil {
		status = it.Status
	}
	if status == 0 && len(f.Body) > 0 {
		if it, _, err := tx.WriteRequestBody([]byte(f.Body)); err == nil && it != nil {
			status = it.Status
		}
	}
	if status == 0 {
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			status = it.Status
		}
	}
	tx.ProcessLogging()
	tx.Close()
	return status
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: coraza_bench <conf> <fixtures.json> <reps>")
		os.Exit(2)
	}
	reps, _ := strconv.Atoi(os.Args[3])
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectivesFromFile(os.Args[1]))
	if err != nil {
		fmt.Fprintln(os.Stderr, "rules:", err)
		os.Exit(1)
	}
	data, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	var fixtures []fixture
	if err := json.Unmarshal(data, &fixtures); err != nil {
		panic(err)
	}
	for i := range fixtures {
		fmt.Printf("check %s %d\n", fixtures[i].Name, request(waf, &fixtures[i]))
	}
	if path := os.Getenv("WAF_CPUPROFILE"); path != "" {
		out, err := os.Create(path)
		if err != nil {
			panic(err)
		}
		pprof.StartCPUProfile(out)
		defer pprof.StopCPUProfile()
	}
	for i := range fixtures {
		for r := 0; r < reps/10+10; r++ {
			request(waf, &fixtures[i])
		}
		start := time.Now()
		for r := 0; r < reps; r++ {
			request(waf, &fixtures[i])
		}
		fmt.Printf("time %s %.2f\n", fixtures[i].Name, float64(time.Since(start).Microseconds())/float64(reps))
	}
}
