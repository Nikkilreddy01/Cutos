package main

import (
	"strings"
	"testing"

	"github.com/valyala/fastjson"
)

const testID = "b34f14761cb74069b038ce973c7e9bb4"
const testParent = "00-" + testID + "-5ce32abc4b794917-01"

func TestPipelineRows(t *testing.T) {
	for _, table := range []string{"raw_logs", "security_events", "process_events", "network_events", "triage_scores", "hunter_investigations", "verifier_results"} {
		meta := tableMeta[table]
		for _, parent := range []string{testParent, "", "bad", strings.Replace(testParent, testID, strings.Repeat("0", 32), 1), strings.ToUpper(testParent)} {
			v := fastjson.MustParse(`{"traceparent":"` + parent + `","ingest_ms":1741513180440}`)
			row := meta.Builder(v)
			if len(row) != len(meta.Columns) {
				t.Fatalf("%s: %d values for %d columns", table, len(row), len(meta.Columns))
			}
			want := ""
			if parent == testParent {
				want = testID
			}
			found := false
			for i, col := range meta.Columns {
				if col == "trace_id" {
					found = true
					if row[i] != want {
						t.Fatalf("%s: got %v want %s", table, row[i], want)
					}
				}
				if col == "ingest_ms" && row[i] != uint64(1741513180440) {
					t.Fatalf("%s: lost start time", table)
				}
			}
			if !found {
				t.Fatalf("%s missing trace column", table)
			}
		}
	}
}

func BenchmarkTraceID(b *testing.B) {
	v := fastjson.MustParse(`{"traceparent":"` + testParent + `"}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = traceID(v)
	}
}

func TestInvestigationLink(t *testing.T) {
	const id = "83d5836f-4aae-47d1-8316-4ad3f70db0ef"
	v := fastjson.MustParse(`{"investigation_id":"` + id + `"}`)
	for _, table := range []string{"hunter_investigations", "verifier_results"} {
		meta := tableMeta[table]
		if meta.Columns[0] != "investigation_id" || meta.Builder(v)[0] != id {
			t.Fatalf("%s lost the signed investigation ID", table)
		}
	}
	legacy := fastjson.MustParse(`{}`)
	if buildHunterInvestigationRow(legacy)[0] == buildHunterInvestigationRow(legacy)[0] {
		t.Fatal("legacy investigations need distinct generated IDs")
	}
}
