package main

import "github.com/valyala/fastjson"

// The JSON copy survives replay without Kafka headers. Copy only the trace ID
// out of fastjson's reusable buffer. Legacy/invalid parents remain uncorrelated.
func traceID(v *fastjson.Value) string {
	parent := v.GetStringBytes("traceparent")
	if len(parent) != 55 || string(parent[:3]) != "00-" || parent[35] != '-' || parent[52] != '-' {
		return ""
	}
	for i, b := range parent {
		if i == 2 || i == 35 || i == 52 {
			continue
		}
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return ""
		}
	}
	if string(parent[3:35]) == "00000000000000000000000000000000" || string(parent[36:52]) == "0000000000000000" {
		return ""
	}
	return string(parent[3:35])
}
