package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	analyzerv1 "github.com/rampart-aspm/sonatype-analyzer/api/analyzer/v1"
)

// startAnalyzer runs the analyzer on a loopback port, with a stand-in for Sonatype behind it, and returns a client generated from the
// contract (api/analyzer/v1/analyzer.proto): what Rampart's own client is, and what any caller of an external analyzer is.
func startAnalyzer(t *testing.T, handler func(n int, coords []string, w http.ResponseWriter)) (analyzerv1.AnalyzerServiceClient, *sonatype) {
	t.Helper()
	sn := newSonatype(t, handler)
	idx := testIndex(sn.URL, "basic")
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxMessageBytes)) // as main builds it
	analyzerv1.RegisterAnalyzerServiceServer(srv, newServer(idx, config{CacheTTL: time.Hour}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxMessageBytes), grpc.MaxCallRecvMsgSize(maxMessageBytes)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return analyzerv1.NewAnalyzerServiceClient(conn), sn
}

func lodashAnswer(_ int, coords []string, w http.ResponseWriter) {
	var out []componentReport
	for _, c := range coords {
		r := componentReport{Coordinates: c}
		if strings.HasPrefix(c, "pkg:npm/lodash@") {
			r.Vulnerabilities = lodash.Vulnerabilities
		}
		out = append(out, r)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// The analyzer speaks the contract over a real gRPC connection: health, metadata and analyze.
func TestTheContractOverARealGRPCConnection(t *testing.T) {
	c, sn := startAnalyzer(t, lodashAnswer)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h, err := c.HealthCheck(ctx, &analyzerv1.HealthCheckRequest{})
	if err != nil || h.Status != analyzerv1.HealthCheckResponse_SERVING {
		t.Fatalf("health: %v %v", h, err)
	}
	meta, err := c.GetMetadata(ctx, &analyzerv1.GetMetadataRequest{})
	if err != nil || meta.Name != "Sonatype OSS Index" {
		t.Fatalf("metadata: %v %v", meta, err)
	}
	resp, err := c.Analyze(ctx, &analyzerv1.AnalyzeRequest{ScanId: "scan-1", AssetId: "asset-1", Components: []*analyzerv1.Component{
		{Ref: "pkg-lodash", Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"},
		{Ref: "pkg-left-pad", Name: "left-pad", Version: "1.3.0", Purl: "pkg:npm/left-pad@1.3.0"},
		{Ref: "pkg-nover", Name: "nover"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ScanId != "scan-1" || len(resp.Findings) != 2 {
		t.Fatalf("lodash has two vulnerabilities and the others none: %+v", resp)
	}
	f := resp.Findings[0]
	if f.VulnerabilityId != "CVE-2021-23337" || f.Severity != "HIGH" || f.AffectedComponentRef != "pkg-lodash" || len(f.Cwes) != 1 || f.Cwes[0] != 77 {
		t.Fatalf("what the caller receives: %+v", f)
	}
	if got := sn.requests.Load(); got != 1 || len(sn.batches[0]) != 2 {
		t.Fatalf("the two versioned packages go in one request, the one without a version not at all: %d requests, %v", got, sn.batches)
	}
}

func TestARejectedTokenReachesTheCallerAsUnauthenticated(t *testing.T) {
	c, _ := startAnalyzer(t, func(_ int, _ []string, w http.ResponseWriter) { http.Error(w, "no", http.StatusUnauthorized) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.Analyze(ctx, &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{{Ref: "x", Purl: "pkg:npm/x@1.0.0"}}})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("got %v", err)
	}
	if h, err := c.HealthCheck(ctx, &analyzerv1.HealthCheckRequest{}); err != nil || h.Status != analyzerv1.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("after a rejected token the analyzer says it is not serving: %v %v", h, err)
	}
}

// A whole SBOM goes in one call. One of 25 000 components is more than 4 MiB, which is what gRPC accepts by default: the analyzer takes it.
func TestAWholeLargeSBOMGoesInOneCall(t *testing.T) {
	c, _ := startAnalyzer(t, lodashAnswer)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var comps []*analyzerv1.Component
	for i := 0; i < 25000; i++ {
		name := "package-with-a-rather-long-name-" + strings.Repeat("x", 40) + string(rune('a'+i%26))
		v := "1." + strings.Repeat("0", i%5) + "." + "3"
		comps = append(comps, &analyzerv1.Component{Ref: "ref-" + name, Name: name, Version: v, Purl: "pkg:npm/" + name + "@" + v + "?" + strings.Repeat("q", 60)})
	}
	req := &analyzerv1.AnalyzeRequest{ScanId: "big", AssetId: "a", Components: comps}
	if size := proto.Size(req); size < 5<<20 {
		t.Fatalf("the request is %d bytes; the test means to be over 4 MiB", size)
	}
	if _, err := c.Analyze(ctx, req); err != nil {
		t.Fatalf("a request over gRPC's default limit was refused: %v", err)
	}
}
