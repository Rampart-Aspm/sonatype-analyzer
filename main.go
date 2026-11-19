// Command sonatype-oss-index is a Rampart external analyzer (docs/32): a gRPC service that Rampart calls with the components of an SBOM
// and that answers with the vulnerabilities Sonatype OSS Index knows for them. It holds no vulnerability data of its own and keeps no
// state beyond a cache; the token that identifies the caller to Sonatype is read from a file.
package main

import (
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	analyzerv1 "github.com/rampart-aspm/sonatype-analyzer/api/analyzer/v1"
)

// maxMessageBytes is the largest request accepted. Rampart sends a whole SBOM in one call (as Dependency-Track does), and a large one is more than
// gRPC's 4 MiB default; Rampart's own client allows 64 MiB.
const maxMessageBytes = 64 << 20

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := loadConfig(nil, nil)
	if err != nil {
		log.Error("the analyzer is not configured", "error", err)
		os.Exit(1)
	}
	lis, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Error("cannot listen", "address", cfg.Listen, "error", err)
		os.Exit(1)
	}
	opts := []grpc.ServerOption{grpc.MaxRecvMsgSize(maxMessageBytes)}
	if cfg.TLSCertFile != "" {
		creds, err := credentials.NewServerTLSFromFile(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Error("cannot load the TLS certificate", "error", err)
			os.Exit(1)
		}
		opts = append(opts, grpc.Creds(creds))
	} else {
		// Rampart dials plain gRPC unless the resource says tls.insecure: false. Without a certificate this service is plain: keep it inside
		// the cluster, behind a NetworkPolicy.
		log.Warn("serving gRPC without TLS: do not expose this service outside the cluster")
	}
	srv := grpc.NewServer(opts...)
	analyzerv1.RegisterAnalyzerServiceServer(srv, newServer(newOSSIndex(cfg), cfg))

	go func() {
		log.Info("sonatype oss index analyzer listening", "address", cfg.Listen, "version", version, "baseURL", cfg.BaseURL, "auth", cfg.Auth)
		if err := srv.Serve(lis); err != nil {
			log.Error("grpc server stopped", "error", err)
			os.Exit(1)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Info("shutting down")
	srv.GracefulStop()
}
