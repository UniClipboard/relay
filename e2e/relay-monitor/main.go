// SPDX-License-Identifier: AGPL-3.0-only

// Run the same probe against the isolated TLS fixture. Only loopback connections
// and certificates issued by its private CA are usable in this process.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/uniclipboard/relay/internal/relayprobe"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("Usage: relay-monitor FIXTURE_DIR cn|global matrix|once|PORT")
	}
	dir, node, mode := os.Args[1], os.Args[2], os.Args[3]
	var cfg struct {
		Relay   string `json:"relay_origin"`
		Storage string `json:"storage_origin"`
		Address string `json:"tls_address"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "ready.json"))
	if err != nil || json.Unmarshal(data, &cfg) != nil {
		log.Fatal("Missing fixture configuration")
	}
	relay, err := url.Parse(cfg.Relay)
	storage, e := url.Parse(cfg.Storage)
	ip, _, _ := net.SplitHostPort(cfg.Address)
	if ip != "127.0.0.1" || err != nil || e != nil || relay.Scheme != "https" || storage.Scheme != "https" {
		log.Fatal("Invalid fixture address")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		log.Fatal("Invalid fixture CA")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != relay.Host+":443" && addr != storage.Host+":443" {
				return nil, errors.New("outside fixture")
			}
			return dialer.DialContext(ctx, network, cfg.Address)
		},
	}
	t := relayprobe.New(node, cfg.Relay, storage.Host, filepath.Join(dir, "key"), transport)
	if mode == "matrix" || mode == "once" {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		report := t.Run(ctx, mode == "matrix")
		cancel()
		if json.NewEncoder(os.Stdout).Encode(report) != nil || !report.Passed() {
			os.Exit(1)
		}
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/probe/"+node, t.Handler(time.Second))
	server := http.Server{Addr: net.JoinHostPort("127.0.0.1", mode), Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "Probe failed to listen")
		os.Exit(1)
	}
}
