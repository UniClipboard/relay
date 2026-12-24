// SPDX-License-Identifier: AGPL-3.0-only

// Command relay-probe serves a fixed pair of synthetic Relay checks on loopback.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/uniclipboard/relay/internal/relayprobe"
)

// Validate the resolved address at connect time. Never use a proxy or follow redirects.
func publicOnly(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	ip := target.Addr().Unmap()
	if err != nil || target.Port() != 443 || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return errors.New("non-public probe destination")
	}
	return nil
}

func main() {
	// Transport diagnostics may contain a signed request or a peer address.
	log.SetOutput(io.Discard)
	logger := log.New(os.Stderr, "", 0)
	matrix := flag.String("matrix", "", "run one acceptance matrix for cn or global, then exit")
	flag.Parse()
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) || flag.NArg() != 0 {
		logger.Fatal("Set CREDENTIALS_DIRECTORY to an absolute path. No positional arguments are accepted.")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: publicOnly}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 20 * time.Second}
	nodes := map[string]*relayprobe.Target{
		"cn":     relayprobe.New("cn", "https://relay.unic.z2blog.com", ".cos.accelerate.myqcloud.com", filepath.Join(dir, "cn"), transport),
		"global": relayprobe.New("global", "https://relay.uniclipboard.app", ".r2.cloudflarestorage.com", filepath.Join(dir, "global"), transport),
	}
	if *matrix != "" {
		target, ok := nodes[*matrix]
		if !ok {
			logger.Fatal("Choose cn or global.")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		report := target.Run(ctx, true)
		cancel()
		if json.NewEncoder(os.Stdout).Encode(report) != nil || !report.Passed() {
			os.Exit(1)
		}
		return
	}
	mux := http.NewServeMux()
	for name, target := range nodes {
		mux.Handle("/probe/"+name, target.Handler(4*time.Minute))
	}
	server := http.Server{Addr: "127.0.0.1:9467", Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 85 * time.Second}
	if server.ListenAndServe() != nil {
		logger.Fatal("Probe listener stopped.")
	}
}
