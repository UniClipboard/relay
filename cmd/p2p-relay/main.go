// SPDX-License-Identifier: AGPL-3.0-only

// Command p2p-relay runs the self-hosted DERP enrollment and admission service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/uniclipboard/relay/internal/admission"
	"github.com/uniclipboard/relay/internal/auth"
)

func main() {
	apiAddr := env("P2P_ADDR", ":8081")
	callbackAddr := env("P2P_CALLBACK_ADDR", ":8082")
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if !healthy(apiAddr) || !healthy(callbackAddr) {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		slog.Error("unknown DERP admission command")
		os.Exit(2)
	}
	if err := run(apiAddr, callbackAddr); err != nil {
		slog.Error("DERP admission stopped", "error", err)
		os.Exit(1)
	}
}

func run(apiAddr, callbackAddr string) error {
	config, err := loadConfig()
	if err != nil {
		return err
	}
	service, err := admission.New(config)
	if err != nil {
		return err
	}
	defer service.Close()

	apiListener, err := net.Listen("tcp", apiAddr)
	if err != nil {
		return errors.New("cannot bind the DERP enrollment listener")
	}
	defer apiListener.Close()
	callbackListener, err := net.Listen("tcp", callbackAddr)
	if err != nil {
		return errors.New("cannot bind the DERP callback listener")
	}
	defer callbackListener.Close()

	api := newServer(service.PublicHandler())
	callback := newServer(service.CallbackHandler())
	serverStopped := make(chan error, 2)
	go func() { serverStopped <- api.Serve(apiListener) }()
	go func() { serverStopped <- callback.Serve(callbackListener) }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("DERP enrollment and admission are ready")
	var serveErr error
	select {
	case <-ctx.Done():
	case err := <-serverStopped:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = errors.New("DERP admission listener failed")
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range []*http.Server{api, callback} {
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}
	return serveErr
}

func loadConfig() (admission.Config, error) {
	authorizer, err := auth.LoadStaticFromEnv(os.Getenv)
	if err != nil {
		return admission.Config{}, errors.New("cannot load shared relay credentials")
	}
	region, err := envInt("P2P_DERP_REGION_ID", "901")
	if err != nil {
		return admission.Config{}, err
	}
	derpPort, err := envInt("P2P_DERP_PORT", "443")
	if err != nil {
		return admission.Config{}, err
	}
	stunPort, err := envInt("P2P_STUN_PORT", "3478")
	if err != nil {
		return admission.Config{}, err
	}
	ttl, err := time.ParseDuration(env("P2P_REGISTRATION_TTL", "24h"))
	if err != nil {
		return admission.Config{}, errors.New("invalid P2P_REGISTRATION_TTL")
	}
	return admission.Config{
		Origin: env("P2P_ORIGIN", ""), Hostname: env("P2P_DERP_HOSTNAME", ""),
		RegionID: region, DERPPort: derpPort, STUNPort: stunPort,
		StateDir: env("P2P_STATE_DIR", "/var/lib/admission"), TTL: ttl, Authorizer: authorizer,
	}, nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key, fallback string) (int, error) {
	value, err := strconv.Atoi(env(key, fallback))
	if err != nil {
		return 0, fmt.Errorf("invalid %s", key)
	}
	return value, nil
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, MaxHeaderBytes: 8 << 10,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: 15 * time.Second,
	}
}

func healthy(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
