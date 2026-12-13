package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/lifecycle"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/transport"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr := os.Getenv("SIGILO_SECRET_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9443"
	}
	roots, err := transport.Trust(os.Getenv("SIGILO_CLIENT_CA"))
	if err != nil {
		log.Fatal("secret_service_invalid_client_ca")
	}
	if !operational.ValidTopology() || !operational.ValidListen(addr) {
		log.Fatal("invalid_core_topology")
	}
	handler := http.NewServeMux()
	ready := func(context.Context) error { return nil }
	handler.HandleFunc("GET /internal/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		probe, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if ready(probe) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	file := os.Getenv("SIGILO_CORE_LEASE_FILE")
	if operational.IsClusterProfile() && file == "" {
		log.Fatal("cluster_requires_operational_lease")
	}
	if file != "" {
		lease, err := operational.Load(file)
		if err != nil {
			log.Fatal("local_core_invalid_lease")
		}
		pool, err := lifecycle.OpenPostgres(ctx, os.Getenv("SIGILO_CORE_DSN_FILE"), lease)
		if err != nil {
			log.Fatal("local_core_postgres_unavailable")
		}
		defer pool.Close()
		cache, err := lifecycle.OpenValkey(
			os.Getenv("SIGILO_VALKEY_ADDR"), os.Getenv("SIGILO_VALKEY_USER"), os.Getenv("SIGILO_VALKEY_PASSWORD_FILE"),
			os.Getenv("SIGILO_VALKEY_CA"), os.Getenv("SIGILO_VALKEY_CLIENT_CERT"), os.Getenv("SIGILO_VALKEY_CLIENT_KEY"),
		)
		if err != nil {
			log.Fatal("local_core_valkey_unavailable")
		}
		defer cache.Close()
		service := lifecycle.New(pool, cache)
		ready = func(ctx context.Context) error {
			if err := service.CheckRelease(ctx, time.Now().Add(4*time.Second)); err != nil {
				return err
			}
			return cache.Ready(ctx)
		}
		httpapi.RegisterLifecycle(handler, service)
		go reconcile(ctx, service)
	}
	if err := transport.StartLocalProbe(ctx, os.Getenv("SIGILO_READY_SOCKET"), ready); err != nil {
		log.Fatal("secret_service_probe_failed")
	}
	err = transport.Serve(ctx, addr, os.Getenv("SIGILO_TLS_CERT"), os.Getenv("SIGILO_TLS_KEY"), transport.RequireGateway(roots), handler)
	if err != nil {
		log.Fatal("secret_service_https_failed")
	}
}

func reconcile(ctx context.Context, service *lifecycle.Service) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			batch, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = service.Reconcile(batch)
			cancel()
		}
	}
}
