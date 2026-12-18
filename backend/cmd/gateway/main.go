package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/gateway"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/transport"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client, err := transport.GatewayClient(os.Getenv("SIGILO_INTERNAL_CA"), os.Getenv("SIGILO_CLIENT_CERT"), os.Getenv("SIGILO_CLIENT_KEY"))
	if err != nil {
		log.Fatal("gateway_invalid_service_credentials")
	}
	defer client.CloseIdleConnections()
	internalOrigin := os.Getenv("SIGILO_SECRET_ORIGIN")
	leaseFile := os.Getenv("SIGILO_CORE_LEASE_FILE")
	authFile := os.Getenv("SIGILO_AUTH_CONFIG_FILE")
	if !operational.ValidTopology() {
		log.Fatal("invalid_gateway_topology")
	}
	if (authFile != "" || operational.IsClusterProfile()) && leaseFile == "" {
		log.Fatal("gateway_requires_operational_lease")
	}
	if leaseFile != "" {
		upstream, err := parseOrigin(internalOrigin)
		if err != nil || !operational.ValidPeer(upstream.Hostname()) {
			log.Fatal("gateway_rejected_core_endpoint")
		}
	}
	if err := checkSecretService(ctx, client, internalOrigin); err != nil {
		log.Fatal("gateway_secret_service_unavailable")
	}

	dist := os.Getenv("SIGILO_UI_DIST")
	if dist == "" {
		dist = "frontend/dist"
	}
	handler, err := gateway.New(os.DirFS(dist))
	if err != nil {
		log.Fatal("gateway_frontend_unavailable")
	}
	addr := os.Getenv("SIGILO_WEB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	if !operational.ValidListen(addr) {
		log.Fatal("invalid_gateway_listener")
	}
	var service *auth.Service
	var activeLease *operational.Lease
	if leaseFile != "" {
		lease, err := operational.Load(leaseFile)
		if err != nil {
			log.Fatal("local_core_invalid_lease")
		}
		publicOrigin := os.Getenv("SIGILO_PUBLIC_ORIGIN")
		if _, err = parseOrigin(publicOrigin); err != nil {
			log.Fatal("local_core_invalid_origin")
		}
		activeLease = lease
		handler.EnablePublicConsumption(client, internalOrigin, publicOrigin, lease)
		if authFile != "" {
			start, cancel := context.WithTimeout(ctx, 22*time.Second)
			federation, err := auth.Load(start, authFile, publicOrigin, lease)
			cancel()
			if err != nil {
				log.Fatal("federation_unavailable")
			}
			defer federation.Close()
			service = federation
			handler.SetFederation(federation)
			go runAuditRetention(ctx, federation)
		}
	}
	ready := func(ctx context.Context) error {
		if activeLease != nil {
			if _, err := activeLease.Check(); err != nil {
				return err
			}
		}
		if err := checkSecretService(ctx, client, internalOrigin); err != nil {
			return err
		}
		if service != nil {
			return service.Ready(ctx)
		}
		return nil
	}
	if err := transport.StartLocalProbe(ctx, os.Getenv("SIGILO_READY_SOCKET"), ready); err != nil {
		log.Fatal("gateway_probe_failed")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13}
	if service != nil && service.SetupOrigin() != "" {
		go func() {
			if err := transport.Serve(ctx, os.Getenv("SIGILO_LOCAL_SETUP_ADDR"), os.Getenv("SIGILO_LOCAL_SETUP_CERT"),
				os.Getenv("SIGILO_LOCAL_SETUP_KEY"), config.Clone(), handler.SetupHandler()); err != nil {
				log.Fatal("gateway_setup_https_failed")
			}
		}()
	}
	if err := transport.Serve(ctx, addr, os.Getenv("SIGILO_TLS_CERT"), os.Getenv("SIGILO_TLS_KEY"), config, handler); err != nil {
		log.Fatal("gateway_https_failed")
	}
}

func parseOrigin(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("invalid HTTPS origin")
	}
	return u, nil
}

func checkSecretService(ctx context.Context, client *http.Client, origin string) error {
	u, err := parseOrigin(origin)
	if err != nil {
		return err
	}
	u.Path = "/internal/v1/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("secret service probe failed")
	}
	return nil
}

func runAuditRetention(ctx context.Context, service *auth.Service) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := service.PurgeAudit(ctx); err != nil && ctx.Err() == nil {
			log.Print("audit_retention_unavailable")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
