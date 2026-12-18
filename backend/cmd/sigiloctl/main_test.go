package main

import (
	"context"
	"encoding/pem"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTLSRequiresTrust(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("bearer not sent")
		}
		_, _ = w.Write([]byte(`{"created":2}`))
	}))
	defer server.Close()

	test := func(ca string) error {
		t.Helper()
		a, err := newAPI(server.URL, ca, "", "synthetic")
		if err != nil {
			return err
		}
		defer a.client.CloseIdleConnections()
		var result strings.Builder
		return a.readMetadata(context.Background(), secrets+"/summary", &result, false)
	}
	if err := test(""); err == nil || !strings.Contains(err.Error(), "SIGILO_CA_FILE") || calls.Load() != 0 {
		t.Fatalf("expected a CA diagnostic before sending the request: %v", err)
	}
	if err := test(serverCA(t, server)); err != nil || calls.Load() != 1 {
		t.Fatalf("trusted CA failed: %v", err)
	}
	for _, option := range []string{"-k", "--insecure-tls"} {
		if err := run(context.Background(), []string{"list", option, "--origin", server.URL, "--token", "synthetic"}, nil, nil); err == nil || calls.Load() != 1 {
			t.Fatal("TLS bypass accepted")
		}
	}
}

func serverCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestMetadataOmitsUnknownFields(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"test","policy_version":"2","terminal_at":"2026-12-11T00:00:00Z","consumption_token":"sensitive"}]}`))
	}))
	defer server.Close()
	a, err := newAPI(server.URL, serverCA(t, server), "", "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	defer a.client.CloseIdleConnections()
	var output strings.Builder
	if err := a.readMetadata(context.Background(), secrets, &output, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "sensitive") || !strings.Contains(output.String(), `"id":"test"`) {
		t.Fatal("unexpected metadata")
	}
}

func TestShortOptionsShareLongValues(t *testing.T) {
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	origin := flags.String("url", "", "")
	token := flags.String("token", "", "")
	secret := flags.String("secret", "", "")
	public := flags.Bool("public", false, "")
	addShortOptions(flags)
	if err := flags.Parse([]string{"-u", "https://sigilo.example", "-t", "synthetic", "-s=", "-p"}); err != nil {
		t.Fatal(err)
	}
	suppliedSecret := false
	flags.Visit(func(f *flag.Flag) { suppliedSecret = suppliedSecret || f.Name == "s" })
	if *origin != "https://sigilo.example" || *token != "synthetic" || *secret != "" ||
		!suppliedSecret || !*public {
		t.Fatal("short flags did not set the expected values")
	}
}

func TestHelpAndVersionCommands(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"-v"}, []string{"sigiloctl " + version}},
		{[]string{"--version"}, []string{"sigiloctl " + version}},
		{[]string{"--help"}, []string{"sigiloctl — Share secrets", "Author: Alexeiev Farias de Araújo", "-u, --url URL", "--origin URL", "SIGILO_ORIGIN"}},
		{[]string{"help", "create"}, []string{"-s, --secret TEXT", "-e, --expire DURATION", "-u, --url URL", "ansible.builtin.command"}},
		{[]string{"get", "--help"}, []string{"Usage: sigiloctl get [options] ID"}},
		{[]string{"list", "-h"}, []string{"-n, --limit COUNT", "-S, --status STATE"}},
	} {
		output, err := os.CreateTemp(t.TempDir(), "output")
		if err != nil {
			t.Fatal(err)
		}
		if err := run(context.Background(), tc.args, nil, output); err != nil {
			t.Fatal(err)
		}
		if err := output.Close(); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(output.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tc.want {
			if !strings.Contains(string(body), want) {
				t.Errorf("%v: missing %q", tc.args, want)
			}
		}
	}
}

func TestParseExpiration(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"5m", 300}, {"30m", 1800}, {"2h", 7200}, {"1h30m", 5400}, {"24h", 86400},
		{"", 0}, {"30", 0}, {"no", 0}, {"-30m", 0}, {"0s", 0}, {"299s", 0},
		{"5m1ms", 0}, {"24h1s", 0}, {"999999999999999999h", 0},
	} {
		got, err := parseExpiration(tc.value)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("parseExpiration(%q) = %d, %v", tc.value, got, err)
		}
	}
}

func TestListStatusAndPaginationQuery(t *testing.T) {
	queries := make(chan string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.RawQuery
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":"cursor"}`))
	}))
	defer server.Close()
	t.Setenv("SIGILO_ORIGIN", server.URL)
	t.Setenv("SIGILO_TOKEN", "synthetic")
	t.Setenv("SIGILO_CA_FILE", serverCA(t, server))
	test := func(args []string, want string) {
		t.Helper()
		output, err := os.CreateTemp(t.TempDir(), "output")
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		if err := run(context.Background(), append([]string{"list"}, args...), nil, output); err != nil {
			t.Fatal(err)
		}
		select {
		case received := <-queries:
			if received != want {
				t.Fatalf("unexpected query %q", received)
			}
		default:
			t.Fatal("request did not reach the server")
		}
	}
	test([]string{"-S", "active", "-n", "5", "--cursor", "cursor"}, "cursor=cursor&limit=5&status=active")
	test([]string{"--status", "consumed"}, "limit=25&status=consumed")
	test(nil, "limit=25")
	if err := run(context.Background(), []string{"list", "-S", "invalid"}, nil, nil); err == nil {
		t.Fatal("invalid status accepted")
	}
}

func TestURLAliasesOverrideEnvironment(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"created":2}`))
	}))
	defer server.Close()
	t.Setenv("SIGILO_ORIGIN", "invalid-origin")
	t.Setenv("SIGILO_TOKEN", "synthetic")
	t.Setenv("SIGILO_CA_FILE", serverCA(t, server))
	output, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	for _, args := range [][]string{
		{"-u", server.URL},
		{"--url", server.URL},
		{"--origin", server.URL},
		{"--origin", "invalid-origin", "--url", server.URL},
	} {
		if err := run(context.Background(), append([]string{"summary"}, args...), nil, output); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := run(context.Background(), []string{"summary", "--url", server.URL + "/s"}, nil, output); err == nil {
		t.Fatal("accepted a URL containing a path")
	}
}
