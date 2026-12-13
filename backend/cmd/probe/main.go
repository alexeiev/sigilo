package main

import (
	"context"
	"os"
	"time"

	"sigilo/backend/internal/transport"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := transport.CheckLocalProbe(ctx, os.Getenv("SIGILO_READY_SOCKET"))
	cancel()
	if err != nil {
		os.Exit(1)
	}
}
