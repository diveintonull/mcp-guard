package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/diveintonull/mcp-guard/tests/mockmcp"
)

func main() {
	mode := flag.String("mode", "normal", "server mode: normal, poisoned, rug_pull")
	transport := flag.String("transport", "stdio", "transport: stdio or http")
	listen := flag.String("listen", ":18080", "listen address for http transport")
	sse := flag.Bool("sse", false, "respond using text/event-stream in http transport")
	flag.Parse()

	srv := mockmcp.NewServer(mockmcp.Mode(*mode), *sse)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch *transport {
	case "stdio":
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mockmcp stdio error: %v\n", err)
			os.Exit(1)
		}
	case "http":
		httpSrv := &http.Server{Addr: *listen, Handler: srv}
		go func() {
			<-ctx.Done()
			_ = httpSrv.Close()
		}()
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "mockmcp http error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown transport %q\n", *transport)
		os.Exit(2)
	}
}
