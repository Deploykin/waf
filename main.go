// Deploykin WAF: checks the requests nginx hands over and never serves them itself.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Deploykin/waf/internal/filter"
)

var version = "dev"

func main() {
	rules := flag.String("rules", "/etc/deploykin/waf/rules.conf", "rules file")
	chosen := flag.String("policy", "/etc/deploykin/waf/policy.json", "policy file")
	listen := flag.String("listen", "/run/deploykin-waf/check.sock", "socket nginx talks to")
	status := flag.String("status", "/run/deploykin-waf/status.sock", "socket with the counters")
	events := flag.String("log", "/var/log/deploykin-waf/events.log", "event log")
	requests := flag.String("requests", "/var/log/deploykin-waf/requests.log", "whole requests, when the policy asks for them")
	limit := flag.Int64("body-limit", 1<<20, "bytes of a body the rules see; the rest is only scanned for exploits")
	check := flag.Bool("check", false, "check the rules and the policy, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	log.SetFlags(0)

	if *showVersion {
		fmt.Printf("deploykin-waf %s coraza %s\n", version, filter.CorazaVersion())
		return
	}

	config := filter.Config{RulesFile: *rules, PolicyFile: *chosen, Version: version, BodyLimit: *limit}
	if *check {
		if _, err := filter.New(config, filter.NewLog(os.Stderr)); err != nil {
			log.Fatal(err)
		}
		fmt.Println("ok")
		return
	}

	config.RequestsFile = *requests
	out, err := filter.OpenFile(*events, 20<<20)
	if err != nil {
		log.Fatal(err)
	}
	f, err := filter.New(config, filter.NewLog(out))
	if err != nil {
		log.Fatal(err)
	}

	counting, stop := context.WithCancel(context.Background())
	counted := make(chan struct{})
	go func() {
		f.Run(counting)
		close(counted)
	}()

	servers := []*http.Server{
		serve(*listen, 0o660, f),
		serve(*status, 0o600, f.Status()),
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	for sig := range signals {
		if sig != syscall.SIGHUP {
			break
		}
		if err := f.Reload(); err != nil {
			log.Printf("reload refused, the previous rules stay: %v", err)
			continue
		}
		log.Print("reloaded")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(ctx)
	}
	stop()
	<-counted
}

func serve(socket string, mode os.FileMode, handler http.Handler) *http.Server {
	_ = os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(socket, mode); err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Handler: handler, ErrorLog: log.New(discard{}, "", 0)}
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	return server
}

// Broken connections are the everyday noise of a public site.
type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
