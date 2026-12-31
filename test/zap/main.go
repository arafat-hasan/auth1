package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "zap:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("want a command: prepare, seed or check")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := fs.String("config", "", "the directory mounted in auth1, for its configuration")
	work := fs.String("work", "", "the directory mounted in ZAP, for its plan and its reports")
	api := fs.String("api", "", "auth1's URL")
	inbox := fs.String("inbox", "", "the fake notification service's URL")
	rules := fs.String("rules", "test/zap/rules.yaml", "the alerts and answers that are allowed")
	contract := fs.String("contract", "api/openapi.yaml", "the OpenAPI document")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "prepare":
		return prepare(*config)
	case "seed":
		s := newSeeder(ctx, *api, *inbox, *config)
		return s.write(*contract, *work)
	case "check":
		return check(*work, *rules)
	}
	return fmt.Errorf("unknown command %q", args[0])
}
