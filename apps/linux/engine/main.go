// SPDX-License-Identifier: GPL-3.0-or-later
// An additional sing-box registry for lines with a scheduled landing pool.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func run() error {
	if len(os.Args) != 4 || os.Args[2] != "-c" || (os.Args[1] != "check" && os.Args[1] != "run") {
		return errors.New("expected check or run with -c")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	registry := include.OutboundRegistry()
	outbound.Register[options](registry, "iwan_pool", newGroup)
	ctx = box.Context(ctx, include.InboundRegistry(), registry, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	body, err := os.ReadFile(os.Args[3])
	if err != nil {
		return err
	}
	config, err := json.UnmarshalExtendedContext[option.Options](ctx, body)
	if err != nil {
		return err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: config})
	if err != nil {
		return err
	}
	defer instance.Close()
	if os.Args[1] == "check" {
		return nil
	}
	if err = instance.Start(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "iwan-engine: failed to validate or start managed line")
		os.Exit(1)
	}
}
