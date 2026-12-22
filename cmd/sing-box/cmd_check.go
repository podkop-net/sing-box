package main

import (
	"context"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"

	"github.com/spf13/cobra"
)

var commandCheck = &cobra.Command{
	Use:   "check",
	Short: "Check configuration",
	Run: func(cmd *cobra.Command, args []string) {
		err := check(tellRefused)
		if err != nil {
			log.Fatal(err)
		}
	},
	Args: cobra.NoArgs,
}

func init() {
	mainCommand.AddCommand(commandCheck)
}

// check makes an instance and closes it. look, when given, sees the instance before that.
func check(look ...func(instance *box.Box)) error {
	options, err := readConfigAndMerge(globalCtx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(service.ExtendContext(globalCtx))
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err == nil {
		for _, see := range look {
			see(instance)
		}
		instance.Close()
	}
	cancel()
	return err
}

// tellRefused warns of the outbounds that were made and stay closed, because the configuration does
// not permit what they ask for (podkop-engine: tor). They tell it at their start, which a check does
// not come to. The configuration is valid.
func tellRefused(instance *box.Box) {
	for _, outbound := range instance.Outbound().Outbounds() {
		refusing, isRefusing := outbound.(interface{ Refused() error })
		if !isRefusing {
			continue
		}
		reason := refusing.Refused()
		if reason != nil {
			log.Warn("outbound/", outbound.Type(), "[", outbound.Tag(), "]: ", reason)
		}
	}
}
