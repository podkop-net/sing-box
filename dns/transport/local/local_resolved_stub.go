//go:build !linux || podkop_slim

//nolint:unused
package local

import (
	"context"
	"os"

	"github.com/sagernet/sing/common/logger"
)

// With podkop_slim on Linux too (podkop-engine): systemd-resolved is reached over D-Bus, and
// github.com/godbus/dbus/v5 stays out of that build. OpenWrt has no systemd-resolved; the local
// server reads the system's resolver configuration as it does wherever resolved is absent.
func NewResolvedResolver(ctx context.Context, logger logger.ContextLogger) (ResolvedResolver, error) {
	return nil, os.ErrInvalid
}
