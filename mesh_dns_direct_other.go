//go:build (!darwin && !linux && !windows) || ios

package nebula

import (
	"context"
	"log/slog"

	"github.com/miekg/dns"
)

func newMeshDNSDirectExchange(_ *slog.Logger, _ *Interface) (
	func(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error),
	func(),
	func(),
) {
	return nil, nil, nil
}
