//go:build windows

package nebula

import (
	"context"
	"log/slog"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/overlay"
)

func newMeshDNSDirectExchange(l *slog.Logger, ifce *Interface) (
	exchangeFn func(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error),
	rebindFn func(),
	closeFn func(),
) {
	var (
		dialer directUnderlayDialer
		owned  bool
	)
	if ifce != nil && ifce.directFwd != nil && ifce.directFwd.underlayDialer != nil {
		dialer = ifce.directFwd.underlayDialer
	} else {
		var dev overlay.Device
		if ifce != nil {
			dev = ifce.inside
		}
		d, err := newDirectUnderlayDialer(l, dev, nil, directUnderlayConfig{})
		if err != nil {
			if l != nil {
				l.Warn("Failed to create Windows underlay dialer for mesh_dns direct exchange", "error", err)
			}
			return nil, nil, nil
		}
		dialer = d
		owned = true
	}
	if dialer == nil {
		return nil, nil, nil
	}
	exchangeFn = func(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error) {
		return exchangeMeshDNSUpstreamsWithDialControl(ctx, req, upstreams, dialer.DialControl)
	}
	if owned || ifce == nil || !ifce.ownsDirectFwd {
		rebindFn = dialer.NotifyRebind
	}
	if owned {
		closeFn = func() { _ = dialer.Close() }
	}
	return exchangeFn, rebindFn, closeFn
}
