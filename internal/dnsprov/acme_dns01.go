package dnsprov

import (
	"context"
	"errors"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

// LegoProvider adapts any UltraPanel Provider into a lego challenge.Provider (DNS-01).
type LegoProvider struct {
	Provider Provider
	Origin   string
	Timeout  time.Duration
}

var _ challenge.Provider = (*LegoProvider)(nil)

// AsLegoProvider wraps p for ACME DNS-01 challenge solving for origin.
func AsLegoProvider(p Provider, origin string) (*LegoProvider, error) {
	if p == nil {
		return nil, errors.New("dnsprov: nil DNS provider for ACME DNS-01")
	}
	return &LegoProvider{
		Provider: p,
		Origin:   normOrigin(origin),
		Timeout:  30 * time.Second,
	}, nil
}

func (l *LegoProvider) ctx() (context.Context, context.CancelFunc) {
	to := l.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	return context.WithTimeout(context.Background(), to)
}

func (l *LegoProvider) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	origin := l.Origin
	if origin == "" {
		origin = normOrigin(domain)
	}
	ctx, cancel := l.ctx()
	defer cancel()
	return l.Provider.PresentDNS01(ctx, origin, info.EffectiveFQDN, info.Value)
}

func (l *LegoProvider) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	origin := l.Origin
	if origin == "" {
		origin = normOrigin(domain)
	}
	ctx, cancel := l.ctx()
	defer cancel()
	return l.Provider.CleanUpDNS01(ctx, origin, info.EffectiveFQDN, info.Value)
}
