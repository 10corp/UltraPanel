//go:build integration

package paneldb

import (
	"context"
	"testing"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

func TestIntegrationOpenPanelParityTables(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	peer, err := db.CreateDNSClusterPeer(ctx, dnszone.ClusterPeer{
		Name: "ns2-test", IPv4: "203.0.113.55", Port: 53, TSIGName: "axfr-ns2",
	}, nil, "")
	if err != nil {
		t.Fatalf("CreateDNSClusterPeer: %v", err)
	}
	peers, err := db.ListDNSClusterPeers(ctx)
	if err != nil || len(peers) == 0 {
		t.Fatalf("ListDNSClusterPeers: %+v err=%v", peers, err)
	}
	if err := db.DeleteDNSClusterPeer(ctx, peer.ID, ""); err != nil {
		t.Fatalf("DeleteDNSClusterPeer: %v", err)
	}

	b, err := db.CreateWPPreset(ctx, WPPresetBundle{Name: "Agency", Plugins: []string{"redis-cache"}, Themes: []string{"astra"}}, "")
	if err != nil {
		t.Fatalf("CreateWPPreset: %v", err)
	}
	if err := db.DeleteWPPreset(ctx, AllAccounts, b.ID, ""); err != nil {
		t.Fatalf("DeleteWPPreset: %v", err)
	}
}
