package service

import (
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"strings"
	"testing"
)

func TestFlowControlGeneration(t *testing.T) {
	setupConflictDB(t)
	var svc XrayService
	seedInboundConflict(t, "in-44302-tcp", "0.0.0.0", 44302, model.VLESS, `{"network":"ws"}`, `{"clients":[]}`)
	check := func(want int) {
		t.Helper()
		cfg, err := svc.GetXrayConfig()
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, in := range cfg.InboundConfigs {
			if strings.HasPrefix(in.Tag, "in-4430") && strings.Contains(string(in.StreamSettings), "131072") {
				got++
			}
		}
		if got != want || cfg.FlowControl != (want > 0) {
			t.Fatalf("expected %d, got %d (enabled %v)", want, got, cfg.FlowControl)
		}
	}
	check(0)
	if err := svc.settingService.setString("xrayFlowControl", "true"); err != nil {
		t.Fatal(err)
	}
	check(1)
	seedInboundConflict(t, "in-44303-tcp", "0.0.0.0", 44303, model.Trojan, `{"network":"tcp"}`, `{"clients":[]}`)
	check(2)
	if err := svc.settingService.setString("xrayFlowControl", "false"); err != nil {
		t.Fatal(err)
	}
	check(0)
}
