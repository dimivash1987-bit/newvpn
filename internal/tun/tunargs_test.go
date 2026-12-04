package tun

import "testing"

func TestParseTunArgs(t *testing.T) {
	got, err := parseTunArgs([]string{`\\.\pipe\newvpn-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "1280", "1.2.3.4"})
	if err != nil {
		t.Fatal(err)
	}
	if got.MTU != 1280 || got.Local != "10.77.0.2" || len(got.Servers) != 1 || got.Servers[0] != "1.2.3.4" {
		t.Fatalf("%+v", got)
	}
	if _, err := parseTunArgs([]string{`\\.\pipe\other-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "1280"}); err == nil {
		t.Fatal("чужое имя канала принято")
	}
	if _, err := parseTunArgs([]string{`\\.\pipe\newvpn-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "100"}); err == nil {
		t.Fatal("слишком маленький MTU принят")
	}
}

func TestWindowsRoutePlanKeepsServerOffTunnel(t *testing.T) {
	plan := windowsRoutePlan("192.168.0.1", []string{"1.2.3.4"})
	if len(plan) != 4 {
		t.Fatalf("%+v", plan)
	}
	if plan[0].Dest != "192.168.0.1" || plan[0].Tunnel || plan[0].Bits != 32 {
		t.Fatalf("шлюз: %+v", plan[0])
	}
	if plan[1].Dest != "1.2.3.4" || plan[1].Next != "192.168.0.1" || plan[1].Tunnel {
		t.Fatalf("сервер: %+v", plan[1])
	}
	if !plan[2].Tunnel || plan[2].Next != "0.0.0.0" || plan[2].Dest != "0.0.0.0" || plan[2].Bits != 1 {
		t.Fatalf("первая половина: %+v", plan[2])
	}
	if !plan[3].Tunnel || plan[3].Dest != "128.0.0.0" {
		t.Fatalf("вторая половина: %+v", plan[3])
	}
}

func TestWindowsRoutePlanOnLinkGateway(t *testing.T) {
	plan := windowsRoutePlan("0.0.0.0", []string{"1.2.3.4", "1.2.3.4"})
	if len(plan) != 3 || plan[0].Dest != "1.2.3.4" || plan[0].Next != "0.0.0.0" || plan[0].Tunnel {
		t.Fatalf("%+v", plan)
	}
}
