package xray

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFlowControl(t *testing.T) {
	var c Config
	err := json.Unmarshal([]byte(`{"policy":{"levels":{"0":{"statsUserDownlink":true},"2":{"bufferSize":64}},"system":{"statsInboundUplink":true}},"inbounds":[{"protocol":"vless","streamSettings":{"network":"ws","security":"tls","sockopt":{"acceptProxyProtocol":true,"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"1"},{"system":"linux","network":"udp","level":"6","opt":"25","value":"2"}]}}},{"protocol":"vmess","streamSettings":{"network":"kcp"}},{"protocol":"trojan","streamSettings":{"network":"tcp"}}],"outbounds":[{"protocol":"freedom","mux":{"enabled":false}},{"protocol":"blackhole"}],"routing":{"rules":[]}}`), &c)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ApplyFlowControl(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ApplyFlowControl(); err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(c)
	if string(raw) != string(again) {
		t.Fatal("not idempotent")
	}
	for _, key := range []string{`"bufferSize":512`, `"bufferSize":64`, `"statsUserDownlink":true`, `"statsInboundUplink":true`, `"security":"tls"`, `"acceptProxyProtocol":true`, `"network":"udp"`, `"mux":{"enabled":false}`, `"routing":{"rules":[]}`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("missing %s", key)
		}
	}
	if strings.Count(string(raw), "131072") != 2 || strings.Count(string(raw), "262144") != 2 || strings.Count(string(raw), "65536") != 1 || strings.Contains(string(raw), `"value":"1"`) || strings.Contains(string(c.InboundConfigs[1].StreamSettings), "sockopt") {
		t.Fatal(string(raw))
	}
	if got := strings.Join(flowEnvironment([]string{"PATH=x", "GODEBUG=multipathtcp=1,foo=2", "GODEBUG=bar=1"}), " "); got != "PATH=x GODEBUG=foo=2,bar=1,multipathtcp=0" {
		t.Error(got)
	}
}
