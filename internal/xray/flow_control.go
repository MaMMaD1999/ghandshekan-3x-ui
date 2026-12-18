package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"strings"
)

type socketValue struct{ level, opt, value string }

var sendFlow = []socketValue{{"6", "25", "131072"}, {"1", "7", "262144"}}
var receiveFlow = []socketValue{{"1", "8", "65536"}}

func decodeFlow(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(v)
}
func objectFlow(raw []byte) (map[string]any, error) {
	m := map[string]any{}
	if len(raw) > 0 {
		if err := decodeFlow(raw, &m); err != nil {
			return nil, err
		}
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}
func childFlow(m map[string]any, k string) (map[string]any, error) {
	if m[k] == nil {
		m[k] = map[string]any{}
	}
	child, ok := m[k].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("flow control: %s must be an object", k)
	}
	return child, nil
}
func tcpStream(m map[string]any) bool {
	if m["network"] == nil {
		return true
	}
	switch strings.ToLower(fmt.Sprint(m["network"])) {
	case "", "tcp", "raw", "ws", "websocket", "http", "h2", "httpupgrade", "grpc", "splithttp", "xhttp":
		return true
	}
	return false
}
func tuneSocket(stream map[string]any, opts []socketValue) error {
	so, err := childFlow(stream, "sockopt")
	if err != nil {
		return err
	}
	var list []any
	if so["customSockopt"] != nil {
		var ok bool
		list, ok = so["customSockopt"].([]any)
		if !ok {
			return fmt.Errorf("flow control: invalid customSockopt")
		}
	}
	// Replace just the targeted Linux TCP tuples, keeping other sockets untouched.
	for _, opt := range opts {
		kept := make([]any, 0, len(list)+1)
		for _, entry := range list {
			e, ok := entry.(map[string]any)
			if ok && e["system"] == "linux" && e["network"] == "tcp" && fmt.Sprint(e["level"]) == opt.level && fmt.Sprint(e["opt"]) == opt.opt {
				continue
			}
			kept = append(kept, entry)
		}
		list = append(kept, map[string]any{"system": "linux", "network": "tcp", "type": "int", "level": opt.level, "opt": opt.opt, "value": opt.value})
	}
	so["customSockopt"] = list
	return nil
}

// TuneInbound is shared by the generated config and live AddInbound RPCs.
func TuneInbound(in *InboundConfig) error {
	switch strings.ToLower(in.Protocol) {
	case "vless", "vmess", "trojan", "shadowsocks", "http", "socks", "mixed":
	default:
		return nil
	}
	m, err := objectFlow(in.StreamSettings)
	if err != nil {
		return err
	}
	if !tcpStream(m) {
		return nil
	}
	if err = tuneSocket(m, sendFlow); err != nil {
		return err
	}
	in.StreamSettings, err = json.Marshal(m)
	return err
}

// ApplyFlowControl only modifies the runtime copy. Stored templates stay reversible.
func (c *Config) ApplyFlowControl() error {
	p, err := objectFlow(c.Policy)
	if err != nil {
		return err
	}
	levels, err := childFlow(p, "levels")
	if err != nil {
		return err
	}
	zero, err := childFlow(levels, "0")
	if err != nil {
		return err
	}
	zero["bufferSize"] = 512
	c.Policy, err = json.Marshal(p)
	if err != nil {
		return err
	}
	for j := range c.InboundConfigs {
		if err = TuneInbound(&c.InboundConfigs[j]); err != nil {
			return err
		}
	}
	if len(c.OutboundConfigs) > 0 {
		var outs []map[string]any
		if err = decodeFlow(c.OutboundConfigs, &outs); err != nil {
			return err
		}
		for _, ob := range outs {
			if !strings.EqualFold(fmt.Sprint(ob["protocol"]), "freedom") {
				continue
			}
			stream, err := childFlow(ob, "streamSettings")
			if err != nil {
				return err
			}
			if tcpStream(stream) {
				if err = tuneSocket(stream, receiveFlow); err != nil {
					return err
				}
			}
		}
		var raw json_util.RawMessage
		raw, err = json.Marshal(outs)
		if err != nil {
			return err
		}
		c.OutboundConfigs = raw
	}
	c.FlowControl = true
	return nil
}

// Keep unrelated Go runtime switches, even when multiple GODEBUG entries exist.
func flowEnvironment(env []string) []string {
	out := make([]string, 0, len(env)+1)
	var keep []string
	for _, s := range env {
		v, ok := strings.CutPrefix(s, "GODEBUG=")
		if !ok {
			out = append(out, s)
			continue
		}
		for _, part := range strings.Split(v, ",") {
			if part != "" && !strings.HasPrefix(part, "multipathtcp=") {
				keep = append(keep, part)
			}
		}
	}
	return append(out, "GODEBUG="+strings.Join(append(keep, "multipathtcp=0"), ","))
}
