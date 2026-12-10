package proxy

import (
	"context"
	"io"
	"net"
	"strconv"
	"time"

	"ipproxy/internal/pool"
)

// serveSOCKS 实现 RFC1928 入口（CONNECT）+ RFC1929 用户名密码鉴权。
// 用户名同样承载 session-xxx / node-123 路由指令（Proxifier 可直接配置）。
func (s *Server) serveSOCKS(conn net.Conn) {
	defer conn.Close()
	s.metrics.Requests.Add(1)
	pc := s.live.Get().Proxy
	start := time.Now()
	le := pool.ProxyLog{Client: conn.RemoteAddr().String(), Entry: "socks", Method: "CONNECT"}
	defer func() {
		le.LatencyMS = time.Since(start).Milliseconds()
		s.logAccess(le)
	}()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	// 方法协商
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	wantAuth := pc.Auth.Password != ""
	hasNoAuth, hasUserPass := false, false
	for _, m := range methods {
		switch m {
		case 0x00:
			hasNoAuth = true
		case 0x02:
			hasUserPass = true
		}
	}
	chosen := byte(0xFF)
	if !wantAuth && hasNoAuth {
		chosen = 0x00
	} else if hasUserPass {
		chosen = 0x02
	}
	conn.Write([]byte{0x05, chosen})
	if chosen == 0xFF {
		return
	}

	hint := Hint{}
	if chosen == 0x02 {
		var ah [2]byte
		if _, err := io.ReadFull(conn, ah[:]); err != nil || ah[0] != 0x01 {
			return
		}
		user := make([]byte, int(ah[1]))
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		if wantAuth && string(pass) != pc.Auth.Password {
			le.Err = "auth failed"
			conn.Write([]byte{0x01, 0x01})
			return
		}
		conn.Write([]byte{0x01, 0x00})
		hint = ParseUsername(string(user))
	}
	hint.Client = clientHost(conn.RemoteAddr().String())

	// 请求解析
	var rh [4]byte
	if _, err := io.ReadFull(conn, rh[:]); err != nil {
		return
	}
	if rh[0] != 0x05 {
		return
	}
	if rh[1] != 0x01 { // 仅支持 CONNECT
		socksReply(conn, 0x07)
		return
	}
	var host string
	switch rh[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	default:
		socksReply(conn, 0x08)
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	target := net.JoinHostPort(host, strconv.Itoa(port))
	le.Target = target
	conn.SetDeadline(time.Time{})

	dialTimeout := pc.DialTimeout.Duration
	attempts := pc.Retry + 1
	exclude := map[int64]bool{}

	for i := 0; i < attempts; i++ {
		le.Attempts = i + 1
		node, err := s.sel.Pick(hint, exclude)
		if err != nil {
			le.Err = err.Error()
			socksReply(conn, 0x01)
			return
		}
		le.NodeID, le.NodeAddr = node.ID, nodeLabel(node)
		s.log.Debug("socks picked node", "node", node.ID, "addr", node.Addr(), "target", target, "hint", hint.Mode)
		upConn, err := DialUpstream(context.Background(), node, target, dialTimeout)
		if err != nil {
			s.metrics.DialFails.Add(1)
			s.reportFail(node.ID)
			exclude[node.ID] = true
			s.log.Debug("socks dial failed", "node", node.ID, "addr", node.Addr(), "target", target, "err", err)
			if i < attempts-1 {
				s.metrics.Retries.Add(1)
				continue
			}
			le.Err = "all upstream dials failed: " + err.Error()
			socksReply(conn, 0x01)
			return
		}
		le.OK = true
		socksReply(conn, 0x00)
		a2b, b2a, elapsed := Pipe(conn, upConn, pc.TunnelIdleTimeout.Duration)
		le.Bytes = a2b + b2a
		upConn.Close()
		if elapsed < 3*time.Second && a2b+b2a == 0 {
			s.reportFail(node.ID)
		}
		return
	}
}

func socksReply(conn net.Conn, rep byte) {
	conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}
