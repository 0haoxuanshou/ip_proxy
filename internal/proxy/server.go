package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// Server 聚合 HTTP / SOCKS5 两个入口，共享调度器与池存储。
// 运行期配置经 live 快照读取，支持页面热更新。
type Server struct {
	live     *config.Live
	store    *pool.Store
	sel      *Selector
	metrics  *Metrics
	feedback chan<- int64
	log      *slog.Logger

	httpSrv  *http.Server
	httpLn   net.Listener
	httpAddr string
	socksLn  net.Listener
	socksAddr string

	logCh   chan pool.ProxyLog
	stopLog chan struct{}
}

func NewServer(live *config.Live, store *pool.Store, sel *Selector, metrics *Metrics, feedback chan<- int64, log *slog.Logger) *Server {
	return &Server{live: live, store: store, sel: sel, metrics: metrics, feedback: feedback, log: log,
		logCh: make(chan pool.ProxyLog, 4096), stopLog: make(chan struct{})}
}

// logAccess 非阻塞投递转发日志；通道满则丢弃（日志尽力而为，不阻塞转发）。
func (s *Server) logAccess(e pool.ProxyLog) {
	if !s.live.Get().Proxy.LogEnabled {
		return
	}
	if e.At == 0 {
		e.At = time.Now().Unix()
	}
	select {
	case s.logCh <- e:
	default:
	}
}

// logLoop 单 writer 异步落库，避免转发路径同步写库。
func (s *Server) logLoop() {
	for {
		select {
		case <-s.stopLog:
			return
		case e := <-s.logCh:
			if err := s.store.InsertProxyLog(e); err != nil {
				s.log.Debug("insert proxy log", "err", err)
			}
		}
	}
}

func (s *Server) Start() error {
	cfg := s.live.Get()
	go s.logLoop()
	s.warnOpenProxy(cfg.Proxy.HTTPListen, cfg.Proxy.SOCKSListen, cfg.Proxy.Auth.Password)

	var err error
	s.httpLn, err = net.Listen("tcp", cfg.Proxy.HTTPListen)
	if err != nil {
		return err
	}
	s.httpAddr = cfg.Proxy.HTTPListen
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		s.log.Info("HTTP proxy listening", "addr", s.httpAddr)
		if err := s.httpSrv.Serve(s.httpLn); err != nil && err != http.ErrServerClosed {
			s.log.Error("http proxy serve", "err", err)
		}
	}()

	s.socksLn, err = net.Listen("tcp", cfg.Proxy.SOCKSListen)
	if err != nil {
		s.httpLn.Close()
		return err
	}
	s.socksAddr = cfg.Proxy.SOCKSListen
	go s.socksAccept(s.socksLn)
	return nil
}

func (s *Server) socksAccept(ln net.Listener) {
	s.log.Info("SOCKS5 proxy listening", "addr", ln.Addr().String())
	for {
		c, err := ln.Accept()
		if err != nil {
			if !strings.Contains(err.Error(), "use of closed") {
				s.log.Error("socks accept", "err", err)
			}
			return
		}
		go s.serveSOCKS(c)
	}
}

func (s *Server) warnOpenProxy(httpAddr, socksAddr, password string) {
	for _, addr := range []string{httpAddr, socksAddr} {
		if !IsLoopbackAddr(addr) && password == "" {
			s.log.Warn("proxy listening on non-loopback without auth — open proxy risk!", "addr", addr)
		}
	}
}

// Rebind 监听地址热迁移：先绑新监听再关旧监听（零接受间隙）。
// 已建立的隧道/连接不受影响（hijack 连接不被 http.Server.Shutdown 追踪）。
// 新地址绑定失败时旧监听保持不动，返回错误由调用方回滚配置。
func (s *Server) Rebind() error {
	cfg := s.live.Get()
	s.warnOpenProxy(cfg.Proxy.HTTPListen, cfg.Proxy.SOCKSListen, cfg.Proxy.Auth.Password)

	if cfg.Proxy.HTTPListen != s.httpAddr {
		ln, err := net.Listen("tcp", cfg.Proxy.HTTPListen)
		if err != nil {
			return fmt.Errorf("bind http %s: %w", cfg.Proxy.HTTPListen, err)
		}
		srv := &http.Server{Handler: s, ReadHeaderTimeout: 30 * time.Second}
		old, oldAddr := s.httpSrv, s.httpAddr
		s.httpSrv, s.httpLn, s.httpAddr = srv, ln, cfg.Proxy.HTTPListen
		go func() {
			s.log.Info("HTTP proxy rebound", "addr", s.httpAddr)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				s.log.Error("http proxy serve", "err", err)
			}
		}()
		if old != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			old.Shutdown(ctx) // 关旧监听+空闲连接；活跃隧道自然结束
			cancel()
		}
		s.log.Info("http listen migrated", "from", oldAddr, "to", s.httpAddr)
	}

	if cfg.Proxy.SOCKSListen != s.socksAddr {
		ln, err := net.Listen("tcp", cfg.Proxy.SOCKSListen)
		if err != nil {
			return fmt.Errorf("bind socks %s: %w", cfg.Proxy.SOCKSListen, err)
		}
		old, oldAddr := s.socksLn, s.socksAddr
		s.socksLn, s.socksAddr = ln, cfg.Proxy.SOCKSListen
		go s.socksAccept(ln)
		if old != nil {
			old.Close() // 活跃 socks 连接独立 goroutine，不受影响
		}
		s.log.Info("socks listen migrated", "from", oldAddr, "to", s.socksAddr)
	}
	return nil
}

func (s *Server) Close() {
	if s.httpSrv != nil {
		s.httpSrv.Close()
	}
	if s.socksLn != nil {
		s.socksLn.Close()
	}
	close(s.stopLog)
}

// reportFail 运行时失败归责：窗口内达阈值则通知维护模块插队复核。
func (s *Server) reportFail(id int64) {
	triggered, err := s.store.BumpRuntimeFail(id, 3, 5*time.Minute)
	if err != nil {
		s.log.Debug("bump runtime fail", "node", id, "err", err)
		return
	}
	if triggered && s.feedback != nil {
		select {
		case s.feedback <- id:
		default: // 队列满则等下一轮到期检查兜底
		}
	}
}

func clientHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// IsLoopbackAddr 判断监听地址是否仅本机。
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
