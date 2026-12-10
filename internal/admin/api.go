package admin

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/maintainer"
	"ipproxy/internal/pool"
	"ipproxy/internal/proxy"
	"ipproxy/internal/source"
)

//go:embed ui/index.html ui/logo.png
var uiFS embed.FS

type Server struct {
	live     *config.Live
	store    *pool.Store
	sched    *maintainer.Scheduler
	sel      *proxy.Selector
	val      *maintainer.Validator
	metrics  *proxy.Metrics
	proxySrv *proxy.Server
	log      *slog.Logger
	srv      *http.Server
	addr     string
}

func NewServer(live *config.Live, store *pool.Store, sched *maintainer.Scheduler, sel *proxy.Selector, val *maintainer.Validator, metrics *proxy.Metrics, proxySrv *proxy.Server, log *slog.Logger) *Server {
	return &Server{live: live, store: store, sched: sched, sel: sel, val: val, metrics: metrics, proxySrv: proxySrv, log: log}
}

func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleUI)
	mux.HandleFunc("GET /logo.png", s.handleLogo)
	mux.HandleFunc("GET /api/stats", s.wrap(s.handleStats))
	mux.HandleFunc("GET /api/nodes", s.wrap(s.handleListNodes))
	mux.HandleFunc("POST /api/nodes", s.wrap(s.handleAddNodes))
	mux.HandleFunc("DELETE /api/nodes/{id}", s.wrap(s.handleDeleteNode))
	mux.HandleFunc("POST /api/nodes/{id}/check", s.wrap(s.handleCheckNode))
	mux.HandleFunc("POST /api/fetch/quake", s.wrap(s.handleFetchQuake))
	mux.HandleFunc("POST /api/validate", s.wrap(s.handleValidate))
	mux.HandleFunc("GET /api/tasks", s.wrap(s.handleListTasks))
	mux.HandleFunc("GET /api/proxylogs", s.wrap(s.handleProxyLogs))
	mux.HandleFunc("GET /api/config", s.wrap(s.handleGetConfig))
	mux.HandleFunc("PUT /api/config", s.wrap(s.handlePutConfig))
	mux.HandleFunc("GET /api/exitip", s.wrap(s.handleExitIP))

	addr := s.live.Get().Admin.Listen
	s.srv = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.addr = addr
	go func() {
		s.log.Info("admin listening", "addr", addr)
		if err := s.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.log.Error("admin serve", "err", err)
		}
	}()
	return nil
}

// rebind Admin 监听热迁移：先绑新再关旧；失败保持旧监听。
func (s *Server) rebind() error {
	addr := s.live.Get().Admin.Listen
	if addr == s.addr {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("bind admin %s: %w", addr, err)
	}
	mux := s.srv.Handler
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	old, oldAddr := s.srv, s.addr
	s.srv, s.addr = srv, addr
	go func() {
		s.log.Info("admin rebound", "addr", addr)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.log.Error("admin serve", "err", err)
		}
	}()
	if old != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		old.Shutdown(ctx)
		cancel()
	}
	s.log.Info("admin listen migrated", "from", oldAddr, "to", addr)
	return nil
}

func (s *Server) Close() {
	if s.srv != nil {
		s.srv.Close()
	}
}

// wrap 统一鉴权（配置了 admin.token 时强制）与错误处理。
func (s *Server) wrap(h func(http.ResponseWriter, *http.Request) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tok := s.live.Get().Admin.Token; tok != "" {
			got := r.Header.Get("X-Admin-Token")
			if got == "" {
				got = r.URL.Query().Get("token")
			}
			if got == "" {
				// 页面会话 cookie（host 级，跨端口共享，SameSite=Strict 防 CSRF）
				if c, err := r.Cookie("ipproxy_admin"); err == nil {
					got = c.Value
				}
			}
			if got != tok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "bad admin token"})
				return
			}
		}
		code, body := h(w, r)
		if body != nil {
			writeJSON(w, code, body)
		}
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	data, _ := uiFS.ReadFile("ui/index.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(data)
}

// handleLogo 工具 logo（内嵌，源文件 ip_proxy/assets/logo.png 缩放副本）。
func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	data, _ := uiFS.ReadFile("ui/logo.png")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(data)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) (int, any) {
	st, err := s.store.Stats()
	if err != nil {
		return 500, errBody(err)
	}
	countries, _ := s.store.Countries()
	if countries == nil {
		countries = []string{}
	}
	return 200, map[string]any{
		"pool":       st,
		"proxy":      s.metrics.Snapshot(),
		"maintainer": s.sched.Status(),
		"last_fetch": s.sched.LastFetchInfo(),
		"policy":     s.sel.Policy(),
		"countries":  countries,
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) (int, any) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := pool.ListFilter{
		State: q.Get("state"), Type: q.Get("type"), Source: q.Get("source"),
		Country: q.Get("country"),
		Q:       q.Get("q"), Limit: limit, Offset: offset,
	}
	nodes, total, err := s.store.List(f)
	if err != nil {
		return 500, errBody(err)
	}
	if nodes == nil {
		nodes = []*pool.Node{}
	}
	return 200, map[string]any{"nodes": nodes, "total": total}
}

func (s *Server) handleAddNodes(w http.ResponseWriter, r *http.Request) (int, any) {
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return 400, errBody(err)
	}
	raws := source.ParseManual(body.Text)
	if len(raws) == 0 {
		return 400, map[string]string{"error": "no valid nodes parsed"}
	}
	res, err := s.store.UpsertNodes(raws)
	if err != nil {
		return 500, errBody(err)
	}
	// 新节点 next_check_at=0，提交验证任务（排队串行）
	s.sched.SubmitRound("import")
	return 200, map[string]any{"added": res.Added, "updated": res.Updated,
		"skipped_unavailable": res.SkippedUnavailable, "invalid": res.Invalid}
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) (int, any) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 400, errBody(err)
	}
	if err := s.store.Delete(id); err != nil {
		return 500, errBody(err)
	}
	return 200, map[string]string{"status": "deleted"}
}

func (s *Server) handleCheckNode(w http.ResponseWriter, r *http.Request) (int, any) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 400, errBody(err)
	}
	taskID, err := s.sched.SubmitCheckNode(id, "manual", false)
	if err != nil {
		return 500, errBody(err)
	}
	return 202, map[string]any{"status": "queued", "task_id": taskID}
}

func (s *Server) handleFetchQuake(w http.ResponseWriter, r *http.Request) (int, any) {
	taskID, err := s.sched.SubmitFetch("manual", false)
	if err != nil {
		return 500, errBody(err)
	}
	return 202, map[string]any{"status": "queued", "task_id": taskID}
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) (int, any) {
	var body struct {
		State string `json:"state"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	taskID, err := s.sched.SubmitValidate(body.State, "manual")
	if err != nil {
		return 500, errBody(err)
	}
	return 202, map[string]any{"status": "queued", "task_id": taskID}
}

// handleListTasks 任务执行记录（排队/执行中/历史），分页。
func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) (int, any) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	tasks, total, err := s.store.ListTasks(limit, offset)
	if err != nil {
		return 500, errBody(err)
	}
	if tasks == nil {
		tasks = []*pool.Task{}
	}
	return 200, map[string]any{"tasks": tasks, "total": total, "status": s.sched.Status()["tasks"]}
}

// handleProxyLogs 代理转发日志（分页+筛选）。
func (s *Server) handleProxyLogs(w http.ResponseWriter, r *http.Request) (int, any) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := pool.ProxyLogFilter{
		Result: q.Get("result"), Entry: q.Get("entry"), Q: q.Get("q"),
		Limit: limit, Offset: offset,
	}
	logs, total, err := s.store.ListProxyLogs(f)
	if err != nil {
		return 500, errBody(err)
	}
	if logs == nil {
		logs = []pool.ProxyLog{}
	}
	return 200, map[string]any{"logs": logs, "total": total}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) (int, any) {
	return 200, s.live.Get().Masked()
}

// ---- 配置热更新 ----

type configPatch struct {
	Proxy *struct {
		HTTPListen              *string `json:"http_listen"`
		SOCKSListen             *string `json:"socks_listen"`
		AuthUsername            *string `json:"auth_username"`
		AuthPassword            *string `json:"auth_password"` // "off"→禁用鉴权；缺省/空→不变
		Strategy                *string `json:"strategy"`
		Selection               *struct {
			Country      *string `json:"country"`
			City         *string `json:"city"`
			Anonymity    *string `json:"anonymity"`
			MaxLatencyMS *int    `json:"max_latency_ms"`
		} `json:"selection"`
		StickyTTL               *string `json:"sticky_ttl"`
		RotateEvery             *int    `json:"rotate_every"`
		DialTimeout             *string `json:"dial_timeout"`
		Retry                   *int    `json:"retry"`
		TunnelIdleTimeout       *string `json:"tunnel_idle_timeout"`
		LogEnabled              *bool   `json:"log_enabled"`
	} `json:"proxy"`
	Maintainer *struct {
		RoundInterval        *string `json:"round_interval"`
		AvailableRecheck     *string `json:"available_recheck"`
		UnavailableRecheck   *string `json:"unavailable_recheck"`
		UnavailableRetention *string `json:"unavailable_retention"`
		MaxChecksPerRound    *int    `json:"max_checks_per_round"`
		Validator            *struct {
			Concurrency       *int               `json:"concurrency"`
			Timeout           *string            `json:"timeout"`
			RejectTransparent *bool              `json:"reject_transparent"`
			AnonymityURL      *string            `json:"anonymity_url"`
			UserAgent         *string            `json:"user_agent"`
			CheckURLs         *[]config.CheckURL `json:"check_urls"`
		} `json:"validator"`
	} `json:"maintainer"`
	Quake *struct {
		Enabled          *bool   `json:"enabled"`
		Token            *string `json:"token"` // 显式空串/off=清除；缺省=不修改
		Query            *string `json:"query"`
		FetchInterval    *string `json:"fetch_interval"`
		SizePerPage      *int    `json:"size_per_page"`
		MaxPages         *int    `json:"max_pages"`
		MaxQueriesPerDay *int    `json:"max_queries_per_day"`
	} `json:"quake"`
	Admin *struct {
		Listen *string `json:"listen"`
		Token  *string `json:"token"` // "off"→清除；缺省/空→不变
	} `json:"admin"`
}

func parseDur(s string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be > 0: %q", s)
	}
	return d, nil
}

func inRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be in [%d, %d]", name, lo, hi)
	}
	return nil
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) (int, any) {
	var p configPatch
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		return 400, errBody(err)
	}

	// 先在副本上应用+校验，全部合法才原子替换
	old := s.live.Get()
	next := *old
	if p.Proxy != nil {
		pp := p.Proxy
		if pp.HTTPListen != nil {
			a := strings.TrimSpace(*pp.HTTPListen)
			if err := validListen(a); err != nil {
				return 400, errBody(err)
			}
			next.Proxy.HTTPListen = a
		}
		if pp.SOCKSListen != nil {
			a := strings.TrimSpace(*pp.SOCKSListen)
			if err := validListen(a); err != nil {
				return 400, errBody(err)
			}
			next.Proxy.SOCKSListen = a
		}
		if pp.AuthUsername != nil && *pp.AuthUsername != "" {
			next.Proxy.Auth.Username = *pp.AuthUsername
		}
		if pp.AuthPassword != nil {
			// 显式空串或 off = 清除；缺省(nil) = 不修改
			if *pp.AuthPassword == "off" {
				next.Proxy.Auth.Password = ""
			} else {
				next.Proxy.Auth.Password = *pp.AuthPassword
			}
		}
		if pp.Strategy != nil {
			switch *pp.Strategy {
			case "round_robin", "random", "latency", "sticky":
				next.Proxy.Strategy = *pp.Strategy
			default:
				return 400, map[string]string{"error": "unknown strategy"}
			}
		}
		if ps := pp.Selection; ps != nil {
			if ps.Country != nil {
				next.Proxy.Selection.Country = strings.TrimSpace(*ps.Country)
			}
			if ps.City != nil {
				next.Proxy.Selection.City = strings.TrimSpace(*ps.City)
			}
			if ps.Anonymity != nil {
				switch *ps.Anonymity {
				case "", pool.AnonElite, pool.AnonAnonymous, pool.AnonTransparent:
					next.Proxy.Selection.Anonymity = *ps.Anonymity
				default:
					return 400, map[string]string{"error": "selection.anonymity must be elite/anonymous/transparent or empty"}
				}
			}
			if ps.MaxLatencyMS != nil {
				if *ps.MaxLatencyMS < 0 {
					return 400, map[string]string{"error": "selection.max_latency_ms must be >= 0"}
				}
				next.Proxy.Selection.MaxLatencyMS = *ps.MaxLatencyMS
			}
		}
		if pp.StickyTTL != nil {
			d, err := parseDur(*pp.StickyTTL)
			if err != nil {
				return 400, errBody(err)
			}
			next.Proxy.StickyTTL.Duration = d
		}
		if pp.RotateEvery != nil {
			if err := inRange("rotate_every", *pp.RotateEvery, 0, 100000); err != nil {
				return 400, errBody(err)
			}
			next.Proxy.RotateEvery = *pp.RotateEvery
		}
		if pp.DialTimeout != nil {
			d, err := parseDur(*pp.DialTimeout)
			if err != nil {
				return 400, errBody(err)
			}
			next.Proxy.DialTimeout.Duration = d
		}
		if pp.Retry != nil {
			if err := inRange("retry", *pp.Retry, 0, 5); err != nil {
				return 400, errBody(err)
			}
			next.Proxy.Retry = *pp.Retry
		}
		if pp.LogEnabled != nil {
			next.Proxy.LogEnabled = *pp.LogEnabled
		}
		if pp.TunnelIdleTimeout != nil {
			d, err := parseDur(*pp.TunnelIdleTimeout)
			if err != nil {
				return 400, errBody(err)
			}
			next.Proxy.TunnelIdleTimeout.Duration = d
		}
	}
	if p.Maintainer != nil {
		pm := p.Maintainer
		for _, f := range []struct {
			name string
			val  *string
			dst  *time.Duration
		}{
			{"round_interval", pm.RoundInterval, &next.Maintainer.RoundInterval.Duration},
			{"available_recheck", pm.AvailableRecheck, &next.Maintainer.AvailableRecheck.Duration},
			{"unavailable_recheck", pm.UnavailableRecheck, &next.Maintainer.UnavailableRecheck.Duration},
			{"unavailable_retention", pm.UnavailableRetention, &next.Maintainer.UnavailableRetention.Duration},
		} {
			if f.val != nil {
				d, err := parseDur(*f.val)
				if err != nil {
					return 400, map[string]string{"error": f.name + ": " + err.Error()}
				}
				*f.dst = d
			}
		}
		if pm.MaxChecksPerRound != nil {
			if err := inRange("max_checks_per_round", *pm.MaxChecksPerRound, 1, 10000); err != nil {
				return 400, errBody(err)
			}
			next.Maintainer.MaxChecksPerRound = *pm.MaxChecksPerRound
		}
		if pv := pm.Validator; pv != nil {
			if pv.Concurrency != nil {
				if err := inRange("concurrency", *pv.Concurrency, 1, 500); err != nil {
					return 400, errBody(err)
				}
				next.Maintainer.Validator.Concurrency = *pv.Concurrency
			}
			if pv.Timeout != nil {
				d, err := parseDur(*pv.Timeout)
				if err != nil {
					return 400, errBody(err)
				}
				next.Maintainer.Validator.Timeout.Duration = d
			}
			if pv.RejectTransparent != nil {
				next.Maintainer.Validator.RejectTransparent = *pv.RejectTransparent
			}
			if pv.AnonymityURL != nil {
				u := strings.TrimSpace(*pv.AnonymityURL)
				if u != "" && u != "off" && u != "disabled" {
					pu, err := url.Parse(u)
					if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
						return 400, map[string]string{"error": "anonymity_url must be http(s) URL or 'off'"}
					}
				}
				next.Maintainer.Validator.AnonymityURL = u
			}
			if pv.UserAgent != nil && strings.TrimSpace(*pv.UserAgent) != "" {
				next.Maintainer.Validator.UserAgent = *pv.UserAgent
			}
			if pv.CheckURLs != nil {
				if len(*pv.CheckURLs) == 0 {
					return 400, map[string]string{"error": "check_urls must not be empty"}
				}
				for _, cu := range *pv.CheckURLs {
					pu, err := url.Parse(cu.URL)
					if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
						return 400, map[string]string{"error": "bad check url: " + cu.URL}
					}
				}
				next.Maintainer.Validator.CheckURLs = *pv.CheckURLs
			}
		}
	}
	if p.Quake != nil {
		pq := p.Quake
		if pq.Enabled != nil {
			next.Sources.Quake.Enabled = *pq.Enabled
		}
		if pq.Token != nil {
			if *pq.Token == "off" {
				next.Sources.Quake.Token = ""
			} else {
				next.Sources.Quake.Token = *pq.Token
			}
			next.Sources.Quake.TokenFromEnv = false // 页面显式管理后落库
		}
		if pq.Query != nil && strings.TrimSpace(*pq.Query) != "" {
			next.Sources.Quake.Query = *pq.Query
		}
		if pq.FetchInterval != nil {
			d, err := parseDur(*pq.FetchInterval)
			if err != nil {
				return 400, errBody(err)
			}
			next.Sources.Quake.FetchInterval.Duration = d
		}
		if pq.SizePerPage != nil {
			if err := inRange("size_per_page", *pq.SizePerPage, 1, 1000); err != nil {
				return 400, errBody(err)
			}
			next.Sources.Quake.SizePerPage = *pq.SizePerPage
		}
		if pq.MaxPages != nil {
			if err := inRange("max_pages", *pq.MaxPages, 1, 50); err != nil {
				return 400, errBody(err)
			}
			next.Sources.Quake.MaxPages = *pq.MaxPages
		}
		if pq.MaxQueriesPerDay != nil {
			if err := inRange("max_queries_per_day", *pq.MaxQueriesPerDay, 1, 1000); err != nil {
				return 400, errBody(err)
			}
			next.Sources.Quake.MaxQueriesPerDay = *pq.MaxQueriesPerDay
		}
	}

	if p.Admin != nil {
		if p.Admin.Listen != nil {
			a := strings.TrimSpace(*p.Admin.Listen)
			if err := validListen(a); err != nil {
				return 400, errBody(err)
			}
			next.Admin.Listen = a
		}
		if p.Admin.Token != nil {
			// 显式空串或 off = 清除；缺省(nil) = 不修改
			if *p.Admin.Token == "off" {
				next.Admin.Token = ""
			} else {
				next.Admin.Token = *p.Admin.Token
			}
		}
	}

	// 安全闸：非回环监听强制鉴权，防开放代理/开放管理面
	if (!proxy.IsLoopbackAddr(next.Proxy.HTTPListen) || !proxy.IsLoopbackAddr(next.Proxy.SOCKSListen)) && next.Proxy.Auth.Password == "" {
		return 400, map[string]string{"error": "non-loopback proxy listen requires auth password"}
	}
	if !proxy.IsLoopbackAddr(next.Admin.Listen) && next.Admin.Token == "" {
		return 400, map[string]string{"error": "non-loopback admin listen requires admin token"}
	}
	// 预绑定变更地址：端口被占等问题在生效前暴露
	for _, a := range []struct{ new, old string }{
		{next.Proxy.HTTPListen, old.Proxy.HTTPListen},
		{next.Proxy.SOCKSListen, old.Proxy.SOCKSListen},
		{next.Admin.Listen, old.Admin.Listen},
	} {
		if a.new == a.old {
			continue
		}
		ln, err := net.Listen("tcp", a.new)
		if err != nil {
			return 400, map[string]string{"error": fmt.Sprintf("address unavailable %s: %v", a.new, err)}
		}
		ln.Close()
	}

	s.live.Update(func(cp *config.Config) { *cp = next })
	// 同步调度器策略快照
	s.sel.SetPolicy(proxy.Policy{
		Strategy:    next.Proxy.Strategy,
		Selection:   next.Proxy.Selection,
		StickyTTL:   next.Proxy.StickyTTL.Duration,
		RotateEvery: next.Proxy.RotateEvery,
	})
	// 监听热迁移；失败回滚配置与监听
	if err := s.proxySrv.Rebind(); err != nil {
		s.live.Update(func(cp *config.Config) { *cp = *old })
		s.proxySrv.Rebind()
		return 500, errBody(err)
	}
	if err := s.rebind(); err != nil {
		s.live.Update(func(cp *config.Config) { *cp = *old })
		s.proxySrv.Rebind()
		s.rebind()
		return 500, errBody(err)
	}

	persisted, persistErr := s.persist()
	resp := map[string]any{"config": next.Masked(), "persisted": persisted, "admin_listen": next.Admin.Listen}
	if persistErr != nil {
		resp["persist_error"] = persistErr.Error()
	}
	return 200, resp
}

func validListen(a string) error {
	if a == "" {
		return fmt.Errorf("listen address empty")
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", a, err)
	}
	if host == "" {
		return fmt.Errorf("listen host empty")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("invalid listen port %q", port)
	}
	return nil
}

// persist 运行配置写入数据库（meta 表 runtime_config 键）。
// config.yaml 只保留启动项，不再被页面修改；env token 不落库。
func (s *Server) persist() (bool, error) {
	if err := config.SaveRuntime(s.store, s.live.Get()); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) handleExitIP(w http.ResponseWriter, r *http.Request) (int, any) {
	node, err := s.sel.Pick(proxy.Hint{}, nil)
	if err != nil {
		return 503, errBody(err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ip, err := s.val.ExitIP(ctx, node)
	if err != nil {
		return 502, map[string]any{"node_id": node.ID, "node": node.Addr(), "error": err.Error()}
	}
	return 200, map[string]any{"node_id": node.ID, "node": node.Addr(), "type": node.Type, "exit_ip": ip}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errBody(err error) map[string]string { return map[string]string{"error": err.Error()} }
