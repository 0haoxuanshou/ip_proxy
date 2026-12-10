package proxy

import (
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

var ErrNoNode = errors.New("no available node in pool")

// Hint 入口用户名承载的路由指令。
type Hint struct {
	Mode   string // ""(默认策略) | "session" | "node"
	Key    string
	NodeID int64
	Client string // 客户端 host（全局 sticky 策略按客户端粘性用）
}

// ParseUsername 解析路由用户名：
//
//	session-xxx → 粘性会话；node-123 → 钉死节点；其余 → 默认策略。
func ParseUsername(u string) Hint {
	switch {
	case strings.HasPrefix(u, "session-") && len(u) > len("session-"):
		return Hint{Mode: "session", Key: u[len("session-"):]}
	case strings.HasPrefix(u, "node-"):
		if id, err := strconv.ParseInt(u[len("node-"):], 10, 64); err == nil {
			return Hint{Mode: "node", NodeID: id}
		}
	}
	return Hint{}
}

type Policy struct {
	Strategy    string
	Selection   config.SelectionFilter
	StickyTTL   time.Duration
	RotateEvery int
}

type Metrics struct {
	Requests       atomic.Int64
	Tunnels        atomic.Int64
	DialFails      atomic.Int64
	UpstreamErrors atomic.Int64
	NoNode         atomic.Int64
	Retries        atomic.Int64
	Direct         atomic.Int64
}

func (m *Metrics) Snapshot() map[string]int64 {
	return map[string]int64{
		"requests":        m.Requests.Load(),
		"tunnels":         m.Tunnels.Load(),
		"dial_fails":      m.DialFails.Load(),
		"upstream_errors": m.UpstreamErrors.Load(),
		"no_node":         m.NoNode.Load(),
		"retries":         m.Retries.Load(),
		"direct":          m.Direct.Load(),
	}
}

// directNode 池空时的虚拟直连节点（不入库、不参与验证）。
func directNode() *pool.Node {
	return &pool.Node{ID: 0, Type: pool.TypeDirect, IP: "direct"}
}

// nodeLabel 日志/UI 展示用节点标识。
func nodeLabel(n *pool.Node) string {
	if n.Type == pool.TypeDirect {
		return "本机直连"
	}
	return n.Addr()
}

type stickyEntry struct {
	nodeID  int64
	expires time.Time
}

type Selector struct {
	store   *pool.Store
	metrics *Metrics

	mu      sync.Mutex
	policy  Policy
	counter uint64
	sticky  map[string]stickyEntry
}

func NewSelector(store *pool.Store, cfg *config.Config, metrics *Metrics) *Selector {
	return &Selector{
		store:   store,
		metrics: metrics,
		policy: Policy{
			Strategy:    cfg.Proxy.Strategy,
			Selection:   cfg.Proxy.Selection,
			StickyTTL:   cfg.Proxy.StickyTTL.Duration,
			RotateEvery: cfg.Proxy.RotateEvery,
		},
		sticky: map[string]stickyEntry{},
	}
}

// SetPolicy 供 Admin 热更新。
func (s *Selector) SetPolicy(p Policy) {
	s.mu.Lock()
	s.policy = p
	s.mu.Unlock()
}

func (s *Selector) Policy() Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// Pick 按 hint 与策略选节点；exclude 用于失败重试时排除已试节点。
func (s *Selector) Pick(hint Hint, exclude map[int64]bool) (*pool.Node, error) {
	pol := s.Policy()

	if hint.Mode == "node" {
		n, err := s.store.Get(hint.NodeID)
		if err != nil {
			return nil, err
		}
		if n == nil {
			return nil, fmt.Errorf("node %d not found", hint.NodeID)
		}
		if n.State == pool.StateAvailable {
			return n, nil
		}
		return nil, fmt.Errorf("node %d is %s", n.ID, n.State)
	}

	all, err := s.store.Available()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		// 池空：本机直连转发（不再兜底未验证节点）
		s.metrics.Direct.Add(1)
		return directNode(), nil
	}
	cands := all
	// 候选池过滤器：国家/城市/匿名度（页面可配，热生效）
	// 注意：过滤无匹配但池非空时仍 ErrNoNode，防止直连绕过地区限制泄漏真实 IP
	if !pol.Selection.Empty() {
		filtered := make([]*pool.Node, 0, len(cands))
		for _, n := range cands {
			if pol.Selection.Match(n) {
				filtered = append(filtered, n)
			}
		}
		cands = filtered
	}
	if exclude != nil {
		filtered := make([]*pool.Node, 0, len(cands))
		for _, n := range cands {
			if !exclude[n.ID] {
				filtered = append(filtered, n)
			}
		}
		cands = filtered
	}
	if len(cands) == 0 {
		s.metrics.NoNode.Add(1)
		return nil, ErrNoNode
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.counter++

	if hint.Mode == "session" {
		return s.pickSticky(hint.Key, cands, pol), nil
	}

	switch pol.Strategy {
	case "random":
		return cands[rand.Intn(len(cands))], nil
	case "latency":
		// power-of-three-choices：随机抽3个取延迟最低，避免全局排序开销
		best := cands[rand.Intn(len(cands))]
		for i := 0; i < 2; i++ {
			c := cands[rand.Intn(len(cands))]
			if latencyKey(c) < latencyKey(best) {
				best = c
			}
		}
		return best, nil
	case "sticky":
		// 全局 sticky：按客户端 IP 自动粘性，TTL 控制保持时长；
		// 与 session-xxx 共用粘性逻辑。粘性模式下 rotate_every 不参与。
		return s.pickSticky("client:"+hint.Client, cands, pol), nil
	default: // round_robin
		return cands[s.rrIndex(pol, len(cands))], nil
	}
}

// pickSticky 粘性选路：TTL 内固定节点；新建/过期时按轮询下标分配。
// 调用方需持有 s.mu。轮换粒度 rotate_every 只影响分配时刻，不影响 TTL 内的固定。
func (s *Selector) pickSticky(key string, cands []*pool.Node, pol Policy) *pool.Node {
	if e, ok := s.sticky[key]; ok && time.Now().Before(e.expires) {
		for _, n := range cands {
			if n.ID == e.nodeID {
				return n
			}
		}
	}
	n := cands[s.rrIndex(pol, len(cands))]
	s.sticky[key] = stickyEntry{nodeID: n.ID, expires: time.Now().Add(pol.StickyTTL)}
	if len(s.sticky) > 4096 {
		now := time.Now()
		for k, e := range s.sticky {
			if now.After(e.expires) {
				delete(s.sticky, k)
			}
		}
	}
	return n
}

func (s *Selector) rrIndex(pol Policy, n int) int {
	step := uint64(pol.RotateEvery)
	if step == 0 {
		step = 1
	}
	return int((s.counter / step) % uint64(n))
}

func latencyKey(n *pool.Node) int64 {
	if n.LatencyMS <= 0 {
		return 1 << 40 // 未知延迟排最后
	}
	return n.LatencyMS
}

// SessionKeyHash 供需要稳定哈希的场景使用。
func SessionKeyHash(key string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(key))
	return h.Sum32()
}
