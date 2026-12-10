package pool

import (
	"net"
	"strings"
)

// 节点三态（对外）。runtime suspect 只是内部计数，不单独成态。
const (
	StateUnverified  = "unverified"
	StateAvailable   = "available"
	StateUnavailable = "unavailable"
)

const (
	TypeHTTP   = "http"
	TypeHTTPS  = "https"
	TypeSOCKS5 = "socks5"
	TypeDirect = "direct" // 虚拟节点：池空时本机直连转发
)

// 匿名度三级标签（+未知）。
const (
	AnonElite       = "elite"       // 高匿：不添加任何代理痕迹头
	AnonAnonymous   = "anonymous"   // 普匿：有 Via/XFF 等代理痕迹，但不含真实 IP
	AnonTransparent = "transparent" // 透明：泄漏真实客户端 IP
	AnonUnknown     = "unknown"     // 探测失败/未启用，无法判定
)

type Node struct {
	ID                 int64  `json:"id"`
	IP                 string `json:"ip"`
	Port               int    `json:"port"`
	Type               string `json:"type"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	State              string `json:"state"`
	Source             string `json:"source"`
	ExitIP             string `json:"exit_ip"`
	LatencyMS          int64  `json:"latency_ms"`
	Anonymity          string `json:"anonymity"`
	Transparent        bool   `json:"transparent"`
	Country            string `json:"country"`
	Province           string `json:"province"`
	City               string `json:"city"`
	SuccessCount       int64  `json:"success_count"`
	FailCount          int64  `json:"fail_count"`
	RuntimeFails       int64  `json:"runtime_fails"`
	LastRuntimeFailAt  int64  `json:"-"`
	LastCheckAt        int64  `json:"last_check_at"`
	LastAvailableAt    int64  `json:"last_available_at"` // 最近一次验证为可用的时间
	NextCheckAt        int64  `json:"next_check_at"`
	UnavailableSince   int64  `json:"unavailable_since"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
}

func (n *Node) Addr() string { return net.JoinHostPort(n.IP, itoa(n.Port)) }

// RegionLabel 地区标签：中国补省市（去重相邻重复，如 中国·香港），其他国家仅国家。
func (n *Node) RegionLabel() string {
	if n.Country == "" {
		return ""
	}
	if n.Country != "中国" {
		return n.Country
	}
	parts := []string{n.Country}
	if n.Province != "" && n.Province != n.Country {
		parts = append(parts, n.Province)
	}
	if n.City != "" && n.City != n.Province && n.City != n.Country {
		parts = append(parts, n.City)
	}
	return strings.Join(parts, "·")
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}

// RawNode 是各来源（Quake/手动导入）产出的原始节点。
type RawNode struct {
	IP       string
	Port     int
	Type     string
	Username string
	Password string
	Source   string
	Country  string // 来源附带的初始地区标签（节点 IP 归属）
	Province string
	City     string
}

func ValidType(t string) bool {
	return t == TypeHTTP || t == TypeHTTPS || t == TypeSOCKS5
}

// CheckResult 是一次验证的结果。
type CheckResult struct {
	OK          bool
	LatencyMS   int64
	ExitIP      string
	Anonymity   string
	Transparent bool
	Reason      string
	Country     string // 出口 IP 归属地（ipip 回显附带，权威来源）
	Province    string
	City        string
}
