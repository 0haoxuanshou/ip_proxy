package config

import "sync/atomic"

// Live 是热更新配置持有器：copy-on-write + 原子指针。
// 读方（代理请求/验证轮）拿不可变快照，无锁无竞态；
// 写方（Admin PUT）整体替换快照，保存即生效。
type Live struct {
	p atomic.Pointer[Config]
}

func NewLive(cfg *Config) *Live {
	l := &Live{}
	l.p.Store(cfg)
	return l
}

// Get 返回当前配置快照（只读，勿修改返回值的字段）。
func (l *Live) Get() *Config { return l.p.Load() }

// Update 在副本上应用修改后原子替换；fn 内可自由修改。
func (l *Live) Update(fn func(*Config)) {
	for {
		old := l.p.Load()
		cp := *old
		fn(&cp)
		if l.p.CompareAndSwap(old, &cp) {
			return
		}
	}
}
