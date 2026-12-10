package source

import (
	"context"

	"ipproxy/internal/pool"
)

// Source 节点来源抽象，便于后续扩展 Fofa/Hunter/免费代理订阅。
type Source interface {
	Name() string
	Fetch(ctx context.Context) ([]pool.RawNode, error)
}
