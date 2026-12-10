package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/pool"
)

func newTestStore(t *testing.T) *pool.Store {
	t.Helper()
	s, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// 运行配置写库→读回一致；显式 false 不被默认值覆盖。
func TestRuntimeDBRoundTrip(t *testing.T) {
	store := newTestStore(t)
	rt := DefaultRuntime()
	rt.Proxy.Strategy = "latency"
	rt.Maintainer.RoundInterval = Duration{30 * time.Second}
	rt.Maintainer.Validator.RejectTransparent = false // 显式 false 必须保留
	c := &Config{}
	rt.ApplyTo(c)
	if err := SaveRuntime(store, c); err != nil {
		t.Fatal(err)
	}

	got, err := LoadOrSeedRuntime(store, "nonexistent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy.Strategy != "latency" || got.Maintainer.RoundInterval.Duration != 30*time.Second {
		t.Fatalf("roundtrip lost values: %+v", got)
	}
	if got.Maintainer.Validator.RejectTransparent {
		t.Fatal("explicit false overwritten by default")
	}
	if got.Maintainer.Validator.Concurrency != 50 || got.Sources.Quake.MaxQueriesPerDay != 10 {
		t.Fatal("defaults lost")
	}
}

// 首次启动从旧版完整 yaml 一次性迁移；之后数据库优先，yaml 运行项被忽略。
func TestYamlMigrationAndDBPrecedence(t *testing.T) {
	store := newTestStore(t)
	yamlPath := filepath.Join(t.TempDir(), "old.yaml")
	os.WriteFile(yamlPath, []byte(`
proxy:
  http_listen: 127.0.0.1:28888
  strategy: latency
maintainer:
  round_interval: 30s
  unavailable_retention: 5h
sources:
  quake:
    max_queries_per_day: 20
`), 0o644)

	got, err := LoadOrSeedRuntime(store, yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy.Strategy != "latency" || got.Maintainer.RoundInterval.Duration != 30*time.Second || got.Sources.Quake.MaxQueriesPerDay != 20 {
		t.Fatalf("migration lost values: %+v", got)
	}
	// 未出现的字段用默认值
	if got.Proxy.DialTimeout.Duration != 8*time.Second || !got.Maintainer.Validator.RejectTransparent {
		t.Fatal("defaults not applied on migration")
	}
	// 已入库
	js, _ := store.GetMeta(RuntimeConfigKey)
	if js == "" {
		t.Fatal("runtime not seeded into db")
	}

	// yaml 改了运行项 → 数据库优先，忽略 yaml
	os.WriteFile(yamlPath, []byte("proxy:\n  strategy: random\n"), 0o644)
	got2, _ := LoadOrSeedRuntime(store, yamlPath)
	if got2.Proxy.Strategy != "latency" {
		t.Fatalf("db precedence violated: %s", got2.Proxy.Strategy)
	}
}

// env token 解析但不落库。
func TestEnvTokenNotPersisted(t *testing.T) {
	t.Setenv("QUAKE_TOKEN", "secret-token-123")
	store := newTestStore(t)
	rt, err := LoadOrSeedRuntime(store, "nonexistent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if rt.Sources.Quake.Token != "secret-token-123" {
		t.Fatal("env token not resolved")
	}
	c := &Config{}
	rt.ApplyTo(c)
	if err := SaveRuntime(store, c); err != nil {
		t.Fatal(err)
	}
	js, _ := store.GetMeta(RuntimeConfigKey)
	if strings.Contains(js, "secret-token-123") {
		t.Fatal("env token leaked into db")
	}
}

// 零配置：配置文件不存在时全默认启动。
func TestLoadBootstrapMissingFile(t *testing.T) {
	boot, err := LoadBootstrap(filepath.Join(t.TempDir(), "nonexistent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if boot.Storage.SQLitePath != "./data/pool.db" || boot.Log.Level != "info" || boot.Log.File != "./data/ipproxy.log" {
		t.Fatalf("missing-file defaults wrong: %+v", boot)
	}
}

// 启动项仅存储/日志；监听地址等运行项由数据库提供（旧yaml经迁移入库）。
func TestLoadBootstrapOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot.yaml")
	os.WriteFile(path, []byte(`
proxy:
  http_listen: 127.0.0.1:1111
  strategy: random
storage:
  sqlite_path: ./x.db
`), 0o644)
	boot, err := LoadBootstrap(path)
	if err != nil {
		t.Fatal(err)
	}
	if boot.Storage.SQLitePath != "./x.db" {
		t.Fatalf("bootstrap storage lost: %+v", boot)
	}
	if boot.Proxy.HTTPListen != "" || boot.Proxy.Strategy != "" {
		t.Fatalf("runtime field leaked into bootstrap: %+v", boot.Proxy)
	}
	// 监听地址经迁移进入运行配置
	store := newTestStore(t)
	rt, err := LoadOrSeedRuntime(store, path)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Proxy.HTTPListen != "127.0.0.1:1111" || rt.Proxy.Strategy != "random" {
		t.Fatalf("listen/strategy migration lost: %+v", rt.Proxy)
	}
	if rt.Proxy.SOCKSListen != "127.0.0.1:28080" || rt.Admin.Listen != "127.0.0.1:9090" {
		t.Fatalf("listen defaults missing: %+v", rt)
	}
}
