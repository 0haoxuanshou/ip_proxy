package maintainer

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// 复活探测任务必须全量检查所有不可用节点（含未到期），分批不截断。
func TestRevivalTaskChecksAllUnavailable(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 5个不可用节点，全部未到期（1小时后才到期）
	raws := make([]pool.RawNode, 5)
	for i := range raws {
		raws[i] = pool.RawNode{IP: "127.0.0.1", Port: 10000 + i, Type: "socks5"}
	}
	store.UpsertNodes(raws)
	nodes, _, _ := store.List(pool.ListFilter{Limit: 10})
	for _, n := range nodes {
		store.MarkCheckResult(n.ID, pool.CheckResult{OK: false}, time.Minute, time.Hour)
	}
	// 其中1个插队到期
	store.SetNextCheck(nodes[0].ID, 0)

	cfg := &config.Config{Maintainer: config.MaintainerConfig{
		UnavailableRecheck:   config.Duration{Duration: time.Hour},
		UnavailableRetention: config.Duration{Duration: 5 * time.Hour},
		MaxChecksPerRound:    2, // 批大小2 < 总数5，验证分批不截断
		Validator: config.ValidatorConfig{
			Concurrency: 5,
			Timeout:     config.Duration{Duration: time.Second},
			CheckURLs:   []config.CheckURL{{URL: "http://127.0.0.1:1/x", ExpectStatus: 200}},
			AnonymityURL: "off",
		},
	}}
	live := config.NewLive(cfg)
	val := NewValidator(live, store, discard)
	sched := NewScheduler(live, store, val, nil, NewExecutor(store, discard), make(chan int64, 8), discard)

	res, err := sched.roundStateTask(context.Background(), pool.StateUnavailable)
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	if m["checked"] != 5 {
		t.Fatalf("revival must check ALL unavailable nodes: checked=%v, want 5", m["checked"])
	}
	if m["fail"] != 5 {
		t.Fatalf("all dead nodes should fail: fail=%v", m["fail"])
	}
}

// 可用复核任务同样全量检查所有可用节点（含未到期），分批不截断。
func TestAvailableRecheckChecksAll(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	raws := make([]pool.RawNode, 4)
	for i := range raws {
		raws[i] = pool.RawNode{IP: "127.0.0.1", Port: 20000 + i, Type: "socks5"}
	}
	store.UpsertNodes(raws)
	nodes, _, _ := store.List(pool.ListFilter{Limit: 10})
	for _, n := range nodes {
		store.MarkCheckResult(n.ID, pool.CheckResult{OK: true}, time.Hour, time.Hour) // 1小时后才到期
	}
	store.SetNextCheck(nodes[0].ID, 0) // 仅1个到期

	cfg := &config.Config{Maintainer: config.MaintainerConfig{
		AvailableRecheck:  config.Duration{Duration: time.Hour},
		MaxChecksPerRound: 2,
		Validator: config.ValidatorConfig{
			Concurrency: 5,
			Timeout:     config.Duration{Duration: time.Second},
			CheckURLs:   []config.CheckURL{{URL: "http://127.0.0.1:1/x", ExpectStatus: 200}},
			AnonymityURL: "off",
		},
	}}
	live := config.NewLive(cfg)
	val := NewValidator(live, store, discard)
	sched := NewScheduler(live, store, val, nil, NewExecutor(store, discard), make(chan int64, 8), discard)

	res, err := sched.roundStateTask(context.Background(), pool.StateAvailable)
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	if m["checked"] != 4 {
		t.Fatalf("available recheck must check ALL available nodes: checked=%v, want 4", m["checked"])
	}
}

// 回归：高频其他事件（反馈唤醒）不得饿死轮询循环。
// 旧实现把轮询/拉取/反馈合在一个 select 里用 time.After，
// 每次唤醒重建定时器 → 轮询周期>唤醒间隔时轮询永不触发。
func TestRoundLoopNotStarvedByFeedback(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 一个秒拒的死节点 + 极短复核间隔 → 每轮都有到期节点
	store.UpsertNodes([]pool.RawNode{{IP: "127.0.0.1", Port: 1, Type: "socks5"}})
	cfg := &config.Config{Maintainer: config.MaintainerConfig{
		RoundInterval:      config.Duration{Duration: 100 * time.Millisecond},
		AvailableRecheck:   config.Duration{Duration: time.Millisecond},
		UnavailableRecheck: config.Duration{Duration: time.Millisecond},
		MaxChecksPerRound:  100,
		Validator: config.ValidatorConfig{
			Concurrency: 5,
			Timeout:     config.Duration{Duration: time.Second},
			CheckURLs:   []config.CheckURL{{URL: "http://127.0.0.1:1/x", ExpectStatus: 200}},
			AnonymityURL: "off",
		},
	}}
	live := config.NewLive(cfg)
	exec := NewExecutor(store, discard)
	val := NewValidator(live, store, discard)
	feedback := make(chan int64, 64)
	sched := NewScheduler(live, store, val, nil, exec, feedback, discard)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go exec.Run(ctx)
	go sched.Run(ctx)

	// 每30ms一次反馈唤醒（旧实现会因此不断重置轮询定时器）。
	// 窗口2.2s：单任务含500ms失败重试等待≈0.6s，去重后正常应完成3+轮；旧bug只有启动1轮。
	stop := time.After(2200 * time.Millisecond)
loop:
	for {
		select {
		case <-stop:
			break loop
		case feedback <- 999: // 不存在的节点，任务快速失败，仅制造唤醒
			time.Sleep(30 * time.Millisecond)
		}
	}
	cancel()
	time.Sleep(150 * time.Millisecond)

	tasks, _, err := store.ListTasks(200, 0)
	if err != nil {
		t.Fatal(err)
	}
	rounds := 0
	for _, task := range tasks {
		if task.Type == pool.TaskValidateRound {
			rounds++
		}
	}
	if rounds < 3 {
		t.Fatalf("round starved: only %d validate_round tasks in 2.2s @100ms interval", rounds)
	}
}
