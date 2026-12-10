package maintainer

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/pool"
)

func newTestExec(t *testing.T) (*Executor, *pool.Store, context.Context) {
	t.Helper()
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e := NewExecutor(store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go e.Run(ctx)
	return e, store, ctx
}

func waitDone(t *testing.T, store *pool.Store, n int) []*pool.Task {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _, err := store.ListTasks(n, 0)
		if err != nil {
			t.Fatal(err)
		}
		done := 0
		for _, task := range tasks {
			if task.Status == pool.TaskSuccess || task.Status == pool.TaskFailed {
				done++
			}
		}
		if len(tasks) >= n && done == len(tasks) {
			return tasks
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("tasks did not finish in time")
	return nil
}

// 所有任务 FIFO 串行执行，执行数据落库。
func TestExecutorSerialFIFO(t *testing.T) {
	e, store, _ := newTestExec(t)
	var mu sync.Mutex
	var order []int
	for i := 1; i <= 3; i++ {
		i := i
		_, err := e.Submit("test", "manual", fmt.Sprint(i), false, func(ctx context.Context) (any, error) {
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			return map[string]any{"seq": i}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	tasks := waitDone(t, store, 3)
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 3 {
		t.Fatalf("not serial FIFO: %v", order)
	}
	for _, task := range tasks {
		if task.Status != pool.TaskSuccess || task.Result == "" || task.StartedAt == 0 || task.FinishedAt == 0 {
			t.Fatalf("bad task record: %+v", task)
		}
	}
}

// dedup：同类型同明细已有排队/执行中任务时跳过提交。
func TestExecutorDedup(t *testing.T) {
	e, store, _ := newTestExec(t)
	release := make(chan struct{})
	started := make(chan struct{})
	e.Submit("test", "auto", "x", true, func(ctx context.Context) (any, error) {
		close(started)
		<-release
		return nil, nil
	})
	<-started
	id, err := e.Submit("test", "auto", "x", true, func(ctx context.Context) (any, error) { return nil, nil })
	if err != nil || id != 0 {
		t.Fatalf("dedup submit should skip: id=%d err=%v", id, err)
	}
	close(release)
	waitDone(t, store, 1)
}

// 失败任务记录错误信息。
func TestExecutorFailureRecorded(t *testing.T) {
	e, store, _ := newTestExec(t)
	e.Submit("test", "manual", "", false, func(ctx context.Context) (any, error) {
		return nil, fmt.Errorf("boom")
	})
	tasks := waitDone(t, store, 1)
	if tasks[0].Status != pool.TaskFailed || tasks[0].Error != "boom" {
		t.Fatalf("failure not recorded: %+v", tasks[0])
	}
}

// 任务列表分页：limit/offset/total。
func TestTaskPagination(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < 25; i++ {
		store.CreateTask("test", "manual", "")
	}
	page1, total, err := store.ListTasks(10, 0)
	if err != nil || total != 25 || len(page1) != 10 {
		t.Fatalf("page1: len=%d total=%d err=%v", len(page1), total, err)
	}
	if page1[0].ID != 25 {
		t.Fatalf("newest first: id=%d", page1[0].ID)
	}
	page3, _, _ := store.ListTasks(10, 20)
	if len(page3) != 5 || page3[0].ID != 5 {
		t.Fatalf("page3: len=%d first=%d", len(page3), page3[0].ID)
	}
}

// 重启恢复：遗留 queued/running 任务标记失败。
func TestRecoverStaleTasks(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id1, _ := store.CreateTask("test", "auto", "")
	id2, _ := store.CreateTask("test", "auto", "")
	store.StartTask(id2)
	id3, _ := store.CreateTask("test", "auto", "")
	store.FinishTask(id3, true, "{}", "")

	e := NewExecutor(store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	t1, _, _ := store.ListTasks(10, 0)
	byID := map[int64]*pool.Task{}
	for _, task := range t1 {
		byID[task.ID] = task
	}
	if byID[id1].Status != pool.TaskFailed || byID[id2].Status != pool.TaskFailed {
		t.Fatalf("stale tasks not recovered: %+v %+v", byID[id1], byID[id2])
	}
	if byID[id3].Status != pool.TaskSuccess {
		t.Fatalf("finished task touched: %+v", byID[id3])
	}
}
