package tasks

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relaycat/internal/model"
	"relaycat/internal/remote"
)

type memStore struct {
	mu    sync.Mutex
	tasks map[string]model.TaskInfo
}

func newMemStore() *memStore { return &memStore{tasks: map[string]model.TaskInfo{}} }
func (m *memStore) SaveTask(ctx context.Context, t *model.TaskInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tasks[t.ID] = *t
	return nil
}
func (m *memStore) ListTasks(ctx context.Context) ([]model.TaskInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.TaskInfo, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	return out, nil
}

func waitStatus(t *testing.T, m *Manager, id, status string) *model.TaskInfo {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if task, ok := m.Get(id); ok && task.Status == status {
			return task
		}
		time.Sleep(10 * time.Millisecond)
	}
	task, _ := m.Get(id)
	t.Fatalf("task %s did not reach %s (currently %+v)", id, status, task)
	return nil
}

func TestTaskSuccessFailureRollbackAndPanic(t *testing.T) {
	store := newMemStore()
	m := NewManager(store, nil, 2)
	m.Start()
	defer m.Stop()
	m.Register("ok", func(ctx context.Context, task *model.TaskInfo, set func(string)) (map[string]any, error) {
		set("halfway")
		return map[string]any{"value": 42}, nil
	})
	m.Register("fail_rollback", func(ctx context.Context, task *model.TaskInfo, set func(string)) (map[string]any, error) {
		return nil, &remote.Error{Code: "apply_failed_rolled_back", Message: "boom", RolledBack: true, PreviousRestored: true}
	})
	m.Register("panic", func(ctx context.Context, task *model.TaskInfo, set func(string)) (map[string]any, error) {
		panic("runner exploded")
	})

	t1, err := m.Enqueue(context.Background(), &model.TaskInfo{Type: "ok", Title: "ok task"})
	if err != nil {
		t.Fatal(err)
	}
	done := waitStatus(t, m, t1.ID, model.TaskSucceeded)
	if done.Result["value"] != float64(42) && done.Result["value"] != 42 {
		t.Fatalf("result = %+v", done.Result)
	}
	if done.StartedAt == nil || done.FinishedAt == nil {
		t.Fatal("timestamps missing")
	}
	if _, ok := store.tasks[t1.ID]; !ok {
		t.Fatal("task not persisted")
	}
	t2, _ := m.Enqueue(context.Background(), &model.TaskInfo{Type: "fail_rollback", Title: "fail task"})
	done2 := waitStatus(t, m, t2.ID, model.TaskFailed)
	if !done2.RolledBack || done2.Error == "" {
		t.Fatalf("failed task = %+v", done2)
	}
	t3, _ := m.Enqueue(context.Background(), &model.TaskInfo{Type: "panic", Title: "panic task"})
	done3 := waitStatus(t, m, t3.ID, model.TaskFailed)
	if done3.Error == "" {
		t.Fatal("panic not recorded as failure")
	}
	if _, err := m.Enqueue(context.Background(), &model.TaskInfo{Type: "unknown"}); !errors.Is(err, ErrUnknownTaskType) {
		t.Fatalf("unknown task type error = %v", err)
	}
}

func TestTaskConcurrencyLimit(t *testing.T) {
	store := newMemStore()
	m := NewManager(store, nil, 2)
	m.Start()
	defer m.Stop()
	var running, peak int32
	gate := make(chan struct{})
	m.Register("work", func(ctx context.Context, task *model.TaskInfo, set func(string)) (map[string]any, error) {
		cur := atomic.AddInt32(&running, 1)
		for {
			old := atomic.LoadInt32(&peak)
			if cur <= old || atomic.CompareAndSwapInt32(&peak, old, cur) {
				break
			}
		}
		select {
		case <-gate:
		case <-ctx.Done():
		}
		atomic.AddInt32(&running, -1)
		return nil, nil
	})
	var ids []string
	for i := 0; i < 5; i++ {
		task, err := m.Enqueue(context.Background(), &model.TaskInfo{Type: "work", Title: "work"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, task.ID)
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&peak) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)
	if got := atomic.LoadInt32(&peak); got != 2 {
		t.Fatalf("peak concurrency = %d, want 2", got)
	}
	if m.ActiveCount() < 2 {
		t.Fatalf("active count = %d", m.ActiveCount())
	}
	close(gate)
	for _, id := range ids {
		waitStatus(t, m, id, model.TaskSucceeded)
	}
	if m.HasActive() {
		t.Fatal("tasks still active after completion")
	}
}

func TestLoadMarksInterruptedTasksFailed(t *testing.T) {
	store := newMemStore()
	now := time.Now().UTC()
	store.tasks["old-running"] = model.TaskInfo{ID: "old-running", Type: "ok", Title: "running at crash", Status: model.TaskRunning, CreatedAt: now}
	store.tasks["old-queued"] = model.TaskInfo{ID: "old-queued", Type: "ok", Title: "queued at crash", Status: model.TaskQueued, CreatedAt: now}
	store.tasks["old-done"] = model.TaskInfo{ID: "old-done", Type: "ok", Title: "done", Status: model.TaskSucceeded, CreatedAt: now}
	m := NewManager(store, nil, 1)
	if err := m.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old-running", "old-queued"} {
		task, ok := m.Get(id)
		if !ok || task.Status != model.TaskFailed || task.Error == "" || task.FinishedAt == nil {
			t.Fatalf("interrupted task %s = %+v", id, task)
		}
	}
	if task, _ := m.Get("old-done"); task.Status != model.TaskSucceeded {
		t.Fatalf("completed task mutated: %+v", task)
	}
	// Load is idempotent.
	if err := m.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.List(0)) != 3 {
		t.Fatalf("task count = %d", len(m.List(0)))
	}
}
