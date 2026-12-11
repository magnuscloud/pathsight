package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/magnuscloud/pathsight/internal/model"
)

func TestSaveLoadListLatest(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "scans")}
	if _, _, err := s.Latest(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	old := model.NewEstate("Client A")
	old.ScannedAt = time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	newer := model.NewEstate("Client A")
	newer.ScannedAt = time.Date(2026, 2, 1, 9, 0, 0, 0, time.UTC)
	newer.Accounts = []model.Account{{ID: "1", Name: "hub"}}
	if _, err := s.Save(old); err != nil {
		t.Fatal(err)
	}
	id, err := s.Save(newer)
	if err != nil {
		t.Fatal(err)
	}
	if id != "20260201T090000Z-client-a" {
		t.Errorf("id = %s", id)
	}
	got, latestID, err := s.Latest()
	if err != nil || latestID != id || len(got.Accounts) != 1 {
		t.Fatalf("latest: %v %s %+v", err, latestID, got)
	}
	list, _ := s.List()
	if len(list) != 2 || list[0].ID != id {
		t.Errorf("list should be newest first: %+v", list)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(s.Dir, id+".json"))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("snapshot must be readable only by the user, mode %v", fi.Mode().Perm())
		}
	}
}

func TestLoadRejectsPathsAndNewerSchemas(t *testing.T) {
	dir := t.TempDir()
	s := Store{Dir: filepath.Join(dir, "scans")}
	_ = os.WriteFile(filepath.Join(dir, "secret.json"), []byte(`{}`), 0o600)
	for _, id := range []string{"../secret", "..", "a/b", "", `..\secret`} {
		if _, err := s.Load(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Load(%q) = %v, want ErrNotFound", id, err)
		}
	}
	_ = os.MkdirAll(s.Dir, 0o700)
	_ = os.WriteFile(filepath.Join(s.Dir, "future.json"), []byte(`{"schema":99}`), 0o600)
	if _, err := s.Load("future"); err == nil {
		t.Error("a snapshot from a newer schema must not load silently")
	}
}
