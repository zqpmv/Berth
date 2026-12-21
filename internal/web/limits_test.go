package web

import (
	"context"
	"net/http"
	"testing"

	"github.com/caddy-panel/caddy-panel/internal/auth"
	"github.com/caddy-panel/caddy-panel/internal/backup"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

func TestMaxBody(t *testing.T) {
	s := &Server{}
	req := func(path, role string) *http.Request {
		r, _ := http.NewRequest("POST", "http://panel"+path, nil)
		if role != "" {
			r = r.WithContext(context.WithValue(r.Context(), ctxUser, &store.User{Role: role}))
		}
		return r
	}
	for _, c := range []struct {
		name, path, role string
		want             int64
	}{
		{"anonymous login", "/login", "", maxBodyAnon},
		{"anonymous on the restore path", "/backups/restore", "", maxBodyAnon},
		{"editor form", "/sites", auth.RoleEditor, maxBodyUser},
		{"editor on the restore path", "/backups/restore", auth.RoleEditor, maxBodyUser},
		{"admin form", "/certs", auth.RoleAdmin, maxBodyUser},
		{"admin restore", "/backups/restore", auth.RoleAdmin, backup.MaxSize + 1<<20},
	} {
		if got := s.maxBody(req(c.path, c.role)); got != c.want {
			t.Errorf("%s: limit %d, want %d", c.name, got, c.want)
		}
	}
}
