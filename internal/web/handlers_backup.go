package web

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/backup"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

type backupsData struct {
	Dir      string
	Files    []backup.File
	Cfg      model.BackupConfig
	HasPW    bool
	LastRun  time.Time
	LastErr  string
	Error    string
	Flash    string
	Restored *backup.Manifest
}

func (s *Server) backupsData(r *http.Request) backupsData {
	d := backupsData{}
	if s.cfg.Backup == nil {
		return d
	}
	d.Dir = s.cfg.Backup.Dir()
	d.Files, _ = s.cfg.Backup.Files()
	d.Cfg, _ = s.st.Backup(r.Context())
	d.HasPW = d.Cfg.Password != ""
	d.LastRun, d.LastErr = s.cfg.Backup.Last()
	switch r.URL.Query().Get("ok") {
	case "created":
		d.Flash = T(pickLang(r), "bk.created", r.URL.Query().Get("name"))
	case "saved":
		d.Flash = T(pickLang(r), "common.saved")
	}
	return d
}

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "backups", s.page(r, "backups", s.backupsData(r)))
}

func (s *Server) backupFail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d := s.backupsData(r)
	d.Error = msg
	s.render(w, status, "backups", s.page(r, "backups", d))
}

func (s *Server) backupCreate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		s.backupFail(w, r, http.StatusNotImplemented, "backups are not configured")
		return
	}
	pw := r.FormValue("password")
	if r.FormValue("download") == "1" {
		// Straight to the browser, nothing kept on the server.
		data, m, err := s.cfg.Backup.Create(r.Context(), pw)
		if err != nil {
			s.backupFail(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.auditLog(r, "backup.download", "", fmt.Sprintf("schema %d", m.SchemaVersion))
		name := "berth-" + m.Created.Format("20060102-150405") + backup.Ext
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
		return
	}
	f, err := s.cfg.Backup.WriteFile(r.Context(), pw, "")
	if err != nil {
		s.backupFail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "backup.create", f.Name, "")
	s.redirect(w, r, "/backups?ok=created&name="+f.Name)
}

func (s *Server) backupSchedule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, _ := s.st.Backup(ctx)
	c.Enabled = r.FormValue("enabled") == "on"
	c.IntervalHours, _ = strconv.Atoi(r.FormValue("interval_hours"))
	c.Keep, _ = strconv.Atoi(r.FormValue("keep"))
	if c.IntervalHours < 1 || c.IntervalHours > 24*31 {
		s.backupFail(w, r, http.StatusUnprocessableEntity, T(pickLang(r), "bk.bad_interval"))
		return
	}
	if c.Keep < 1 || c.Keep > 1000 {
		s.backupFail(w, r, http.StatusUnprocessableEntity, T(pickLang(r), "bk.bad_keep"))
		return
	}
	if pw := r.FormValue("password"); pw != "" {
		if len([]rune(pw)) < backup.MinPasswordLen {
			s.backupFail(w, r, http.StatusUnprocessableEntity, T(pickLang(r), "bk.short", backup.MinPasswordLen))
			return
		}
		id, err := s.cfg.Applier.PutBlob(ctx, "secret", "backup password", []byte(pw))
		if err != nil {
			s.backupFail(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		c.Password = id
	}
	if c.Enabled && c.Password == "" {
		s.backupFail(w, r, http.StatusUnprocessableEntity, T(pickLang(r), "bk.need_password"))
		return
	}
	if err := s.st.SaveBackup(ctx, c); err != nil {
		s.backupFail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditLog(r, "backup.schedule", "", fmt.Sprintf("enabled=%v every %dh keep %d", c.Enabled, c.IntervalHours, c.Keep))
	if c.Enabled && s.cfg.Backup != nil {
		go s.cfg.Backup.RunScheduled(contextDetached(r), time.Now())
	}
	s.redirect(w, r, "/backups?ok=saved")
}

func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		http.NotFound(w, r)
		return
	}
	p, err := s.cfg.Backup.Path(r.PathValue("name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	s.auditLog(r, "backup.download", r.PathValue("name"), "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("name")+`"`)
	st, _ := f.Stat()
	http.ServeContent(w, r, r.PathValue("name"), st.ModTime(), f)
}

func (s *Server) backupDelete(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		http.NotFound(w, r)
		return
	}
	p, err := s.cfg.Backup.Path(r.PathValue("name"))
	if err == nil {
		err = os.Remove(p)
	}
	if err != nil {
		s.backupFail(w, r, http.StatusNotFound, err.Error())
		return
	}
	s.auditLog(r, "backup.delete", r.PathValue("name"), "")
	s.redirect(w, r, "/backups?ok=saved")
}

// backupRestore takes an uploaded file or one from the directory.
func (s *Server) backupRestore(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		s.backupFail(w, r, http.StatusNotImplemented, "backups are not configured")
		return
	}
	lang := pickLang(r)
	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxSize+1<<20)
	if err := r.ParseMultipartForm(backup.MaxSize); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		s.backupFail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if r.FormValue("confirm") != "RESTORE" {
		s.backupFail(w, r, http.StatusUnprocessableEntity, T(lang, "bk.confirm_needed"))
		return
	}
	var data []byte
	if name := r.FormValue("name"); name != "" {
		p, err := s.cfg.Backup.Path(name)
		if err == nil {
			data, err = os.ReadFile(p)
		}
		if err != nil {
			s.backupFail(w, r, http.StatusNotFound, err.Error())
			return
		}
	} else {
		f, _, err := r.FormFile("file")
		if err != nil {
			s.backupFail(w, r, http.StatusUnprocessableEntity, T(lang, "bk.no_file"))
			return
		}
		defer f.Close()
		buf := make([]byte, 0, 1<<20)
		for {
			chunk := make([]byte, 1<<20)
			n, err := f.Read(chunk)
			buf = append(buf, chunk[:n]...)
			if len(buf) > backup.MaxSize {
				s.backupFail(w, r, http.StatusRequestEntityTooLarge, "file too large")
				return
			}
			if err != nil {
				break
			}
		}
		data = buf
	}
	actor := s.actor(r)
	m, err := s.cfg.Backup.Restore(r.Context(), data, r.FormValue("password"), actor)
	if err != nil {
		s.backupFail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// The audit table was replaced too: record the restore in the new one.
	s.auditLog(r, "backup.restore", m.Created.Format(time.RFC3339), fmt.Sprintf("schema %d, %d CA key pairs", m.SchemaVersion, len(m.CAs)))
	s.clearCookie(w)
	p := s.loginPage(r, "")
	p.User = nil
	p.Flash = T(lang, "bk.restored", m.Created.Local().Format("2006-01-02 15:04"))
	s.render(w, http.StatusOK, "login", p)
}

// ---------- API ----------

func (s *Server) apiBackups(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		apiJSON(w, http.StatusOK, []backup.File{})
		return
	}
	files, err := s.cfg.Backup.Files()
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if files == nil {
		files = []backup.File{}
	}
	apiJSON(w, http.StatusOK, files)
}

func (s *Server) apiBackupCreate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Backup == nil {
		apiErr(w, http.StatusNotImplemented, "backups are not configured")
		return
	}
	c, _ := s.st.Backup(r.Context())
	if c.Password == "" {
		apiErr(w, http.StatusUnprocessableEntity, "set the scheduled-backup password on the Backups page first")
		return
	}
	pw, err := s.cfg.Applier.BlobData(r.Context(), c.Password)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	f, err := s.cfg.Backup.WriteFile(r.Context(), string(pw), "api")
	if err != nil {
		apiErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "backup.create", f.Name, "api")
	apiJSON(w, http.StatusCreated, f)
}
