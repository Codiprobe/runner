package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/codiprobe/runner/result"
)

type kind struct {
	name, severity, what string
	is                   func(body string) bool
	settings             bool // has lines that can be shown without their secrets
}

func has(parts ...string) func(string) bool {
	return func(b string) bool {
		for _, p := range parts {
			if strings.Contains(b, p) {
				return true
			}
		}
		return false
	}
}

func starts(parts ...string) func(string) bool {
	return func(b string) bool {
		for _, p := range parts {
			if strings.HasPrefix(strings.TrimSpace(b), p) {
				return true
			}
		}
		return false
	}
}

var (
	envLine   = regexp.MustCompile(`(?m)^(?:export )?[A-Z][A-Z0-9]*_[A-Z0-9_]+ ?=`)
	userHash  = regexp.MustCompile(`^[^\s:<>]{1,64}:(?:\$|\{SHA\})\S{8,}`)
	root      = regexp.MustCompile(`DOCUMENT_ROOT[^<]{0,10}</td>\s*<td[^>]*>\s*([^<]{1,300}?)\s*</td>`)
	unixPath  = regexp.MustCompile(`^/[A-Za-z0-9_./@-]{0,200}$`)
	isSpringy = func(b string) bool {
		var a struct {
			Links map[string]any `json:"_links"`
		}
		if json.Unmarshal([]byte(b), &a) != nil {
			return false
		}
		return a.Links["env"] != nil || a.Links["heapdump"] != nil
	}

	env = kind{"env", "high", "A settings file", func(b string) bool { return !strings.Contains(b, "<") && envLine.MatchString(b) }, true}
	git = kind{"git", "high", "The Git repository of the website", starts("[core]"), true}
	php = kind{"php_config", "high", "A copy of a PHP settings file", func(b string) bool {
		return strings.HasPrefix(strings.TrimSpace(b), "<?php") && strings.Contains(b, "define(")
	}, true}
	aws     = kind{"cloud_credentials", "high", "A file with cloud credentials", has("aws_secret_access_key"), true}
	private = kind{"private_key", "high", "A private key", starts("-----BEGIN OPENSSH PRIVATE KEY", "-----BEGIN RSA PRIVATE KEY", "-----BEGIN EC PRIVATE KEY", "-----BEGIN PRIVATE KEY", "-----BEGIN ENCRYPTED PRIVATE KEY"), false}
	dump    = kind{"database_dump", "high", "A copy of a database", starts("-- MySQL dump", "-- MariaDB dump", "/*!999999", "--\n-- PostgreSQL database dump", "-- phpMyAdmin SQL Dump"), false}
	logins  = kind{"password_file", "high", "A file with logins", userHash.MatchString, false}
	info    = kind{"phpinfo", "medium", "A page with all settings of PHP", has("<title>phpinfo()", "<title>PHP 8", "<title>PHP 7"), false}
	status  = kind{"server_status", "medium", "The status page of the web server, with the addresses of visitors", has("<title>Apache Status"), false}
	spring  = kind{"actuator", "high", "Internal pages of a Spring application, which can show its settings or memory", isSpringy, false}
	listing = kind{"directory_listing", "low", "A list of the files in the folder", has("<title>Index of /"), false}

	// phpinfo first: it tells where the website is on disk.
	files = []struct {
		path string
		kind kind
	}{
		{"/phpinfo.php", info}, {"/info.php", info}, {"/", listing},
		{"/.env", env}, {"/.env.local", env}, {"/.env.production", env}, {"/.env.bak", env}, {"/.env.old", env},
		{"/.git/config", git}, {"/.aws/credentials", aws},
		{"/wp-config.php.bak", php}, {"/wp-config.php~", php}, {"/wp-config.php.old", php}, {"/config.php.bak", php},
		{"/.ssh/id_rsa", private}, {"/id_rsa", private}, {"/server.key", private},
		{"/.htpasswd", logins}, {"/backup.sql", dump}, {"/dump.sql", dump}, {"/database.sql", dump},
		{"/server-status", status}, {"/actuator", spring},
	}
)

const (
	maxBody    = 128 << 10
	maxRefused = 5 // in a row: a firewall is answering, and going on would get this machine blocked
)

// exposed asks for files that are often left behind by mistake. What it reads stays in memory, without its secrets.
func (c *Checker) exposed(ctx context.Context, t *http.Transport, base *url.URL, w *result.Web) {
	disk, refused := "", 0
	for _, f := range files {
		u := *base
		u.Path, u.RawPath, u.RawQuery = f.path, "", ""
		res, err := c.get(ctx, t, &u, true)
		if err != nil {
			return // the first visit worked, so now something stops us
		}
		if res.StatusCode == http.StatusForbidden {
			refused++
		} else {
			refused = 0
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable || refused == maxRefused {
			return
		}
		if err != nil && len(body) == 0 || res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent || !f.kind.is(string(body)) {
			continue
		}
		e := result.Exposed{Path: f.path, Kind: f.kind.name, Size: size(res)}
		if m, err := http.ParseTime(res.Header.Get("Last-Modified")); err == nil {
			m = m.UTC().Truncate(time.Second)
			e.ModifiedAt = &m
		}
		if f.kind.name == info.name {
			if m := root.FindStringSubmatch(string(body)); m != nil && disk == "" {
				if d := strings.TrimRight(html.UnescapeString(m[1]), "/"); unixPath.MatchString(d) {
					disk = d
				}
			}
		}
		if disk != "" && f.kind.name != status.name && f.kind.name != spring.name {
			e.ServerPath = disk + f.path
		}
		if f.kind.settings {
			e.Excerpt, e.Secrets = redact(string(body))
		}
		w.Exposed = append(w.Exposed, e)
		message := f.kind.what + " can be opened without a login: " + f.path + "."
		switch n := len(e.Secrets); {
		case n == 1:
			message += " It holds a secret."
		case n > 1:
			message += fmt.Sprintf(" It holds %d secrets.", n)
		}
		w.Issues = append(w.Issues, result.Issue{Code: "exposed:" + f.path, Severity: f.kind.severity, Message: message})
	}
	w.FilesChecked = true
}

// size is the length of the whole file, also when we asked for a part.
func size(res *http.Response) int64 {
	if _, total, ok := strings.Cut(res.Header.Get("Content-Range"), "/"); ok {
		if n, err := strconv.ParseInt(total, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	if res.StatusCode == http.StatusOK && res.ContentLength > 0 {
		return res.ContentLength
	}
	return 0
}
