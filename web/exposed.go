package web

import (
	"context"
	"encoding/json"
	"errors"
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
	envLine  = regexp.MustCompile(`(?m)^(?:export )?[A-Z][A-Z0-9]*_[A-Z0-9_]+ ?=`)
	userHash = regexp.MustCompile(`^[^\s:<>]{1,64}:(?:\$|\{SHA\})\S{8,}`)
	root     = regexp.MustCompile(`DOCUMENT_ROOT[^<]{0,10}</td>\s*<td[^>]*>\s*([^<]{1,300}?)\s*</td>`)
	unixPath = regexp.MustCompile(`^/[A-Za-z0-9_./@-]{0,200}$`)
	// .svn/entries of Subversion 1.4 to 1.6 starts with its format number; 1.7 and newer keep wc.db, an SQLite file.
	svnEntries      = regexp.MustCompile(`^(?:8|9|10|12)\n\n\S*\ndir\n`)
	composeServices = regexp.MustCompile(`(?m)^services:\s*$`)
	isSFTP          = func(b string) bool {
		var a map[string]any
		if json.Unmarshal([]byte(b), &a) != nil {
			return false
		}
		return a["host"] != nil && (a["password"] != nil || a["privateKeyPath"] != nil || a["protocol"] != nil)
	}
	// Laravel Ignition answers this with can_execute_commands true when debug is on (CVE-2021-3129 when old).
	isDebug = func(b string) bool {
		var a map[string]any
		if json.Unmarshal([]byte(b), &a) == nil {
			return a["can_execute_commands"] == true
		}
		return has("Symfony Profiler", "<title>Telescope", "Laravel Telescope")(b)
	}
	isAPIDoc = func(b string) bool {
		var a map[string]any
		if json.Unmarshal([]byte(b), &a) != nil {
			return false
		}
		return (a["openapi"] != nil || a["swagger"] != nil) && a["paths"] != nil
	}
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
	git = kind{"git", "high", "The Git repository of the website", starts("[core]", "ref: refs/"), true}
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
	svn     = kind{"svn", "high", "The Subversion folder of the website, with its code", func(b string) bool {
		return strings.HasPrefix(b, "SQLite format 3") || svnEntries.MatchString(b)
	}, false}
	dsStore = kind{"ds_store", "low", "A macOS folder file that lists the names of the files next to it", starts("\x00\x00\x00\x01Bud1"), false}
	compose = kind{"compose_file", "medium", "A Docker Compose file, which tells how the site is built and may hold passwords", func(b string) bool {
		return composeServices.MatchString(b) && (strings.Contains(b, "image:") || strings.Contains(b, "build:")) && !strings.Contains(b, "<")
	}, true}
	npmrc  = kind{"package_token", "high", "An .npmrc file with a token for a package registry", has("_authToken", "_auth="), false}
	sftp   = kind{"sftp_config", "high", "The upload settings of an editor, often with a password", isSFTP, false}
	debug  = kind{"debug_tool", "high", "A debug tool of the framework, which shows requests, settings or lets others run code", isDebug, false}
	panel  = kind{"admin_panel", "medium", "A database or queue dashboard that anyone can reach (only its login, or more)", has("<title>phpMyAdmin", "- Adminer</title>", "<title>Horizon", "Laravel Horizon"), false}
	apiDoc = kind{"api_description", "info", "A description of the API, which may be intended", isAPIDoc, false}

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
		{"/.git/HEAD", git}, {"/.svn/wc.db", svn}, {"/.svn/entries", svn}, {"/.DS_Store", dsStore},
		{"/docker-compose.yml", compose}, {"/docker-compose.yaml", compose}, {"/compose.yaml", compose},
		{"/.npmrc", npmrc}, {"/.vscode/sftp.json", sftp}, {"/sftp-config.json", sftp},
		{"/_ignition/health-check", debug}, {"/_profiler", debug}, {"/telescope", debug},
		{"/phpmyadmin/", panel}, {"/adminer.php", panel}, {"/horizon", panel},
		{"/openapi.json", apiDoc}, {"/swagger.json", apiDoc}, {"/v3/api-docs", apiDoc},
	}
)

// pages are made by the application, not files on disk, so they have no place on the server's disk.
var pages = map[string]bool{status.name: true, spring.name: true, debug.name: true, panel.name: true, apiDoc.name: true}

const (
	maxBody    = 128 << 10
	maxFiles   = 10 * time.Minute
	maxRefused = 5 // in a row: a firewall is answering, and going on would get this machine blocked
)

// exposed asks for files that are often left behind by mistake. What it reads stays in memory, without its secrets.
func (c *Checker) exposed(ctx context.Context, t *http.Transport, base *url.URL, w *result.Web) {
	ctx, cancel := context.WithTimeout(ctx, maxFiles) // with a server that sends its files drop by drop, the pass stops
	defer cancel()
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
		if errors.Is(err, context.DeadlineExceeded) {
			return
		}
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
		if disk != "" && !pages[f.kind.name] {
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
