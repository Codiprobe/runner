package web

import (
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codiprobe/runner/result"
)

const envFile = `APP_ENV=production
APP_KEY=base64:c2VjcmV0LXZhbHVlLW9uZQ==
# old: hunter2
#DB_PASSWORD=hunter2
DB_HOST=db-1.internal
DB_USERNAME=shop
DB_PASSWORD="hunter2 with spaces"
MAIL_USERNAME=AKIAHUNTER2HUNTER2
STRIPE_KEY=sk_live_hunter2
DATABASE_URL=postgres://shop:hunter2@db.example.com:5432/shop?password=hunter2
CALLBACK=https://example.com/hook/hunter2
NOTE=call hunter2
QUEUE_HOST=a1b2c3d4e5f6hunter2a1b2
PRIVATE_KEY="-----BEGIN PRIVATE KEY-----
MIIhunter2==
hunter2=
-----END PRIVATE KEY-----"
EMPTY_TOKEN=
LAST_NOTE=hunter2`

func TestRedact(t *testing.T) {
	lines, secrets := redact(envFile)
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Text + "\n")
	}
	if out := b.String(); strings.Contains(strings.ToLower(out), "hunter2") || strings.Contains(out, "c2Vjc") {
		t.Errorf("a secret stays:\n%s", out)
	}
	for _, want := range []string{"APP_ENV=production\n", "DB_HOST=db-1.internal\n", "DB_USERNAME=shop\n", "STRIPE_KEY=[removed: Stripe key (live)]\n",
		"DATABASE_URL=postgres://[removed]@db.example.com:5432/[removed]\n", "CALLBACK=https://example.com/[removed]\n", "EMPTY_TOKEN=\n", "#DB_PASSWORD=[removed]\n", "LAST_NOTE=[removed]\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is not in:\n%s", want, b.String())
		}
	}
	var names []string
	for _, s := range secrets {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, " "); got != "APP_KEY DB_PASSWORD DB_PASSWORD MAIL_USERNAME STRIPE_KEY DATABASE_URL PRIVATE_KEY" {
		t.Error(got)
	}

	lines, secrets = redact("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://bob:hunter2@github.com/acme/shop.git\n\tfetch = +refs/heads/*\n[http]\n\textraheader = AUTHORIZATION: basic hunter2\n")
	if len(secrets) != 2 || lines[3].Text != "url=https://[removed]@github.com/acme/shop.git" {
		t.Errorf("%v %v", lines, secrets)
	}
	lines, _ = redact("<?php\ndefine( 'DB_NAME', 'shop' );\ndefine('DB_PASSWORD', 'hunter2');\n$x = 'hunter2';")
	if len(lines) != 4 || lines[2].Text != "define('DB_PASSWORD', [removed]);" || lines[3].Text != removed {
		t.Error(lines)
	}
}

// Whatever a secret looks like and wherever it is, it must not come out.
func TestRedactNeverLeaks(t *testing.T) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.:@"
	for range 20000 {
		s := make([]byte, 20+rand.IntN(40))
		for i := range s {
			s[i] = letters[rand.IntN(62+rand.IntN(len(letters)-61))]
		}
		secret := string(s)
		for _, f := range []string{"DB_PASSWORD=%", "API_TOKEN='%'", "x: %", "%", "# %", "FOO=%", "export A_SECRET=%", "URL=https://u:%@example.com/", "URL=https://example.com/%", "URL=https://example.com/?a=%",
			"KEY=\"a\n%\nb\"", "-----BEGIN X-----\n%\n-----END X-----", "define('AUTH_SALT', '%');", "$a = '%';", "A_KEY=x #%", "[a]\npassword = %"} {
			lines, secrets := redact(strings.ReplaceAll(f, "%", secret))
			data, _ := json.Marshal([]any{lines, secrets})
			if strings.Contains(string(data), secret) || strings.Contains(string(data), secret[:12]) && !strings.Contains("https://example", secret[:12]) {
				t.Fatalf("%s with %s: %s", f, secret, data)
			}
		}
	}
}

func TestExposed(t *testing.T) {
	var asked []string
	answers := map[string]string{
		"/":                       "<title>Home</title>",
		"/.env":                   envFile,
		"/phpinfo.php":            `<title>PHP 8.5.1 - phpinfo()</title><tr><td class="e">$_SERVER['DOCUMENT_ROOT']</td><td class="v">/var/www/html</td></tr>`,
		"/backup.sql":             "-- MySQL dump 10.13\nINSERT INTO users VALUES ('hunter2')",
		"/.ssh/id_rsa":            "-----BEGIN OPENSSH PRIVATE KEY-----\nhunter2",
		"/actuator":               `{"_links":{"health":{"href":"x"}}}`,
		"/.env.old":               "<html>DB_PASSWORD=x</html>",
		"/.git/config":            "<!doctype html>",
		"/.htpasswd":              "bob:$apr1$hunter2hunter2",
		"/.env.staging":           envFile,
		"/.git/HEAD":              "ref: refs/heads/main\n",
		"/.DS_Store":              "\x00\x00\x00\x01Bud1\x00\x00",
		"/.npmrc":                 "//registry.npmjs.org/:_authToken=npm_hunter2\n",
		"/docker-compose.yml":     "services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_ROOT_PASSWORD: hunter2\n",
		"/_ignition/health-check": `{"can_execute_commands":true}`,
		"/telescope":              "<!doctype html><title>Telescope</title>",
		"/horizon":                "<html><title>Home</title></html>",
		"/openapi.json":           `{"openapi":"3.1.0","paths":{}}`,
		"/swagger.json":           `{"swagger":"2.0"}`,
		"/.svn/entries":           "12\n",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if a, ok := answers[r.URL.Path]; ok {
			w.Write([]byte(a))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	w := check(t, srv.Listener.Addr())
	var got []string
	for _, e := range w.Exposed {
		got = append(got, e.Path+" "+e.ServerPath)
	}
	slices.Sort(got)
	want := []string{"/.DS_Store /var/www/html/.DS_Store", "/.env /var/www/html/.env", "/.git/HEAD /var/www/html/.git/HEAD", "/.htpasswd /var/www/html/.htpasswd",
		"/.npmrc /var/www/html/.npmrc", "/.ssh/id_rsa /var/www/html/.ssh/id_rsa", "/_ignition/health-check ",
		"/backup.sql /var/www/html/backup.sql", "/docker-compose.yml /var/www/html/docker-compose.yml", "/openapi.json ",
		"/phpinfo.php /var/www/html/phpinfo.php", "/telescope "}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Error(got)
	}
	if data, _ := json.Marshal(w); strings.Contains(strings.ToLower(string(data)), "hunter2") {
		t.Errorf("holds a secret: %s", data)
	}
	if !slices.ContainsFunc(w.Issues, func(i result.Issue) bool { return i.Code == "exposed:/.env" && i.Severity == "high" }) {
		t.Error(w.Issues)
	}
	// The front page, every file, and security.txt.
	if len(asked) != len(files)+2 || !w.FilesChecked {
		t.Errorf("%d requests", len(asked))
	}
}

// A single page app answers every address with its page; a firewall may tell us to stop.
func TestExposedStops(t *testing.T) {
	n, code := 0, 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n++; n > 1 {
			w.WriteHeader(code)
		}
		w.Write([]byte("<!doctype html><title>App</title><script>const APP_KEY_NAME = 1</script>"))
	}))
	defer srv.Close()
	if w := check(t, srv.Listener.Addr()); w.Exposed != nil {
		t.Error(w.Exposed)
	}
	n, code = 0, 429
	if w := check(t, srv.Listener.Addr()); n != 2 || w.FilesChecked {
		t.Errorf("%d requests after a 429", n)
	}
	n, code = 0, 403
	if check(t, srv.Listener.Addr()); n != 1+maxRefused {
		t.Errorf("%d requests while refused", n)
	}
}

func TestRedactKeepsLinesShortAndTokensOut(t *testing.T) {
	const token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	lines, secrets := redact("#" + strings.Repeat("\t", 5000) + "export   APP_ENV=production\n[remote \"origin\"]\nurl = https://git.example.com/" + token + "/shop.git\nurl = git@git.example.com:" + token + "/shop.git\nurl = https://git.example.com/9f8b2c1d-4e5f-4a6b-8c7d-0e1f2a3b4c5d/shop.git\nurl = git@git.example.com:acme/shop-2026-summer-campaign.git")
	var text []string
	for _, l := range lines {
		if len(l.Text) > maxLine {
			t.Errorf("a line of %d characters", len(l.Text))
		}
		text = append(text, l.Text)
	}
	got := strings.Join(text, "\n")
	want := "# export APP_ENV=production\n[remote \"origin\"]\nurl=https://git.example.com/[removed]\nurl=git@git.example.com:[removed]\nurl=https://git.example.com/[removed]\nurl=git@git.example.com:acme/shop-2026-summer-campaign.git"
	if got != want || len(secrets) != 3 {
		t.Errorf("got %q and %v", got, secrets)
	}
}
