package web

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/codiprobe/runner/result"
)

const (
	removed  = "[removed]"
	maxLines = 200
	maxLine  = 600 // what the result schema allows
)

var (
	section    = regexp.MustCompile(`^\[[A-Za-z][A-Za-z0-9_-]{0,30}(?: "?[A-Za-z0-9_./-]{1,60}"?)?\]$`)
	assignment = regexp.MustCompile(`^((?:#|;|//)?\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]{0,50})\s*=\s*(.*)$`)
	define     = regexp.MustCompile(`^((?:#|//)?\s*)define\(\s*['"]([A-Za-z_][A-Za-z0-9_]{0,50})['"]\s*,\s*(.*?)\s*\)\s*;.*$`)
	// A name is words in one case, with at most a short number after a word. Anything else may be a piece of a secret.
	settingName = regexp.MustCompile(`^(?:_?[A-Z]{1,20}[0-9]{0,2}(?:[_.-]+[A-Z]{0,20}[0-9]{0,2})*|[a-z]{1,20}[0-9]{0,2}(?:[_.-]+[a-z]{0,20}[0-9]{0,2})*)$`)
	gitName     = regexp.MustCompile(`^(?:repositoryformatversion|logallrefupdates|ignorecase|precomposeunicode|symlinks|extraheader|sshCommand|autocrlf)$`)
	secretName  = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|salt|auth|cred|priv|pin|otp|hash|cookie|cert|sign|webhook|licen[cs]e|seed|extraheader|session`)
	// Names whose value helps to find the right system, and is no secret when it looks like harmless.
	plainName = regexp.MustCompile(`(?i)(?:^|_)(?:env|debug|host|hostname|port|connection|driver|region|database|db_name|level|channel|encryption|mailer|bucket|locale|timezone|user|username|charset|collate|bare|filemode|logallrefupdates|repositoryformatversion|merge)$`)
	harmless  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./:-]{0,63}$`)
	simple    = regexp.MustCompile(`^(?i:true|false|null|on|off|yes|no|[0-9]{1,5})$`)
	hostPort  = regexp.MustCompile(`^(?:localhost|[a-z0-9-]{1,30}|[a-z0-9.-]{1,100}\.[a-z]{2,20}|[0-9.]{7,15})(?::[0-9]{1,5})?$`)
	repoPath  = regexp.MustCompile(`^/?[A-Za-z0-9_.~/-]{1,150}$`)
	scpRemote = regexp.MustCompile(`^[A-Za-z0-9_-]{1,20}@([A-Za-z0-9.-]{1,120}):([A-Za-z0-9_.~/-]{1,150})$`)
)

// known are the beginnings of secrets that say where they belong.
var known = []struct{ prefix, kind string }{
	{"sk_live_", "Stripe key (live)"}, {"rk_live_", "Stripe restricted key (live)"}, {"sk_test_", "Stripe key (test)"}, {"whsec_", "Stripe webhook secret"},
	{"live_", "Mollie key (live)"}, {"test_", "Mollie key (test)"}, {"AKIA", "AWS access key"}, {"ASIA", "AWS temporary key"}, {"AIza", "Google API key"},
	{"ghp_", "GitHub token"}, {"gho_", "GitHub token"}, {"ghs_", "GitHub token"}, {"github_pat_", "GitHub token"}, {"glpat-", "GitLab token"},
	{"xox", "Slack token"}, {"https://hooks.slack.com/", "Slack webhook"}, {"SG.", "SendGrid key"}, {"key-", "Mailgun key"}, {"sk-ant-", "Anthropic key"},
	{"sk-", "OpenAI-style key"}, {"npm_", "npm token"}, {"base64:", "application key"}, {"-----BEGIN", "private key"}, {"eyJ", "signed token (JWT)"},
}

// redact returns the lines of a settings file without secrets. It works the other way around: only what is recognised as
// harmless stays, so a format it doesn't know costs information and never leaks any.
func redact(text string) ([]result.Line, []result.Secret) {
	var lines []result.Line
	var secrets []result.Secret
	until := "" // inside a value of several lines: how that ends
	for i, raw := range strings.Split(strings.ReplaceAll(text, "\r", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if len(lines) == maxLines {
			break
		}
		keep := func(s string) {
			if len(s) > maxLine {
				s = removed
			}
			lines = append(lines, result.Line{Number: i + 1, Text: s})
		}
		if until != "" {
			if strings.Contains(line, until) {
				until = ""
			}
			continue
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "-----BEGIN") && !strings.Contains(line, "-----END") {
			until = "-----END"
		}
		if section.MatchString(line) {
			keep(line)
			continue
		}
		before, name, value, after := "", "", "", ""
		if m := define.FindStringSubmatch(line); m != nil {
			before, name, value, after = spaces(m[1])+"define('"+m[2]+"', ", m[2], m[3], ");"
		} else if m := assignment.FindStringSubmatch(line); m != nil && isName(m[2]) {
			before, name, value = spaces(m[1])+m[2]+"=", m[2], m[3]
		} else {
			keep(removed)
			continue
		}
		if q := value; until == "" && q != "" && (q[0] == '"' || q[0] == '\'') && strings.Count(q, q[:1]) == 1 {
			until = q[:1]
		}
		safe, kind := judgeValue(name, value)
		keep(before + safe + after)
		if kind != "" {
			secrets = append(secrets, result.Secret{Name: name, Line: i + 1, Kind: kind})
		}
	}
	return lines, secrets
}

// spaces makes one space of every run of them: the server chose how long they are.
func spaces(s string) string {
	out := strings.Join(strings.Fields(s), " ")
	if out != "" && strings.TrimSpace(s[len(s)-1:]) == "" {
		out += " "
	}
	return out
}

// secretPath says whether a part of a path looks like a token.
func secretPath(p string) bool {
	return random(p) || slices.ContainsFunc(strings.Split(p, "/"), func(part string) bool {
		whole := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.TrimSuffix(part, ".git"))
		digits := 0
		for _, r := range whole {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		// A token with separators, such as a UUID: long, with many digits. "shop-2026-summer-campaign" has few.
		return len(whole) >= 20 && digits >= len(whole)/4 || slices.ContainsFunc(known, func(k struct{ prefix, kind string }) bool {
			return len(part) >= 20 && strings.HasPrefix(part, k.prefix)
		})
	})
}

// words are parts of common setting names. A name without any of them is removed too: it may be a piece of a secret.
var words = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`access account address admin analytics api app application auth autoload aws azure backup bare base blob bot broadcast bucket
		cache callback cdn cert certificate channel charset client cloud cloudflare cluster collate company config connection consumer cookie cors credentials cron
		customer dashboard database datadog db debug default deploy dir disk domain driver dsn email enable enabled encryption endpoint env environment event facebook
		fastly fcm feature fetch file filemode filesystem firebase flag force frontend from ftp gateway gcp git github gitlab google graphql hash header hmac host
		hostname hosts http https id index instance internal invoice ip jwt key keys kafka kubernetes ldap level licence license limit locale log login mail mailer
		mailgun maps max memcached merge meili meilisearch mode mollie mongo mongodb mysql name newrelic next node note nuxt oauth openai order origin page partner pass
		passphrase password path payment paypal pgsql pin plugin pool port postgres postgresql postmark prefix priv private production proxy public pusher pushurl queue
		rabbitmq rate react recaptcha redirect redis region remote replica report reverb root salt sandbox scheme script secret secure seed sendgrid sentry server
		service session sftp shop signature signing site slack smtp smtps socket sms sql ssh ssl staging stage storage store stripe supabase support table tenant test
		timeout timezone tls token tokens twilio twitter uri url user username vapid vault version vite webhook website wordpress worker wp www zone`) {
		m[w] = true
	}
	return m
}()

func isName(s string) bool {
	if gitName.MatchString(s) {
		return true
	}
	if !settingName.MatchString(s) {
		return false
	}
	for _, part := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '_' || r == '.' || r == '-' }) {
		if len(part) > 1 && words[strings.TrimRight(part, "0123456789")] {
			return true
		}
	}
	return false
}

// judgeValue returns what may be shown of a value, and what kind of secret it is, or "".
func judgeValue(name, value string) (string, string) {
	v := strings.TrimSpace(value)
	if len(v) > 1 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			v = v[1 : end+1]
		}
	}
	switch strings.ToLower(v) {
	case "", `""`, "''":
		return "", ""
	}
	for _, k := range known {
		if strings.HasPrefix(v, k.prefix) && len(v) > len(k.prefix) {
			return "[removed: " + k.kind + "]", k.kind
		}
	}
	if u, err := url.Parse(v); err == nil && u.Scheme != "" && strings.Contains(v, "://") {
		return address(name, v, u)
	}
	if m := scpRemote.FindStringSubmatch(v); m != nil && strings.EqualFold(name, "url") {
		if secretPath(m[2]) {
			return strings.TrimSuffix(m[0], m[2]) + removed, "token in an address"
		}
		return m[0], ""
	}
	if secretName.MatchString(name) {
		return removed, describe(name)
	}
	if simple.MatchString(v) || plainName.MatchString(name) && harmless.MatchString(v) && !random(v) {
		return v, ""
	}
	return removed, ""
}

// address shows where a URL goes, without the login, path and query: those can hold a secret.
func address(name, v string, u *url.URL) (string, string) {
	kind := ""
	if secretName.MatchString(name) {
		kind = describe(name)
	}
	login, at := "", 0
	if u.User != nil {
		login, kind, at = removed+"@", "login in an address", 1
	}
	// Another @ means a password with a character that should have been escaped: then we can't tell where the host starts.
	if strings.Count(v, "@") != at {
		return removed, "login in an address"
	}
	if !hostPort.MatchString(u.Host) || random(u.Host) || len(u.Scheme) > 20 {
		return removed, kind
	}
	rest := ""
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		rest = "/" + removed
		// The remote of a Git repository: its path says which code this is.
		if name == "url" && strings.HasSuffix(u.Path, ".git") && repoPath.MatchString(u.Path) && u.RawQuery == "" {
			if rest = u.Path; secretPath(u.Path) {
				rest = "/" + removed
				if kind == "" {
					kind = "token in an address"
				}
			}
		}
	}
	return u.Scheme + "://" + login + u.Host + rest, kind
}

func describe(name string) string {
	n := strings.ToLower(name)
	for _, k := range []struct{ part, kind string }{
		{"db_pass", "database password"}, {"mysql_pass", "database password"}, {"postgres_pass", "database password"}, {"redis_pass", "Redis password"},
		{"mail_pass", "mail password"}, {"smtp_pass", "mail password"}, {"aws_", "AWS key"}, {"app_key", "application key"}, {"salt", "salt or key of logins"},
		{"pass", "password"}, {"pwd", "password"}, {"token", "token"},
	} {
		if strings.Contains(n, k.part) {
			return k.kind
		}
	}
	return "secret"
}

// random says whether a value looks like a generated one: long, with letters and digits mixed.
func random(v string) bool {
	run, digits, letters := 0, 0, 0
	for _, r := range v + "." {
		switch {
		case r >= '0' && r <= '9':
			run, digits = run+1, digits+1
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			run, letters = run+1, letters+1
		default:
			if run >= 16 && digits > 1 && letters > 1 || run >= 32 {
				return true
			}
			run, digits, letters = 0, 0, 0
		}
	}
	return false
}
