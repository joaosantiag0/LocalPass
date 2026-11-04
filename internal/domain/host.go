package domain

import (
	"net/url"
	"strings"
)

// Key returns a grouping key from a login URL. Empty host uses a per-item fallback key.
func Key(rawURL string, fallbackTitle string) string {
	host := Host(rawURL)
	if host == "" {
		return "_no_url:" + strings.TrimSpace(fallbackTitle)
	}
	return host
}

func Host(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if i := strings.LastIndex(host, ":"); i > 0 && strings.Contains(host, ".") {
		host = host[:i]
	}
	host = strings.TrimPrefix(host, "www.")
	return host
}

func DisplayTitle(host string) string {
	if host == "" {
		return "Sem URL"
	}
	if strings.HasPrefix(host, "_no_url:") {
		return strings.TrimPrefix(host, "_no_url:")
	}
	return host
}
