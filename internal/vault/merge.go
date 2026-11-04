package vault

import (
	"strings"

	"github.com/joaosantiago/localpass/internal/domain"
)

type MergeResult struct {
	SitesCreated int `json:"sitesCreated"`
	Accounts     int `json:"accounts"`
	Removed      int `json:"removed"`
}

func (v *Vault) MergeByDomain() (MergeResult, error) {
	summaries, err := v.List("")
	if err != nil {
		return MergeResult{}, err
	}

	type group struct {
		payload SitePayload
	}
	groups := make(map[string]*group)
	order := make([]string, 0)

	addGroup := func(key string, sampleURL string) *group {
		if g, ok := groups[key]; ok {
			if g.payload.URL == "" && sampleURL != "" {
				g.payload.URL = sampleURL
			}
			return g
		}
		host := ""
		if !strings.HasPrefix(key, "_no_url:") {
			host = key
		}
		g := &group{payload: SitePayload{Domain: host, URL: sampleURL}}
		groups[key] = g
		order = append(order, key)
		return g
	}

	var toDelete []string

	for _, s := range summaries {
		if s.Type == TypePassword || s.Type == TypeTOTP {
			toDelete = append(toDelete, s.ID)
		}
	}

	for _, s := range summaries {
		if s.Type != TypePassword {
			continue
		}
		item, err := v.Get(s.ID)
		if err != nil {
			return MergeResult{}, err
		}
		p := item.Password
		if p == nil {
			continue
		}
		key := domain.Key(p.URL, item.Title)
		g := addGroup(key, p.URL)
		g.payload.Accounts = append(g.payload.Accounts, SiteAccount{
			Label:    item.Title,
			Username: p.Username,
			Password: p.Password,
			Notes:    p.Notes,
		})
	}

	for _, s := range summaries {
		if s.Type != TypeTOTP {
			continue
		}
		item, err := v.Get(s.ID)
		if err != nil {
			return MergeResult{}, err
		}
		if item.TOTP == nil {
			continue
		}
		label := strings.TrimSpace(strings.TrimSuffix(item.Title, " (2FA)"))
		if label == "" {
			label = item.Title
		}
		attached := false
		for _, key := range order {
			g := groups[key]
			for i := range g.payload.Accounts {
				acc := &g.payload.Accounts[i]
				if acc.TOTP != "" {
					continue
				}
				if strings.EqualFold(acc.Label, label) || strings.EqualFold(acc.Username, label) {
					acc.TOTP = item.TOTP.Secret
					attached = true
					break
				}
			}
			if attached {
				break
			}
		}
		if !attached {
			key := domain.Key("", label)
			g := addGroup(key, "")
			g.payload.Accounts = append(g.payload.Accounts, SiteAccount{
				Label: label,
				TOTP:  item.TOTP.Secret,
			})
		}
	}

	res := MergeResult{Removed: len(toDelete)}
	for _, key := range order {
		g := groups[key]
		if len(g.payload.Accounts) == 0 {
			continue
		}
		title := domain.DisplayTitle(key)
		if g.payload.Domain != "" {
			title = g.payload.Domain
		}
		site := &Item{
			Type:  TypeSite,
			Title: title,
			Site:  &g.payload,
		}
		if err := v.SaveSite(site); err != nil {
			return MergeResult{}, err
		}
		res.SitesCreated++
		res.Accounts += len(g.payload.Accounts)
	}

	for _, id := range toDelete {
		if err := v.Delete(id); err != nil {
			return MergeResult{}, err
		}
	}
	return res, nil
}
