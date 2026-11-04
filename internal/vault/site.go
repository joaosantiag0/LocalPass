package vault

import (
	"errors"
	"strings"
)

// SaveSite merges into an existing site with the same domain (or title when domain is empty).
func (v *Vault) SaveSite(item *Item) error {
	if item.Type != TypeSite || item.Site == nil {
		return v.Save(item)
	}
	existingID, err := v.findSiteID(item.Site.Domain, item.Title)
	if err != nil {
		return err
	}
	if existingID == "" {
		return v.Save(item)
	}
	existing, err := v.Get(existingID)
	if err != nil {
		return err
	}
	if existing.Site == nil {
		return v.Save(item)
	}
	existing.Site.Accounts = append(existing.Site.Accounts, item.Site.Accounts...)
	existing.Site.Accounts, _ = DedupAccounts(existing.Site.Accounts)
	if existing.Site.URL == "" {
		existing.Site.URL = item.Site.URL
	}
	return v.Save(existing)
}

// UpsertSiteAccount adds or updates an account for the given domain.
// If an account with the same username already exists, its password and label are updated.
// Otherwise, the new account is appended.
func (v *Vault) UpsertSiteAccount(domainHost, rawURL, username, password, label string) (*Item, error) {
	if !v.IsUnlocked() {
		return nil, errors.New("cofre bloqueado")
	}
	domainHost = strings.TrimSpace(domainHost)
	if domainHost == "" {
		return nil, errors.New("domínio obrigatório")
	}

	acc := SiteAccount{
		Label:    label,
		Username: username,
		Password: password,
	}

	existingID, err := v.findSiteID(domainHost, domainHost)
	if err != nil {
		return nil, err
	}

	if existingID != "" {
		existing, err := v.Get(existingID)
		if err != nil {
			return nil, err
		}
		if existing.Site == nil {
			existing.Site = &SitePayload{
				Domain: domainHost,
				URL:    rawURL,
			}
		}
		if existing.Site.URL == "" && rawURL != "" {
			existing.Site.URL = rawURL
		}

		updated := false
		for i, a := range existing.Site.Accounts {
			if strings.EqualFold(strings.TrimSpace(a.Username), strings.TrimSpace(username)) {
				existing.Site.Accounts[i].Password = password
				if label != "" {
					existing.Site.Accounts[i].Label = label
				}
				updated = true
				break
			}
		}
		if !updated {
			existing.Site.Accounts = append(existing.Site.Accounts, acc)
		}
		existing.Site.Accounts, _ = DedupAccounts(existing.Site.Accounts)
		if err := v.Save(existing); err != nil {
			return nil, err
		}
		return existing, nil
	}

	// Novo site
	title := domainHost
	if label != "" && username == "" {
		title = label
	}
	item := &Item{
		Type:  TypeSite,
		Title: title,
		Site: &SitePayload{
			Domain:   domainHost,
			URL:      rawURL,
			Accounts: []SiteAccount{acc},
		},
	}
	if err := v.Save(item); err != nil {
		return nil, err
	}
	return item, nil
}

func (v *Vault) findSiteID(domainHost string, title string) (string, error) {
	list, err := v.List("")
	if err != nil {
		return "", err
	}
	domainHost = strings.TrimSpace(domainHost)
	title = strings.TrimSpace(title)
	for _, s := range list {
		if s.Type != TypeSite {
			continue
		}
		full, err := v.Get(s.ID)
		if err != nil || full.Site == nil {
			continue
		}
		if domainHost != "" && full.Site.Domain == domainHost {
			return s.ID, nil
		}
		if domainHost == "" && strings.EqualFold(s.Title, title) {
			return s.ID, nil
		}
	}
	return "", nil
}
