package vault

import "strings"

// DedupAccounts drops logins that repeat on the same site.
// Two accounts match when username and password are the same (case-insensitive username).
// Empty username matches only the same password and label.
// The kept account absorbs TOTP and notes from the discarded copies.
func DedupAccounts(accounts []SiteAccount) ([]SiteAccount, int) {
	if len(accounts) < 2 {
		return accounts, 0
	}
	out := make([]SiteAccount, 0, len(accounts))
	index := map[string]int{}
	removed := 0
	for _, acc := range accounts {
		key := accountDupKey(acc)
		if i, ok := index[key]; ok {
			out[i] = mergeAccount(out[i], acc)
			removed++
			continue
		}
		index[key] = len(out)
		out = append(out, acc)
	}
	return out, removed
}

func accountDupKey(a SiteAccount) string {
	user := strings.ToLower(strings.TrimSpace(a.Username))
	pw := strings.TrimSpace(a.Password)
	if user == "" {
		return "\x00" + pw + "\x00" + strings.ToLower(strings.TrimSpace(a.Label))
	}
	return user + "\x00" + pw
}

func mergeAccount(keep, extra SiteAccount) SiteAccount {
	if strings.TrimSpace(keep.Username) == "" {
		keep.Username = extra.Username
	}
	if strings.TrimSpace(keep.Password) == "" {
		keep.Password = extra.Password
	}
	if strings.TrimSpace(keep.TOTP) == "" {
		keep.TOTP = strings.TrimSpace(extra.TOTP)
	}
	if strings.TrimSpace(keep.Notes) == "" {
		keep.Notes = extra.Notes
	}
	if strings.TrimSpace(keep.Label) == "" {
		keep.Label = extra.Label
	}
	return keep
}

type DedupResult struct {
	Sites   int `json:"sites"`
	Removed int `json:"removed"`
}

// DedupSites removes duplicate logins inside every site already stored.
func (v *Vault) DedupSites() (DedupResult, error) {
	list, err := v.List("")
	if err != nil {
		return DedupResult{}, err
	}
	var res DedupResult
	for _, s := range list {
		if s.Type != TypeSite {
			continue
		}
		item, err := v.Get(s.ID)
		if err != nil || item.Site == nil {
			continue
		}
		next, removed := DedupAccounts(item.Site.Accounts)
		if removed == 0 {
			continue
		}
		item.Site.Accounts = next
		if err := v.Save(item); err != nil {
			return DedupResult{}, err
		}
		res.Sites++
		res.Removed += removed
	}
	return res, nil
}
