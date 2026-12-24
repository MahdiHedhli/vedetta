package dnsintel

import (
	"net"
	"sync"
	"time"
)

// RebindingDetector identifies DNS rebinding attacks where a domain resolves
// to a public IP on first resolution, then to a private IP on subsequent resolutions.
//
// The number of domains is capped with least-recently-seen eviction, and each
// domain keeps only its latest public and private address. A domain evicted
// between its public and its private answer is not detected; one evicted after
// a detection can be reported again.
type RebindingDetector struct {
	mu      sync.RWMutex
	history map[string]*domainHistory // stateKey(domain) -> resolution history
	bound   *stateBound[string, *domainHistory]
	maxAge  time.Duration // how long to track history (default 24h)

	// Now is the clock that ages history (default time.Now). Set it before use.
	Now func() time.Time
}

// domainHistory tracks IP resolution history for a domain.
type domainHistory struct {
	lastPublicIP  string
	lastPrivateIP string
	hasPublic     bool
	hasPrivate    bool
	lastSeen      time.Time
}

// RebindingResult describes a detected rebinding attack.
type RebindingResult struct {
	IsRebinding bool   // true if rebinding detected
	Domain      string // the affected domain
	PublicIP    string // the previously resolved public IP
	PrivateIP   string // the newly resolved private IP
}

// NewRebindingDetector creates a new DNS rebinding detector.
// maxAge controls how long domain history is retained (default 24h).
func NewRebindingDetector(maxAge time.Duration) *RebindingDetector {
	if maxAge == 0 {
		maxAge = 24 * time.Hour
	}
	history := make(map[string]*domainHistory)
	return &RebindingDetector{
		history: history,
		bound:   newStateBound(history, defaultMaxRebindingDomains, 0),
		maxAge:  maxAge,
		Now:     time.Now,
	}
}

// Check examines whether a domain resolution represents a rebinding attack.
// Returns nil if no rebinding is detected, or a RebindingResult if rebinding is found.
func (r *RebindingDetector) Check(domain, resolvedIP string) *RebindingResult {
	if domain == "" || resolvedIP == "" {
		return nil
	}
	// The first answer can be an alias, which says nothing about the address.
	if net.ParseIP(resolvedIP) == nil {
		return nil
	}

	// Determine if the resolved IP is private (RFC 1918 or link-local)
	isPrivate := isPrivateIP(resolvedIP)

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.Now()
	r.evictStale(now)

	// Get or create history for this domain. evictStale covers domains in
	// last-seen order; the age check here covers one that is out of order.
	key := stateKey(domain)
	r.bound.use(key)
	history, exists := r.history[key]
	if !exists || history.lastSeen.Before(now.Add(-r.maxAge)) {
		history = &domainHistory{}
		r.history[key] = history
	}
	history.lastSeen = now

	// Check for rebinding: previous resolution was public, current is private
	if !isPrivate {
		// Current resolution is public
		history.lastPublicIP = resolvedIP
		history.hasPublic = true
	} else {
		// Current resolution is private
		if history.hasPublic && !history.hasPrivate {
			// First private resolution after seeing a public IP = rebinding!
			history.lastPrivateIP = resolvedIP
			history.hasPrivate = true

			return &RebindingResult{
				IsRebinding: true,
				Domain:      domain,
				PublicIP:    history.lastPublicIP,
				PrivateIP:   resolvedIP,
			}
		}
		history.lastPrivateIP = resolvedIP
		history.hasPrivate = true
	}

	return nil
}

// evictStale removes domain history entries that haven't been updated recently.
// Domains are ordered by when they were last seen, so it stops at the first
// fresh one instead of walking the map. Must be called with the lock held.
func (r *RebindingDetector) evictStale(now time.Time) {
	r.bound.settle()
	cutoff := now.Add(-r.maxAge)
	for {
		domain, ok := r.bound.oldest()
		if !ok {
			return
		}
		if history, present := r.history[domain]; present && !history.lastSeen.Before(cutoff) {
			return
		}
		r.bound.forget(domain)
	}
}

// Evictions returns how many domains the entry cap has displaced since start.
// Expiry by age is not counted.
func (r *RebindingDetector) Evictions() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.bound.evictions
}

// isPrivateIP checks if an IP address is private (RFC 1918) or link-local (169.254.0.0/16).
func isPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}

	// Check RFC 1918 ranges
	if parsed.IsPrivate() {
		return true
	}

	// Check link-local (169.254.0.0/16)
	if parsed.String()[:7] == "169.254" {
		_, linkLocal, _ := net.ParseCIDR("169.254.0.0/16")
		if linkLocal != nil && linkLocal.Contains(parsed) {
			return true
		}
	}

	return false
}

// Stats returns statistics about the detector's history (for monitoring/debugging).
func (r *RebindingDetector) Stats() map[string]interface{} {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return map[string]interface{}{
		"tracked_domains": len(r.history),
		"max_age":         r.maxAge.String(),
	}
}
