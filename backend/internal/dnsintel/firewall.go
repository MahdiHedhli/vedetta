package dnsintel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// firewallMeta captures the structured firewall fields parsed from an event's
// metadata JSON (produced by the collector transform, see the UniFi contract).
// Only the fields the enricher needs for scoring/cross-ref are decoded; unknown
// keys in the metadata are preserved untouched.
type firewallMeta struct {
	Action    string `json:"action"`
	Protocol  string `json:"protocol"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DstIP     string `json:"dst_ip"`
	DstPort   int    `json:"dst_port"`
	Interface string `json:"interface"`
	Direction string `json:"direction"`
	Rule      string `json:"rule"`
	Rollup    bool   `json:"rollup"`
}

// FirewallFirstSeen tracks the first occurrence of a (source_ip, dst_ip, rule)
// firewall-block tuple so that a first-seen block scores higher than a recurring
// one. State is in memory and thread-safe. The number of tuples is capped with
// least-recently-seen eviction, and tuples also expire after the TTL. An evicted
// tuple is first-seen again if it returns, so eviction never hides a first-seen
// block; it can only repeat one.
type FirewallFirstSeen struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	bound *stateBound[string, time.Time]
	ttl   time.Duration
}

// NewFirewallFirstSeen creates a tracker. ttl controls how long a tuple is
// remembered (a repeat after ttl is treated as first-seen again).
func NewFirewallFirstSeen(ttl time.Duration) *FirewallFirstSeen {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	seen := make(map[string]time.Time)
	return &FirewallFirstSeen{
		seen:  seen,
		bound: newStateBound(seen, defaultMaxFirewallKeys, 0),
		ttl:   ttl,
	}
}

// Observe records the tuple and reports whether it was first-seen (not present,
// or last seen longer ago than ttl).
func (f *FirewallFirstSeen) Observe(srcIP, dstIP, rule string, now time.Time) bool {
	key := firewallSeenKey(srcIP, dstIP, rule)
	f.mu.Lock()
	defer f.mu.Unlock()

	f.bound.use(key)
	last, ok := f.seen[key]
	f.seen[key] = now
	return !ok || now.Sub(last) > f.ttl
}

// maxFirewallKeyBytes bounds what one tuple can hold in memory. Ordinary keys
// (two addresses and a rule name) are far shorter; longer ones are kept as a
// digest, which still tells them apart.
const maxFirewallKeyBytes = 256

func firewallSeenKey(srcIP, dstIP, rule string) string {
	key := srcIP + "|" + dstIP + "|" + rule
	if len(key) <= maxFirewallKeyBytes {
		return key
	}
	digest := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// EvictStale removes tuples older than ttl.
func (f *FirewallFirstSeen) EvictStale(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bound.settle()
	cutoff := now.Add(-f.ttl)
	for k, ts := range f.seen {
		if ts.Before(cutoff) {
			f.bound.forget(k)
		}
	}
}

// EntryCount returns the number of tracked tuples (observability).
func (f *FirewallFirstSeen) EntryCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

// Evictions returns how many tuples the entry cap has displaced since start.
// Expiry by age is not counted.
func (f *FirewallFirstSeen) Evictions() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bound.evictions
}

// enrichFirewall scores and tags a firewall_log event. It deliberately skips all
// DNS heuristics (DGA/tunnel/beaconing/rebinding/bypass) and applies the scoring
// model from specs/001 plan.md:
//
//   - WAN-scan rollup (tag wan_scan_noise):            0.0
//   - recurring blocked outbound:                      ~0.1
//   - first-seen blocked outbound (per src,dst,rule):  ~0.4 + tag new_fw_block
//   - referenced device has a risk_category:           +0.3 (cap 1.0) + risky_device_fw_block
//   - IPS event (dialect rest) severity 1/2/3:         0.4 / 0.7 / 1.0 + tag ips
//
// Whitelist context changes disposition for ordinary noise, but never bypasses
// IPS or destination-IOC evaluation.
func (e *Enricher) enrichFirewall(event *models.Event) {
	// Ensure required source tags exist even if the collector omitted them.
	event.Tags = appendUnique(event.Tags, "source:unifi")

	// Decode structured firewall fields from metadata (best-effort).
	var fm firewallMeta
	if event.Metadata != "" {
		_ = json.Unmarshal([]byte(event.Metadata), &fm)
	}

	// Prefer the explicit metadata source IP for cross-ref; fall back to the
	// event's SourceIP field.
	srcIP := event.SourceIP
	if srcIP == "" && fm.SrcIP != "" {
		srcIP = fm.SrcIP
	}

	// Action / direction tags (additive; collector normally sets these already).
	if fm.Action != "" {
		event.Tags = appendUnique(event.Tags, "fw:"+fm.Action)
	}
	if fm.Direction != "" {
		event.Tags = appendUnique(event.Tags, "dir:"+fm.Direction)
	}

	// Capture whitelist context without returning yet. Strong IPS/IOC evidence must
	// be evaluated first; the unified processor persists it even when disposition is
	// suppressed.
	whitelistName := ""
	whitelisted := false
	if e.FirewallWhitelisted != nil {
		if name, ok := e.FirewallWhitelisted(event.Tags, srcIP); ok {
			whitelistName, whitelisted = name, true
			event.Tags = appendUnique(event.Tags, "whitelisted")
		}
	}

	// Firewall destination-IP intelligence parity. The legacy Event field is retained
	// as the single primary IP projection; the processor separately extracts every
	// typed firewall observable from metadata.
	if event.ResolvedIP == "" {
		event.ResolvedIP = fm.DstIP
	}
	e.enrichIP(event)
	strongEvidence := containsTag(event.Tags, "known_bad") || containsTag(event.Tags, "ips")
	if whitelisted && !strongEvidence {
		event.AnomalyScore = 0.0
		if event.ThreatDesc == "" {
			event.ThreatDesc = "Suppressed by whitelist rule: " + whitelistName
		}
		return
	}

	// WAN-scan rollup events stay at score 0 regardless (belt-and-suspenders in
	// case the whitelist rule is disabled by the user).
	if (fm.Rollup || containsTag(event.Tags, "wan_scan_noise")) && !strongEvidence {
		event.AnomalyScore = 0.0
		return
	}

	// IPS events (REST connector path) are scored by vendor severity, carried in
	// metadata.ips_severity (1/2/3). These are always security-relevant.
	if containsTag(event.Tags, "ips") {
		sev := ipsSeverity(event.Metadata)
		score := map[int]float64{1: 0.4, 2: 0.7, 3: 1.0}[sev]
		if score == 0 {
			score = 0.7 // unknown severity → medium
		}
		if score > event.AnomalyScore {
			event.AnomalyScore = score
		}
		e.applyFirewallDeviceContext(event, srcIP)
		// MINOR fix: the IPS branch returns before the default description builder
		// below, so without this an IPS event would carry an empty threat_desc.
		// Populate a sensible one from the severity + signature/category.
		if event.ThreatDesc == "" {
			event.ThreatDesc = ipsThreatDesc(sev, event.Metadata, fm)
		}
		return
	}

	// Only blocked traffic is scored as signal; explicit allows stay at 0.
	blocked := event.Blocked || fm.Action == "block" || fm.Action == "drop" || fm.Action == "reject"
	if !blocked {
		return
	}

	// First-seen vs recurring (source_ip, dst_ip, rule).
	base := 0.1
	if e.FirewallSeen != nil && srcIP != "" {
		if e.FirewallSeen.Observe(srcIP, fm.DstIP, fm.Rule, timeOrNow(event.Timestamp)) {
			base = 0.4
			event.Tags = appendUnique(event.Tags, "new_fw_block")
		}
	}
	if base > event.AnomalyScore {
		event.AnomalyScore = base
	}

	// Device cross-ref + risk boost.
	e.applyFirewallDeviceContext(event, srcIP)

	if event.ThreatDesc == "" && fm.Action != "" {
		desc := "Firewall " + fm.Action + " for " + fm.Protocol + " traffic"
		if fm.DstIP != "" {
			desc += " to " + fm.DstIP
		}
		if fm.Rule != "" {
			desc += " (rule: " + fm.Rule + ")"
		}
		event.ThreatDesc = desc
	}
}

// applyFirewallDeviceContext looks up the referenced device by source IP and,
// when the device carries a risk_category, boosts the score and tags the event.
func (e *Enricher) applyFirewallDeviceContext(event *models.Event, srcIP string) {
	// The unified processor attaches a stable, timestamp-resolved DeviceID and
	// Core-owned context before enrichment. Never replace that association with
	// a lookup of the device that happens to own the IP right now.
	if event.DeviceID != "" {
		hasRisk := containsTag(event.Tags, "eol_router") || containsTag(event.Tags, "high_risk_iot") || containsTag(event.Tags, "known_exploited")
		if hasRisk {
			event.Tags = appendUnique(event.Tags, "risky_device_fw_block")
			event.AnomalyScore = math.Min(1.0, event.AnomalyScore+0.3)
		}
		return
	}
	if e.DeviceByIP == nil || srcIP == "" {
		return
	}
	dev := e.DeviceByIP(srcIP)
	if dev == nil {
		return
	}
	if dev.Vendor != "" && event.DeviceVendor == "" {
		event.DeviceVendor = dev.Vendor
	}
	if dev.Segment != "" && (event.NetworkSegment == "" || event.NetworkSegment == "default") {
		event.NetworkSegment = dev.Segment
	}

	hasRisk := dev.RiskCategory != "" || dev.EOLRisk
	if hasRisk {
		event.Tags = appendUnique(event.Tags, "risky_device_fw_block")
		event.AnomalyScore = math.Min(1.0, event.AnomalyScore+0.3)
		log.Printf("SNR: +0.30 firewall block from risk_category device (src=%s, vendor=%s, category=%s, score=%.2f)",
			srcIP, dev.Vendor, dev.RiskCategory, event.AnomalyScore)
	}
}

// ipsSeverity reads an integer ips_severity (1/2/3) from an event's metadata JSON.
// ipsThreatDesc builds a human-readable threat description for a UniFi IPS/IDS
// event. It combines the normalized severity with the signature/category when the
// connector supplied them (signature lands in metadata.rule via the UniFi "msg"
// field; category may arrive as metadata.catname or metadata.category).
func ipsThreatDesc(sev int, metadata string, fm firewallMeta) string {
	sevStr := "unknown"
	if sev >= 1 && sev <= 3 {
		sevStr = itoaSmall(sev)
	}

	// Prefer the signature (msg) captured into fm.Rule; fall back to category.
	detail := strings.TrimSpace(fm.Rule)
	if detail == "" {
		if metadata != "" {
			var m map[string]any
			if json.Unmarshal([]byte(metadata), &m) == nil {
				for _, key := range []string{"catname", "category", "signature", "msg"} {
					if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
						detail = strings.TrimSpace(v)
						break
					}
				}
			}
		}
	}

	desc := "UniFi IPS alert (severity " + sevStr + ")"
	if detail != "" {
		desc += ": " + detail
	}
	return desc
}

// itoaSmall renders a small non-negative int without pulling in strconv here.
func itoaSmall(n int) string {
	switch n {
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3"
	default:
		return "0"
	}
}

func ipsSeverity(metadata string) int {
	if metadata == "" {
		return 0
	}
	var m map[string]any
	if json.Unmarshal([]byte(metadata), &m) != nil {
		return 0
	}
	switch v := m["ips_severity"].(type) {
	case float64:
		return int(v)
	case string:
		switch strings.TrimSpace(v) {
		case "1":
			return 1
		case "2":
			return 2
		case "3":
			return 3
		}
	}
	return 0
}

func timeOrNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}
