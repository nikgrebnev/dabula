package routetable

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/gaissmai/bart"
)

type Matcher interface {
	Contains(addr netip.Addr) bool
}

type CIDRBounds struct {
	MinPrefixes int
	MaxPrefixes int
	MinV4Bits   int
	MinV6Bits   int
}

type CIDRMatcher struct {
	lite  *bart.Lite
	count int
}

func LoadCIDR(path string, maxBytes int64, bounds CIDRBounds) (*CIDRMatcher, error) {
	return loadCIDRFile(path, maxBytes, bounds, false)
}

// LoadMixedCIDR loads all valid IP/CIDR entries from a mixed domain+IP/CIDR file,
// gracefully skipping domain lines.
func LoadMixedCIDR(path string, maxBytes int64, bounds CIDRBounds) (*CIDRMatcher, error) {
	return loadCIDRFile(path, maxBytes, bounds, true)
}

func loadCIDRFile(path string, maxBytes int64, bounds CIDRBounds, skipNonCIDR bool) (*CIDRMatcher, error) {
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds max bytes %d", info.Size(), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return parseCIDR(f, maxBytes, bounds, skipNonCIDR)
}

func ParseCIDR(r io.Reader, maxBytes int64, bounds CIDRBounds) (*CIDRMatcher, error) {
	return parseCIDR(r, maxBytes, bounds, false)
}

// ParseMixedCIDR parses all valid IP/CIDR entries from a mixed domain+IP/CIDR reader,
// gracefully skipping domain lines.
func ParseMixedCIDR(r io.Reader, maxBytes int64, bounds CIDRBounds) (*CIDRMatcher, error) {
	return parseCIDR(r, maxBytes, bounds, true)
}

func parseCIDR(r io.Reader, maxBytes int64, bounds CIDRBounds, skipNonCIDR bool) (*CIDRMatcher, error) {
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}

	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	scanner := bufio.NewScanner(lr)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 256*1024)

	lite := new(bart.Lite)
	firstLine := true

	for scanner.Scan() {
		line := scanner.Text()
		if firstLine {
			firstLine = false
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}

		line = strings.ReplaceAll(line, "\r", "")

		// Strip comments (# or //)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var p netip.Prefix
		var parseErr error

		if strings.Contains(line, "/") {
			p, parseErr = netip.ParsePrefix(line)
		} else {
			ip, ipErr := netip.ParseAddr(line)
			if ipErr != nil {
				parseErr = ipErr
			} else {
				if ip.Is4() {
					p = netip.PrefixFrom(ip, 32)
				} else {
					p = netip.PrefixFrom(ip, 128)
				}
			}
		}

		if parseErr != nil {
			if skipNonCIDR {
				continue
			}
			return nil, fmt.Errorf("invalid CIDR/IP %q: %w", line, parseErr)
		}

		canP, err := canonicalizePrefix(p, false)
		if err != nil {
			return nil, err
		}

		lite.Insert(canP)
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if lr.N == 0 {
		return nil, fmt.Errorf("cidr input exceeds max bytes %d", maxBytes)
	}

	agg := lite.AggregatePersist()

	// Check split default /0
	if agg.Get(netip.MustParsePrefix("0.0.0.0/0")) || agg.Get(netip.MustParsePrefix("::/0")) {
		return nil, fmt.Errorf("default route /0 (or split default) is not allowed")
	}

	m := &CIDRMatcher{
		lite:  agg,
		count: agg.Size(),
	}

	if err := m.ValidateBounds(bounds); err != nil {
		return nil, err
	}

	return m, nil
}

func (m *CIDRMatcher) Contains(addr netip.Addr) bool {
	if m == nil || m.lite == nil || !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	return m.lite.Contains(addr)
}

func (m *CIDRMatcher) Lookup(addr netip.Addr) bool {
	return m.Contains(addr)
}

func (m *CIDRMatcher) Prefixes() []netip.Prefix {
	if m == nil || m.lite == nil {
		return nil
	}
	var res []netip.Prefix
	for p := range m.lite.AllSorted() {
		res = append(res, p)
	}
	return res
}

func (m *CIDRMatcher) ValidateBounds(bounds CIDRBounds) error {
	if m == nil || m.lite == nil {
		return fmt.Errorf("nil CIDRMatcher")
	}

	if bounds.MinPrefixes > 0 && m.count < bounds.MinPrefixes {
		return fmt.Errorf("prefix count %d less than MinPrefixes %d", m.count, bounds.MinPrefixes)
	}
	if bounds.MaxPrefixes > 0 && m.count > bounds.MaxPrefixes {
		return fmt.Errorf("prefix count %d greater than MaxPrefixes %d", m.count, bounds.MaxPrefixes)
	}

	if bounds.MinV4Bits > 0 || bounds.MinV6Bits > 0 {
		for p := range m.lite.AllSorted() {
			if p.Addr().Is4() {
				if bounds.MinV4Bits > 0 && p.Bits() < bounds.MinV4Bits {
					return fmt.Errorf("IPv4 prefix %s bits %d less than MinV4Bits %d", p, p.Bits(), bounds.MinV4Bits)
				}
			} else {
				if bounds.MinV6Bits > 0 && p.Bits() < bounds.MinV6Bits {
					return fmt.Errorf("IPv6 prefix %s bits %d less than MinV6Bits %d", p, p.Bits(), bounds.MinV6Bits)
				}
			}
		}
	}

	return nil
}

func SubtractPrefixes(base, subtract []netip.Prefix) ([]netip.Prefix, error) {
	baseLite := new(bart.Lite)
	for _, p := range base {
		cp, err := canonicalizePrefix(p, false)
		if err != nil {
			return nil, err
		}
		baseLite = baseLite.InsertPersist(cp)
	}
	baseAgg := baseLite.AggregatePersist()
	if baseAgg.Get(netip.MustParsePrefix("0.0.0.0/0")) || baseAgg.Get(netip.MustParsePrefix("::/0")) {
		return nil, fmt.Errorf("base contains default route /0")
	}

	subLite := new(bart.Lite)
	for _, p := range subtract {
		cp, err := canonicalizePrefix(p, true)
		if err != nil {
			return nil, err
		}
		subLite = subLite.InsertPersist(cp)
	}

	diff := baseAgg.DifferencePersist(subLite).AggregatePersist()

	var res []netip.Prefix
	for p := range diff.AllSorted() {
		res = append(res, p)
	}
	return res, nil
}

func canonicalizePrefix(p netip.Prefix, allowZero bool) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix")
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("address contains zone ID: %s", p)
	}

	p = p.Masked()

	if p.Addr().Is4In6() && p.Bits() >= 96 {
		unmapped := p.Addr().Unmap()
		p = netip.PrefixFrom(unmapped, p.Bits()-96)
	}

	if p.Bits() == 0 && !allowZero {
		return netip.Prefix{}, fmt.Errorf("prefix length /0 is not allowed: %s", p)
	}

	return p, nil
}
