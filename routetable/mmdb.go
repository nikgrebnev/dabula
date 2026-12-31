package routetable

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strings"

	"github.com/gaissmai/bart"
	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	defaultMMDBMaxBytes    int64   = 256 << 20
	defaultMMDBMaxNetworks         = 5_000_000
	mmdbSmallFileThreshold int64   = 16 << 20
	mmdbDenseOffsetLimit   uintptr = 1 << 19
)

var (
	allV4     = netip.MustParsePrefix("0.0.0.0/0")
	allV6     = netip.MustParsePrefix("::/0")
	aliasLite = func() *bart.Lite {
		l := new(bart.Lite)
		for _, s := range []string{
			"::/96",
			"::ffff:0:0/96",
			"::ffff:0:0:0/96",
			"2002::/16",
			"2001::/32",
		} {
			l.Insert(netip.MustParsePrefix(s))
		}
		return l.AggregatePersist()
	}()
)

var _ Matcher = (*MMDBMatcher)(nil)

type MMDBOptions struct {
	Verify      bool
	MaxBytes    int64
	MaxNetworks int
}

type MMDBReader struct {
	reader      *maxminddb.Reader
	ipVersion   uint
	disableIPv4 bool
	maxNetworks int
}

type MMDBMatcher struct {
	r        *MMDBReader
	dense    []uint16
	fallback map[uintptr]uint16
}

type maxmindCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

func normalizeMMDBOptions(opts MMDBOptions) MMDBOptions {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = defaultMMDBMaxBytes
	}
	if opts.MaxNetworks <= 0 {
		opts.MaxNetworks = defaultMMDBMaxNetworks
	}
	return opts
}

func OpenMMDB(path string, opts MMDBOptions) (*MMDBReader, error) {
	opts = normalizeMMDBOptions(opts)

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if info.Size() > opts.MaxBytes {
		return nil, fmt.Errorf("file size %d exceeds max bytes %d", info.Size(), opts.MaxBytes)
	}

	if runtime.GOOS == "windows" || info.Size() <= mmdbSmallFileThreshold {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		lr := &io.LimitedReader{R: f, N: opts.MaxBytes + 1}
		buf, err := io.ReadAll(lr)
		if err != nil {
			return nil, err
		}
		if lr.N == 0 {
			return nil, fmt.Errorf("mmdb file exceeds max bytes %d: %s", opts.MaxBytes, path)
		}
		return OpenMMDBBytes(buf, opts)
	}

	reader, err := maxminddb.Open(path, maxminddb.DisableStringCache())
	if err != nil {
		return nil, err
	}
	return finishOpenMMDB(reader, opts)
}

func OpenMMDBBytes(buf []byte, opts MMDBOptions) (*MMDBReader, error) {
	opts = normalizeMMDBOptions(opts)

	if int64(len(buf)) > opts.MaxBytes {
		return nil, fmt.Errorf("mmdb buffer size %d exceeds max bytes %d", len(buf), opts.MaxBytes)
	}

	reader, err := maxminddb.OpenBytes(buf, maxminddb.DisableStringCache())
	if err != nil {
		return nil, err
	}
	return finishOpenMMDB(reader, opts)
}

func finishOpenMMDB(reader *maxminddb.Reader, opts MMDBOptions) (*MMDBReader, error) {
	if opts.Verify {
		if err := reader.Verify(); err != nil {
			_ = reader.Close()
			return nil, err
		}
	}

	var disableIPv4 bool
	if reader.Metadata.IPVersion == 6 {
		v4Probe := reader.Lookup(netip.AddrFrom4([4]byte{}))
		if err := v4Probe.Err(); err != nil {
			_ = reader.Close()
			return nil, err
		}
		if v4Probe.Found() && v4Probe.Prefix().Addr().Is6() {
			disableIPv4 = true
		}
	}

	return &MMDBReader{
		reader:      reader,
		ipVersion:   reader.Metadata.IPVersion,
		disableIPv4: disableIPv4,
		maxNetworks: opts.MaxNetworks,
	}, nil
}

func NewMMDBMatcher(r *MMDBReader, countries []string) (*MMDBMatcher, error) {
	countryAction, err := normalizeCountries(countries)
	if err != nil {
		return nil, err
	}
	return NewMMDBActionMatcher(r, countryAction)
}

func NewMMDBActionMatcher(r *MMDBReader, countryAction map[string]uint16) (*MMDBMatcher, error) {
	if r == nil || r.reader == nil {
		return nil, fmt.Errorf("nil MMDBReader")
	}
	if len(countryAction) == 0 {
		return nil, fmt.Errorf("countryAction map must not be empty")
	}

	normalized := make(map[string]uint16, len(countryAction))
	for k, act := range countryAction {
		norm := strings.ToUpper(strings.TrimSpace(k))
		if norm == "" {
			return nil, fmt.Errorf("country key must not be empty")
		}
		if act == 0 {
			return nil, fmt.Errorf("country %q action must be non-zero", norm)
		}
		if prev, exists := normalized[norm]; exists && prev != act {
			return nil, fmt.Errorf("conflicting actions for country %q: %d vs %d", norm, prev, act)
		}
		normalized[norm] = act
	}

	_, matchedOffsets, maxMatchedOff, hasMatched, err := scanMMDB(r, normalized, true)
	if err != nil {
		return nil, err
	}

	if !hasMatched {
		return &MMDBMatcher{r: r}, nil
	}
	if maxMatchedOff < mmdbDenseOffsetLimit {
		dense := make([]uint16, maxMatchedOff+1)
		for off, act := range matchedOffsets {
			dense[off] = act
		}
		return &MMDBMatcher{r: r, dense: dense}, nil
	}
	return &MMDBMatcher{r: r, fallback: matchedOffsets}, nil
}

func (r *MMDBReader) ExtractCIDRs(countries []string) ([]netip.Prefix, error) {
	if r == nil || r.reader == nil {
		return nil, fmt.Errorf("nil MMDBReader")
	}
	countryAction, err := normalizeCountries(countries)
	if err != nil {
		return nil, err
	}

	cleaned, _, _, _, err := scanMMDB(r, countryAction, false)
	if err != nil {
		return nil, err
	}

	var res []netip.Prefix
	for p := range cleaned.AllSorted() {
		res = append(res, p)
	}
	return res, nil
}

func normalizeCountries(countries []string) (map[string]uint16, error) {
	if len(countries) == 0 {
		return nil, fmt.Errorf("countries list must not be empty")
	}
	m := make(map[string]uint16, len(countries))
	for _, c := range countries {
		norm := strings.ToUpper(strings.TrimSpace(c))
		if norm == "" {
			return nil, fmt.Errorf("country code must not be empty")
		}
		m[norm] = 1
	}
	return m, nil
}

func scanMMDB(
	r *MMDBReader,
	countryAction map[string]uint16,
	trackOffsets bool,
) (*bart.Lite, map[uintptr]uint16, uintptr, bool, error) {
	decoded := make(map[uintptr]string)
	rawLite := new(bart.Lite)

	var matchedOffsets map[uintptr]uint16
	if trackOffsets {
		matchedOffsets = make(map[uintptr]uint16)
	}
	var maxMatchedOff uintptr
	var hasMatched bool

	preferString := false
	count := 0
	for res := range r.reader.Networks() {
		if err := res.Err(); err != nil {
			return nil, nil, 0, false, err
		}
		count++
		if count > r.maxNetworks {
			return nil, nil, 0, false, fmt.Errorf("mmdb network count exceeds max %d", r.maxNetworks)
		}

		off := res.Offset()
		code, seen := decoded[off]
		if !seen {
			var err error
			code, err = decodeCountryCode(res, &preferString)
			if err != nil {
				return nil, nil, 0, false, err
			}
			decoded[off] = code
		}
		if code == "" {
			continue
		}

		act, matched := countryAction[code]
		if !matched {
			continue
		}

		pfx := res.Prefix().Masked()
		if !pfx.IsValid() || pfx.Bits() == 0 {
			return nil, nil, 0, false, fmt.Errorf("mmdb default route /0 is not allowed: %s", pfx)
		}
		rawLite.Insert(pfx)

		if trackOffsets {
			matchedOffsets[off] = act
			if !hasMatched || off > maxMatchedOff {
				maxMatchedOff = off
				hasMatched = true
			}
		}
	}

	rawAgg := rawLite.AggregatePersist()
	if rawAgg.Get(allV4) || rawAgg.Get(allV6) {
		return nil, nil, 0, false, fmt.Errorf("mmdb matched prefixes cover default route /0")
	}

	cleaned := rawAgg.DifferencePersist(aliasLite).AggregatePersist()
	if cleaned.Get(allV4) || cleaned.Get(allV6) || cleaned.UnionPersist(aliasLite).AggregatePersist().Get(allV6) {
		return nil, nil, 0, false, fmt.Errorf("mmdb matched prefixes cover default route /0")
	}

	return cleaned, matchedOffsets, maxMatchedOff, hasMatched, nil
}

func decodeCountryCode(res maxminddb.Result, preferString *bool) (string, error) {
	if *preferString {
		var s string
		err := res.Decode(&s)
		if err == nil {
			return strings.ToUpper(strings.TrimSpace(s)), nil
		}
		if _, ok := errors.AsType[maxminddb.UnmarshalTypeError](err); ok {
			*preferString = false
			return decodeMaxMindCountry(res)
		}
		return "", err
	}

	code, err := decodeMaxMindCountry(res)
	if err == nil {
		return code, nil
	}
	if _, ok := errors.AsType[maxminddb.UnmarshalTypeError](err); ok {
		*preferString = true
		var s string
		if err2 := res.Decode(&s); err2 != nil {
			return "", err2
		}
		return strings.ToUpper(strings.TrimSpace(s)), nil
	}
	return "", err
}

func decodeMaxMindCountry(res maxminddb.Result) (string, error) {
	var rec maxmindCountryRecord
	if err := res.Decode(&rec); err != nil {
		return "", err
	}
	code := strings.TrimSpace(rec.Country.ISOCode)
	if code == "" {
		code = strings.TrimSpace(rec.RegisteredCountry.ISOCode)
	}
	return strings.ToUpper(code), nil
}

func (m *MMDBMatcher) Lookup(addr netip.Addr) (uint16, bool) {
	if m == nil || m.r == nil || m.r.reader == nil || !addr.IsValid() {
		return 0, false
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		if m.r.disableIPv4 {
			return 0, false
		}
	} else if addr.Is6() {
		if m.r.ipVersion == 4 || isAliasV6(addr) {
			return 0, false
		}
	}

	res := m.r.reader.Lookup(addr)
	if res.Err() != nil || !res.Found() {
		return 0, false
	}

	off := res.Offset()
	if m.dense != nil {
		if off < uintptr(len(m.dense)) {
			act := m.dense[off]
			return act, act != 0
		}
		return 0, false
	}
	act := m.fallback[off]
	return act, act != 0
}

func (m *MMDBMatcher) Contains(addr netip.Addr) bool {
	_, ok := m.Lookup(addr)
	return ok
}

// Reader returns the underlying shared MMDBReader (nil if m is nil).
func (m *MMDBMatcher) Reader() *MMDBReader {
	if m == nil {
		return nil
	}
	return m.r
}

// isAliasV6 reports whether an unmapped IPv6 address falls inside a known MMDB
// IPv4-subtree alias prefix (::/96, ::ffff:0:0:0/96 SIIT, 2002::/16 6to4,
// 2001::/32 Teredo). Note: 64:ff9b::/96 (RFC 6052 NAT64) is intentionally not
// treated as an MMDB alias here.
func isAliasV6(addr netip.Addr) bool {
	b := addr.As16()
	// ::/96 (IPv4-compatible / MMDB IPv4 subtree)
	if b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7]|b[8]|b[9]|b[10]|b[11] == 0 {
		return true
	}
	// ::ffff:0:0:0/96 (RFC 2765 SIIT)
	if b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7] == 0 && b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0 {
		return true
	}
	// 2002::/16 (6to4)
	if b[0] == 0x20 && b[1] == 0x02 {
		return true
	}
	// 2001::/32 (Teredo)
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0 {
		return true
	}
	return false
}
