//go:build windows && (amd64 || arm64)

package nebula

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func newVpnOSDriver(l *slog.Logger, stateDir string) vpnOSDriver {
	return newWindowsVpnOSDriverWithBackend(l, stateDir, &realWindowsOSBackend{})
}

// Windows Filtering Platform (WFP) GUIDs, constants, and 64-bit ABI struct definitions
// verified against Windows SDK (fwptypes.h / fwpmtypes.h / fwpmu.h) and
// wireguard-windows/tunnel/firewall (MIT).
var (
	// Persistent deterministic Provider & Sublayer GUIDs matching winWFPProviderGUIDString
	// and winWFPSublayerGUIDString in vpn_panel_os_windows_logic.go.
	winWFPProviderGUID = windows.GUID{
		Data1: 0x6f4e8b21, Data2: 0x9c3d, Data3: 0x4a7e,
		Data4: [8]byte{0xb1, 0xf0, 0x5a, 0x2d, 0x7e, 0x9c, 0x4b, 0x01},
	}
	winWFPSublayerGUID = windows.GUID{
		Data1: 0x6f4e8b22, Data2: 0x9c3d, Data3: 0x4a7e,
		Data4: [8]byte{0xb1, 0xf0, 0x5a, 0x2d, 0x7e, 0x9c, 0x4b, 0x02},
	}

	// FWPM layers (fwpmu.h).
	winFWPLayerAleAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	winFWPLayerAleAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	winFWPLayerAleAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	winFWPLayerAleAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}

	// FWPM condition keys (fwpmu.h).
	winFWPConditionFlags = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
	winFWPConditionIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	winFWPConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	winFWPConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	winFWPConditionIPLocalPort = windows.GUID{
		Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	winFWPConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	winFWPConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
)

const (
	winRPCAuthnWinNT uint32 = 10

	winFWPActionBlock  uint32 = 0x00001001 // 0x1 | FWP_ACTION_FLAG_TERMINATING
	winFWPActionPermit uint32 = 0x00001002 // 0x2 | FWP_ACTION_FLAG_TERMINATING

	winFWPDataTypeUint8      uint32 = 1
	winFWPDataTypeUint16     uint32 = 2
	winFWPDataTypeUint32     uint32 = 3
	winFWPDataTypeUint64     uint32 = 4
	winFWPDataTypeByteBlob   uint32 = 12
	winFWPDataTypeV4AddrMask uint32 = 0x100
	winFWPDataTypeV6AddrMask uint32 = 0x101

	winFWPMatchEqual       uint32 = 0
	winFWPMatchFlagsAllSet uint32 = 6

	winFWPConditionFlagIsLoopback uint32 = 0x00000001

	winFWPMProviderFlagPersistent uint32 = 0x00000001
	winFWPMSublayerFlagPersistent uint32 = 0x00000001
	winFWPMFilterFlagPersistent   uint32 = 0x00000001

	winIPProtoTCP uint8 = 6
	winIPProtoUDP uint8 = 17

	winFWPEFilterNotFound   uintptr = 0x80320003
	winFWPEProviderNotFound uintptr = 0x80320005
	winFWPESublayerNotFound uintptr = 0x80320007
	winFWPEAlreadyExists    uintptr = 0x80320009
)

type winFwpByteBlob struct {
	size uint32
	_    uint32
	data *uint8
}

type winFwpValue0 struct {
	dataType uint32
	_        uint32
	value    uintptr
}

type winFwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type winFwpmAction0 struct {
	actionType uint32
	filterType windows.GUID
}

type winFwpV4AddrAndMask struct {
	addr uint32
	mask uint32
}

type winFwpV6AddrAndMask struct {
	addr         [16]uint8
	prefixLength uint8
}

type winFwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	_              uint32
	conditionValue winFwpValue0
}

type winFwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         winFwpmDisplayData0
	flags               uint32
	_                   uint32
	providerKey         *windows.GUID
	providerData        winFwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              winFwpValue0
	numFilterConditions uint32
	_                   uint32
	filterCondition     *winFwpmFilterCondition0
	action              winFwpmAction0
	_                   [4]byte // 8-byte alignment for C union { UINT64 rawContext; GUID providerContextKey; }
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     winFwpValue0
}

type winFwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  winFwpmDisplayData0
	flags        uint32
	_            uint32
	providerData winFwpByteBlob
	serviceName  *uint16
}

type winFwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  winFwpmDisplayData0
	flags        uint32
	_            uint32
	providerKey  *windows.GUID
	providerData winFwpByteBlob
	weight       uint16
	_            [6]byte
}

type winFwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          winFwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	_                    uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint8
	_                    [7]byte
}

var (
	modWinFwpuclnt                     = windows.NewLazySystemDLL("fwpuclnt.dll")
	procWinFwpmEngineOpen0             = modWinFwpuclnt.NewProc("FwpmEngineOpen0")
	procWinFwpmEngineClose0            = modWinFwpuclnt.NewProc("FwpmEngineClose0")
	procWinFwpmTransactionBegin0       = modWinFwpuclnt.NewProc("FwpmTransactionBegin0")
	procWinFwpmTransactionCommit0      = modWinFwpuclnt.NewProc("FwpmTransactionCommit0")
	procWinFwpmTransactionAbort0       = modWinFwpuclnt.NewProc("FwpmTransactionAbort0")
	procWinFwpmProviderAdd0            = modWinFwpuclnt.NewProc("FwpmProviderAdd0")
	procWinFwpmProviderDeleteByKey0    = modWinFwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procWinFwpmSubLayerAdd0            = modWinFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procWinFwpmSubLayerDeleteByKey0    = modWinFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procWinFwpmFilterAdd0              = modWinFwpuclnt.NewProc("FwpmFilterAdd0")
	procWinFwpmFilterDeleteById0       = modWinFwpuclnt.NewProc("FwpmFilterDeleteById0")
	procWinFwpmFilterCreateEnumHandle0 = modWinFwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procWinFwpmFilterEnum0             = modWinFwpuclnt.NewProc("FwpmFilterEnum0")
	procWinFwpmFilterDestroyEnumHandle = modWinFwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procWinFwpmFreeMemory0             = modWinFwpuclnt.NewProc("FwpmFreeMemory0")
	procWinFwpmGetAppIdFromFileName0   = modWinFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")

	modWinDnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procWinDnsFlushResolverCache = modWinDnsapi.NewProc("DnsFlushResolverCache")
)

type realWindowsOSBackend struct{}

func (b *realWindowsOSBackend) IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func (b *realWindowsOSBackend) ResolveInterface(alias string) (winInterfaceInfo, error) {
	ifs, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return winInterfaceInfo{}, fmt.Errorf("GetIfTable2Ex: %w", err)
	}
	var ciMatch *winInterfaceInfo
	for i := range ifs {
		row := &ifs[i]
		rowAlias := row.Alias()
		info := winInterfaceInfo{
			LUID:    uint64(row.InterfaceLUID),
			IfIndex: row.InterfaceIndex,
			Alias:   rowAlias,
			Desc:    row.Description(),
			Up:      row.OperStatus == winipcfg.IfOperStatusUp,
		}
		if rowAlias == alias {
			return info, nil
		}
		if ciMatch == nil && strings.EqualFold(rowAlias, alias) {
			cp := info
			ciMatch = &cp
		}
	}
	if ciMatch != nil {
		return *ciMatch, nil
	}
	return winInterfaceInfo{}, fmt.Errorf("Windows network interface %q not found", alias)
}

func (b *realWindowsOSBackend) ProbePhysicalGateway(excludeLUID uint64, excludeAlias string) (winPhysicalGateway, error) {
	ifs, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return winPhysicalGateway{}, fmt.Errorf("GetIfTable2Ex: %w", err)
	}
	ipifs, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return winPhysicalGateway{}, fmt.Errorf("GetIPInterfaceTable: %w", err)
	}
	routes, err := b.ListIPv4Routes()
	if err != nil {
		return winPhysicalGateway{}, err
	}

	ifInfos := make([]winInterfaceInfo, 0, len(ifs))
	for i := range ifs {
		row := &ifs[i]
		ifInfos = append(ifInfos, winInterfaceInfo{
			LUID:    uint64(row.InterfaceLUID),
			IfIndex: row.InterfaceIndex,
			Alias:   row.Alias(),
			Desc:    row.Description(),
			Up:      row.OperStatus == winipcfg.IfOperStatusUp,
		})
	}
	metrics := make(map[uint64]uint32, len(ipifs))
	for i := range ipifs {
		metrics[uint64(ipifs[i].InterfaceLUID)] = ipifs[i].Metric
	}

	gw, ok := selectWindowsPhysicalGateway(routes, metrics, ifInfos, excludeLUID, excludeAlias)
	if !ok {
		return winPhysicalGateway{}, errors.New("no active non-tunnel IPv4 default gateway found")
	}
	return gw, nil
}

func (b *realWindowsOSBackend) ListIPv4Routes() ([]winIPv4Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("GetIPForwardTable2: %w", err)
	}
	out := make([]winIPv4Route, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		dst := r.DestinationPrefix.Prefix()
		if !dst.IsValid() || !dst.Addr().Is4() {
			continue
		}
		nh := r.NextHop.Addr()
		onLink := !nh.IsValid() || nh.IsUnspecified()
		out = append(out, winIPv4Route{
			LUID:        uint64(r.InterfaceLUID),
			Destination: dst.Masked(),
			NextHop:     nh.Unmap(),
			Metric:      r.Metric,
			OnLink:      onLink,
			Loopback:    r.Loopback,
		})
	}
	return out, nil
}

func (b *realWindowsOSBackend) AddIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr, metric uint32) error {
	err := winipcfg.LUID(luid).AddRoute(dst.Masked(), nextHop.Unmap(), metric)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil
	}
	return err
}

func (b *realWindowsOSBackend) DeleteIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr) error {
	err := winipcfg.LUID(luid).DeleteRoute(dst.Masked(), nextHop.Unmap())
	if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return err
}

func (b *realWindowsOSBackend) GetIPv4DNS(luid uint64) (winDNSConfig, error) {
	if guid, err := winipcfg.LUID(luid).GUID(); err == nil && guid != nil {
		regPath := fmt.Sprintf(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\%v`, guid)
		key, openErr := registry.OpenKey(registry.LOCAL_MACHINE, regPath, registry.QUERY_VALUE)
		if openErr == nil {
			val, _, valErr := key.GetStringValue("NameServer")
			_ = key.Close()
			if errors.Is(valErr, registry.ErrNotExist) || (valErr == nil && strings.TrimSpace(val) == "") {
				return winDNSConfig{WasDHCP: true}, nil
			}
			if valErr == nil {
				servers := parseWindowsRegistryDNSList(val)
				return winDNSConfig{Servers: servers, WasDHCP: len(servers) == 0}, nil
			}
		}
	}

	all, err := winipcfg.LUID(luid).DNS()
	if err != nil {
		return winDNSConfig{}, fmt.Errorf("LUID.DNS: %w", err)
	}
	v4 := filterIPv4DNS(all)
	return winDNSConfig{Servers: v4, WasDHCP: len(v4) == 0}, nil
}

func (b *realWindowsOSBackend) SetIPv4DNS(luid uint64, servers []netip.Addr) error {
	return winipcfg.LUID(luid).SetDNS(windows.AF_INET, servers, nil)
}

func (b *realWindowsOSBackend) FlushIPv4DNS(luid uint64) error {
	return winipcfg.LUID(luid).FlushDNS(windows.AF_INET)
}

func (b *realWindowsOSBackend) FlushResolverCache() error {
	if err := procWinDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	r1, _, e1 := syscall.SyscallN(procWinDnsFlushResolverCache.Addr())
	if r1 == 0 {
		if e1 != 0 {
			return fmt.Errorf("DnsFlushResolverCache: %w", e1)
		}
		return errors.New("DnsFlushResolverCache returned FALSE")
	}
	return nil
}

func closeWFPEngine(engine uintptr) {
	if engine == 0 {
		return
	}
	if err := procWinFwpmEngineClose0.Find(); err != nil {
		return
	}
	syscall.SyscallN(procWinFwpmEngineClose0.Addr(), engine)
}

func (b *realWindowsOSBackend) ApplyWFP(spec winWFPFilterSpec) error {
	engine, err := openPersistentWFPEngine()
	if err != nil {
		return err
	}
	defer closeWFPEngine(engine)

	return runWFPTransaction(engine, func() error {
		if err := ensureWFPProviderAndSublayer(engine); err != nil {
			return err
		}
		if err := deleteOwnedWFPFilters(engine); err != nil {
			return err
		}
		for _, rule := range spec.Rules {
			if err := addWFPFilterRule(engine, rule); err != nil {
				return fmt.Errorf("add WFP filter %q: %w", rule.Name, err)
			}
		}
		return nil
	})
}

func (b *realWindowsOSBackend) RemoveWFP() error {
	engine, err := openPersistentWFPEngine()
	if err != nil {
		return err
	}
	defer closeWFPEngine(engine)

	if err := procWinFwpmSubLayerDeleteByKey0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmSubLayerDeleteByKey0: %w", err)
	}
	if err := procWinFwpmProviderDeleteByKey0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmProviderDeleteByKey0: %w", err)
	}
	subDelAddr := procWinFwpmSubLayerDeleteByKey0.Addr()
	provDelAddr := procWinFwpmProviderDeleteByKey0.Addr()

	return runWFPTransaction(engine, func() error {
		if err := deleteOwnedWFPFilters(engine); err != nil {
			return err
		}
		r1, _, _ := syscall.SyscallN(subDelAddr, engine, uintptr(unsafe.Pointer(&winWFPSublayerGUID)))
		if r1 != 0 && r1 != winFWPESublayerNotFound {
			return fmt.Errorf("FwpmSubLayerDeleteByKey0: 0x%x", r1)
		}
		r1, _, _ = syscall.SyscallN(provDelAddr, engine, uintptr(unsafe.Pointer(&winWFPProviderGUID)))
		if r1 != 0 && r1 != winFWPEProviderNotFound {
			return fmt.Errorf("FwpmProviderDeleteByKey0: 0x%x", r1)
		}
		return nil
	})
}

func openPersistentWFPEngine() (uintptr, error) {
	if err := procWinFwpmEngineOpen0.Find(); err != nil {
		return 0, fmt.Errorf("resolve FwpmEngineOpen0: %w", err)
	}
	openAddr := procWinFwpmEngineOpen0.Addr()

	name, err := windows.UTF16PtrFromString("Dabula VPN Panel")
	if err != nil {
		return 0, err
	}
	desc, err := windows.UTF16PtrFromString("Persistent killswitch management session")
	if err != nil {
		return 0, err
	}
	session := winFwpmSession0{
		displayData:          winFwpmDisplayData0{name: name, description: desc},
		flags:                0, // non-dynamic so persistent filters survive daemon restarts
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var engine uintptr
	r1, _, _ := syscall.SyscallN(
		openAddr,
		0,
		uintptr(winRPCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(name)
	runtime.KeepAlive(desc)
	runtime.KeepAlive(&session)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0: 0x%x", r1)
	}
	return engine, nil
}

func runWFPTransaction(engine uintptr, fn func() error) error {
	if err := procWinFwpmTransactionBegin0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmTransactionBegin0: %w", err)
	}
	if err := procWinFwpmTransactionCommit0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmTransactionCommit0: %w", err)
	}
	if err := procWinFwpmTransactionAbort0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmTransactionAbort0: %w", err)
	}
	beginAddr := procWinFwpmTransactionBegin0.Addr()
	commitAddr := procWinFwpmTransactionCommit0.Addr()
	abortAddr := procWinFwpmTransactionAbort0.Addr()

	r1, _, _ := syscall.SyscallN(beginAddr, engine, 0)
	if r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: 0x%x", r1)
	}
	if err := fn(); err != nil {
		syscall.SyscallN(abortAddr, engine)
		return err
	}
	r1, _, _ = syscall.SyscallN(commitAddr, engine)
	if r1 != 0 {
		syscall.SyscallN(abortAddr, engine)
		return fmt.Errorf("FwpmTransactionCommit0: 0x%x", r1)
	}
	return nil
}

func ensureWFPProviderAndSublayer(engine uintptr) error {
	if err := procWinFwpmProviderAdd0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmProviderAdd0: %w", err)
	}
	if err := procWinFwpmSubLayerAdd0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmSubLayerAdd0: %w", err)
	}
	provAddAddr := procWinFwpmProviderAdd0.Addr()
	subAddAddr := procWinFwpmSubLayerAdd0.Addr()

	provName, err := windows.UTF16PtrFromString("Dabula VPN Panel")
	if err != nil {
		return err
	}
	provDesc, err := windows.UTF16PtrFromString("Nebula vpn_panel killswitch and IPv6 protection provider")
	if err != nil {
		return err
	}
	provider := winFwpmProvider0{
		providerKey: winWFPProviderGUID,
		displayData: winFwpmDisplayData0{name: provName, description: provDesc},
		flags:       winFWPMProviderFlagPersistent,
	}
	r1, _, _ := syscall.SyscallN(provAddAddr, engine, uintptr(unsafe.Pointer(&provider)), 0)
	runtime.KeepAlive(provName)
	runtime.KeepAlive(provDesc)
	runtime.KeepAlive(&provider)
	if r1 != 0 && r1 != winFWPEAlreadyExists {
		return fmt.Errorf("FwpmProviderAdd0: 0x%x", r1)
	}

	subName, err := windows.UTF16PtrFromString("Dabula VPN Panel Killswitch")
	if err != nil {
		return err
	}
	subDesc, err := windows.UTF16PtrFromString("High-weight persistent sublayer for vpn_panel filters")
	if err != nil {
		return err
	}
	sublayer := winFwpmSublayer0{
		subLayerKey: winWFPSublayerGUID,
		displayData: winFwpmDisplayData0{name: subName, description: subDesc},
		flags:       winFWPMSublayerFlagPersistent,
		providerKey: &winWFPProviderGUID,
		weight:      winWFPSublayerWeight,
	}
	r1, _, _ = syscall.SyscallN(subAddAddr, engine, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(subName)
	runtime.KeepAlive(subDesc)
	runtime.KeepAlive(&sublayer)
	if r1 != 0 && r1 != winFWPEAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0: 0x%x", r1)
	}
	return nil
}

func deleteOwnedWFPFilters(engine uintptr) error {
	if err := procWinFwpmFilterCreateEnumHandle0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFilterCreateEnumHandle0: %w", err)
	}
	if err := procWinFwpmFilterEnum0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFilterEnum0: %w", err)
	}
	if err := procWinFwpmFilterDestroyEnumHandle.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFilterDestroyEnumHandle0: %w", err)
	}
	if err := procWinFwpmFreeMemory0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFreeMemory0: %w", err)
	}
	if err := procWinFwpmFilterDeleteById0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFilterDeleteById0: %w", err)
	}
	createEnumAddr := procWinFwpmFilterCreateEnumHandle0.Addr()
	enumAddr := procWinFwpmFilterEnum0.Addr()
	destroyEnumAddr := procWinFwpmFilterDestroyEnumHandle.Addr()
	freeMemAddr := procWinFwpmFreeMemory0.Addr()
	deleteByIdAddr := procWinFwpmFilterDeleteById0.Addr()

	var enumHandle uintptr
	r1, _, _ := syscall.SyscallN(createEnumAddr, engine, 0, uintptr(unsafe.Pointer(&enumHandle)))
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterCreateEnumHandle0: 0x%x", r1)
	}
	var ids []uint64
	for {
		var entries **winFwpmFilter0
		var numReturned uint32
		r1, _, _ := syscall.SyscallN(
			enumAddr,
			engine,
			enumHandle,
			uintptr(1024),
			uintptr(unsafe.Pointer(&entries)),
			uintptr(unsafe.Pointer(&numReturned)),
		)
		if r1 != 0 {
			syscall.SyscallN(destroyEnumAddr, engine, enumHandle)
			return fmt.Errorf("FwpmFilterEnum0: 0x%x", r1)
		}
		if entries != nil {
			if numReturned > 0 {
				items := unsafe.Slice(entries, numReturned)
				for _, f := range items {
					if f == nil {
						continue
					}
					if f.subLayerKey == winWFPSublayerGUID || (f.providerKey != nil && *f.providerKey == winWFPProviderGUID) {
						ids = append(ids, f.filterID)
					}
				}
			}
			syscall.SyscallN(freeMemAddr, uintptr(unsafe.Pointer(&entries)))
		}
		if numReturned == 0 {
			break
		}
	}
	syscall.SyscallN(destroyEnumAddr, engine, enumHandle)

	for _, id := range ids {
		r1, _, _ := syscall.SyscallN(deleteByIdAddr, engine, uintptr(id))
		if r1 != 0 && r1 != winFWPEFilterNotFound {
			return fmt.Errorf("FwpmFilterDeleteById0(%d): 0x%x", id, r1)
		}
	}
	return nil
}

func addWFPFilterRule(engine uintptr, rule winWFPRule) error {
	if err := procWinFwpmFilterAdd0.Find(); err != nil {
		return fmt.Errorf("resolve FwpmFilterAdd0: %w", err)
	}
	filterAddAddr := procWinFwpmFilterAdd0.Addr()

	layerGUID, err := wfpLayerGUID(rule.Layer)
	if err != nil {
		return err
	}
	var actionType uint32
	switch rule.Action {
	case winWFPActionPermit:
		actionType = winFWPActionPermit
	case winWFPActionBlock:
		actionType = winFWPActionBlock
	default:
		return fmt.Errorf("unsupported WFP action %d", rule.Action)
	}

	namePtr, err := windows.UTF16PtrFromString("Dabula: " + rule.Name)
	if err != nil {
		return err
	}
	descPtr, err := windows.UTF16PtrFromString(rule.Name)
	if err != nil {
		return err
	}

	var conds []winFwpmFilterCondition0
	var luidVal uint64
	var v4Masks []winFwpV4AddrAndMask
	var v6Masks []winFwpV6AddrAndMask
	var appIDBytes []byte
	var appIDBlob winFwpByteBlob

	switch rule.Kind {
	case winWFPRuleLoopback:
		conds = []winFwpmFilterCondition0{{
			fieldKey:  winFWPConditionFlags,
			matchType: winFWPMatchFlagsAllSet,
			conditionValue: winFwpValue0{
				dataType: winFWPDataTypeUint32,
				value:    uintptr(winFWPConditionFlagIsLoopback),
			},
		}}
	case winWFPRuleBlockAll:
		// No conditions: matches all traffic in this layer.
	case winWFPRuleInterface:
		luidVal = rule.IfLUID
		conds = []winFwpmFilterCondition0{{
			fieldKey:  winFWPConditionIPLocalInterface,
			matchType: winFWPMatchEqual,
			conditionValue: winFwpValue0{
				dataType: winFWPDataTypeUint64,
				value:    uintptr(unsafe.Pointer(&luidVal)),
			},
		}}
	case winWFPRuleDHCPv4:
		conds = []winFwpmFilterCondition0{
			{
				fieldKey:  winFWPConditionIPProtocol,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeUint8,
					value:    uintptr(winIPProtoUDP),
				},
			},
			{
				fieldKey:  winFWPConditionIPLocalPort,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeUint16,
					value:    uintptr(68),
				},
			},
			{
				fieldKey:  winFWPConditionIPRemotePort,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeUint16,
					value:    uintptr(67),
				},
			},
		}
	case winWFPRuleRemotePrefixes:
		if len(rule.Prefixes) == 0 {
			return nil
		}
		isV6 := rule.Layer == winWFPLayerConnectV6 || rule.Layer == winWFPLayerRecvAcceptV6
		conds = make([]winFwpmFilterCondition0, 0, len(rule.Prefixes))
		if isV6 {
			v6Masks = make([]winFwpV6AddrAndMask, len(rule.Prefixes))
			for i, p := range rule.Prefixes {
				norm := p.Masked()
				v6Masks[i] = winFwpV6AddrAndMask{
					addr:         norm.Addr().As16(),
					prefixLength: uint8(norm.Bits()),
				}
				conds = append(conds, winFwpmFilterCondition0{
					fieldKey:  winFWPConditionIPRemoteAddress,
					matchType: winFWPMatchEqual,
					conditionValue: winFwpValue0{
						dataType: winFWPDataTypeV6AddrMask,
						value:    uintptr(unsafe.Pointer(&v6Masks[i])),
					},
				})
			}
		} else {
			v4Masks = make([]winFwpV4AddrAndMask, len(rule.Prefixes))
			for i, p := range rule.Prefixes {
				addr, mask, ok := encodeWinWFPv4AddrMask(p)
				if !ok {
					return fmt.Errorf("invalid IPv4 WFP prefix %s", p)
				}
				v4Masks[i] = winFwpV4AddrAndMask{addr: addr, mask: mask}
				conds = append(conds, winFwpmFilterCondition0{
					fieldKey:  winFWPConditionIPRemoteAddress,
					matchType: winFWPMatchEqual,
					conditionValue: winFwpValue0{
						dataType: winFWPDataTypeV4AddrMask,
						value:    uintptr(unsafe.Pointer(&v4Masks[i])),
					},
				})
			}
		}
	case winWFPRuleDirectDNS:
		if len(rule.Prefixes) == 0 || rule.Protocol == 0 || rule.RemotePort == 0 {
			return nil
		}
		var appErr error
		appIDBytes, appErr = winCurrentExecutableAppID()
		if appErr != nil {
			return fmt.Errorf("resolve current executable WFP app id: %w", appErr)
		}
		appIDBlob = winFwpByteBlob{
			size: uint32(len(appIDBytes)),
			data: &appIDBytes[0],
		}
		isV6 := rule.Layer == winWFPLayerConnectV6 || rule.Layer == winWFPLayerRecvAcceptV6
		conds = make([]winFwpmFilterCondition0, 0, 3+len(rule.Prefixes))
		conds = append(conds,
			winFwpmFilterCondition0{
				fieldKey:  winFWPConditionALEAppID,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeByteBlob,
					value:    uintptr(unsafe.Pointer(&appIDBlob)),
				},
			},
			winFwpmFilterCondition0{
				fieldKey:  winFWPConditionIPProtocol,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeUint8,
					value:    uintptr(rule.Protocol),
				},
			},
			winFwpmFilterCondition0{
				fieldKey:  winFWPConditionIPRemotePort,
				matchType: winFWPMatchEqual,
				conditionValue: winFwpValue0{
					dataType: winFWPDataTypeUint16,
					value:    uintptr(rule.RemotePort),
				},
			},
		)
		if isV6 {
			v6Masks = make([]winFwpV6AddrAndMask, len(rule.Prefixes))
			for i, p := range rule.Prefixes {
				norm := p.Masked()
				v6Masks[i] = winFwpV6AddrAndMask{
					addr:         norm.Addr().As16(),
					prefixLength: uint8(norm.Bits()),
				}
				conds = append(conds, winFwpmFilterCondition0{
					fieldKey:  winFWPConditionIPRemoteAddress,
					matchType: winFWPMatchEqual,
					conditionValue: winFwpValue0{
						dataType: winFWPDataTypeV6AddrMask,
						value:    uintptr(unsafe.Pointer(&v6Masks[i])),
					},
				})
			}
		} else {
			v4Masks = make([]winFwpV4AddrAndMask, len(rule.Prefixes))
			for i, p := range rule.Prefixes {
				addr, mask, ok := encodeWinWFPv4AddrMask(p)
				if !ok {
					return fmt.Errorf("invalid IPv4 WFP prefix %s", p)
				}
				v4Masks[i] = winFwpV4AddrAndMask{addr: addr, mask: mask}
				conds = append(conds, winFwpmFilterCondition0{
					fieldKey:  winFWPConditionIPRemoteAddress,
					matchType: winFWPMatchEqual,
					conditionValue: winFwpValue0{
						dataType: winFWPDataTypeV4AddrMask,
						value:    uintptr(unsafe.Pointer(&v4Masks[i])),
					},
				})
			}
		}
	default:
		return fmt.Errorf("unsupported WFP rule kind %d", rule.Kind)
	}

	var condPtr *winFwpmFilterCondition0
	if len(conds) > 0 {
		condPtr = &conds[0]
	}

	filter := winFwpmFilter0{
		displayData:         winFwpmDisplayData0{name: namePtr, description: descPtr},
		flags:               winFWPMFilterFlagPersistent,
		providerKey:         &winWFPProviderGUID,
		layerKey:            layerGUID,
		subLayerKey:         winWFPSublayerGUID,
		weight:              winFwpValue0{dataType: winFWPDataTypeUint8, value: uintptr(rule.Weight)},
		numFilterConditions: uint32(len(conds)),
		filterCondition:     condPtr,
		action:              winFwpmAction0{actionType: actionType},
	}

	var filterID uint64
	r1, _, _ := syscall.SyscallN(
		filterAddAddr,
		engine,
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&luidVal)
	runtime.KeepAlive(v4Masks)
	runtime.KeepAlive(v6Masks)
	runtime.KeepAlive(appIDBytes)
	runtime.KeepAlive(&appIDBlob)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(&filter)

	if r1 != 0 {
		return fmt.Errorf("FwpmFilterAdd0: 0x%x", r1)
	}
	return nil
}

func wfpLayerGUID(layer winWFPLayer) (windows.GUID, error) {
	switch layer {
	case winWFPLayerConnectV4:
		return winFWPLayerAleAuthConnectV4, nil
	case winWFPLayerRecvAcceptV4:
		return winFWPLayerAleAuthRecvAcceptV4, nil
	case winWFPLayerConnectV6:
		return winFWPLayerAleAuthConnectV6, nil
	case winWFPLayerRecvAcceptV6:
		return winFWPLayerAleAuthRecvAcceptV6, nil
	default:
		return windows.GUID{}, fmt.Errorf("unknown WFP layer %d", layer)
	}
}

var (
	winCurAppIDOnce  sync.Once
	winCurAppIDBytes []byte
	winCurAppIDErr   error
)

func winCurrentExecutableAppID() ([]byte, error) {
	winCurAppIDOnce.Do(func() {
		if err := procWinFwpmGetAppIdFromFileName0.Find(); err != nil {
			winCurAppIDErr = fmt.Errorf("resolve FwpmGetAppIdFromFileName0: %w", err)
			return
		}
		if err := procWinFwpmFreeMemory0.Find(); err != nil {
			winCurAppIDErr = fmt.Errorf("resolve FwpmFreeMemory0: %w", err)
			return
		}
		exePath, err := os.Executable()
		if err != nil {
			winCurAppIDErr = fmt.Errorf("os.Executable: %w", err)
			return
		}
		exeUTF16, err := windows.UTF16PtrFromString(exePath)
		if err != nil {
			winCurAppIDErr = fmt.Errorf("UTF16PtrFromString(%q): %w", exePath, err)
			return
		}
		var blob *winFwpByteBlob
		r1, _, _ := syscall.SyscallN(
			procWinFwpmGetAppIdFromFileName0.Addr(),
			uintptr(unsafe.Pointer(exeUTF16)),
			uintptr(unsafe.Pointer(&blob)),
		)
		runtime.KeepAlive(exeUTF16)
		if r1 != 0 {
			winCurAppIDErr = fmt.Errorf("FwpmGetAppIdFromFileName0(%q): 0x%x", exePath, r1)
			return
		}
		if blob == nil || blob.size == 0 || blob.data == nil {
			if blob != nil {
				syscall.SyscallN(procWinFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&blob)))
			}
			winCurAppIDErr = errors.New("FwpmGetAppIdFromFileName0 returned empty app ID")
			return
		}
		defer syscall.SyscallN(procWinFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&blob)))
		winCurAppIDBytes = append([]byte(nil), unsafe.Slice(blob.data, blob.size)...)
	})
	return winCurAppIDBytes, winCurAppIDErr
}
