//go:build windows && (amd64 || arm64)

package nebula

import (
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// Compile-time 64-bit Windows ABI layout assertions verified against Windows SDK
// (fwptypes.h / fwpmtypes.h) and wireguard-windows/tunnel/firewall/types_windows_64.go.
// Any single-byte mismatch on windows/amd64 or windows/arm64 fails compilation.
const (
	// FWP_BYTE_BLOB: size=16, data@8
	_ uint = 16 - uint(unsafe.Sizeof(winFwpByteBlob{}))
	_ uint = uint(unsafe.Sizeof(winFwpByteBlob{})) - 16
	_ uint = 8 - uint(unsafe.Offsetof(winFwpByteBlob{}.data))
	_ uint = uint(unsafe.Offsetof(winFwpByteBlob{}.data)) - 8

	// FWP_VALUE0 / FWP_CONDITION_VALUE0: size=16, value@8
	_ uint = 16 - uint(unsafe.Sizeof(winFwpValue0{}))
	_ uint = uint(unsafe.Sizeof(winFwpValue0{})) - 16
	_ uint = 8 - uint(unsafe.Offsetof(winFwpValue0{}.value))
	_ uint = uint(unsafe.Offsetof(winFwpValue0{}.value)) - 8

	// FWPM_DISPLAY_DATA0: size=16, description@8
	_ uint = 16 - uint(unsafe.Sizeof(winFwpmDisplayData0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmDisplayData0{})) - 16
	_ uint = 8 - uint(unsafe.Offsetof(winFwpmDisplayData0{}.description))
	_ uint = uint(unsafe.Offsetof(winFwpmDisplayData0{}.description)) - 8

	// FWPM_ACTION0: size=20, filterType@4
	_ uint = 20 - uint(unsafe.Sizeof(winFwpmAction0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmAction0{})) - 20
	_ uint = 4 - uint(unsafe.Offsetof(winFwpmAction0{}.filterType))
	_ uint = uint(unsafe.Offsetof(winFwpmAction0{}.filterType)) - 4

	// FWP_V4_ADDR_AND_MASK: size=8, mask@4
	_ uint = 8 - uint(unsafe.Sizeof(winFwpV4AddrAndMask{}))
	_ uint = uint(unsafe.Sizeof(winFwpV4AddrAndMask{})) - 8
	_ uint = 4 - uint(unsafe.Offsetof(winFwpV4AddrAndMask{}.mask))
	_ uint = uint(unsafe.Offsetof(winFwpV4AddrAndMask{}.mask)) - 4

	// FWP_V6_ADDR_AND_MASK: size=17, prefixLength@16
	_ uint = 17 - uint(unsafe.Sizeof(winFwpV6AddrAndMask{}))
	_ uint = uint(unsafe.Sizeof(winFwpV6AddrAndMask{})) - 17
	_ uint = 16 - uint(unsafe.Offsetof(winFwpV6AddrAndMask{}.prefixLength))
	_ uint = uint(unsafe.Offsetof(winFwpV6AddrAndMask{}.prefixLength)) - 16

	// FWPM_FILTER_CONDITION0: size=40, matchType@16, conditionValue@24
	_ uint = 40 - uint(unsafe.Sizeof(winFwpmFilterCondition0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmFilterCondition0{})) - 40
	_ uint = 16 - uint(unsafe.Offsetof(winFwpmFilterCondition0{}.matchType))
	_ uint = uint(unsafe.Offsetof(winFwpmFilterCondition0{}.matchType)) - 16
	_ uint = 24 - uint(unsafe.Offsetof(winFwpmFilterCondition0{}.conditionValue))
	_ uint = uint(unsafe.Offsetof(winFwpmFilterCondition0{}.conditionValue)) - 24

	// FWPM_FILTER0: size=200 + every field offset
	_ uint = 200 - uint(unsafe.Sizeof(winFwpmFilter0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmFilter0{})) - 200
	_ uint = 16 - uint(unsafe.Offsetof(winFwpmFilter0{}.displayData))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.displayData)) - 16
	_ uint = 32 - uint(unsafe.Offsetof(winFwpmFilter0{}.flags))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.flags)) - 32
	_ uint = 40 - uint(unsafe.Offsetof(winFwpmFilter0{}.providerKey))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.providerKey)) - 40
	_ uint = 48 - uint(unsafe.Offsetof(winFwpmFilter0{}.providerData))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.providerData)) - 48
	_ uint = 64 - uint(unsafe.Offsetof(winFwpmFilter0{}.layerKey))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.layerKey)) - 64
	_ uint = 80 - uint(unsafe.Offsetof(winFwpmFilter0{}.subLayerKey))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.subLayerKey)) - 80
	_ uint = 96 - uint(unsafe.Offsetof(winFwpmFilter0{}.weight))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.weight)) - 96
	_ uint = 112 - uint(unsafe.Offsetof(winFwpmFilter0{}.numFilterConditions))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.numFilterConditions)) - 112
	_ uint = 120 - uint(unsafe.Offsetof(winFwpmFilter0{}.filterCondition))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.filterCondition)) - 120
	_ uint = 128 - uint(unsafe.Offsetof(winFwpmFilter0{}.action))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.action)) - 128
	_ uint = 152 - uint(unsafe.Offsetof(winFwpmFilter0{}.providerContextKey))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.providerContextKey)) - 152
	_ uint = 168 - uint(unsafe.Offsetof(winFwpmFilter0{}.reserved))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.reserved)) - 168
	_ uint = 176 - uint(unsafe.Offsetof(winFwpmFilter0{}.filterID))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.filterID)) - 176
	_ uint = 184 - uint(unsafe.Offsetof(winFwpmFilter0{}.effectiveWeight))
	_ uint = uint(unsafe.Offsetof(winFwpmFilter0{}.effectiveWeight)) - 184

	// FWPM_PROVIDER0: size=64, displayData@16, flags@32, providerData@40, serviceName@56
	_ uint = 64 - uint(unsafe.Sizeof(winFwpmProvider0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmProvider0{})) - 64
	_ uint = 16 - uint(unsafe.Offsetof(winFwpmProvider0{}.displayData))
	_ uint = uint(unsafe.Offsetof(winFwpmProvider0{}.displayData)) - 16
	_ uint = 32 - uint(unsafe.Offsetof(winFwpmProvider0{}.flags))
	_ uint = uint(unsafe.Offsetof(winFwpmProvider0{}.flags)) - 32
	_ uint = 40 - uint(unsafe.Offsetof(winFwpmProvider0{}.providerData))
	_ uint = uint(unsafe.Offsetof(winFwpmProvider0{}.providerData)) - 40
	_ uint = 56 - uint(unsafe.Offsetof(winFwpmProvider0{}.serviceName))
	_ uint = uint(unsafe.Offsetof(winFwpmProvider0{}.serviceName)) - 56

	// FWPM_SUBLAYER0: size=72, displayData@16, flags@32, providerKey@40, providerData@48, weight@64
	_ uint = 72 - uint(unsafe.Sizeof(winFwpmSublayer0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmSublayer0{})) - 72
	_ uint = 16 - uint(unsafe.Offsetof(winFwpmSublayer0{}.displayData))
	_ uint = uint(unsafe.Offsetof(winFwpmSublayer0{}.displayData)) - 16
	_ uint = 32 - uint(unsafe.Offsetof(winFwpmSublayer0{}.flags))
	_ uint = uint(unsafe.Offsetof(winFwpmSublayer0{}.flags)) - 32
	_ uint = 40 - uint(unsafe.Offsetof(winFwpmSublayer0{}.providerKey))
	_ uint = uint(unsafe.Offsetof(winFwpmSublayer0{}.providerKey)) - 40
	_ uint = 48 - uint(unsafe.Offsetof(winFwpmSublayer0{}.providerData))
	_ uint = uint(unsafe.Offsetof(winFwpmSublayer0{}.providerData)) - 48
	_ uint = 64 - uint(unsafe.Offsetof(winFwpmSublayer0{}.weight))
	_ uint = uint(unsafe.Offsetof(winFwpmSublayer0{}.weight)) - 64

	// FWPM_SESSION0: size=72, displayData@16, flags@32, txnWaitTimeoutInMSec@36, processId@40, sid@48, username@56, kernelMode@64
	_ uint = 72 - uint(unsafe.Sizeof(winFwpmSession0{}))
	_ uint = uint(unsafe.Sizeof(winFwpmSession0{})) - 72
	_ uint = 16 - uint(unsafe.Offsetof(winFwpmSession0{}.displayData))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.displayData)) - 16
	_ uint = 32 - uint(unsafe.Offsetof(winFwpmSession0{}.flags))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.flags)) - 32
	_ uint = 36 - uint(unsafe.Offsetof(winFwpmSession0{}.txnWaitTimeoutInMSec))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.txnWaitTimeoutInMSec)) - 36
	_ uint = 40 - uint(unsafe.Offsetof(winFwpmSession0{}.processId))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.processId)) - 40
	_ uint = 48 - uint(unsafe.Offsetof(winFwpmSession0{}.sid))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.sid)) - 48
	_ uint = 56 - uint(unsafe.Offsetof(winFwpmSession0{}.username))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.username)) - 56
	_ uint = 64 - uint(unsafe.Offsetof(winFwpmSession0{}.kernelMode))
	_ uint = uint(unsafe.Offsetof(winFwpmSession0{}.kernelMode)) - 64
)

func TestWindowsWFPStructLayouts(t *testing.T) {
	assert.Equal(t, uintptr(16), unsafe.Sizeof(winFwpByteBlob{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(winFwpValue0{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(winFwpmDisplayData0{}))
	assert.Equal(t, uintptr(20), unsafe.Sizeof(winFwpmAction0{}))
	assert.Equal(t, uintptr(8), unsafe.Sizeof(winFwpV4AddrAndMask{}))
	assert.Equal(t, uintptr(17), unsafe.Sizeof(winFwpV6AddrAndMask{}))
	assert.Equal(t, uintptr(40), unsafe.Sizeof(winFwpmFilterCondition0{}))
	assert.Equal(t, uintptr(200), unsafe.Sizeof(winFwpmFilter0{}))
	assert.Equal(t, uintptr(64), unsafe.Sizeof(winFwpmProvider0{}))
	assert.Equal(t, uintptr(72), unsafe.Sizeof(winFwpmSublayer0{}))
	assert.Equal(t, uintptr(72), unsafe.Sizeof(winFwpmSession0{}))

	provGUID, err := windows.GUIDFromString("{" + winWFPProviderGUIDString + "}")
	require.NoError(t, err)
	assert.Equal(t, provGUID, winWFPProviderGUID)

	subGUID, err := windows.GUIDFromString("{" + winWFPSublayerGUIDString + "}")
	require.NoError(t, err)
	assert.Equal(t, subGUID, winWFPSublayerGUID)
}

func TestWindowsDefaultVpnPanelStateDir(t *testing.T) {
	t.Setenv("ProgramData", `D:\CustomData`)
	assert.Equal(t, filepath.Join(`D:\CustomData`, "Dabula", "vpn-panel"), defaultVpnPanelStateDir())

	t.Setenv("ProgramData", "")
	assert.True(t, strings.EqualFold(filepath.Join(`C:\ProgramData`, "Dabula", "vpn-panel"), defaultVpnPanelStateDir()))
}
