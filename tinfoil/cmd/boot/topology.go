//go:build tinfoil_gpu

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
)

const (
	pdiSize = 8

	// SPDM GET_MEASUREMENT message layout
	// [Request (37 bytes)][Response: Header(8) | MeasurementRecord(variable) | Nonce(32) | OpaqueLen(2) | OpaqueData(variable) | Signature]
	spdmRequestLen    = 37
	spdmRespHeaderLen = 8
	spdmNonceLen      = 32

	// Known SPDM versions (major<<4 | minor). Topology parsing is validated
	// against these; unknown versions produce a warning.
	spdmVersion11 = 0x11
	spdmVersion12 = 0x12

	// Opaque data field IDs (TLV type values from NVIDIA SPDM spec)
	fieldPDI               = 22 // GPU report: switch PDIs (LE byte order); switch report: device PDI
	fieldGPUPDIs           = 26 // Switch report: connected GPU PDIs, followed by port map
	fieldOpaqueDataVersion = 34 // Opaque data format version

	// Versioned opaque data starts with a header, and each of its entries
	// carries a value type between the type and the size:
	// [Magic(6) | Profile(2) | Major | Minor | Patch | Padding] [Type(2) | ValueType(2) | Size(2) | Value(Size)]...
	// Data without the magic is in the legacy layout: [Type(2) | Size(2) | Value(Size)]...
	opaqueMagic             = "NVDAOD"
	opaqueHeaderLen         = 12
	opaqueProfileOffset     = 6
	opaqueMajorOffset       = 8
	opaqueProfile           = 0
	opaqueMaxMajorVersion   = 2
	opaqueLegacyEntryLen    = 4
	opaqueVersionedEntryLen = 6

	// HGX H100/H200 PPCIe: 8 GPUs ↔ 4 NVSwitches.
	hopperGPUCount    = 8
	hopperSwitchCount = 4
)

// checkSPDMVersion validates the SPDM version byte in the response and warns
// if it's not a known version. Silently returns if the report is too short.
func checkSPDMVersion(report []byte, deviceLabel string) {
	if len(report) <= spdmRequestLen {
		return
	}
	version := report[spdmRequestLen] // first byte of response is SPDMVersion
	switch version {
	case spdmVersion11, spdmVersion12:
		// known versions
	default:
		log.Printf("WARNING: %s has unexpected SPDM version 0x%02x (expected 0x11 or 0x12), topology parsing may be unreliable", deviceLabel, version)
	}
}

// checkOpaqueDataVersion logs the opaque data format version (field 34) if present.
func checkOpaqueDataVersion(fields map[uint16][]byte, deviceLabel string) {
	raw, ok := fields[fieldOpaqueDataVersion]
	if !ok {
		return
	}
	var version uint64
	for i, b := range raw {
		version |= uint64(b) << (8 * i)
	}
	log.Printf("%s opaque data version: %d", deviceLabel, version)
}

// parseSPDMOpaqueFields extracts the TLV opaque data fields from a raw SPDM
// attestation report (request+response concatenated).
func parseSPDMOpaqueFields(report []byte) (map[uint16][]byte, error) {
	if len(report) <= spdmRequestLen+spdmRespHeaderLen {
		return nil, fmt.Errorf("report too short (%d bytes)", len(report))
	}
	resp := report[spdmRequestLen:]

	// MeasurementRecordLength is 3-byte LE at response offset 5
	measLen := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16

	// OpaqueLength is 2-byte LE immediately after nonce
	olOff := spdmRespHeaderLen + measLen + spdmNonceLen
	if olOff+2 > len(resp) {
		return nil, fmt.Errorf("report truncated before opaque length")
	}
	opaqueLen := int(binary.LittleEndian.Uint16(resp[olOff : olOff+2]))

	data := resp[olOff+2:]
	if len(data) < opaqueLen {
		return nil, fmt.Errorf("report truncated in opaque data")
	}
	data = data[:opaqueLen]

	entryLen := opaqueLegacyEntryLen
	start := 0
	versioned := len(data) >= opaqueHeaderLen && string(data[:len(opaqueMagic)]) == opaqueMagic
	if versioned {
		if profile := binary.LittleEndian.Uint16(data[opaqueProfileOffset:]); profile != opaqueProfile {
			return nil, fmt.Errorf("unsupported opaque data profile %d", profile)
		}
		if major := data[opaqueMajorOffset]; major > opaqueMaxMajorVersion {
			return nil, fmt.Errorf("unsupported opaque data version %d", major)
		}
		entryLen = opaqueVersionedEntryLen
		start = opaqueHeaderLen
	}

	fields := make(map[uint16][]byte)
	for off := start; off+entryLen <= len(data); {
		typ := binary.LittleEndian.Uint16(data[off : off+2])
		sz := int(binary.LittleEndian.Uint16(data[off+entryLen-2 : off+entryLen]))
		off += entryLen
		if off+sz > len(data) {
			return nil, fmt.Errorf("opaque TLV overflow: type=%d size=%d", typ, sz)
		}
		if _, dup := fields[typ]; dup {
			log.Printf("WARNING: duplicate opaque TLV field type=%d, later value overwrites earlier", typ)
		}
		fields[typ] = data[off : off+sz]
		off += sz
	}
	if versioned {
		// The header's major version is the opaque data version; an entry of
		// that type beside the header does not count.
		fields[fieldOpaqueDataVersion] = data[opaqueMajorOffset : opaqueMajorOffset+1]
	}
	return fields, nil
}

// readFieldAsLittleEndian reverses the byte order and returns a hex string.
// Mirrors the Python reference: nvtrust read_field_as_little_endian.
func readFieldAsLittleEndian(data []byte) string {
	reversed := make([]byte, len(data))
	for i, b := range data {
		reversed[len(data)-1-i] = b
	}
	return hex.EncodeToString(reversed)
}

// parsePDISet splits raw bytes into a set of 8-byte hex-encoded PDIs,
// skipping zero entries (disabled links). When littleEndian is true, each
// 8-byte chunk is byte-reversed before hex encoding (matching the NVIDIA
// convention for GPU-reported switch PDIs).
func parsePDISet(raw []byte, count int, littleEndian bool) (map[string]struct{}, error) {
	need := count * pdiSize
	if len(raw) < need {
		return nil, fmt.Errorf("PDI data too short: %d < %d", len(raw), need)
	}
	set := make(map[string]struct{}, count)
	for i := 0; i < need; i += pdiSize {
		var s string
		if littleEndian {
			s = readFieldAsLittleEndian(raw[i : i+pdiSize])
		} else {
			s = hex.EncodeToString(raw[i : i+pdiSize])
		}
		if s == "0000000000000000" {
			continue
		}
		set[s] = struct{}{}
	}
	return set, nil
}

func setsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// validateTopology cross-checks GPU and switch SPDM reports to verify
// the fabric forms a correct gpuCount × switchCount mesh: every GPU
// must see the same set of switchCount switches (opaque field 22),
// every switch must report itself in that set and see the same gpuCount
// GPUs (opaque field 26).
func validateTopology(gpuReports, switchReports [][]byte, gpuCount, switchCount int) error {
	if len(gpuReports) != gpuCount {
		return fmt.Errorf("expected %d GPU reports, got %d", gpuCount, len(gpuReports))
	}
	if len(switchReports) != switchCount {
		return fmt.Errorf("expected %d switch reports, got %d", switchCount, len(switchReports))
	}

	// GPU side: every GPU must see exactly 4 unique switches, identical across all GPUs
	var expectedSwitches map[string]struct{}
	for i, report := range gpuReports {
		label := fmt.Sprintf("GPU[%d]", i)
		checkSPDMVersion(report, label)
		fields, err := parseSPDMOpaqueFields(report)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if i == 0 {
			checkOpaqueDataVersion(fields, label)
		}
		raw, ok := fields[fieldPDI]
		if !ok {
			return fmt.Errorf("%s: missing switch PDI field", label)
		}
		switchPDIs, err := parsePDISet(raw, len(raw)/pdiSize, true)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if len(switchPDIs) != switchCount {
			return fmt.Errorf("%s sees %d switches, expected %d", label, len(switchPDIs), switchCount)
		}
		if expectedSwitches == nil {
			expectedSwitches = switchPDIs
		} else if !setsEqual(expectedSwitches, switchPDIs) {
			return fmt.Errorf("%s switch set differs from GPU[0]", label)
		}
	}
	log.Printf("GPU topology OK: all %d GPUs see the same %d switches", gpuCount, switchCount)

	// Switch side: each switch's own PDI must be in the GPU-reported set,
	// each must appear exactly once, and each must see exactly gpuCount
	// unique GPUs, identical across all switches.
	var expectedGPUs map[string]struct{}
	seenSwitchPDIs := make(map[string]struct{}, switchCount)
	for i, report := range switchReports {
		label := fmt.Sprintf("switch[%d]", i)
		checkSPDMVersion(report, label)
		fields, err := parseSPDMOpaqueFields(report)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if i == 0 {
			checkOpaqueDataVersion(fields, label)
		}

		rawPDI, ok := fields[fieldPDI]
		if !ok {
			return fmt.Errorf("%s: missing device PDI field", label)
		}
		devicePDI := hex.EncodeToString(rawPDI)
		if _, ok := expectedSwitches[devicePDI]; !ok {
			return fmt.Errorf("%s PDI %s not in GPU-reported switch set", label, devicePDI)
		}
		if _, dup := seenSwitchPDIs[devicePDI]; dup {
			return fmt.Errorf("%s PDI %s already reported by another switch", label, devicePDI)
		}
		seenSwitchPDIs[devicePDI] = struct{}{}

		rawGPUs, ok := fields[fieldGPUPDIs]
		if !ok {
			return fmt.Errorf("%s: missing GPU PDI field", label)
		}
		gpuPDIs, err := parsePDISet(rawGPUs, gpuCount, false)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if len(gpuPDIs) != gpuCount {
			return fmt.Errorf("%s sees %d GPUs, expected %d", label, len(gpuPDIs), gpuCount)
		}
		if expectedGPUs == nil {
			expectedGPUs = gpuPDIs
		} else if !setsEqual(expectedGPUs, gpuPDIs) {
			return fmt.Errorf("%s GPU set differs from switch[0]", label)
		}
	}
	log.Printf("Switch topology OK: all %d switches see the same %d GPUs", switchCount, gpuCount)

	return nil
}
