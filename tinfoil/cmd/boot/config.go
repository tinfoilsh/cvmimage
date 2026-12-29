package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"

	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/device"
	"tinfoil/internal/kernelcmdline"
	"tinfoil/internal/runtimeconfig"
)

type Config = runtimeconfig.Config
type CVMNetworkConfig = runtimeconfig.CVMNetworkConfig
type NetworkSpec = runtimeconfig.NetworkSpec
type ModelSpec = runtimeconfig.ModelSpec
type Container = runtimeconfig.Container
type Healthcheck = runtimeconfig.Healthcheck

const maxGPUCount = 8
const maxDiskPayloadBytes = 1 << 20

func validateGPUCount(count int) error {
	if count < 0 || count > maxGPUCount {
		return fmt.Errorf("gpus must be between 0 and %d (got %d)", maxGPUCount, count)
	}
	return nil
}

func validateModelCount(count int) error {
	if count < 0 || count > device.MaxModelDisks {
		return fmt.Errorf("models must contain at most %d entries (got %d)", device.MaxModelDisks, count)
	}
	return nil
}

// loadConfig verifies the launch hash unless the kernel explicitly opts out of CC.
func loadConfig() (*Config, string, error) {
	cmdline, err := kernelcmdline.Read()
	if err != nil {
		return nil, "", err
	}
	configDiskPath, err := device.ConfigDisk()
	if err != nil {
		return nil, "", fmt.Errorf("finding config disk: %w", err)
	}
	config, actualHash, err := loadMeasuredConfig(configDiskPath, boot.ConfigPath, measuredConfigHash, cmdline.NonCC)
	if err != nil {
		return nil, "", err
	}

	endpoints, err := json.Marshal(runtimeconfig.ServiceEndpoints(config))
	if err != nil {
		return nil, "", err
	}
	if err := boot.WriteFileAtomic(boot.EgressEndpointsPath, endpoints, 0644); err != nil {
		return nil, "", fmt.Errorf("publish measured service endpoints: %w", err)
	}
	if err := loadExternalConfig(); err != nil {
		return nil, "", err
	}

	return config, actualHash, nil
}

// loadMeasuredConfig reads the config from its disk, checks the bytes against
// the hash the host committed to at launch unless nonCC, writes them to
// installPath and decodes them.
func loadMeasuredConfig(diskPath, installPath string, launchHash func() (string, error), nonCC bool) (*Config, string, error) {
	configData, err := readDiskPayload(diskPath, maxDiskPayloadBytes)
	if err != nil {
		return nil, "", fmt.Errorf("reading config disk: %w", err)
	}

	actualHash := sha256Hash(configData)
	if !nonCC {
		// Verify hash against the value the host committed to at launch
		expectedHash, err := launchHash()
		if err != nil {
			return nil, "", err
		}
		if !hexHashPattern.MatchString(expectedHash) {
			return nil, "", fmt.Errorf("invalid launch config hash: %s", expectedHash)
		}
		if expectedHash != actualHash { // Public values: no constant time comparison
			return nil, "", fmt.Errorf("config hash mismatch: expected %s, got %s", expectedHash, actualHash)
		}
		log.Printf("Config hash verified: %s", actualHash)
	} else {
		log.Println("Non-CC boot: config hash verification and hardware attestation are disabled")
	}

	// Write config to ramdisk
	if err := os.WriteFile(installPath, configData, 0644); err != nil {
		return nil, "", fmt.Errorf("writing config to ramdisk: %w", err)
	}

	config, _, err := runtimeconfig.DecodeMeasured(configData)
	if err != nil {
		return nil, "", err
	}
	if nonCC {
		config.ShimCfg.DummyAttestation = true
	}

	if err := validateGPUCount(config.GPUs); err != nil {
		return nil, "", err
	}
	if err := validateModelCount(len(config.Models)); err != nil {
		return nil, "", err
	}

	return config, actualHash, nil
}

func loadExternalConfig() error {
	externalDiskPath, err := device.ExternalConfigDisk()
	if err != nil {
		return fmt.Errorf("finding external config disk: %w", err)
	}

	data, err := readDiskPayload(externalDiskPath, maxDiskPayloadBytes)
	if err != nil {
		return fmt.Errorf("reading external config disk: %w", err)
	}
	if _, err := decodeExternalConfig(data); err != nil {
		return err
	}

	if err := os.WriteFile(boot.ExternalConfigPath, data, 0600); err != nil {
		return fmt.Errorf("writing external config: %w", err)
	}

	return nil
}

// externalConfigOrEmpty loads the external config, or returns an empty one
// when the disk is absent (bare dev launches without tinfoild metadata).
func externalConfigOrEmpty() *shimconfig.ExternalConfig {
	config, err := getExternalConfig()
	if err != nil {
		log.Printf("Warning: external config not available, using defaults: %v", err)
		return &shimconfig.ExternalConfig{}
	}
	return config
}

func getExternalConfig() (*shimconfig.ExternalConfig, error) {
	data, err := os.ReadFile(boot.ExternalConfigPath)
	if err != nil {
		return nil, fmt.Errorf("reading external config: %w", err)
	}

	return decodeExternalConfig(data)
}

func decodeExternalConfig(data []byte) (*shimconfig.ExternalConfig, error) {
	config, err := shimconfig.DecodeExternal(data)
	if err != nil {
		return nil, fmt.Errorf("parsing external config: %w", err)
	}
	return config, nil
}

// readDiskPayload reads a NUL-padded config disk without reading its full
// capacity into memory. Embedded non-NUL bytes after padding are rejected.
func readDiskPayload(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if padding := bytes.IndexByte(data, 0); padding >= 0 {
		for _, value := range data[padding:] {
			if value != 0 {
				return nil, fmt.Errorf("%s contains data after NUL padding", path)
			}
		}
		return data[:padding], nil
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s payload exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}
