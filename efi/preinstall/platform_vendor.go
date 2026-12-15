// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2026 Canonical Ltd
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package preinstall

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pilebones/go-udev/netlink"
	internal_efi "github.com/snapcore/secboot/internal/efi"
)

// readDMIAttribute reads the specified attribute from the supplied DMI device, which are
// derived from the SMBIOS tables that the firmware provides to the kernel. It returns an
// empty string if the attribute doesn't exist.
func readDMIAttribute(device internal_efi.SysfsDevice, attr string) (string, error) {
	r, err := device.AttributeReader(attr)
	switch {
	case errors.Is(err, internal_efi.ErrNoDeviceAttribute):
		return "", nil
	case err != nil:
		return "", err
	}
	defer r.Close()

	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// readDMIVendors returns the system vendor (SMBIOS type 1) and the BIOS vendor (SMBIOS
// type 0). Either is an empty string if the DMI information isn't available.
func readDMIVendors(env internal_efi.HostEnvironment) (sysVendor, biosVendor string, err error) {
	devices, err := env.EnumerateDevices(&netlink.RuleDefinition{
		Env: map[string]string{
			"SUBSYSTEM": "^dmi$",
		},
	})
	if err != nil {
		return "", "", fmt.Errorf("cannot enumerate devices for dmi subsystem: %w", err)
	}

	switch len(devices) {
	case 0:
		// There is no DMI information.
		return "", "", nil
	case 1:
		// This should be /sys/devices/virtual/dmi/id.
	default:
		return "", "", fmt.Errorf("unexpected number of devices for dmi subsystem: %d", len(devices))
	}
	device := devices[0]

	sysVendor, err = readDMIAttribute(device, "sys_vendor")
	if err != nil {
		return "", "", fmt.Errorf("cannot read sys_vendor from %s: %w", device.Path(), err)
	}
	biosVendor, err = readDMIAttribute(device, "bios_vendor")
	if err != nil {
		return "", "", fmt.Errorf("cannot read bios_vendor from %s: %w", device.Path(), err)
	}
	return sysVendor, biosVendor, nil
}

// isLenovoPlatform returns true if the system vendor and the BIOS vendor are both "LENOVO",
// compared case-insensitively. It returns false if the DMI information isn't available.
func isLenovoPlatform(env internal_efi.HostEnvironment) (bool, error) {
	sysVendor, biosVendor, err := readDMIVendors(env)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(sysVendor, "LENOVO") && strings.EqualFold(biosVendor, "LENOVO"), nil
}
