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

package preinstall_test

import (
	. "github.com/snapcore/secboot/efi/preinstall"
	"github.com/snapcore/secboot/internal/efitest"
	. "gopkg.in/check.v1"
)

type platformVendorSuite struct{}

var _ = Suite(&platformVendorSuite{})

func (s *platformVendorSuite) mockDMIEnv(attrs map[string][]byte) *efitest.MockHostEnvironment {
	device := efitest.NewMockSysfsDevice("/sys/devices/virtual/dmi/id", map[string]string{"MODALIAS": "dmi:"}, "dmi", attrs, nil)
	return efitest.NewMockHostEnvironmentWithOpts(efitest.WithSysfsDevices(device))
}

func (s *platformVendorSuite) TestIsLenovoPlatform(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor":  []byte("LENOVO\n"),
		"bios_vendor": []byte("LENOVO\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, true)
}

func (s *platformVendorSuite) TestIsLenovoPlatformCaseInsensitive(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor":  []byte("Lenovo\n"),
		"bios_vendor": []byte("lenovo\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, true)
}

func (s *platformVendorSuite) TestIsLenovoPlatformOtherSystemVendor(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor":  []byte("Dell Inc.\n"),
		"bios_vendor": []byte("LENOVO\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformOtherBIOSVendor(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor":  []byte("LENOVO\n"),
		"bios_vendor": []byte("American Megatrends International, LLC.\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformVendorSubstringNotMatched(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor":  []byte("LENOVO\n"),
		"bios_vendor": []byte("NOT LENOVO\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformMissingSystemVendor(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"bios_vendor": []byte("LENOVO\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformMissingBIOSVendor(c *C) {
	env := s.mockDMIEnv(map[string][]byte{
		"sys_vendor": []byte("LENOVO\n"),
	})

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformNoDMIDevice(c *C) {
	// Other devices exist, but no device is in the dmi subsystem.
	device := efitest.NewMockSysfsDevice("/sys/devices/pci0000:00/0000:00:16.0", map[string]string{"PCI_CLASS": "78000"}, "pci", map[string][]byte{
		"sys_vendor":  []byte("LENOVO\n"),
		"bios_vendor": []byte("LENOVO\n"),
	}, nil)
	env := efitest.NewMockHostEnvironmentWithOpts(efitest.WithSysfsDevices(device))

	lenovo, err := IsLenovoPlatform(env)
	c.Check(err, IsNil)
	c.Check(lenovo, Equals, false)
}

func (s *platformVendorSuite) TestIsLenovoPlatformMultipleDMIDevices(c *C) {
	attrs := map[string][]byte{
		"sys_vendor":  []byte("LENOVO\n"),
		"bios_vendor": []byte("LENOVO\n"),
	}
	env := efitest.NewMockHostEnvironmentWithOpts(efitest.WithSysfsDevices(
		efitest.NewMockSysfsDevice("/sys/devices/virtual/dmi/id", nil, "dmi", attrs, nil),
		efitest.NewMockSysfsDevice("/sys/devices/virtual/dmi/id2", nil, "dmi", attrs, nil),
	))

	_, err := IsLenovoPlatform(env)
	c.Check(err, ErrorMatches, `unexpected number of devices for dmi subsystem: 2`)
}

func (s *platformVendorSuite) TestIsLenovoPlatformEnumerateDevicesError(c *C) {
	// With no WithSysfsDevices option, the mock's EnumerateDevices returns an error.
	env := efitest.NewMockHostEnvironmentWithOpts()

	_, err := IsLenovoPlatform(env)
	c.Check(err, ErrorMatches, `cannot enumerate devices for dmi subsystem: nil devices`)
}
