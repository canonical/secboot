// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2024-2026 Canonical Ltd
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
	. "gopkg.in/check.v1"

	. "github.com/snapcore/secboot/efi/preinstall"
)

type hostSecurityIntelCsme18Suite struct{}

var _ = Suite(&hostSecurityIntelCsme18Suite{})

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18GoodFVMEProfile(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, IsNil)
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18GoodFVEProfile(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F21F03,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, IsNil)
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrNoSPIProtection(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000255,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: system is in manufacturing mode`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrFPFsNotLocked(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x00200000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: system is in manufacturing mode`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrNoManufLock(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x40000000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: system is in manufacturing mode`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18GoodNoManufLockSkipped(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x40000000,
	}, true)
	c.Check(err, IsNil)
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrFPFsNotLockedNoManufLockSkipped(c *C) {
	// Skipping the HFSTS6 bit 21 check must not weaken the FPF SOC lock check.
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x00000000,
	}, true)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: system is in manufacturing mode`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrNoSPIProtectionNoManufLockSkipped(c *C) {
	// Skipping the HFSTS6 bit 21 check must not weaken the HFSTS1 bit 4 check.
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000255,
		Hfsts5: 0x02F61F03,
		Hfsts6: 0x40000000,
	}, true)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: system is in manufacturing mode`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrInvalidProfile(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02F61F01,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: invalid BootGuard profile`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrUnsupportedNoFVMEProfile(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02E21F03,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: unsupported BootGuard profile`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}

func (*hostSecurityIntelCsme18Suite) TestCheckHostSecurityIntelBootGuardCSME18ErrUnsupportedVMProfile(c *C) {
	err := CheckHostSecurityIntelBootGuardCSME18(HfstsRegistersCsme18{
		Hfsts1: 0x94000245,
		Hfsts5: 0x02EE1F03,
		Hfsts6: 0x40200000,
	}, false)
	c.Check(err, ErrorMatches, `no hardware root-of-trust properly configured: unsupported BootGuard profile`)
	c.Check(err, FitsTypeOf, &NoHardwareRootOfTrustError{})
}
