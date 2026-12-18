// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2025-2026 Canonical Ltd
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

import "errors"

type (
	hfsts1Csme18 uint32
	hfsts2Csme18 uint32
	hfsts3Csme18 uint32
	hfsts4Csme18 uint32
	hfsts5Csme18 uint32
	hfsts6Csme18 uint32

	hfstsRegistersCsme18 struct {
		Hfsts1 hfsts1Csme18
		Hfsts2 hfsts2Csme18
		Hfsts3 hfsts3Csme18
		Hfsts4 hfsts4Csme18
		Hfsts5 hfsts5Csme18
		Hfsts6 hfsts6Csme18
	}
)

func (reg hfsts5Csme18) btgProfile() btgProfile {
	return btgProfile(reg & hfsts5Csme18BtgProfile >> 18)
}

const (
	// hfsts1Csme18SPIProtectionMode is HFSTS1 bit 4. It is set if the SPI flash
	// descriptor is unprotected. On CSME 11 to 15 the same bit meant "manufacturing
	// mode", see hfsts1Csme11MfgMode.
	hfsts1Csme18SPIProtectionMode hfsts1Csme18 = 1 << 4

	hfsts5Csme18BtgProfileValid hfsts5Csme18 = 1 << 1

	hfsts6Csme18MfgLock    hfsts6Csme18 = 1 << 21
	hfsts6Csme18FPFSOCLock hfsts6Csme18 = 1 << 30

	// hfsts5Csme18BtgProfile is the bitmask for the BootGuard profile.
	// fwupd defines this as 0xe0000, but I think this is off by one bit.
	// I see a profile value of 5 on my XPS16 (which is what I expect) if
	// the field is shifted left by 1 bit. Fwupd's definition of HFSTS5
	// only has 31 bits, which suggests that there is a field missing from
	// its definition.
	hfsts5Csme18BtgProfile hfsts5Csme18 = 0x1c0000
)

func toHfstsRegistersCsme18(regs hfstsRegisters) hfstsRegistersCsme18 {
	return hfstsRegistersCsme18{
		Hfsts1: (hfsts1Csme18)(regs.Hfsts1),
		Hfsts2: (hfsts2Csme18)(regs.Hfsts2),
		Hfsts3: (hfsts3Csme18)(regs.Hfsts3),
		Hfsts4: (hfsts4Csme18)(regs.Hfsts4),
		Hfsts5: (hfsts5Csme18)(regs.Hfsts5),
		Hfsts6: (hfsts6Csme18)(regs.Hfsts6),
	}
}

// isInManufacturingModeCSME18 returns true if the system appears to be in manufacturing mode.
// If skipMfgLockCheck is true, the HFSTS6 manufacturing variables lock bit isn't checked.
func isInManufacturingModeCSME18(regs hfstsRegistersCsme18, skipMfgLockCheck bool) bool {
	// These checks are the same as for CSME 11 onwards, see isInManufacturingModeCSME11,
	// including the rationale for skipMfgLockCheck.
	if regs.Hfsts1&hfsts1Csme18SPIProtectionMode > 0 {
		return true
	}
	if !skipMfgLockCheck {
		if regs.Hfsts6&hfsts6Csme18MfgLock == 0 {
			return true
		}
	}
	if regs.Hfsts6&hfsts6Csme18FPFSOCLock == 0 {
		return true
	}
	return false
}

// checkHostSecurityIntelBootGuardCSME18 checks the BootGuard configuration CSME versions 18 onwards.
// See isInManufacturingModeCSME11 for the meaning of skipMfgLockCheck.
func checkHostSecurityIntelBootGuardCSME18(regs hfstsRegistersCsme18, skipMfgLockCheck bool) error {
	// These checks are based on the HSI checks performed in the pci-mei
	// plugin in fwupd.

	// Make sure that the system is not in manufacturing mode.
	if isInManufacturingModeCSME18(regs, skipMfgLockCheck) {
		return &NoHardwareRootOfTrustError{errors.New("system is in manufacturing mode")}
	}

	// Check that the BootGuard profile is valid. I think that's what this
	// is checking - fwupd's definition of this bit is just called "valid".
	// This bit does exist for CSME #11, but the definition in slimbootloader
	// suggests that it indicates that the error status code and result status
	// code in bits 7:2 are valid. This bit is set of my XPS16 with CSME #18
	// and unset on my older XPS15.
	if regs.Hfsts5&hfsts5Csme18BtgProfileValid == 0 {
		return &NoHardwareRootOfTrustError{errors.New("invalid BootGuard profile")}
	}

	// Check the BootGuard profile.
	switch regs.Hfsts5.btgProfile() {
	case btgProfileFVE, btgProfileFVME:
		// We require verified boot, so the 2 profiles with forced
		// verification are ok.
	default:
		return &NoHardwareRootOfTrustError{errors.New("unsupported BootGuard profile")}
	}

	// Everything is ok
	return nil
}
