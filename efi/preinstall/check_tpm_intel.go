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

package preinstall

import (
	"errors"
	"fmt"

	internal_efi "github.com/snapcore/secboot/internal/efi"
)

func isTPMDiscreteFromIntelBootGuard(env internal_efi.HostEnvironmentAMD64) (bool, error) {
	status, err := readIntelBootGuardStatus(env)
	switch {
	case errors.Is(err, internal_efi.ErrNoKernelMSRSupport):
		return false, MissingKernelModuleError("msr")
	case err != nil:
		return false, fmt.Errorf("cannot read BootGuard status MSR: %w", err)
	}

	switch status.tpmStatus() {
	case bootGuardTPMStatusNone:
		// The TPM type field is only populated by the BootGuard startup ACM,
		// and only if BootGuard is configured to use the TPM. On systems where
		// BootGuard is not provisioned the ACM doesn't run and this field is
		// zero, and on systems with a verified-boot-only profile it can be zero
		// too. By the time we get here, a working TPM2 device has already been
		// opened and checked, so a zero value here can't mean that there is no
		// TPM - it only means that we can't determine whether it is discrete.
		return false, errTPMDiscretenessUnknown
	case bootGuardTPMStatus12:
		// System has an unsupported TPM 1.2 device
		return false, ErrNoTPM2Device
	case bootGuardTPMStatus2:
		// System has a discrete TPM 2.0 device
		return true, nil
	case bootGuardTPMStatusPTT:
		// System has a PTT firmware TPM
		return false, nil
	default:
		panic("executing unreachable code")
	}
}
