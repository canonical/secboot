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

package efi

import (
	"bytes"
	"errors"
	"fmt"
	"unicode/utf16"

	efi "github.com/canonical/go-efilib"
	"github.com/canonical/tcglog-parser"
)

// IsVendorEventType indicates whether the supplied event type is vendor
// defined. Officially, this applies to any event type that is not within the
// range of TCG reserved types (0x00000000-0x0000ffff and 0x80000000-0x8000ffff),
// however, this also considers event types between 0x00008000-0x0000ffff to be
// vendor defined because AMD firmware is using these and it's unlikely that
// these types are going to be used by the TCG.
func IsVendorEventType(t tcglog.EventType) bool {
	switch {
	case t&0x80000000 > 0:
		return t > 0x8000ffff
	default:
		return t > 0x7fff
	}
}

// IsLaunchedFromFirmwareVolume indicates that the supplied event is associated
// with an image launch from a firmware volume.
func IsLaunchedFromFirmwareVolume(ev *tcglog.Event) (yes bool, err error) {
	// The caller should check this.
	switch ev.EventType {
	case tcglog.EventTypeEFIBootServicesDriver, tcglog.EventTypeEFIRuntimeServicesDriver, tcglog.EventTypeEFIBootServicesApplication:
		// ok
	default:
		return false, fmt.Errorf("unexpected event type %v", ev.EventType)
	}

	data, ok := ev.Data.(*tcglog.EFIImageLoadEvent)
	if !ok {
		return false, fmt.Errorf("event has invalid event data: %w", ev.Data.(error))
	}

	if len(data.DevicePath) == 0 {
		return false, errors.New("empty device path")
	}

	return data.DevicePath[0].CompoundType() == efi.DevicePathNodeFwVolType, nil
}

// bootGuardSCRTMDriverConfigEventData is the event data of an
// EV_EFI_VARIABLE_DRIVER_CONFIG event that some firmware (eg, Dell Precision
// 5820 Tower, BIOS 2.53.0) measures to PCR7 before the secure boot
// configuration. It is the NULL terminated UTF-16LE string "Boot Guard Measured
// S-CRTM" rather than a UEFI_VARIABLE_DATA structure. The measured digest is not
// a digest of this data.
var bootGuardSCRTMDriverConfigEventData = func() []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune("Boot Guard Measured S-CRTM\x00")) {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}()

// IsBootGuardSCRTMDriverConfigEvent indicates whether the supplied event is the
// non-standard Boot Guard EV_EFI_VARIABLE_DRIVER_CONFIG event in PCR7 described
// above. The event must be in PCR7, must have failed to decode as
// UEFI_VARIABLE_DATA, and its data must be exactly the expected string.
//
// The digest of this event can't be predicted from its data, so profile
// generation has to copy the measured digest from the log, which is what already
// happens for vendor defined events. Callers should only permit it before the
// secure boot configuration.
func IsBootGuardSCRTMDriverConfigEvent(ev *tcglog.Event) bool {
	if ev.PCRIndex != SecureBootPolicyPCR || ev.EventType != tcglog.EventTypeEFIVariableDriverConfig {
		return false
	}
	if _, isErr := ev.Data.(error); !isErr {
		// This decoded as a valid UEFI_VARIABLE_DATA, so it's a real variable measurement.
		return false
	}
	return bytes.Equal(ev.Data.Bytes(), bootGuardSCRTMDriverConfigEventData)
}
