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

// PreOSBootOptionLaunch describes a pre-OS launch of the image associated with
// the boot option that is about to be booted. See FindPreOSBootOptionLaunch.
type PreOSBootOptionLaunch struct {
	// Index is the index in the log of the pre-OS EV_EFI_BOOT_SERVICES_APPLICATION
	// event in PCR4.
	Index int

	// VerificationEvent is the EV_EFI_VARIABLE_AUTHORITY event in PCR7 that is
	// associated with the verification of the image when it is loaded before the
	// transition to OS-present, if it can be identified. This will be nil if the
	// image was verified by an authority that was already measured, or if the event
	// cannot be unambiguously associated with this launch (eg, if the EV_SEPARATOR
	// in PCR7 is measured as part of the transition to OS-present). In the latter
	// case, the event is copied from the log like any other pre-OS verification
	// event, so a PCR7 profile will only remain valid for initial boot loaders that
	// are verified by the same authority as the current one.
	VerificationEvent *tcglog.Event
}

func isImageLoadEventType(t tcglog.EventType) bool {
	switch t {
	case tcglog.EventTypeEFIBootServicesDriver, tcglog.EventTypeEFIRuntimeServicesDriver, tcglog.EventTypeEFIBootServicesApplication:
		return true
	default:
		return false
	}
}

func imageLoadEventsMatch(algs tcglog.AlgorithmIdList, a, b *tcglog.Event) bool {
	aData, ok := a.Data.(*tcglog.EFIImageLoadEvent)
	if !ok {
		return false
	}
	bData, ok := b.Data.(*tcglog.EFIImageLoadEvent)
	if !ok {
		return false
	}
	if len(aData.DevicePath) == 0 || aData.DevicePath.Matches(bData.DevicePath) != efi.DevicePathFullMatch {
		return false
	}
	for _, alg := range algs {
		if !bytes.Equal(a.Digests[alg], b.Digests[alg]) {
			return false
		}
	}
	return true
}

// FindPreOSBootOptionLaunch detects firmware that loads the image associated with
// the boot option that is about to be booted (and therefore measures it to PCR4)
// before signalling ReadyToBoot, which is when the transition from pre-OS to
// OS-present occurs and the EV_SEPARATOR events are measured to PCRs 0-6. The image
// is then measured again after the transition. This happens on Insyde firmware
// (eg, Framework Laptop 13 Pro BIOS 03.04, but not 03.02) where the boot manager
// performs a trial LoadImage of the boot option before booting it, in order to
// display a prompt if it would be rejected by the secure boot policy. The trial
// load is verified and measured like any other image load, and the log looks like
// this:
//
//	PCR7 EV_EFI_VARIABLE_AUTHORITY        <authority for the boot option image>
//	PCR4 EV_EFI_BOOT_SERVICES_APPLICATION <boot option image>
//	PCR4 EV_EFI_ACTION                    "Calling EFI Application from Boot Option"
//	PCR0-6 EV_SEPARATOR
//	PCR4 EV_EFI_BOOT_SERVICES_APPLICATION <boot option image>
//
// A pre-OS EV_EFI_BOOT_SERVICES_APPLICATION event in PCR4 is considered to be a
// launch of this type if it is the last pre-OS PCR4 event other than an optional
// EV_EFI_ACTION "Calling EFI Application from Boot Option" event, and its device path
// and digests are identical to those of the first OS-present
// EV_EFI_BOOT_SERVICES_APPLICATION event in PCR4 that isn't associated with Absolute,
// which is the launch of the initial boot loader.
//
// Profiles generated from a log containing a launch of this type only remain valid
// for as long as the firmware keeps performing it. If it stops (eg, because the
// trial load is disabled in the firmware settings or removed by a firmware update),
// the PCR4 value changes in the same way as it would for any other firmware change
// to the sequence of pre-OS measurements.
//
// This returns nil if the log doesn't contain a launch of this type, or if the
// log can't be interpreted well enough to tell. In the latter case, the preinstall
// checks will report the problem.
func FindPreOSBootOptionLaunch(log *tcglog.Log) *PreOSBootOptionLaunch {
	if log == nil {
		return nil
	}
	events := log.Events

	var (
		candidate         = -1    // index of the candidate pre-OS EV_EFI_BOOT_SERVICES_APPLICATION event in PCR4
		separator         = -1    // index of the EV_SEPARATOR event in PCR4
		firstOSSeparator  = -1    // index of the first EV_SEPARATOR event in PCRs 0-6
		seenCallingAction = false // whether we've seen the "Calling EFI Application from Boot Option" event
	)
FindCandidate:
	for i, ev := range events {
		if ev.EventType == tcglog.EventTypeSeparator && ev.PCRIndex < SecureBootPolicyPCR && firstOSSeparator < 0 {
			firstOSSeparator = i
		}
		if ev.PCRIndex != BootManagerCodePCR {
			continue
		}

		switch {
		case ev.EventType == tcglog.EventTypeSeparator:
			separator = i
			break FindCandidate
		case ev.EventType == tcglog.EventTypeEFIBootServicesApplication && !seenCallingAction:
			candidate = i
		case ev.EventType == tcglog.EventTypeEFIAction && ev.Data == tcglog.EFICallingEFIApplicationEvent && !seenCallingAction:
			seenCallingAction = true
		default:
			// Anything else, including an image launch after the "Calling EFI
			// Application from Boot Option" event, means that any earlier launch
			// isn't the last pre-OS event.
			candidate = -1
		}
	}
	if candidate < 0 || separator < 0 {
		return nil
	}

	// Find the launch of the initial boot loader.
	var ibl *tcglog.Event
	for _, ev := range events[separator+1:] {
		if ev.PCRIndex != BootManagerCodePCR {
			continue
		}
		if ev.EventType != tcglog.EventTypeEFIBootServicesApplication {
			return nil
		}
		isAbsolute, err := IsAbsoluteAgentLaunch(ev)
		if err != nil {
			return nil
		}
		if isAbsolute {
			continue
		}
		ibl = ev
		break
	}
	if ibl == nil || !imageLoadEventsMatch(log.Algorithms, events[candidate], ibl) {
		return nil
	}

	result := &PreOSBootOptionLaunch{Index: candidate}

	// Look for the verification event associated with the pre-OS launch. This is
	// measured to PCR7 before the image digest is measured to PCR4, and after any
	// previous image load or other secure boot measurement. Only associate an event
	// if there is exactly one, if it is measured after the EV_SEPARATOR in PCR7, and
	// if it is the last PCR7 event before the transition to OS-present. This makes it
	// possible to predict it from the image rather than copying it from the log
	// without changing the order of the other PCR7 measurements.
	if firstOSSeparator < 0 || candidate > firstOSSeparator {
		return result
	}
	var verification []int
FindVerification:
	for i := candidate - 1; i >= 0; i-- {
		ev := events[i]
		switch {
		case ev.PCRIndex == SecureBootPolicyPCR && ev.EventType == tcglog.EventTypeEFIVariableAuthority:
			verification = append(verification, i)
		case ev.PCRIndex == SecureBootPolicyPCR && ev.EventType == tcglog.EventTypeSeparator:
			// The verification events must be after this.
			break FindVerification
		case ev.PCRIndex == SecureBootPolicyPCR, ev.PCRIndex == BootManagerCodePCR, isImageLoadEventType(ev.EventType):
			// Something else that might be associated with the verification events.
			verification = nil
			break FindVerification
		}
		if i == 0 {
			// We didn't find the EV_SEPARATOR in PCR7.
			verification = nil
		}
	}
	if len(verification) != 1 {
		return result
	}
	for _, ev := range events[verification[0]+1 : firstOSSeparator] {
		if ev.PCRIndex == SecureBootPolicyPCR {
			return result
		}
	}
	result.VerificationEvent = events[verification[0]]
	return result
}
