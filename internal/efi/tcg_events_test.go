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

package efi_test

import (
	"errors"
	"io"

	efi "github.com/canonical/go-efilib"
	"github.com/canonical/go-tpm2"
	"github.com/canonical/tcglog-parser"
	. "github.com/snapcore/secboot/internal/efi"
	"github.com/snapcore/secboot/internal/efitest"
	"github.com/snapcore/secboot/internal/testutil"

	. "gopkg.in/check.v1"
)

type tcgEventsSuite struct{}

var _ = Suite(&tcgEventsSuite{})

func (*tcgEventsSuite) TestIsVendorEventType(c *C) {
	for _, params := range []struct {
		t        tcglog.EventType
		expected bool
	}{
		{t: tcglog.EventTypeSCRTMContents, expected: false},
		{t: tcglog.EventTypeEFIVariableDriverConfig, expected: false},
		{t: 0x00007011, expected: false},
		{t: 0x80008412, expected: false},
		{t: 0x00008401, expected: true},
		{t: 0x80010000, expected: true},
	} {
		c.Check(IsVendorEventType(params.t), Equals, params.expected, Commentf("%x", params.t))
	}
}

type invalidEventData struct {
	err error
}

func (e *invalidEventData) String() string        { return "invalid event data: " + e.err.Error() }
func (*invalidEventData) Bytes() []byte           { return nil }
func (*invalidEventData) Write(w io.Writer) error { return errors.New("not supported") }
func (e *invalidEventData) Error() string         { return e.err.Error() }

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeYes(c *C) {
	yes, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{
		EventType: tcglog.EventTypeEFIBootServicesDriver,
		Data: &tcglog.EFIImageLoadEvent{
			DevicePath: efi.DevicePath{
				efi.FWVolDevicePathNode(efi.MakeGUID(0xf0d99c58, 0x3e06, 0x430c, 0x8d02, [...]uint8{0x9a, 0xb8, 0x8b, 0xa1, 0x61, 0x20})),
				efi.FWFileDevicePathNode(efi.MakeGUID(0x0c2c4003, 0x6551, 0x4eea, 0xb006, [...]uint8{0x0f, 0xec, 0xb4, 0xbb, 0x30, 0x0b})),
			},
		},
	})
	c.Check(err, IsNil)
	c.Check(yes, testutil.IsTrue)
}

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeNo(c *C) {
	yes, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{
		EventType: tcglog.EventTypeEFIBootServicesDriver,
		Data: &tcglog.EFIImageLoadEvent{
			DevicePath: efi.DevicePath{
				&efi.ACPIDevicePathNode{
					HID: 0x0a0341d0,
					UID: 0x0,
				},
				&efi.PCIDevicePathNode{
					Function: 0x1c,
					Device:   0x2,
				},
				&efi.PCIDevicePathNode{
					Function: 0x0,
					Device:   0x0,
				},
				&efi.MediaRelOffsetRangeDevicePathNode{
					StartingOffset: 0x38,
					EndingOffset:   0x11dff,
				},
			},
		},
	})
	c.Check(err, IsNil)
	c.Check(yes, testutil.IsFalse)
}

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeYesRuntimeDriver(c *C) {
	yes, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{
		EventType: tcglog.EventTypeEFIRuntimeServicesDriver,
		Data: &tcglog.EFIImageLoadEvent{
			DevicePath: efi.DevicePath{
				efi.FWVolDevicePathNode(efi.MakeGUID(0xf0d99c58, 0x3e06, 0x430c, 0x8d02, [...]uint8{0x9a, 0xb8, 0x8b, 0xa1, 0x61, 0x20})),
				efi.FWFileDevicePathNode(efi.MakeGUID(0x0c2c4003, 0x6551, 0x4eea, 0xb006, [...]uint8{0x0f, 0xec, 0xb4, 0xbb, 0x30, 0x0b})),
			},
		},
	})
	c.Check(err, IsNil)
	c.Check(yes, testutil.IsTrue)
}

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeErrInvalidEventType(c *C) {
	_, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{EventType: tcglog.EventTypeSeparator})
	c.Check(err, ErrorMatches, `unexpected event type EV_SEPARATOR`)
}

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeErrInvalidEventData(c *C) {
	_, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{
		EventType: tcglog.EventTypeEFIBootServicesDriver,
		Data:      &invalidEventData{errors.New("some error")},
	})
	c.Check(err, ErrorMatches, `event has invalid event data: some error`)
}

func (s *tcgEventsSuite) TestIsLaunchedFromFirmwareVolumeErrEmptyPath(c *C) {
	_, err := IsLaunchedFromFirmwareVolume(&tcglog.Event{
		EventType: tcglog.EventTypeEFIBootServicesDriver,
		Data:      &tcglog.EFIImageLoadEvent{},
	})
	c.Check(err, ErrorMatches, `empty device path`)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchNone(c *C) {
	log := efitest.NewLog(c, &efitest.LogOptions{Algorithms: []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256}})
	launch := FindPreOSBootOptionLaunch(log)
	c.Check(launch, IsNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchNilLog(c *C) {
	launch := FindPreOSBootOptionLaunch(nil)
	c.Check(launch, IsNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchSysPrepApp(c *C) {
	// A pre-OS launch that isn't the boot option image is not detected.
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:              []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256},
		IncludeSysPrepAppLaunch: true,
	})
	launch := FindPreOSBootOptionLaunch(log)
	c.Check(launch, IsNil)
}

func (s *tcgEventsSuite) checkPreOSBootOptionLaunch(c *C, log *tcglog.Log, launch *PreOSBootOptionLaunch) {
	c.Assert(launch, NotNil)
	ev := log.Events[launch.Index]
	c.Check(ev.PCRIndex, Equals, BootManagerCodePCR)
	c.Check(ev.EventType, Equals, tcglog.EventTypeEFIBootServicesApplication)

	// The next PCR4 events are the EV_EFI_ACTION event and then the EV_SEPARATOR.
	var next []tcglog.EventType
	for _, e := range log.Events[launch.Index+1:] {
		if e.PCRIndex != BootManagerCodePCR {
			continue
		}
		next = append(next, e.EventType)
		if len(next) == 3 {
			break
		}
	}
	c.Check(next, DeepEquals, []tcglog.EventType{tcglog.EventTypeEFIAction, tcglog.EventTypeSeparator, tcglog.EventTypeEFIBootServicesApplication})
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunch(c *C) {
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:            []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256, tpm2.HashAlgorithmSHA1},
		PreOSBootOptionLaunch: true,
	})
	launch := FindPreOSBootOptionLaunch(log)
	s.checkPreOSBootOptionLaunch(c, log, launch)
	c.Assert(launch.VerificationEvent, NotNil)
	c.Check(launch.VerificationEvent.PCRIndex, Equals, SecureBootPolicyPCR)
	c.Check(launch.VerificationEvent.EventType, Equals, tcglog.EventTypeEFIVariableAuthority)
	c.Check(launch.VerificationEvent.Data.(*tcglog.EFIVariableData).UnicodeName, Equals, "db")
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchWithAbsolute(c *C) {
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:                        []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256},
		PreOSBootOptionLaunch:             true,
		IncludeOSPresentFirmwareAppLaunch: efi.MakeGUID(0x821aca26, 0x29ea, 0x4993, 0x839f, [...]byte{0x59, 0x7f, 0xc0, 0x21, 0x70, 0x8d}),
	})
	launch := FindPreOSBootOptionLaunch(log)
	c.Assert(launch, NotNil)
	c.Check(log.Events[launch.Index].EventType, Equals, tcglog.EventTypeEFIBootServicesApplication)
	c.Check(launch.VerificationEvent, NotNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchSecureBootSeparatorAfterPreOS(c *C) {
	// If the EV_SEPARATOR in PCR7 is measured as part of the transition to OS-present, the
	// verification event is before it and isn't associated with the launch.
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:               []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256},
		PreOSBootOptionLaunch:    true,
		SecureBootSeparatorOrder: efitest.SecureBootSeparatorAfterPreOS,
	})
	launch := FindPreOSBootOptionLaunch(log)
	s.checkPreOSBootOptionLaunch(c, log, launch)
	c.Check(launch.VerificationEvent, IsNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchDigestMismatch(c *C) {
	// The launch is not detected if the digests don't match the initial boot loader.
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:            []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256, tpm2.HashAlgorithmSHA1},
		PreOSBootOptionLaunch: true,
	})
	launch := FindPreOSBootOptionLaunch(log)
	c.Assert(launch, NotNil)
	ev := *log.Events[launch.Index]
	ev.Digests = tcglog.DigestMap{
		tpm2.HashAlgorithmSHA256: ev.Digests[tpm2.HashAlgorithmSHA256],
		tpm2.HashAlgorithmSHA1:   make(tpm2.Digest, tpm2.HashAlgorithmSHA1.Size()),
	}
	log.Events[launch.Index] = &ev

	launch = FindPreOSBootOptionLaunch(log)
	c.Check(launch, IsNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchPCR7EventBeforeTransition(c *C) {
	// If there is another PCR7 event after the launch and before the transition to
	// OS-present, the verification event isn't associated with the launch because
	// predicting it later would change the order of the PCR7 measurements.
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:            []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256},
		PreOSBootOptionLaunch: true,
	})
	launch := FindPreOSBootOptionLaunch(log)
	c.Assert(launch, NotNil)
	c.Assert(launch.VerificationEvent, NotNil)

	vendorEvent := &tcglog.Event{
		PCRIndex:  SecureBootPolicyPCR,
		EventType: 0x8041,
		Digests:   tcglog.DigestMap{tpm2.HashAlgorithmSHA256: make(tpm2.Digest, tpm2.HashAlgorithmSHA256.Size())},
		Data:      tcglog.OpaqueEventData{}}
	var events []*tcglog.Event
	for i, ev := range log.Events {
		events = append(events, ev)
		if i == launch.Index {
			events = append(events, vendorEvent)
		}
	}
	log.Events = events

	launch = FindPreOSBootOptionLaunch(log)
	s.checkPreOSBootOptionLaunch(c, log, launch)
	c.Check(launch.VerificationEvent, IsNil)
}

func (s *tcgEventsSuite) TestFindPreOSBootOptionLaunchInvalidOSPresentEvent(c *C) {
	// An OS-present launch that can't be decoded results in no detection rather than
	// an error, so that it doesn't affect anything other than the PCR4 checks, which
	// report it themselves.
	log := efitest.NewLog(c, &efitest.LogOptions{
		Algorithms:            []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256},
		PreOSBootOptionLaunch: true,
	})
	launch := FindPreOSBootOptionLaunch(log)
	c.Assert(launch, NotNil)

	seenSeparator := false
	for _, ev := range log.Events {
		if ev.PCRIndex != BootManagerCodePCR {
			continue
		}
		if ev.EventType == tcglog.EventTypeSeparator {
			seenSeparator = true
			continue
		}
		if seenSeparator && ev.EventType == tcglog.EventTypeEFIBootServicesApplication {
			ev.Data = &tcglog.EFIImageLoadEvent{}
			break
		}
	}
	c.Check(FindPreOSBootOptionLaunch(log), IsNil)
}
