// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2023 Canonical Ltd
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
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/canonical/go-tpm2"
	"github.com/canonical/tcglog-parser"
	. "github.com/snapcore/secboot/efi"
	internal_efi "github.com/snapcore/secboot/internal/efi"
	"github.com/snapcore/secboot/internal/efitest"
	"github.com/snapcore/secboot/internal/testutil"
	. "gopkg.in/check.v1"
)

func tsmeEvent(pcr tpm2.Handle, state byte) *tcglog.Event {
	digest := sha256.Sum256([]byte{state})
	return &tcglog.Event{
		PCRIndex:  pcr,
		EventType: 0x8401,
		Digests:   tcglog.DigestMap{tpm2.HashAlgorithmSHA256: digest[:]},
		Data:      tcglog.OpaqueEventData{state},
	}
}

func insertTSMEEvents(log *tcglog.Log, i int, events ...*tcglog.Event) {
	out := append([]*tcglog.Event(nil), log.Events[:i]...)
	log.Events = append(append(out, events...), log.Events[i:]...)
}

func tsmeProfileContext(c *C, pcr tpm2.Handle, state *bool) *mockPcrBranchContext {
	return tsmeProfileContextForPCRs(c, state, pcr)
}

func tsmeProfileContextForPCRs(c *C, state *bool, pcrs ...tpm2.Handle) *mockPcrBranchContext {
	vars := makeMockVars(c, withMsSecureBootConfig())
	collector := NewVariableSetCollector(efitest.NewMockHostEnvironment(vars, nil))
	params := LoadParams{}
	if state != nil {
		visitor := &mockPcrProfileOptionVisitor{loadParams: []LoadParams{params}}
		c.Assert(WithAMDTSMEEnabled(*state).ApplyOptionTo(visitor), IsNil)
		c.Assert(visitor.loadParams, HasLen, 1)
		params = visitor.loadParams[0]
	}
	return newMockPcrBranchContext(&mockPcrProfileContext{
		alg:  tpm2.HashAlgorithmSHA256,
		pcrs: MakePcrFlags(pcrs...),
	}, &params, collector.Next())
}

func (s *fwLoadHandlerSuite) TestAMDTSMEPostSeparatorPCR2(c *C) {
	log, _, marker := newDriversAndAppsTransitionLog(c, false, internal_efi.SecureBootPolicyPCR, tcglog.EventTypeEFIVariableAuthority)
	insertTSMEEvents(log, marker, tsmeEvent(2, 1))
	enabled := true
	ctx := tsmeProfileContext(c, 2, &enabled)
	c.Assert(NewFwLoadHandler(log).MeasureImageStart(ctx), IsNil)
	c.Assert(ctx.events, HasLen, 3)
	got := ctx.events[2]
	c.Check(got.pcr, Equals, tpm2.Handle(2))
	c.Check(got.eventType, Equals, mockPcrBranchExtendEvent)

	// Compare the generated extension with agluszak's published cold-boot
	// replay: canonical/secboot#556 (issuecomment-7115879702).
	// This uses the reported PCR just before the TSME extension, not a
	// replay of their full hardware log.
	before := testutil.DecodeHexString(c, "807045f953bea02af1da2e1d970508e7a9a440d2698dbffd5022e673357f0c93")
	c.Check(fmt.Sprintf("%x", sha256.Sum256(append(before, got.digest...))), Equals,
		"cedd7433fa7063ef2fd6d61012f326409b1c0e5c03e1db895813b2bdc7337542")
}

func (s *fwLoadHandlerSuite) TestAMDTSMERejectsInvalidPCR2Measurements(c *C) {
	on, off := true, false
	invalidDigest := tsmeEvent(2, 1)
	invalidDigest.Digests = nil
	for _, tt := range []struct {
		name   string
		state  *bool
		events []*tcglog.Event
		err    string
	}{
		{"unknown-state", nil, []*tcglog.Event{tsmeEvent(2, 1)}, "AMD TSME configuration event without independently determined TSME state"},
		{"mismatch", &off, []*tcglog.Event{tsmeEvent(2, 1)}, "AMD TSME event data does not match expected state"},
		{"digest", &on, []*tcglog.Event{invalidDigest}, "invalid digest for AMD TSME configuration event"},
		{"duplicate", &on, []*tcglog.Event{tsmeEvent(2, 1), tsmeEvent(2, 1)}, "duplicate AMD TSME configuration event"},
	} {
		c.Log(tt.name)
		log, _, marker := newDriversAndAppsTransitionLog(c, false, internal_efi.SecureBootPolicyPCR, tcglog.EventTypeEFIVariableAuthority)
		insertTSMEEvents(log, marker, tt.events...)
		c.Check(NewFwLoadHandler(log).MeasureImageStart(tsmeProfileContext(c, 2, tt.state)),
			ErrorMatches, "cannot measure drivers and apps: "+tt.err)
	}
}

func (s *fwLoadHandlerSuite) TestAMDTSMEDisabledPCR7(c *C) {
	log := efitest.NewLog(c, &efitest.LogOptions{Algorithms: []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256}})
	for i, event := range log.Events {
		if event.PCRIndex != 7 || event.EventType != tcglog.EventTypeEFIVariableDriverConfig {
			continue
		}
		measurement := tsmeEvent(7, 0)
		insertTSMEEvents(log, i, measurement)
		disabled := false
		ctx := tsmeProfileContext(c, 7, &disabled)
		c.Assert(NewFwLoadHandler(log).MeasureImageStart(ctx), IsNil)
		c.Assert(len(ctx.events) > 1, Equals, true)
		c.Check(ctx.events[1].digest, DeepEquals, measurement.Digests[tpm2.HashAlgorithmSHA256])
		return
	}
	c.Fatal("missing PCR7 configuration event")
}

func (s *fwLoadHandlerSuite) TestAMDTSMEPCR7ConfigurationOrdering(c *C) {
	off := false
	for _, tt := range []struct {
		afterDBX bool
		err      string
	}{
		{false, "cannot measure secure boot policy: unexpected AMD TSME event during secure boot configuration"},
		{true, ""},
	} {
		log := efitest.NewLog(c, &efitest.LogOptions{Algorithms: []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256}})
		inserted := false
		event := tsmeEvent(7, 0)
		for i, ev := range log.Events {
			if ev.PCRIndex != 7 || ev.EventType != tcglog.EventTypeEFIVariableDriverConfig {
				continue
			}
			data, ok := ev.Data.(*tcglog.EFIVariableData)
			c.Assert(ok, Equals, true)
			atDBX := data.UnicodeName == Dbx.Name && data.VariableName == Dbx.GUID
			if atDBX != tt.afterDBX {
				continue
			}
			insertTSMEEvents(log, i+1, event)
			inserted = true
			break
		}
		c.Assert(inserted, Equals, true)
		ctx := tsmeProfileContext(c, 7, &off)
		err := NewFwLoadHandler(log).MeasureImageStart(ctx)
		if tt.err != "" {
			c.Check(err, ErrorMatches, tt.err)
			continue
		}
		c.Assert(err, IsNil)
		c.Assert(len(ctx.events) > 6, Equals, true)
		c.Check(ctx.events[6].digest, DeepEquals, event.Digests[tpm2.HashAlgorithmSHA256])
	}
}

func testTSMEPCR7ConfigBounds(c *C, log *tcglog.Log) (firstConfig, afterDBX int) {
	firstConfig = -1
	for i, event := range log.Events {
		if event.PCRIndex != 7 || event.EventType != tcglog.EventTypeEFIVariableDriverConfig {
			continue
		}
		if firstConfig < 0 {
			firstConfig = i
		}
		data, ok := event.Data.(*tcglog.EFIVariableData)
		c.Assert(ok, Equals, true)
		if data.UnicodeName == Dbx.Name && data.VariableName == Dbx.GUID {
			return firstConfig, i + 1
		}
	}
	c.Fatal("missing dbx measurement")
	return 0, 0
}

func (s *fwLoadHandlerSuite) TestAMDTSMEOncePerPCR(c *C) {
	log, _, marker := newDriversAndAppsTransitionLog(c, false, internal_efi.SecureBootPolicyPCR, tcglog.EventTypeEFIVariableAuthority)
	_, afterDBX := testTSMEPCR7ConfigBounds(c, log)
	c.Assert(afterDBX < marker, Equals, true)
	insertTSMEEvents(log, marker, tsmeEvent(2, 0))
	insertTSMEEvents(log, afterDBX, tsmeEvent(7, 0))

	off := false
	ctx := tsmeProfileContextForPCRs(c, &off, 2, 7)
	c.Assert(NewFwLoadHandler(log).MeasureImageStart(ctx), IsNil)
	digest := tsmeEvent(2, 0).Digests[tpm2.HashAlgorithmSHA256]
	counts := make(map[tpm2.Handle]int)
	for _, event := range ctx.events {
		if bytes.Equal(event.digest, digest) {
			counts[event.pcr]++
		}
	}
	c.Check(counts, DeepEquals, map[tpm2.Handle]int{2: 1, 7: 1})
}

func (s *fwLoadHandlerSuite) TestAMDTSMERejectsPCR7DuplicateAcrossPhases(c *C) {
	log := efitest.NewLog(c, &efitest.LogOptions{Algorithms: []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256}})
	firstConfig, afterDBX := testTSMEPCR7ConfigBounds(c, log)
	insertTSMEEvents(log, afterDBX, tsmeEvent(7, 0))
	insertTSMEEvents(log, firstConfig, tsmeEvent(7, 0))
	off := false
	ctx := tsmeProfileContext(c, 7, &off)
	c.Check(NewFwLoadHandler(log).MeasureImageStart(ctx), ErrorMatches,
		"cannot measure secure boot policy: duplicate AMD TSME configuration event")
}

// The X89 01.05.07 log in canonical/secboot#556 (issuecomment-5562696494)
// contains only the separator and the enabled TSME event in PCR2. The
// disabled case is modeled from AmdPspDxeV2StxH, not a hardware capture.
func (s *fwLoadHandlerSuite) TestAMDTSMEReadyToBoot(c *C) {
	for _, enabled := range []bool{true, false} {
		c.Logf("enabled=%v", enabled)
		log, _, marker := newDriversAndAppsTransitionLog(c, false, internal_efi.SecureBootPolicyPCR, tcglog.EventTypeEFIVariableAuthority)
		if enabled {
			insertTSMEEvents(log, marker, tsmeEvent(2, 1))
		} else {
			insertTSMEEvents(log, marker, tsmeEvent(2, 0), tsmeEvent(7, 0))
		}
		ctx := tsmeProfileContextForPCRs(c, &enabled, 2, 7)
		c.Assert(NewFwLoadHandler(log).MeasureImageStart(ctx), IsNil)
		var pcr2 [sha256.Size]byte
		var pcr7Last []byte
		for _, ev := range ctx.events {
			if ev.eventType != mockPcrBranchExtendEvent {
				continue
			}
			switch ev.pcr {
			case 2:
				pcr2 = sha256.Sum256(append(pcr2[:], ev.digest...))
			case 7:
				pcr7Last = ev.digest
			}
		}
		if enabled {
			c.Check(fmt.Sprintf("%x", pcr2), Equals, "6bdc358557e907a46d73add07d25754d7b319ec909c60490ae1514d73f8b2040")
			separator := sha256.Sum256([]byte{0, 0, 0, 0})
			c.Check(pcr7Last, DeepEquals, separator[:])
		} else {
			off := sha256.Sum256([]byte{0})
			c.Check(pcr7Last, DeepEquals, off[:])
			c.Check(fmt.Sprintf("%x", pcr2), Equals, "ed583afbce673c591458ec0a675bdb579dd685927f18cbd703f844027aa00172")
		}
	}
}

func (s *fwLoadHandlerSuite) TestAMDTSMERejectsDuplicateAcrossPCR2Separator(c *C) {
	log, separator, marker := newDriversAndAppsTransitionLog(c, false, internal_efi.SecureBootPolicyPCR, tcglog.EventTypeEFIVariableAuthority)
	insertTSMEEvents(log, marker, tsmeEvent(2, 1))
	insertTSMEEvents(log, separator, tsmeEvent(2, 1))
	enabled := true
	c.Check(NewFwLoadHandler(log).MeasureImageStart(tsmeProfileContext(c, 2, &enabled)), ErrorMatches,
		"cannot measure drivers and apps: duplicate AMD TSME configuration event")
}
