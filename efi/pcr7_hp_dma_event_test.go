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
 */

package efi_test

import (
	"crypto"

	. "gopkg.in/check.v1"

	"github.com/canonical/go-tpm2"
	"github.com/canonical/tcglog-parser"

	. "github.com/snapcore/secboot/efi"
	internal_efi "github.com/snapcore/secboot/internal/efi"
	"github.com/snapcore/secboot/internal/efitest"
	"github.com/snapcore/secboot/internal/testutil"
)

func newLogWithAMDTSMEPCR7Event(c *C, enabled bool) *tcglog.Log {
	log := efitest.NewLog(c, &efitest.LogOptions{Algorithms: []tpm2.HashAlgorithmId{tpm2.HashAlgorithmSHA256}})
	data := internal_efi.AMDTSMEConfigEventData(enabled)
	event := &tcglog.Event{
		PCRIndex:  internal_efi.SecureBootPolicyPCR,
		EventType: internal_efi.AMDTSMEConfigEventType,
		Digests: tcglog.DigestMap{
			tpm2.HashAlgorithmSHA256: tcglog.ComputeEventDigest(crypto.SHA256, data),
		},
		Data: tcglog.OpaqueEventData(data),
	}

	var events []*tcglog.Event
	added := false
	for _, ev := range log.Events {
		if ev.PCRIndex == internal_efi.SecureBootPolicyPCR &&
			ev.EventType == tcglog.EventTypeEFIVariableDriverConfig &&
			!added {
			events = append(events, event)
			added = true
		}
		events = append(events, ev)
	}
	c.Assert(added, testutil.IsTrue)
	log.Events = events
	return log
}

func (s *fwLoadHandlerSuite) TestMeasureImageStartSecureBootPolicyProfileWithDisabledTSME(c *C) {
	collector := NewVariableSetCollector(efitest.NewMockHostEnvironment(makeMockVars(c, withMsSecureBootConfig()), nil))
	params := LoadParams{AMDTSMEEnabledParamKey: false}
	ctx := newMockPcrBranchContext(&mockPcrProfileContext{
		alg:  tpm2.HashAlgorithmSHA256,
		pcrs: MakePcrFlags(internal_efi.SecureBootPolicyPCR),
	}, &params, collector.Next())

	err := NewFwLoadHandler(newLogWithAMDTSMEPCR7Event(c, false)).MeasureImageStart(ctx)
	c.Assert(err, IsNil)
	c.Assert(ctx.events, HasLen, 8)
	c.Check(ctx.events[1], DeepEquals, &mockPcrBranchEvent{
		pcr:       internal_efi.SecureBootPolicyPCR,
		eventType: mockPcrBranchExtendEvent,
		digest:    tcglog.ComputeEventDigest(crypto.SHA256, []byte{0}),
	})
}
