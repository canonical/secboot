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

package efi

import (
	"bytes"
	"errors"

	"github.com/canonical/go-tpm2"

	"github.com/canonical/tcglog-parser"
	internal_efi "github.com/snapcore/secboot/internal/efi"
)

const amdTSMEEnabledParamKey loadParamsKey = "amd_tsme_enabled"
const amdTSMEEventType tcglog.EventType = 0x8401

type amdTSMEOption bool

func (o amdTSMEOption) ApplyOptionTo(visitor internal_efi.PCRProfileOptionVisitor) error {
	visitor.AddImageLoadParams(func(params ...loadParams) []loadParams {
		out := make([]loadParams, len(params))
		for i, p := range params {
			out[i] = p.Clone()
			out[i][amdTSMEEnabledParamKey] = bool(o)
		}
		return out
	})
	return nil
}

// WithAMDTSMEEnabled supplies the independently determined AMD TSME state.
// It is used to derive the expected measurement if a firmware TSME event is
// present. It does not require firmware to emit this event.
func WithAMDTSMEEnabled(enabled bool) PCRProfileOption {
	return amdTSMEOption(enabled)
}

var errDuplicateAMDTSMEEvent = errors.New("duplicate AMD TSME configuration event")

// amdTSMEExpectation is shared by the PCR2 and PCR7 walks for one profile
// branch. A nil expectation means that the platform state is unknown.
type amdTSMEExpectation struct {
	data   [1]byte
	digest tpm2.Digest
}

func newAMDTSMEExpectation(params loadParams, alg tpm2.HashAlgorithmId) *amdTSMEExpectation {
	enabled, known := params[amdTSMEEnabledParamKey].(bool)
	if !known {
		return nil
	}
	expected := new(amdTSMEExpectation)
	if enabled {
		expected.data[0] = 1
	}
	expected.digest = tcglog.ComputeEventDigest(alg.GetHash(), expected.data[:])
	return expected
}

// extend checks a recognized event against the branch's expected measurement.
// Each PCR walk is responsible for ordering and duplicate detection.
func (m *amdTSMEExpectation) extend(ctx pcrBranchContext, e *tcglog.Event) error {
	if m == nil {
		return errors.New("AMD TSME configuration event without independently determined TSME state")
	}
	if e.Data == nil || !bytes.Equal(e.Data.Bytes(), m.data[:]) {
		return errors.New("AMD TSME event data does not match expected state")
	}
	if !bytes.Equal(e.Digests[ctx.PCRAlg()], m.digest) {
		return errors.New("invalid digest for AMD TSME configuration event")
	}
	ctx.ExtendPCR(e.PCRIndex, m.digest)
	return nil
}
