// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2019-2021 Canonical Ltd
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

package tpm2test

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/canonical/go-tpm2"

	. "gopkg.in/check.v1"

	secboot_tpm2 "github.com/snapcore/secboot/tpm2"
)

// MakePCREventDigest creates a digest for a single PCR event by
// hashing the supplied string with the specified algorithm.
func MakePCREventDigest(alg tpm2.HashAlgorithmId, event string) tpm2.Digest {
	h := alg.NewHash()
	h.Write([]byte(event))
	return h.Sum(nil)
}

// MakePCRValueFromEvents creates a PCR value by hashing the supplied
// events with the specified algorithm and then computing the PCR value
// that would result by extending these events.
func MakePCRValueFromEvents(alg tpm2.HashAlgorithmId, events ...string) tpm2.Digest {
	p := make(tpm2.Digest, alg.Size())
	for _, e := range events {
		h := alg.NewHash()
		h.Write(p)
		h.Write(MakePCREventDigest(alg, e))
		p = h.Sum(nil)
	}
	return p
}

// FormatPCRValuesFromPCRProtectionProfile returns a formatted string of PCR values
// contained within the supplied PCR profile.
func FormatPCRValuesFromPCRProtectionProfile(profile *secboot_tpm2.PCRProtectionProfile, tpm *tpm2.TPMContext) string {
	values, err := profile.ComputePCRValues(tpm)
	if err != nil {
		return ""
	}
	var s bytes.Buffer
	fmt.Fprintf(&s, "\n")
	for i, v := range values {
		fmt.Fprintf(&s, "Value %d:\n", i)
		for alg := range v {
			for pcr := range v[alg] {
				fmt.Fprintf(&s, " PCR%d,%v: %x\n", pcr, alg, v[alg][pcr])
			}
		}
	}
	return s.String()
}

func NewPCRProfileFromCurrentValues(alg tpm2.HashAlgorithmId, pcrs []int) *secboot_tpm2.PCRProtectionProfile {
	out := secboot_tpm2.NewPCRProtectionProfile()
	root := out.RootBranch()
	for _, pcr := range pcrs {
		root.AddPCRValueFromTPM(alg, pcr)
	}
	return out
}

func NewResolvedPCRProfileFromCurrentValues(c *C, tpm *tpm2.TPMContext, alg tpm2.HashAlgorithmId, pcrs []int) *secboot_tpm2.PCRProtectionProfile {
	_, values, err := tpm.PCRRead(tpm2.PCRSelectionList{{Hash: alg, Select: pcrs}})
	c.Assert(err, IsNil)

	out := secboot_tpm2.NewPCRProtectionProfile()
	root := out.RootBranch()
	for _, pcr := range pcrs {
		root.AddPCRValue(alg, pcr, values[alg][pcr])
	}
	return out
}

// NumPCRs is the number of PCRs in each PCR bank, as required by the TCG PC Client
// Platform TPM Profile specification.
const NumPCRs = 24

// AllPCRs returns a new slice containing the indices of all [NumPCRs] PCRs, suitable for
// use as the selection of a PCR bank.
func AllPCRs() []int {
	pcrs := make([]int, NumPCRs)
	for i := range pcrs {
		pcrs[i] = i
	}
	return pcrs
}

// AllocatePCRBanks configures the PCR allocation of the supplied TPM so that exactly the
// specified banks are enabled with all [NumPCRs] PCRs selected, and every other bank is
// disabled. The TPM must be a simulator, as this uses the platform hierarchy. The new
// allocation only takes effect after the next TPM reset, which the caller is responsible
// for.
func AllocatePCRBanks(tpm *tpm2.TPMContext, banks ...tpm2.HashAlgorithmId) error {
	current, err := tpm.GetCapabilityPCRs()
	if err != nil {
		return fmt.Errorf("cannot obtain current PCR allocation: %w", err)
	}

	pcrs := AllPCRs()

	// This function relies on TPM2_PCR_Allocate which is normally only ever
	// called by platform firmware to enable / disable banks of PCRs based on
	// firmware configuration. It's not a command that TPM users generally ever
	// call (unless you're a firmware engineer), and the behaviour of it is a
	// little bit quirky.

	// First of all, iterate over the returned PCR selections, making sure that the
	// banks we want are enabled and that the banks we don't want are disabled.
	for i, selection := range current {
		enable := false
		for _, bank := range banks {
			if selection.Hash == bank {
				enable = true // A bank we want to enable already appears in the TPML_PCR_SELECTION
				break
			}
		}
		if enable {
			// Enable this bank by enabling the full PCR selection
			current[i].Select = pcrs
		} else {
			// Disable this bank by clearing the PCR selection.
			// Removing the entire TPMS_PCR_SELECTION doesn't seem to work properly,
			// but clearing the selection does which is a little unexpected.
			current[i].Select = nil
		}
	}

	// It's possible that not all of the banks we want to enable were returned by the
	// GetCapabilityPCRs() call. We might need to enable these PCR banks by appending
	// extra TPMS_PCR_SELECTION structures.
	for _, bank := range banks {
		found := false
		for _, selection := range current {
			if selection.Hash == bank {
				// We enabled this one earlier
				found = true
				break
			}
		}
		if found {
			continue
		}
		// We haven't enabled this bank yet, so append a new TPMS_PCR_SELECTION
		// for it.
		current = append(current, tpm2.PCRSelection{Hash: bank, Select: pcrs})
	}

	success, _, _, _, err := tpm.PCRAllocate(tpm.PlatformHandleContext(), current, nil)
	if err != nil {
		return fmt.Errorf("cannot allocate PCR banks: %w", err)
	}
	if !success {
		return errors.New("cannot allocate PCR banks for an unknown reason")
	}
	return nil
}
