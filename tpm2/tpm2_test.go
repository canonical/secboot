// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2019 Canonical Ltd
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

package tpm2_test

import (
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/canonical/go-tpm2"
	"github.com/canonical/go-tpm2/mssim"
	tpm2_testutil "github.com/canonical/go-tpm2/testutil"

	. "gopkg.in/check.v1"

	"github.com/snapcore/secboot/internal/testutil"
	. "github.com/snapcore/secboot/tpm2"
)

var (
	testCACert []byte
	testEkCert []byte

	testAuth = []byte("1234")
)

func init() {
	tpm2_testutil.AddCommandLineFlags()
}

func Test(t *testing.T) { TestingT(t) }

// Set the hierarchy auth to testAuth. Fatal on failure
func setHierarchyAuthForTest(t *testing.T, tpm *Connection, hierarchy tpm2.ResourceContext) {
	if err := tpm.HierarchyChangeAuth(hierarchy, testAuth, nil); err != nil {
		t.Fatalf("HierarchyChangeAuth failed: %v", err)
	}
}

// enableSHA1PCRBank enables the SHA-1 PCR bank on the TPM simulator listening on the default
// test port, for all 24 PCRs. Simulators built from upstream TCG sources since V183 only enable
// the SHA-256 and SHA-384 banks by default, but some tests use SHA-1 PCR values. This must be
// called before any test connects to the simulator, and it leaves the simulator started up.
func enableSHA1PCRBank() error {
	device := mssim.NewDevice(mssim.WithPort(tpm2_testutil.MssimPort))
	tpm, err := tpm2.OpenTPMDevice(device)
	if err != nil {
		return fmt.Errorf("cannot open simulator connection: %w", err)
	}
	defer tpm.Close()

	transport, ok := tpm.Transport().(*mssim.Transport)
	if !ok {
		return errors.New("unexpected transport type")
	}

	current, err := tpm.GetCapabilityPCRs()
	if err != nil {
		return fmt.Errorf("cannot obtain current PCR allocation: %w", err)
	}

	var pcrs []int
	for i := 0; i < 24; i++ {
		pcrs = append(pcrs, i)
	}

	// Enable the full selection for the SHA-1 bank and leave the other banks as they are. A bank
	// is already listed by GetCapabilityPCRs even when it has an empty selection.
	var allocation tpm2.PCRSelectionList
	found := false
	for _, s := range current {
		if s.Hash == tpm2.HashAlgorithmSHA1 {
			s.Select = pcrs
			found = true
		}
		allocation = append(allocation, s)
	}
	if !found {
		allocation = append(allocation, tpm2.PCRSelection{Hash: tpm2.HashAlgorithmSHA1, Select: pcrs})
	}

	success, _, _, _, err := tpm.PCRAllocate(tpm.PlatformHandleContext(), allocation, nil)
	if err != nil {
		return fmt.Errorf("cannot allocate PCR banks: %w", err)
	}
	if !success {
		return errors.New("cannot allocate PCR banks for an unknown reason")
	}

	// The new allocation only takes effect after the next TPM reset.
	if err := tpm.Shutdown(tpm2.StartupClear); err != nil {
		return fmt.Errorf("cannot shut down simulator: %w", err)
	}
	if err := transport.Reset(); err != nil {
		return fmt.Errorf("cannot reset simulator: %w", err)
	}
	tpm.PlatformHandleContext().SetAuthValue(nil)
	if err := tpm.Startup(tpm2.StartupClear); err != nil {
		return fmt.Errorf("cannot start simulator after reset: %w", err)
	}

	return nil
}

func TestMain(m *testing.M) {
	// Provide a way for run-tests to configure this in a way that
	// can be ignored by other suites
	if _, ok := os.LookupEnv("USE_MSSIM"); ok {
		tpm2_testutil.TPMBackend = tpm2_testutil.TPMBackendMssim
	}

	flag.Parse()
	rand.Seed(time.Now().UnixNano())
	os.Exit(func() int {
		if tpm2_testutil.TPMBackend == tpm2_testutil.TPMBackendMssim {
			opts := tpm2_testutil.TPMSimulatorOptions{
				WorkDir: testutil.GetTpmSimulatorWorkDir(),
			}
			simulatorCleanup, err := tpm2_testutil.LaunchTPMSimulator(&opts)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Cannot launch TPM simulator: %v\n", err)
				return 1
			}
			defer simulatorCleanup()

			// The simulator is the only backend where we can change the PCR allocation.
			if err := enableSHA1PCRBank(); err != nil {
				fmt.Fprintf(os.Stderr, "Cannot enable the SHA-1 PCR bank on the TPM simulator: %v\n", err)
				return 1
			}
		}

		return m.Run()
	}())
}
