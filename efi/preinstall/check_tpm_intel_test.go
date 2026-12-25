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

package preinstall_test

import (
	. "github.com/snapcore/secboot/efi/preinstall"
	"github.com/snapcore/secboot/internal/efitest"
	"github.com/snapcore/secboot/internal/testutil"
	snapd_testutil "github.com/snapcore/snapd/testutil"
	. "gopkg.in/check.v1"
)

type tpmIntelSuite struct {
	snapd_testutil.BaseTest
}

func (s *tpmIntelSuite) SetUpTest(c *C) {
	s.BaseTest.SetUpTest(c)
	// All Intel TPM tests assume an amd64 host
	s.AddCleanup(MockRuntimeGOARCH("amd64"))
}

var _ = Suite(&tpmIntelSuite{})

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardTPM2(c *C) {
	env := efitest.NewMockHostEnvironmentWithOpts(
		efitest.WithAMD64Environment("GenuineIntel", 0x6, nil, 1, map[uint32]uint64{0x13a: (2 << 1)}),
	)
	amd64, err := env.AMD64()
	c.Assert(err, IsNil)
	discrete, err := IsTPMDiscreteFromIntelBootGuard(amd64)
	c.Check(err, IsNil)
	c.Check(discrete, testutil.IsTrue)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardPTT(c *C) {
	env := efitest.NewMockHostEnvironmentWithOpts(
		efitest.WithAMD64Environment("GenuineIntel", 0x6, nil, 1, map[uint32]uint64{0x13a: (3 << 1)}),
	)
	amd64, err := env.AMD64()
	c.Assert(err, IsNil)
	discrete, err := IsTPMDiscreteFromIntelBootGuard(amd64)
	c.Check(err, IsNil)
	c.Check(discrete, testutil.IsFalse)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardTPM12(c *C) {
	env := efitest.NewMockHostEnvironmentWithOpts(
		efitest.WithAMD64Environment("GenuineIntel", 0x6, nil, 1, map[uint32]uint64{0x13a: (1 << 1)}),
	)
	amd64, err := env.AMD64()
	c.Assert(err, IsNil)
	_, err = IsTPMDiscreteFromIntelBootGuard(amd64)
	c.Check(err, Equals, ErrNoTPM2Device)
}

func (s *tpmIntelSuite) testIsTPMDiscreteFromIntelBootguardUnknown(c *C, msr uint64) {
	env := efitest.NewMockHostEnvironmentWithOpts(
		efitest.WithAMD64Environment("GenuineIntel", 0x6, nil, 1, map[uint32]uint64{0x13a: msr}),
	)
	amd64, err := env.AMD64()
	c.Assert(err, IsNil)
	_, err = IsTPMDiscreteFromIntelBootGuard(amd64)
	c.Check(err, Equals, ErrTPMDiscretenessUnknown)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardTPMStatusNone(c *C) {
	s.testIsTPMDiscreteFromIntelBootguardUnknown(c, 0<<1)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardNotProvisioned(c *C) {
	// BootGuard ACM didn't execute (ASUS TUF GAMING Z690-PLUS, i5-13600KF, PTT).
	s.testIsTPMDiscreteFromIntelBootguardUnknown(c, 0x0000001000000000)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardVerifiedBootOnly(c *C) {
	// BootGuard FVE profile not using the TPM (ThinkPad T480, discrete TPM).
	s.testIsTPMDiscreteFromIntelBootguardUnknown(c, 0x0000000300000051)
}

func (s *tpmIntelSuite) TestIsTPMDiscreteFromIntelBootguardNoMSRSupport(c *C) {
	env := efitest.NewMockHostEnvironmentWithOpts(
		efitest.WithAMD64Environment("GenuineIntel", 0x6, nil, 0, nil),
	)
	amd64, err := env.AMD64()
	c.Assert(err, IsNil)
	_, err = IsTPMDiscreteFromIntelBootGuard(amd64)
	c.Check(err, ErrorMatches, `the kernel module "msr" must be loaded`)
	c.Check(err, Equals, MissingKernelModuleError("msr"))
}
