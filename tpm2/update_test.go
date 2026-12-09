// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2019-2022 Canonical Ltd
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
	"math/rand"

	"github.com/canonical/go-tpm2"

	. "gopkg.in/check.v1"

	"github.com/snapcore/secboot"
	"github.com/snapcore/secboot/internal/testutil"
	"github.com/snapcore/secboot/internal/tpm2test"
	. "github.com/snapcore/secboot/tpm2"
)

type updateSuite struct {
	tpm2test.TPMTest
	primaryKeyMixin
}

func (s *updateSuite) SetUpSuite(c *C) {
	s.TPMFeatures = tpm2test.TPMFeatureOwnerHierarchy |
		tpm2test.TPMFeatureEndorsementHierarchy |
		tpm2test.TPMFeatureLockoutHierarchy | // Allow the test fixture to reset the DA counter
		tpm2test.TPMFeaturePCR |
		tpm2test.TPMFeatureNV
}

func (s *updateSuite) SetUpTest(c *C) {
	s.TPMTest.SetUpTest(c)

	s.primaryKeyMixin.tpmTest = &s.TPMTest.TPMTest
	c.Assert(s.TPM().EnsureProvisioned(), testutil.InSlice(Equals), []error{ErrTPMProvisioningRequiresLockout, nil})
}

var _ = Suite(&updateSuite{})

type testUpdatePCRProtectionPolicyData struct {
	pcrPolicyCounterHandle tpm2.Handle
	primaryKey             secboot.PrimaryKey
}

func (s *updateSuite) testUpdatePCRProtectionPolicy(c *C, data *testUpdatePCRProtectionPolicyData) {
	key := make(secboot.DiskUnlockKey, 32)
	rand.Read(key)

	// Protect the key with an initial PCR policy that can't be satisfied
	params := &ProtectKeyParams{
		PCRProfile:             NewPCRProtectionProfile().AddPCRValue(tpm2.HashAlgorithmSHA256, 7, testutil.DecodeHexString(c, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")),
		PCRPolicyCounterHandle: data.pcrPolicyCounterHandle,
		PrimaryKey:             data.primaryKey,
		Role:                   "foo"}
	k, primaryKey, _, err := NewTPMProtectedKey(s.TPM(), params)
	c.Assert(err, IsNil)

	restore := s.CloseMockConnection(c)

	_, _, err = k.RecoverKeys()
	c.Check(err, ErrorMatches, "incompatible key data role params: invalid PCR policy data: cannot complete authorization "+
		"policy assertions: the PCR policy is not authorized for the current configuration")

	restore()

	skd, err := NewSealedKeyData(k)
	c.Assert(err, IsNil)

	c.Check(skd.UpdatePCRProtectionPolicy(s.TPM(), primaryKey, tpm2test.NewPCRProfileFromCurrentValues(tpm2.HashAlgorithmSHA256, []int{7, 23}), NoNewPCRPolicyVersion), IsNil)

	restore = s.CloseMockConnection(c)
	defer restore()

	_, _, err = k.RecoverKeys()
	c.Check(err, IsNil)

	_, err = s.TPM().PCREvent(s.TPM().PCRHandleContext(23), []byte("foo"), nil)
	c.Check(err, IsNil)
	_, _, err = k.RecoverKeys()
	c.Check(err, ErrorMatches, "incompatible key data role params: invalid PCR policy data: cannot complete authorization "+
		"policy assertions: the PCR policy is not authorized for the current configuration")
}

func (s *updateSuite) TestUpdatePCRProtectionPolicyWithPCRPolicyCounter(c *C) {
	s.testUpdatePCRProtectionPolicy(c, &testUpdatePCRProtectionPolicyData{
		pcrPolicyCounterHandle: s.NextAvailableHandle(c, 0x01810000)})
}

func (s *updateSuite) TestUpdatePCRProtectionPolicyNoPCRPolicyCounter(c *C) {
	s.testUpdatePCRProtectionPolicy(c, &testUpdatePCRProtectionPolicyData{
		pcrPolicyCounterHandle: tpm2.HandleNull})
}

func (s *updateSuite) TestUpdatePCRProtectionPolicyWithProvidedAuthKey(c *C) {
	primaryKey := make(secboot.PrimaryKey, 32)
	rand.Read(primaryKey)

	s.testUpdatePCRProtectionPolicy(c, &testUpdatePCRProtectionPolicyData{
		pcrPolicyCounterHandle: s.NextAvailableHandle(c, 0x01810000),
		primaryKey:             primaryKey})
}

func (s *updateSuite) testRevokeOldPCRProtectionPolicies(c *C, params *ProtectKeyParams) error {
	k1, primaryKey, _, err := NewTPMProtectedKey(s.TPM(), params)
	c.Assert(err, IsNil)

	w := newMockKeyDataWriter()
	c.Check(k1.WriteAtomic(w), IsNil)

	k2, err := secboot.ReadKeyData(w.Reader())
	c.Assert(err, IsNil)

	skd, err := NewSealedKeyData(k2)
	c.Assert(err, IsNil)
	c.Check(skd.UpdatePCRProtectionPolicy(s.TPM(), primaryKey, params.PCRProfile, NewPCRPolicyVersion), IsNil)

	restore := s.CloseMockConnection(c)

	_, _, err = k1.RecoverKeys()
	c.Check(err, IsNil)
	_, _, err = k2.RecoverKeys()
	c.Check(err, IsNil)

	restore()

	skd, err = NewSealedKeyData(k1)
	c.Assert(err, IsNil)
	c.Check(skd.RevokeOldPCRProtectionPolicies(s.TPM(), primaryKey), IsNil)

	restore = s.CloseMockConnection(c)

	_, _, err = k1.RecoverKeys()
	c.Check(err, IsNil)
	_, _, err = k2.RecoverKeys()
	c.Check(err, IsNil)

	restore()

	skd, err = NewSealedKeyData(k2)
	c.Assert(err, IsNil)
	c.Check(skd.RevokeOldPCRProtectionPolicies(s.TPM(), primaryKey), IsNil)

	restore = s.CloseMockConnection(c)
	defer restore()

	_, _, err = k2.RecoverKeys()
	c.Check(err, IsNil)
	_, _, err = k1.RecoverKeys()
	return err
}

func (s *updateSuite) TestUpdatePCRProtectionPolicyKeepsPendingRevocationTarget(c *C) {
	params := &ProtectKeyParams{
		PCRProfile:             tpm2test.NewPCRProfileFromCurrentValues(tpm2.HashAlgorithmSHA256, []int{7, 23}),
		PCRPolicyCounterHandle: s.NextAvailableHandle(c, 0x01810000)}
	k1, primaryKey, _, err := NewTPMProtectedKey(s.TPM(), params)
	c.Assert(err, IsNil)

	// k1 and k2 start out as the same key data. k2 is created by serializing
	// k1 and reading it back, so it is a byte-identical copy, but it is not the
	// same object. From here on, k1 stays frozen: we never operate on it, so it
	// keeps the original PCR policy and sequence, like an old copy of the key
	// data that has to be revoked. All the update and revoke calls below are made
	// on k2 (via skd), so only k2's key data is modified. The PCR policy counter
	// in the TPM is shared by both keys.
	w := newMockKeyDataWriter()
	c.Check(k1.WriteAtomic(w), IsNil)

	k2, err := secboot.ReadKeyData(w.Reader())
	c.Assert(err, IsNil)

	skd, err := NewSealedKeyData(k2)
	c.Assert(err, IsNil)

	// Raise the policy sequence above the counter. The revocation that would
	// normally follow is deliberately not performed, as if it had failed.
	c.Check(skd.UpdatePCRProtectionPolicy(s.TPM(), primaryKey, params.PCRProfile, NewPCRPolicyVersion), IsNil)

	// A subsequent update that doesn't request a new policy version must not
	// discard the pending revocation target.
	c.Check(skd.UpdatePCRProtectionPolicy(s.TPM(), primaryKey, params.PCRProfile, NoNewPCRPolicyVersion), IsNil)

	c.Check(skd.RevokeOldPCRProtectionPolicies(s.TPM(), primaryKey), IsNil)

	restore := s.CloseMockConnection(c)
	defer restore()

	_, _, err = k2.RecoverKeys()
	c.Check(err, IsNil)
	_, _, err = k1.RecoverKeys()
	c.Check(err, ErrorMatches, "invalid key data role params: invalid PCR policy data: cannot complete authorization policy assertions: the PCR policy has been revoked")
}

func (s *updateSuite) TestRevokeOldPCRProtectionPoliciesWithPCRPolicyCounter(c *C) {
	err := s.testRevokeOldPCRProtectionPolicies(c, &ProtectKeyParams{
		PCRProfile:             tpm2test.NewPCRProfileFromCurrentValues(tpm2.HashAlgorithmSHA256, []int{7, 23}),
		PCRPolicyCounterHandle: s.NextAvailableHandle(c, 0x01810000)})
	c.Check(err, ErrorMatches, "invalid key data role params: invalid PCR policy data: cannot complete authorization policy assertions: the PCR policy has been revoked")
}

func (s *updateSuite) TestRevokeOldPCRProtectionPoliciesWithoutPCRPolicyCounter(c *C) {
	err := s.testRevokeOldPCRProtectionPolicies(c, &ProtectKeyParams{
		PCRProfile:             tpm2test.NewPCRProfileFromCurrentValues(tpm2.HashAlgorithmSHA256, []int{7, 23}),
		PCRPolicyCounterHandle: tpm2.HandleNull})
	c.Check(err, IsNil)
}

func (s *updateSuite) TestUpdateKeyDataPCRProtectionPolicy(c *C) {
	primaryKey := make(secboot.PrimaryKey, 32)
	rand.Read(primaryKey)

	// Protect the keys with an initial PCR policy that can't be satisfied
	params := &ProtectKeyParams{
		PCRProfile:             NewPCRProtectionProfile().AddPCRValue(tpm2.HashAlgorithmSHA256, 7, testutil.DecodeHexString(c, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")),
		PCRPolicyCounterHandle: s.NextAvailableHandle(c, 0x01810000),
		PrimaryKey:             primaryKey,
		Role:                   "bar",
	}

	var keys []*secboot.KeyData
	for i := 0; i < 2; i++ {
		k, _, _, err := NewTPMProtectedKey(s.TPM(), params)
		c.Assert(err, IsNil)

		restore := s.CloseMockConnection(c)
		_, _, err = k.RecoverKeys()
		c.Check(err, ErrorMatches, "incompatible key data role params: invalid PCR policy data: cannot complete authorization "+
			"policy assertions: the PCR policy is not authorized for the current configuration")
		restore()

		keys = append(keys, k)
	}

	c.Check(UpdateKeyDataPCRProtectionPolicy(s.TPM(), primaryKey, tpm2test.NewPCRProfileFromCurrentValues(tpm2.HashAlgorithmSHA256, []int{7, 23}), NoNewPCRPolicyVersion, keys...), IsNil)

	restore := s.CloseMockConnection(c)
	defer restore()

	for _, k := range keys {
		_, _, err := k.RecoverKeys()
		c.Check(err, IsNil)
	}

	_, err := s.TPM().PCREvent(s.TPM().PCRHandleContext(23), []byte("foo"), nil)
	c.Check(err, IsNil)

	for _, k := range keys {
		_, _, err := k.RecoverKeys()
		c.Check(err, ErrorMatches, "incompatible key data role params: invalid PCR policy data: cannot complete authorization "+
			"policy assertions: the PCR policy is not authorized for the current configuration")
	}
}
