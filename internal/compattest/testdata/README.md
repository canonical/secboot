# Compatibility test data

Each `vN` directory was created by a secboot release that wrote key files with
metadata version N, together with the state of the TPM simulator it was sealed
on (`NVChip`). The tests in `internal/compattest` check that the current code
can still use these keys.

The purpose of these files is to verify backwards compatibility of secboot, in
particular of the `key` file format (this is the format stored in the LUKS2
tokens by secboot). Secboot built today must successfully unwrap a `key` that
was created by an older secboot release, so the `key` files are meant to stay
in the repository unchanged.

## What the test data files contain

The `key` file contains the "sealed object" part that is created by the TPM.
When the files were created, that TPM was the TPM simulator of the time (a
pre-V183 release of https://github.com/microsoft/ms-tpm-20-ref). The test data
therefore mixes two formats: the one controlled by secboot (the secboot
specific parts of `key`), and the one controlled by the TPM simulator (the
`NVChip` file and the TPM-created parts of `key`). Because the simulator
format can change between simulator versions, the test data files may have to
be modified when the simulator is updated.

```
# key file

┌─────────────────────────────────────────────────────────┐
│ File header: magic + format version                     │
├─────────────────────────────────────────────────────────┤
│ SEALED OBJECT (what the TPM unseals)                    │
│   Private blob  = the secret, encrypted by the SRK      │
│   Public area   = key attributes + auth policy digest   │
├─────────────────────────────────────────────────────────┤
│ POLICY DATA (how to satisfy the auth policy)            │
│   Static part                                           │
│     - public key that authorizes policy updates         │
│     - handle of the NV counter used for revocation      │
│   PCR part (the updatable bit)                          │
│     - which PCRs are checked (e.g. 7 and 12)            │
│     - the allowed PCR value sets (PolicyOR digests)     │
│     - policy sequence number (compared to NV counter)   │
│     - authorized policy digest + signature over it      │
└─────────────────────────────────────────────────────────┘
```

```
# NVChip file

┌─────────────────────────────────────────────────────────┐
│ TPM PERSISTENT STATE                                    │
│   - hierarchy seeds: owner (SPS), endorsement (EPS),    │
│     platform (PPS)                                      │
│   - hierarchy auth values / policies                    │
│   - lockout and dictionary-attack state                 │
│   - PCR bank allocation                                 │
├─────────────────────────────────────────────────────────┤
│ NV INDICES                                              │
│   - EK certificate slot                                 │
│   - PCR policy revocation counter                       │
├─────────────────────────────────────────────────────────┤
│ PERSISTENT KEYS                                         │
│   - EK  (endorsement key)                               │
│   - SRK (storage root key), including its seedValue     │
│     that wraps child keys such as the sealed object     │
└─────────────────────────────────────────────────────────┘
```

```
# how the two files intermix

   key file                          NVChip
 ┌────────────────┐  wrapped by   ┌───────────────────────┐
 │ sealed secret  │◄──────────────│ SRK (seedValue)       │
 ├────────────────┤  checked vs   ├───────────────────────┤
 │ policy sequence│──────────────►│ PCR revocation counter│
 └────────────────┘               └───────────────────────┘
```

## Why the files are converted instead of recreated

Recreating the files against a new simulator (deleting the old blobs and
generating new ones, either manually or automatically at the start of the test
run) would replace the `key` files, whose whole purpose is to stay the same
forever. Ideally, an old secboot release would be run against the new
simulator to recreate `key` and `NVChip`, but running a release from that time
is complicated (and maybe even impossible?).

Instead, the files are fixed manually when the simulator changes, as described
below, keeping the sealed secrets, public areas and secboot metadata as they
were. This is a known limitation: the premise that these files stay the same
forever doesn't hold, because they are tied to a simulator version that no
longer exists.

## Changes required when tpm2-simulator version is updated

`NVChip` is a raw dump of the simulator's internal data structures, and the
TPM simulator doesn't promise a stable format for it. A newer simulator can
therefore fail to load the stored files, or load them but behave differently
from the simulator that created them. When updating the simulator, check the
following, and convert the data if needed. Conversion has to keep the sealed
secrets, the public areas and the secboot metadata (policy data, PCR policy
counter, auth key) as they are, because these are what the tests are about.

1. **Can the new simulator load the stored `NVChip` files?** If the layout of
   the persistent structures changed, the simulator may crash on the first
   command (the tests then wait until the test timeout). Compare the sizes and
   field offsets of the persistent data structures (`PERSISTENT_DATA`,
   `STATE_RESET_DATA`, `STATE_CLEAR_DATA`, `ORDERLY_DATA`, the NV index entries
   and the persistent objects) in the source of the old and the new simulator,
   and rewrite the files for the new layout. Seeds, hierarchy settings, the PCR
   allocation and the NV indices (lock index, PCR policy counter) need to stay
   as they were.

2. **Does the new simulator derive the same primary keys from the stored
   seeds?** `EnsureProvisioned` always recreates the SRK from the owner seed,
   and the TPM only loads a key if the SRK has the same seed value as the one
   that wrapped it. If the derivation changed, the old keys can't be loaded
   any more (`TPM_RC_INTEGRITY`). In that case, store the SRK that the new
   simulator derives in the `NVChip` files, and recompute the outer protection
   of the TPM private blob in each `key` file for it (an integrity HMAC and an
   AES-CFB layer, as described for object protection in TPM 2.0 Part 1).

   The SRK is derived deterministically from the owner seed (SPS seed, 64
   bytes) and the SRK template. These two inputs seed the pseudo-random number
   generator (DRBG), which then produces the RSA private/public key and the
   SRK `seedValue` (32 bytes):

   ```
   owner seed (SPS, 64 B)  ──┐
   SRK template              ├─► DRBG ─► 1. RSA private key / public key
                             │           2. SRK seedValue (32 B)
   ```

   Since the same inputs seed the DRBG, it is expected to produce the same
   pseudo-random numbers. This isn't guaranteed across simulator versions
   though: if the way the simulator consumes the DRBG output changes (e.g.
   how RSA prime generation works), the same seed and template yield a
   different `seedValue`.

The conversion tools aren't part of this repository. If you are really curious,
check the comments in https://github.com/canonical/secboot/pull/594.

### Example: tpm2-simulator-chrisccoulson to tpm2-simulator

The tests moved from the `tpm2-simulator-chrisccoulson` snap, which is based on
a 2021 ms-tpm-20-ref (before TCG V183), to the `tpm2-simulator` snap, which is
based on TCG V184. The `NVChip` and `key` files in this directory are the
result of converting the original files. Everything else (`clearKey`,
`authKey`, `pcrSequence.*`, `EKCertData`, `pud`) is unchanged.

1. The layout of the persistent data changed in V183. A 16 byte platform area
   was added in front of the persistent data, `STATE_CLEAR_DATA` grew by 4
   bytes, and persistent objects such as the EK and the SRK grew from 1204 to
   2104 bytes because the RSA buffers doubled.

2. V184 derives RSA primary keys from a seed differently from the 2021
   simulator, so `EnsureProvisioned` produced an SRK with a different seed
   value from the one that sealed the keys. The SRK in each `NVChip` was
   replaced by the one V184 derives, and the private blob in each `key` file
   was rewrapped for it.

   The owner seed (SPS seed) in the `NVChip` files is a fixed value:
   `ca0f4e1baa545626fe3786c1790cb58b92d406db59e8aef43e5502839939784242d4d397a61ab254bb5894f087c200eb41feeb640dd0238988aee1a2396a2ced`.
   The owner seed and the SRK template are the same in the old and the new
   files, so the DRBG inputs are identical. Still, the SRK `seedValue` differs
   between the old and the new files, because RSA prime generation changed
   between the pre-V183 and V184 versions of the simulator. The exact change
   was not investigated further.
