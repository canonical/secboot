# Compatibility test data

Each `vN` directory was created by a secboot release that wrote key files with
metadata version N, together with the state of the TPM simulator it was sealed
on (`NVChip`). The tests in `internal/compattest` check that the current code
can still use these keys.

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

The conversion tools aren't part of this repository.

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
