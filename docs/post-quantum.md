# Post-quantum account keys (FN-DSA-1024)

alcor-chain accounts can use FN-DSA-1024, the Falcon-1024 scheme in the FIPS 206 draft. A signature is about twenty times an ECDSA signature (1280 bytes of Falcon signature, 1289 bytes on the wire) and the public key is 1793 bytes. The larger ML-DSA and SLH-DSA schemes are not implemented.

This covers account and transaction authorization only. Producer block signatures stay K1. Savanna finalizer votes stay BLS12-381.

## Key types

Public keys and signatures share one variant index. Private keys do not have a WebAuthn entry, so their index differs.

| | Public key / signature | Private key | String prefix |
|---|---|---|---|
| K1 | 0 | 0 | `K1` |
| R1 | 1 | 1 | `R1` |
| WebAuthn | 2 | — | `WA` |
| EM | 3 | 2 | `EM` |
| ED | 4 | 3 | `ED` |
| FN-DSA-1024 | 5 | 4 | `F1024` |

Strings look like `PUB_F1024_...`, `SIG_F1024_...`, and `PVT_F1024_...`.

FN-DSA-1024 is a wallet key from genesis, same as EM and ED. There is no protocol feature to turn it on. It is legal in an account authority and illegal as a producer or genesis block-signing key. `num_supported_key_types` is unchanged: that counter is the set of keys `recover_key` can recover, and Falcon has no public-key recovery.

## Wire format

The public key is stored once, on the account authority (`updateauth` / `newaccount`). It is the 1793-byte Falcon-1024 key, header byte `0x0A`. It is not repeated inside the signature.

A signature is 1289 bytes:

| Offset | Length | Contents |
|---|---|---|
| 0 | 1 | Version `1` |
| 1 | 8 | First 8 bytes of SHA-256 of the 1793-byte public key |
| 9 | 1280 | Padded Falcon-1024 signature, header byte `0x3A` |

The signed message is the existing 32-byte transaction digest (chain id included). The version byte is the envelope, not part of the Falcon message. A future FIPS 206 encoding can use another version without reusing this one.

The private key is the 2305-byte Falcon-1024 secret, header byte `0x5A`.

The 1280-byte signature is the padded form: header, 40-byte nonce, then the compressed `s` vector zero-padded so the total is 1280. Shorter compressed signatures are rejected, so one Falcon signature has one encoding. Signing retries with a new nonce until the compressed form fits (at most 32 tries). That retry is off the consensus path.

## How a transaction is checked

`get_signature_keys` still recovers K1, R1, and WebAuthn keys and skips `SIG_F1024_`. Falcon verification needs the public key from the account, and that lookup needs the chain database, so it runs on the main thread inside `push_transaction`.

For each FN-DSA-1024 signature the node:

1. Walks the permissions the transaction declares, and linked account permissions, up to `max_authority_depth`. This is the same depth rule as `authority_checker`. Parent permissions are not walked.
2. Keeps FN-DSA-1024 keys whose 8-byte hint matches the signature.
3. Runs Falcon verify of the 32-byte digest under those keys.

Exactly one key must verify. That key is inserted into the set `check_authorization` already uses, so weights, thresholds, and hybrid multisig are unchanged. A signature that matches nothing is `unsatisfied_authorization`. Two signatures for the same key are `tx_duplicate_sig`.

Limits on one transaction: 32 FN-DSA-1024 signatures, 64 candidate keys, 4 keys sharing one hint.

Epoch decay changes weights only. The keys on the authority stay, so a decayed key is still found and still has to meet the threshold.

A hybrid authority is ordinary multisig. Threshold 2 with one K1 key at weight 1 and one `PUB_F1024_` key at weight 1 requires both signatures. Either key can be removed later with `updateauth`.

RAM billing follows the serialized key, about 1800 bytes for each `PUB_F1024_`. The default transaction net limit is large enough for a 1289-byte signature.

## Tools and contracts

```
cleos create key --f1024
```

`keosd` accepts key type `F1024`. Import the `PVT_F1024_` string the same way as any other private key.

`cleos` validation that prints recovered keys will not print an FN-DSA-1024 key. Those signatures are checked against the account key and do not recover one. `get_required_keys` does match `PUB_F1024_` keys already in the authority.

Contracts can import:

```c
int32_t f1024_verify(const char* msg, uint32_t msg_len,
                    const char* sig, uint32_t sig_len,
                    const char* pub, uint32_t pub_len);
```

`sig` is the raw 1280-byte padded Falcon signature, not the 1289-byte account envelope. `pub` is the 1793-byte key. The message is capped at 64 KiB. The call returns 0 on success and -1 on failure. It is a genesis intrinsic, appended after `ed25519_verify`.

`recover_key` and `assert_recover_key` do not accept this key type.

## Verification arithmetic

Node verification and wallet signing use PQClean's Falcon-1024 clean implementation, commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`, under `libraries/libfc/src/crypto/falcon1024/`. Verification (`vrfy.c`) is integer NTT modulo 12289 and SHAKE-256. The floating-point type in that tree is an integer emulation of IEEE-754 (`fpr` is a `uint64_t`), and `set_fpu_cw` does nothing, so signing does not depend on native floating-point rounding either. The same bytes verify on x86_64 and ARM64.
