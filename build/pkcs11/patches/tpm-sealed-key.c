/* ------------------------------------------------------------------------
 * TPM-sealed token key (WOLFPKCS11_TPM_SEALED_KEY), nvolt patch (rc2 item 24 B).
 * Injected into src/internal.c by build/pkcs11/build-module.sh
 * (patch_tpm_sealed_key), right after the HashPIN forward declaration.
 *
 * Without this option the user PIN is checked in software (HashPIN verifier
 * in the token file) and the token storage key is derived from the PIN, so a
 * copy of the token files allows offline PIN guessing. With it:
 *  - the token storage key is 32 random bytes, sealed as a TPM2 KEYEDHASH
 *    object under the SRK whose authValue is the user PIN (noDA cleared, so
 *    the TPM's dictionary-attack lockout counts wrong PINs);
 *  - C_Login unseals it (the TPM checks the PIN). The sealed object can only
 *    be used through a salted policy session with TPM2_PolicyAuthValue
 *    (userWithAuth clear), so the PIN itself never crosses the TPM bus (only
 *    an HMAC keyed with sessionKey || PIN) and the unsealed key is
 *    response-encrypted by a second, non-authorizing salted HMAC session
 *    (see wp11_Tpm_Unseal for why not by the policy session itself);
 *    C_InitPIN / C_SetPIN create
 *    a new random key and seal it (C_SetPIN re-keys every object);
 *  - the SO PIN is checked the same way: a random secret sealed under the SO
 *    PIN, "unseal succeeded" is the check;
 *  - the userPin / soPin fields hold random bytes (no offline verifier);
 *  - the sealed blobs are stored as their own records (wp11_sealkey_<tok>_<n>,
 *    n=0 user, n=1 SO), written in the same atomic store pass as the token
 *    record. They hold no TPM state and only load under this TPM's SRK.
 *
 * Token flags (in the existing tokenFlags int; older modules ignore unknown
 * bits): USER_SEALED / SO_SEALED say which scheme a PIN uses, USER_PIN_EMPTY
 * replaces the "" probe at C_Initialize (under the sealed scheme a probe would
 * be a failed TPM authorization and count toward the lockout).
 *
 * The flags exist for CORRECTNESS ONLY: they route a PIN to the right check
 * and keep the legacy check away from a migrated store. They are not an
 * anti-rollback boundary: whoever can write the token store can also replace
 * the module, and restoring an old copy only exposes what that copy already
 * exposed.
 *
 * Legacy stores (written by modules without this option: unsalted SHA-256 on
 * the Windows CMake build, scrypt N=2^10 r=8 p=1 salted with the token seed
 * on Linux) carry no SEALED flag. For them, and only for them, a minimal
 * legacy check (wp11_Legacy_PinToKey) verifies the PIN and derives the old
 * key, so the application can log in and C_SetPIN the store into the sealed
 * scheme. A store with the flag never reaches the legacy check.
 * ------------------------------------------------------------------------ */
#ifdef WOLFPKCS11_TPM_SEALED_KEY
#ifndef WOLFPKCS11_TPM
    #error "WOLFPKCS11_TPM_SEALED_KEY requires WOLFPKCS11_TPM"
#endif
#ifdef WOLFPKCS11_TPM_STORE
    #error "WOLFPKCS11_TPM_SEALED_KEY is not wired for WOLFPKCS11_TPM_STORE (NV sizing)"
#endif

#define WP11_SEAL_USER  0
#define WP11_SEAL_SO    1

static int wp11_Token_Store(WP11_Token* token, int tokenId);

/* Map a TPM response code from a PIN-authorized command to a module error. */
static int wp11_Tpm_PinRc(int rc)
{
    if (rc == TPM_RC_SUCCESS)
        return 0;
    if (rc > 0 && (rc & RC_FMT1) != 0 &&
            ((rc & (RC_FMT1 | 0x3F)) == TPM_RC_AUTH_FAIL ||
             (rc & (RC_FMT1 | 0x3F)) == TPM_RC_BAD_AUTH)) {
        return PIN_INVALID_E;
    }
    if (rc == TPM_RC_LOCKOUT)
        return WP11_PIN_LOCKED_E;
    return (rc > 0) ? WC_HW_E : rc;
}

/* Fresh salted HMAC session with parameter encryption at index 1 for
 * TPM2_Create, so the PIN in inSensitive.userAuth and the sealed key are
 * encrypted on the bus (the parent SRK is authorized by an empty password). */
static int wp11_Tpm_SealSessionStart(WP11_Slot* slot, WOLFTPM2_SESSION* sess)
{
    int rc;

    XMEMSET(sess, 0, sizeof(*sess));
    rc = wolfTPM2_StartSession(&slot->tpmDev, sess, &slot->tpmSrk, NULL,
        TPM_SE_HMAC, TPM_ALG_CFB);
    if (rc == 0) {
        rc = wolfTPM2_SetAuthSession(&slot->tpmDev, 1, sess,
            (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
             TPMA_SESSION_continueSession));
        if (rc != 0)
            wolfTPM2_UnloadHandle(&slot->tpmDev, &sess->handle);
    }
    return rc;
}

static void wp11_Tpm_SealSessionEnd(WP11_Slot* slot, WOLFTPM2_SESSION* sess)
{
    wolfTPM2_UnsetAuth(&slot->tpmDev, 1);
    wolfTPM2_UnloadHandle(&slot->tpmDev, &sess->handle);
    /* Back to the default empty password session for the other users. */
    wolfTPM2_SetAuthPassword(&slot->tpmDev, 0, NULL);
}

/* Policy digest of a policy session that ran only TPM2_PolicyAuthValue:
 * SHA-256(32 zero bytes || TPM_CC_PolicyAuthValue, big endian). */
static int wp11_PolicyAuthValueDigest(TPM2B_DIGEST* d)
{
    byte buf[TPM_SHA256_DIGEST_SIZE + 4];

    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM_SHA256_DIGEST_SIZE + 0] = (byte)(TPM_CC_PolicyAuthValue >> 24);
    buf[TPM_SHA256_DIGEST_SIZE + 1] = (byte)(TPM_CC_PolicyAuthValue >> 16);
    buf[TPM_SHA256_DIGEST_SIZE + 2] = (byte)(TPM_CC_PolicyAuthValue >> 8);
    buf[TPM_SHA256_DIGEST_SIZE + 3] = (byte)(TPM_CC_PolicyAuthValue);
    d->size = TPM_SHA256_DIGEST_SIZE;
    return wc_Sha256Hash(buf, sizeof(buf), d->buffer);
}

/* Seal data under the SRK with authValue = pin. */
static int wp11_Tpm_Seal(WP11_Slot* slot, const char* pin, int pinLen,
    const byte* data, int dataSz, WOLFTPM2_KEYBLOB* blob)
{
    int rc;
    int tries = 0;
    TPMT_PUBLIC tmpl;
    WOLFTPM2_SESSION sess;

    if (pin == NULL)
        pin = "";
    if (pinLen < 0 || pinLen > (int)sizeof(blob->handle.auth.buffer))
        return PIN_INVALID_E;
    rc = wolfTPM2_GetKeyTemplate_KeySeal(&tmpl, TPM_ALG_SHA256);
    if (rc == 0) {
        /* The template sets noDA; clear it so wrong PINs count toward the
         * TPM dictionary-attack lockout. An EMPTY PIN (pin_mode none) keeps
         * noDA: there is nothing to guess, and a DA lockout (which any local
         * user can cause with wrong PINs elsewhere) must not stop the
         * empty-PIN unseal at C_Initialize of an unattended machine. */
        if (pinLen > 0)
            tmpl.objectAttributes &= ~TPMA_OBJECT_noDA;
        /* Use only through a policy session with TPM2_PolicyAuthValue: the
         * PIN is then proven by an HMAC (key sessionKey || PIN) and never
         * sent; a password session (PIN in cleartext) is refused. */
        tmpl.objectAttributes &= ~TPMA_OBJECT_userWithAuth;
        rc = wp11_PolicyAuthValueDigest(&tmpl.authPolicy);
    }
    if (rc == 0) {
        rc = wp11_Tpm_SealSessionStart(slot, &sess);
    }
    if (rc == 0) {
        do {
            rc = wolfTPM2_CreateKeySeal(&slot->tpmDev, blob,
                &slot->tpmSrk.handle, &tmpl, (const byte*)pin, pinLen, data,
                dataSz);
        } while (rc == TPM_RC_RETRY && ++tries < 5);
        wp11_Tpm_SealSessionEnd(slot, &sess);
    }
    return wp11_Tpm_PinRc(rc);
}

/* Unseal exactly outSz bytes from blob with authValue = pin. */
static int wp11_Tpm_Unseal(WP11_Slot* slot, const WOLFTPM2_KEYBLOB* blob,
    const char* pin, int pinLen, byte* out, int outSz)
{
    int rc;
    int loaded = 0;
    int started = 0;
    int encStarted = 0;
    int tries = 0;
    WOLFTPM2_KEYBLOB key;
    WOLFTPM2_SESSION sess;
    WOLFTPM2_SESSION encSess;
    Unseal_In in;
    Unseal_Out res;

    if (pin == NULL)
        pin = "";
    if (pinLen < 0 || pinLen > (int)sizeof(key.handle.auth.buffer))
        return PIN_INVALID_E;
    XMEMCPY(&key, blob, sizeof(key));
    XMEMSET(&res, 0, sizeof(res));
    XMEMSET(&sess, 0, sizeof(sess));
    XMEMSET(&encSess, 0, sizeof(encSess));
    /* Load under the SRK (empty password auth; the blob is TPM-encrypted). */
    rc = wolfTPM2_LoadKey(&slot->tpmDev, &key, &slot->tpmSrk.handle);
    loaded = (rc == 0);
    if (rc == 0) {
        /* Authorize the Unseal with a salted POLICY session that ran
         * TPM2_PolicyAuthValue (the object's only authorization path): the
         * PIN never crosses the TPM bus, only an HMAC keyed with
         * sessionKey || PIN. (wolfTPM 4.2 cannot use a plain HMAC session
         * for an object authorization at index 0, so a policy session it
         * is.) */
        rc = wolfTPM2_StartSession(&slot->tpmDev, &sess, &slot->tpmSrk, NULL,
            TPM_SE_POLICY, TPM_ALG_CFB);
        started = (rc == 0);
    }
    if (rc == 0) {
        /* The response (the unsealed key) is encrypted by a SEPARATE salted
         * HMAC session that authorizes nothing, never by the policy session:
         * the encryption key of an authorizing session is sessionKey ||
         * authValue, and TPMs disagree on whether the authValue is included
         * for an object whose userWithAuth is clear (ours). With such a TPM
         * (Hyper-V vTPM, Linux /dev/tpmrm0, rc2 blocker) the Unseal
         * "succeeded" but the client decrypted it with the other key: every
         * C_Login got a different, wrong token key, so token-key-encrypted
         * objects (nvolt's AES sealing key) failed to decode in the next
         * process and became invisible. A non-authorizing session has no
         * associated entity, so its key is sessionKey alone on every TPM. */
        rc = wolfTPM2_StartSession(&slot->tpmDev, &encSess, &slot->tpmSrk,
            NULL, TPM_SE_HMAC, TPM_ALG_CFB);
        encStarted = (rc == 0);
    }
    if (rc == 0)
        rc = wolfTPM2_PolicyAuthValue(&slot->tpmDev, &sess, (const byte*)pin, pinLen);
    if (rc == 0) {
        rc = wolfTPM2_SetAuthSession(&slot->tpmDev, 0, &sess,
            TPMA_SESSION_continueSession);
    }
    if (rc == 0)
        rc = wolfTPM2_SetAuthHandleName(&slot->tpmDev, 0, &key.handle);
    if (rc == 0) {
        rc = wolfTPM2_SetAuthSession(&slot->tpmDev, 1, &encSess,
            (TPMA_SESSION_encrypt | TPMA_SESSION_continueSession));
    }
    if (rc == 0) {
        XMEMSET(&in, 0, sizeof(in));
        in.itemHandle = key.handle.hndl;
        /* TPM_RC_RETRY: the TPM asks for the command again (seen when the
         * first DA-protected authorization after startup updates its NV
         * state). */
        do {
            rc = TPM2_Unseal(&in, &res);
        } while (rc == TPM_RC_RETRY && ++tries < 5);
    }
    if (encStarted) {
        wolfTPM2_UnsetAuth(&slot->tpmDev, 1);
        wolfTPM2_UnloadHandle(&slot->tpmDev, &encSess.handle);
    }
    if (started) {
        wolfTPM2_UnsetAuth(&slot->tpmDev, 0);
        wolfTPM2_UnloadHandle(&slot->tpmDev, &sess.handle);
    }
    wolfTPM2_SetAuthPassword(&slot->tpmDev, 0, NULL);
    if (loaded)
        wolfTPM2_UnloadHandle(&slot->tpmDev, &key.handle);
#ifdef DEBUG_WOLFTPM
    printf("wp11_Tpm_Unseal: rc 0x%x (%s), size %d\n", rc,
        wolfTPM2_GetRCString(rc), (int)res.outData.size);
#endif
    if (rc == 0 && res.outData.size != outSz)
        rc = BAD_STATE_E;
    if (rc == 0)
        XMEMCPY(out, res.outData.buffer, outSz);
    wc_ForceZero(&res, sizeof(res));
    wc_ForceZero(&key.handle.auth, sizeof(key.handle.auth));
    wc_ForceZero(&sess, sizeof(sess));
    wc_ForceZero(&encSess, sizeof(encSess));
    return wp11_Tpm_PinRc(rc);
}

/* Legacy derivations: kind 0 = unsalted SHA-256 (the Windows CMake build of
 * older modules), kind 1 = scrypt N=2^10 r=8 p=1 salted (the Linux build). */
static int wp11_LegacyKdf(int kind, const char* pin, int pinLen, byte* seed,
    byte* out)
{
    if (kind == 0) {
        XMEMSET(out, 0, PIN_HASH_SZ);
        return wc_Sha256Hash((const byte*)pin, (word32)pinLen, out);
    }
#ifdef HAVE_SCRYPT
    if (kind == 1) {
        return wc_scrypt(out, (const byte*)pin, pinLen, seed, PIN_SEED_SZ,
            WP11_HASH_PIN_COST, WP11_HASH_PIN_BLOCKSIZE,
            WP11_HASH_PIN_PARALLEL, PIN_HASH_SZ);
    }
#else
    (void)seed;
#endif
    return NOT_COMPILED_IN;
}

/* Verify a PIN against a legacy (unsealed) verifier and, when keyOut is not
 * NULL, derive the old token key with the same derivation. Reached ONLY for
 * a PIN whose SEALED flag is clear. */
static int wp11_Legacy_PinToKey(const char* pin, int pinLen, byte* pinSeed,
    const byte* verifier, int verifierLen, byte* keySeed, byte* keyOut)
{
    byte hash[PIN_HASH_SZ];
    int kind;
    int r;
    int ret = PIN_INVALID_E;

    if (pin == NULL)
        pin = "";
    if (verifierLen != PIN_HASH_SZ)
        return PIN_INVALID_E;
    for (kind = 0; kind < 2 && ret == PIN_INVALID_E; kind++) {
        r = wp11_LegacyKdf(kind, pin, pinLen, pinSeed, hash);
        if (r == NOT_COMPILED_IN)
            continue;
        if (r != 0) {
            ret = r;
            break;
        }
        if (WP11_ConstantCompare(hash, verifier, PIN_HASH_SZ)) {
            ret = 0;
            if (keyOut != NULL)
                ret = wp11_LegacyKdf(kind, pin, pinLen, keySeed, keyOut);
        }
    }
    wc_ForceZero(hash, sizeof(hash));
    return ret;
}

/* User PIN -> token key: unseal (sealed scheme) or the legacy check. The
 * flags and the blob are read under the slot lock; the caller must not hold
 * it. A PIN changed meanwhile is caught by the callers' seed checks. */
static int wp11_Sealed_UserPinToKey(WP11_Slot* slot, const char* pin,
    int pinLen, byte* pinSeed, const byte* verifier, int verifierLen,
    byte* keySeed, byte* keyOut)
{
    int ret;
    int flags;
    WOLFTPM2_KEYBLOB blob;

    WP11_Lock_LockRO(&slot->lock);
    flags = slot->token.tokenFlags;
    XMEMCPY(&blob, &slot->token.seal[WP11_SEAL_USER], sizeof(blob));
    WP11_Lock_UnlockRO(&slot->lock);

    if ((flags & WP11_TOKEN_FLAG_USER_SEALED) != 0) {
        if ((flags & WP11_TOKEN_FLAG_USER_PIN_EMPTY) != 0 && pinLen != 0)
            ret = PIN_INVALID_E;
        else
            ret = wp11_Tpm_Unseal(slot, &blob, pin, pinLen, keyOut,
                                  AES_256_KEY_SIZE);
    }
    else {
        ret = wp11_Legacy_PinToKey(pin, pinLen, pinSeed, verifier,
                                   verifierLen, keySeed, keyOut);
    }
    wc_ForceZero(&blob, sizeof(blob));
    return ret;
}

/* Replacement body of WP11_Slot_CheckUserPin. An empty-PIN probe of a sealed
 * PIN is answered from the flags, never by the TPM. */
static int wp11_Sealed_CheckUserPin(WP11_Slot* slot, char* pin, int pinLen)
{
    int flags;
    int verifierLen;
    byte pinSeed[PIN_SEED_SZ];
    byte verifier[PIN_HASH_SZ];
    byte seed[PIN_SEED_SZ];
    byte key[AES_256_KEY_SIZE];
    int ret;

    WP11_Lock_LockRO(&slot->lock);
    flags = slot->token.tokenFlags;
    XMEMCPY(pinSeed, slot->token.userPinSeed, sizeof(pinSeed));
    XMEMCPY(verifier, slot->token.userPin, sizeof(verifier));
    verifierLen = slot->token.userPinLen;
    XMEMCPY(seed, slot->token.seed, sizeof(seed));
    WP11_Lock_UnlockRO(&slot->lock);

    if (!(flags & WP11_TOKEN_FLAG_USER_PIN_SET))
        ret = PIN_NOT_SET_E;
    else if ((flags & WP11_TOKEN_FLAG_USER_SEALED) != 0 && pinLen == 0)
        ret = (flags & WP11_TOKEN_FLAG_USER_PIN_EMPTY) ? 0 : PIN_INVALID_E;
    else
        ret = wp11_Sealed_UserPinToKey(slot, pin, pinLen, pinSeed, verifier,
                                       verifierLen, seed, key);
    wc_ForceZero(key, sizeof(key));
    wc_ForceZero(verifier, sizeof(verifier));
    return ret;
}

/* Replacement body of WP11_Slot_CheckSOPin. */
static int wp11_Sealed_CheckSOPin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret = 0;
    int flags;
    int verifierLen;
    byte pinSeed[PIN_SEED_SZ];
    byte verifier[PIN_HASH_SZ];
    byte secret[AES_256_KEY_SIZE];
    WOLFTPM2_KEYBLOB blob;

    WP11_Lock_LockRO(&slot->lock);
    flags = slot->token.tokenFlags;
    XMEMCPY(pinSeed, slot->token.soPinSeed, sizeof(pinSeed));
    XMEMCPY(verifier, slot->token.soPin, sizeof(verifier));
    verifierLen = slot->token.soPinLen;
    XMEMCPY(&blob, &slot->token.seal[WP11_SEAL_SO], sizeof(blob));
    WP11_Lock_UnlockRO(&slot->lock);

    if (!(flags & WP11_TOKEN_FLAG_SO_PIN_SET))
        ret = PIN_NOT_SET_E;
    else if ((flags & WP11_TOKEN_FLAG_SO_SEALED) != 0)
        ret = wp11_Tpm_Unseal(slot, &blob, pin, pinLen, secret,
                              sizeof(secret));
    else
        ret = wp11_Legacy_PinToKey(pin, pinLen, pinSeed, verifier,
                                   verifierLen, NULL, NULL);
    wc_ForceZero(secret, sizeof(secret));
    wc_ForceZero(verifier, sizeof(verifier));
    wc_ForceZero(&blob, sizeof(blob));
    return ret;
}

/* New random token key sealed under pin, plus random filler for the unused
 * software verifier field. */
static int wp11_Sealed_NewUserKey(WP11_Slot* slot, char* pin, int pinLen,
    byte* filler, byte* key, WOLFTPM2_KEYBLOB* blob)
{
    int ret;

    WP11_Lock_LockRW(&slot->token.rngLock);
    ret = wc_RNG_GenerateBlock(&slot->token.rng, filler, PIN_HASH_SZ);
    if (ret == 0)
        ret = wc_RNG_GenerateBlock(&slot->token.rng, key, AES_256_KEY_SIZE);
    WP11_Lock_UnlockRW(&slot->token.rngLock);
    if (ret == 0)
        ret = wp11_Tpm_Seal(slot, pin, pinLen, key, AES_256_KEY_SIZE, blob);
    return ret;
}

/* Replacement body of WP11_Slot_SetSOPin. */
static int wp11_Sealed_SetSOPin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret;
    WP11_Token* token = &slot->token;
    byte filler[PIN_HASH_SZ];
    byte pinSeed[PIN_SEED_SZ];
    byte secret[AES_256_KEY_SIZE];
    byte oldPin[PIN_HASH_SZ];
    byte oldPinSeed[PIN_SEED_SZ];
    int oldPinLen;
    int oldFlags;
    WOLFTPM2_KEYBLOB blob;
    WOLFTPM2_KEYBLOB oldBlob;

    WP11_Lock_LockRW(&token->rngLock);
    ret = wc_RNG_GenerateBlock(&token->rng, filler, sizeof(filler));
    if (ret == 0)
        ret = wc_RNG_GenerateBlock(&token->rng, pinSeed, sizeof(pinSeed));
    if (ret == 0)
        ret = wc_RNG_GenerateBlock(&token->rng, secret, sizeof(secret));
    WP11_Lock_UnlockRW(&token->rngLock);
    if (ret == 0)
        ret = wp11_Tpm_Seal(slot, pin, pinLen, secret, sizeof(secret), &blob);

    WP11_Lock_LockRW(&slot->lock);
    if (ret == 0) {
        /* Order is slot, token, storeLock: no store runs from here on. */
        WP11_Lock_LockRW(&token->lock);
        XMEMCPY(oldPin, token->soPin, sizeof(oldPin));
        XMEMCPY(oldPinSeed, token->soPinSeed, sizeof(oldPinSeed));
        oldPinLen = token->soPinLen;
        oldFlags = token->tokenFlags;
        XMEMCPY(&oldBlob, &token->seal[WP11_SEAL_SO], sizeof(oldBlob));

        XMEMCPY(token->soPinSeed, pinSeed, sizeof(token->soPinSeed));
        XMEMCPY(token->soPin, filler, sizeof(token->soPin));
        token->soPinLen = sizeof(token->soPin);
        XMEMCPY(&token->seal[WP11_SEAL_SO], &blob, sizeof(blob));
        token->tokenFlags |= WP11_TOKEN_FLAG_SO_PIN_SET |
                             WP11_TOKEN_FLAG_SO_SEALED;
        ret = wp11_Token_Store(token, (int)slot->id);
        if (ret != 0 && (oldFlags & WP11_TOKEN_FLAG_SO_PIN_SET)) {
            /* Keep the PIN that is still in storage in effect. */
            XMEMCPY(token->soPin, oldPin, sizeof(oldPin));
            XMEMCPY(token->soPinSeed, oldPinSeed, sizeof(oldPinSeed));
            token->soPinLen = oldPinLen;
            token->tokenFlags = oldFlags;
            XMEMCPY(&token->seal[WP11_SEAL_SO], &oldBlob, sizeof(oldBlob));
        }
        WP11_Lock_UnlockRW(&token->lock);
    }
    WP11_Lock_UnlockRW(&slot->lock);

    wc_ForceZero(secret, sizeof(secret));
    wc_ForceZero(filler, sizeof(filler));
    wc_ForceZero(oldPin, sizeof(oldPin));
    wc_ForceZero(&blob, sizeof(blob));
    wc_ForceZero(&oldBlob, sizeof(oldBlob));
    return ret;
}

/* Sealed blob records: u32 len + TPM2B_PUBLIC (marshalled), u32 len +
 * TPM2B_PRIVATE buffer. */
static int wp11_Sealed_StoreBlob(int tokenId, int which,
    WOLFTPM2_KEYBLOB* blob)
{
    int ret;
    int pubSz = 0;
    void* storage = NULL;
    byte pubBuf[sizeof(TPM2B_PUBLIC) + sizeof(UINT16)];

    ret = TPM2_AppendPublic(pubBuf, (word32)sizeof(pubBuf), &pubSz,
        &blob->pub);
    if (ret == 0) {
        ret = wp11_storage_open(WOLFPKCS11_STORE_SEALKEY, tokenId, which,
            pubSz + blob->priv.size, &storage);
    }
    if (ret == 0) {
        ret = wp11_storage_write_array(storage, pubBuf, (word32)pubSz);
        if (ret == 0) {
            ret = wp11_storage_write_array(storage, blob->priv.buffer,
                blob->priv.size);
        }
        ret = wp11_storage_close_write(storage, ret);
    }
    return ret;
}

static int wp11_Sealed_LoadBlob(int tokenId, int which,
    WOLFTPM2_KEYBLOB* blob)
{
    int ret;
    int used = 0;
    word32 len = 0;
    void* storage = NULL;
    byte pubBuf[sizeof(TPM2B_PUBLIC) + sizeof(UINT16)];

    XMEMSET(blob, 0, sizeof(*blob));
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_SEALKEY, tokenId, which,
        &storage);
    if (ret == 0) {
        ret = wp11_storage_read_array(storage, pubBuf, &len,
            (word32)sizeof(pubBuf));
        if (ret == 0)
            ret = TPM2_ParsePublic(&blob->pub, pubBuf, len, &used);
        if (ret == 0) {
            ret = wp11_storage_read_array(storage, blob->priv.buffer, &len,
                (word32)sizeof(blob->priv.buffer));
            blob->priv.size = (UINT16)len;
        }
        wp11_storage_close(storage);
    }
    if (ret != 0)
        ret = BUFFER_E;
    return ret;
}

/* Called at the end of a token store pass that wrote the token record. */
static int wp11_Sealed_StoreBlobs(WP11_Token* token, int tokenId)
{
    int ret = 0;

    if (token->tokenFlags & WP11_TOKEN_FLAG_USER_SEALED)
        ret = wp11_Sealed_StoreBlob(tokenId, WP11_SEAL_USER,
                                    &token->seal[WP11_SEAL_USER]);
    if (ret == 0 && (token->tokenFlags & WP11_TOKEN_FLAG_SO_SEALED))
        ret = wp11_Sealed_StoreBlob(tokenId, WP11_SEAL_SO,
                                    &token->seal[WP11_SEAL_SO]);
    return ret;
}

/* Called from wp11_Token_Load after the token record was read. */
static int wp11_Sealed_LoadBlobs(WP11_Token* token, int tokenId)
{
    int ret = 0;

    if (token->tokenFlags & WP11_TOKEN_FLAG_USER_SEALED)
        ret = wp11_Sealed_LoadBlob(tokenId, WP11_SEAL_USER,
                                   &token->seal[WP11_SEAL_USER]);
    if (ret == 0 && (token->tokenFlags & WP11_TOKEN_FLAG_SO_SEALED))
        ret = wp11_Sealed_LoadBlob(tokenId, WP11_SEAL_SO,
                                   &token->seal[WP11_SEAL_SO]);
    return ret;
}

/* CK_TOKEN_INFO flags for a PIN still on the legacy (software) scheme:
 * CKF_USER_PIN_TO_BE_CHANGED / CKF_SO_PIN_TO_BE_CHANGED. C_SetPIN (any new
 * or the same PIN) moves it to the sealed scheme. */
CK_FLAGS WP11_Slot_SealedPinFlags(WP11_Slot* slot)
{
    CK_FLAGS f = 0;
    int flags;

    WP11_Lock_LockRO(&slot->lock);
    flags = slot->token.tokenFlags;
    WP11_Lock_UnlockRO(&slot->lock);
    if ((flags & WP11_TOKEN_FLAG_USER_PIN_SET) &&
            !(flags & WP11_TOKEN_FLAG_USER_SEALED))
        f |= CKF_USER_PIN_TO_BE_CHANGED;
    if ((flags & WP11_TOKEN_FLAG_SO_PIN_SET) &&
            !(flags & WP11_TOKEN_FLAG_SO_SEALED))
        f |= CKF_SO_PIN_TO_BE_CHANGED;
    return f;
}
#endif /* WOLFPKCS11_TPM_SEALED_KEY */
/* ---------------------- end of TPM-sealed token key ---------------------- */
