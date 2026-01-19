import hashlib

from tpm2_pytss import *

PRIVATE_KEY_HANDLE = 0x81000002
CHILD_KEY_HANDLE = 0x81000003


def create_primary_key() -> bytes:
    # Todo: perhaps there is no need to store the handle for the primary key as this key is not used at all after child key is created.
    """"
        Create a TPM Primary Key and a parent key the later is used for signing the digest
        In the script, the key created with the template (inPublic) acts as the parent.
        Its only purpose is to securely "wrap" the child signing key.

        When ectx.create() is called, the TPM uses the parent key to encrypt the new child key's private data.
        When ectx.load() is called, the TPM uses the parent key to decrypt the child key's private data, making it usable.
        TPMA_OBJECT.DECRYPT: This gives the parent key the fundamental permission to perform decryption.
        It's required so it can decrypt the private part of the child key during the load operation.
        TPMA_OBJECT.RESTRICTED: This is a crucial security setting that constrains the DECRYPT permission.
        It turns the key into a specialized storage key, preventing it from being used to decrypt arbitrary data
        from outside the TPM. This ensures it can only be used for its intended purpose of managing child keys.
    """

    """ Connect to the TPM using the ESAPI (Enhanced System API) interface.
        By not providing any connection details, we are telling the library to search for a usable TCTI
        (TPM Command Transmission Interface) automatically.
        It will try to connect via a device file (/dev/tpmrm0), a simulator, or other available methods.
    """
    # 1. Connect to the TPM
    tpm = ESAPI()
    try:
        # 2. Clear all transient objects
        """
            This clears all transient objects (like handles from a previous session) 
            but does not delete persistent objects (keys saved with evict_control) or other data stored in NV memory.
        """
        # tpm.startup(TPM2_SU.CLEAR)

        # 2. Start a policy session
        # We will use this session to build our PCR policy
        # policy_session = tpm.start_auth_session(tpm_key=ESYS_TR.NONE,
        #                                         bind=ESYS_TR.NONE,
        #                                         session_type=TPM2_SE.POLICY,
        #                                         symmetric=TPMT_SYM_DEF(),
        #                                         auth_hash=TPM2_ALG.SHA256)

        # 3. Define the PCR policy
        # This policy states that PCR 7 must have its current value for the policy to be met.
        # pcr_selection = TPML_PCR_SELECTION.parse("sha256:7")
        # tpm.policy_pcr(
        #     policy_session=policy_session,
        #     pcr_digest=TPM2B_DIGEST(),  # An empty digest means use the current PCR values
        #     pcrs=pcr_selection,
        # )

        # 4. Get the final policy digest from the session
        # This digest represents the PCR policy we just created.
        # policy_digest = tpm.policy_get_digest(policy_session=policy_session)
        """ objectAttributes (Object Attributes)
                The objectAttributes parameter is a collection of flags, combined using the | (bitwise OR) operator, 
                that dictate how the key can and cannot be used.
    
                - TPMA_OBJECT.USERWITHAUTH: Requires user authorization (like a password) to use the key. 
                    It cannot be used freely by any process that has its handle.
    
                - TPMA_OBJECT.RESTRICTED: Marks the key as a special "restricted" key. For a decryption key, 
                    this means it can only decrypt data encrypted with a specific padding scheme and it 
                    cannot be used for signing.
    
                - TPMA_OBJECT.DECRYPT: Explicitly permits this key to be used for decryption operations. 
                    This flag is typically paired with RESTRICTED.
    
                - TPMA_OBJECT.FIXEDTPM: This is a crucial security attribute that "locks" the key to the specific 
                    TPM that generated it. The key cannot be duplicated or moved to another TPM.
    
                - TPMA_OBJECT.FIXEDPARENT: Prevents the key from being moved under a different parent key within 
                    the same TPM. Once created, its position in the key hierarchy is fixed.
    
                - TPMA_OBJECT.SENSITIVEDATAORIGIN: Acts as a guarantee that the sensitive part of the key 
                    (i.e., the private key) was generated inside the TPM itself and not loaded from an external source.
            """
        """
            alg="rsa2048:rsassa:sha256" is composed of three parts separated by colons: type:scheme:hash.
    
            - rsa2048: This specifies the key's cryptographic algorithm and strength. 
                It's an RSA key with a 2048-bit modulus.
    
            - rsassa: This defines the default signing scheme for the key. 
                RSASSA stands for "RSA Signature Scheme with Appendix," which is the formal 
                name for the common signing process defined in the PKCS#1 v1.5 standard.
    
            - sha256: This part specifies the hash algorithm for the signing scheme. 
                Using null here makes the key more flexible. It means the key is not restricted to a single hash 
                algorithm (like SHA-256). Instead, the specific hash algorithm must be provided at the time of signing.
                Using sha256", we are creating a more restrictive signing key. In practice, 
                this means the key is permanently locked to using the SHA-256 hash algorithm for signing, 
                which simplifies the tpm.sign() command.
        """
        inPublic = TPM2B_PUBLIC(
            TPMT_PUBLIC.parse(
                alg="rsa2048",
                objectAttributes=TPMA_OBJECT.USERWITHAUTH
                                 | TPMA_OBJECT.RESTRICTED
                                 | TPMA_OBJECT.DECRYPT
                                 | TPMA_OBJECT.FIXEDTPM
                                 | TPMA_OBJECT.FIXEDPARENT
                                 | TPMA_OBJECT.SENSITIVEDATAORIGIN,
            )
        )

        inPublicRSA = TPM2B_PUBLIC(
            TPMT_PUBLIC.parse(
                alg="rsa2048:rsassa:null",
                objectAttributes=TPMA_OBJECT.USERWITHAUTH
                                 | TPMA_OBJECT.FIXEDPARENT
                                 | TPMA_OBJECT.FIXEDTPM
                                 | TPMA_OBJECT.SENSITIVEDATAORIGIN
                                 | TPMA_OBJECT.SIGN_ENCRYPT,
            )
        )
        # 6. Create the primary key with this policy-bound template
        inSensitive = TPM2B_SENSITIVE_CREATE()
        primary_key, _, _, _, _ = tpm.create_primary(inSensitive, inPublic)
        out_private, out_public, _, _, _ = tpm.create(primary_key, inSensitive, inPublicRSA)

        """
        ## Return Parameters
        - out_private (Object Handle):
            This is the most important return value. It's a temporary handle (an ESYS_TR object) 
            that acts as a reference to the new key now loaded in the TPM's memory. 
            We use this handle in subsequent commands to tell the TPM which key you want to use.
    
        - out_public (Public Key)
            This is a TPM2B_PUBLIC structure. It contains the complete public portion of the key that the TPM 
            just generated. This includes the public key algorithm, its final object attributes, its unique name, 
            and the public key data itself (e.g., the RSA public modulus).
    
        - creation_data (creationData)
            This is a TPM2B_CREATION_DATA structure. This data can be used to certify that the key was created by 
            this specific TPM with the properties you requested. 
            It contains information that binds the key's identity to its parent and the TPM that created it.
    
        - c (creationHash)
            This is a TPM2B_DIGEST structure. It's a cryptographic hash of the creationData. 
            It serves as a compact and verifiable summary of how the key was created.
    
        - d (creationTicket)
            This is a TPMT_TK_CREATION structure. It's a validation ticket that proves the creationHash is legitimate. 
            It's signed by the parent key (in this case, the hierarchy's primary seed) 
            and is used in advanced key attestation scenarios to prove to a third party that the key was created as claimed.
        """
        # 7. Make the policy-bound key persistent for future use
        persistent_key_handle = ESYS_TR(PRIVATE_KEY_HANDLE)
        tpm.evict_control(
            auth=ESYS_TR.OWNER,
            # provision=ESYS_TR.OWNER,
            object_handle=primary_key,
            persistent_handle=persistent_key_handle,
        )

        # print(f"Successfully created a PCR policy-bound key at handle {persistent_key_handle:x}")
        # --- Save the blobs for future use ---
        # 4. Save the CONTEXT of the loaded child key
        # This command also flushes child_handle from the TPM.
        child_handle = tpm.load(parent_handle=primary_key, in_private=out_private, in_public=out_public)
        persistent_key_handle = ESYS_TR(CHILD_KEY_HANDLE)
        tpm.evict_control(
            auth=ESYS_TR.OWNER,
            # provision=ESYS_TR.OWNER,
            object_handle=child_handle,
            persistent_handle=persistent_key_handle,
        )

        # child_key_context = tpm.context_save(save_handle=child_handle)
        # 5. Write the child key's context to an external file
        # Todo: add path in here to specify where to save the context of the child key
        # with open(key_path, "wb") as f:
        #     f.write(child_key_context.marshal())
        # print("✅ Child key context written to child_key.ctx")
        # 8. Clean up
        # tpm.flush_context(policy_session)
        tpm.flush_context(primary_key)
        tpm.flush_context(child_handle)
        return out_public.to_pem()
    finally:
        tpm.close()


def sign(digest: bytes) -> bytes:
    # 1. Connect to the TPM
    tpm = ESAPI()
    try:
        # 2. Clear all transient objects
        """
            This clears all transient objects (like handles from a previous session) 
            but does not delete persistent objects (keys saved with evict_control) or other data stored in NV memory.
        """
        persistent_primary_handle = ESYS_TR(PRIVATE_KEY_HANDLE)

        # print(f"Attempting to load child key, which depends on parent at handle {hex(persistent_primary_handle)}...")
        # Load the saved key blobs from files
        # 2. Create a context object from the blob
        # Todo: add path in here to specify from where to load the context of the child key
        # with open(key_path, "rb") as f:
        #     key_context_blob = f.read()
        #
        # context = TPMS_CONTEXT.unmarshal(key_context_blob)[0]
        parent_handle = tpm.tr_from_tpmpublic(TPM2_HANDLE(PRIVATE_KEY_HANDLE))
        persistent_child_handle = tpm.tr_from_tpmpublic(TPM2_HANDLE(CHILD_KEY_HANDLE))

        # 2. "Activate" the handle by reading its public part.
        #    This validates the handle within the current ESYS context.
        # print("Activating handle by calling tpm.read_public()...")
        # public_part, name, qualified_name = tpm.read_public(persistent_child_handle)
        # print(f"Successfully activated handle. Key Name: {name.hex()}")

        # 3. Set the authorization for the handle.
        #    Since the key has USERWITHAUTH, this step is REQUIRED before use.
        # if KEY_PASSWORD:
        #     auth = TPM2B_AUTH(KEY_PASSWORD)
        #     tpm.tr_set_auth(persistent_child_handle, auth)
        #     print("Authorization value set for the handle.")

        """
            This command takes the private/public blobs of the child key, uses the parent key (primary_key) 
            to decrypt and verify them, and loads the child key into the TPM's memory. 
            It returns a new handle (childHandle) that can be used for cryptographic operations
        """
        # child_handle = tpm.load(parent_key_handle, private_blob, public_blob)
        scheme = TPMT_SIG_SCHEME(scheme=TPM2_ALG.RSASSA)
        scheme.details.any.hashAlg = TPM2_ALG.SHA256
        validation = TPMT_TK_HASHCHECK(tag=TPM2_ST.HASHCHECK, hierarchy=TPM2_RH.OWNER)
        s = tpm.sign(persistent_child_handle, digest, scheme, validation)

        # print(s.sigAlg)
        # print(s.signature.rsassa.hash)
        # print(s.signature.rsassa.sig)
        # Clean up the loaded key when finished
        # digest1 = "ciao".encode()
        # res = tpm.verify_signature(loaded_child_handle, digest, s)
        # print(res)
        # pub = tpm.read_public(loaded_child_handle)
        # tpm.flush_context(persistent_child_handle)
        return bytes(s.signature.rsassa.sig)
    finally:
        tpm.close()


def stest_save_load_context():
    try:
        tpm = ESAPI()
        tpm.startup(TPM2_SU.CLEAR)

        # 1. Create a key
        key_template = TPM2B_PUBLIC(TPMT_PUBLIC.parse(alg="rsa2048"))
        key_handle, _, _, _, _ = tpm.create_primary(in_sensitive=TPM2B_SENSITIVE_CREATE(), in_public=key_template)

        print(f"--- Step 1: Created transient key with handle: {key_handle}")

        # 2. Save the context
        saved_context_obj = tpm.context_save(save_handle=key_handle)
        print(f"--- Step 2: Ran context_save.")
        print(f"    - Type of object from context_save(): {type(saved_context_obj)}")
        try:
            # 3. Convert to bytes
            context_bytes = saved_context_obj.marshal()
        except Exception as e:
            print(f"❌❌❌ FAILED. Error occurred during Step 3.")
            print(f"    - Error: {e}")
            return
        print(f"--- Step 3: Converted object to bytes (len: {len(context_bytes)}).")

        # 4. Re-create an object from bytes for loading
        #    Based on your feedback, this must be TPMS_CONTEXT
        context_to_load = TPMS_CONTEXT.unmarshal(context_bytes)[0]
        print(f"--- Step 4: Re-created a TPMS_CONTEXT object from bytes.")
        print(f"    - Type of object to be loaded: {type(context_to_load)}")
        try:
            # 5. Load the re-created object
            print(f"--- Step 5: Calling context_load...")
            loaded_handle = tpm.context_load(context=context_to_load)
            print(f"✅✅✅ SUCCESS! Context loaded with new handle: {loaded_handle}")
        except Exception as e:
            print(f"❌❌❌ FAILED. Error occurred during Step 5.")
            print(f"    - Error: {e}")
            return
        tpm.flush_context(loaded_handle)

    except Exception as e:
        print(e)


def delete_primary_key():
    # 1. Connect to the TPM
    tpm = ESAPI()
    try:
        try:
            # 2. Define the handle of the persistent key you want to delete
            persistent_handle = tpm.tr_from_tpmpublic(TPM2_HANDLE(PRIVATE_KEY_HANDLE))
            # 3. Try to read the public data from the handle
            print(f"Checking for key at handle {persistent_handle:x}...")
            tpm.read_public(object_handle=persistent_handle)
            print("✅ Key exists. Proceeding with deletion.")
            print(f"Attempting to delete persistent key at handle {persistent_handle:x}...")
        except TSS2_Exception as e:
            print(e)
            return

        try:
            # 3. Call evict_control, using the persistent handle for both arguments
            # This tells the TPM to remove the object at this NV index.
            tpm.evict_control(
                auth=ESYS_TR.OWNER,
                object_handle=persistent_handle,
                persistent_handle=persistent_handle,
            )
            print(f"✅ Successfully deleted parent persistent key.")

        except TSS2_Exception as e:
            print(f"❌ Error deleting key: {e}")


        try:
            # 2. Define the handle of the persistent key you want to delete
            persistent_handle = tpm.tr_from_tpmpublic(TPM2_HANDLE(CHILD_KEY_HANDLE))
            # 3. Try to read the public data from the handle
            print(f"Checking for key at handle {persistent_handle:x}...")
            tpm.read_public(object_handle=persistent_handle)
            print("✅ Key exists. Proceeding with deletion.")
            print(f"Attempting to delete persistent key at handle {persistent_handle:x}...")
        except TSS2_Exception as e:
            print(e)
            return

        try:
            # 3. Call evict_control, using the persistent handle for both arguments
            # This tells the TPM to remove the object at this NV index.
            tpm.evict_control(
                auth=ESYS_TR.OWNER,
                object_handle=persistent_handle,
                persistent_handle=persistent_handle,
            )
            print(f"✅ Successfully deleted child persistent key.")

        except TSS2_Exception as e:
            print(f"❌ Error deleting key: {e}")

    finally:
        tpm.close()


def clear_memory():
    try:
        # 1. Connect to the TPM
        tpm = ESAPI()

        # 2. Ask the TPM for a list of currently loaded transient handles
        # ESYS_TR.TRANSIENT_FIRST is the starting handle in the transient range.
        more_data, handles = tpm.get_capability(
            capability=TPM2_CAP.HANDLES,
            prop=TPM2_HC.TRANSIENT_FIRST,
            property_count=100  # A reasonably high number to get all handles
        )

        if not handles:
            print("✅ No transient object handles are currently loaded.")
        else:
            print("Flushing loaded transient object handles...")
            # 3. Loop through the list and flush each handle
            for handle in handles.data.handles:
                try:
                    handle = ESYS_TR(handle)
                    tpm.flush_context(flush_handle=handle)
                    print(f"  - Flushed handle: {handle:x}")
                except TSS2_Exception as e:
                    print(f"  - Could not flush handle {handle:x}: {e}")
            print("✅ All transient object handles flushed.")

    except TSS2_Exception as e:
        print(f"❌ An error occurred: {e}")


def start_up():
    tpm = ESAPI()
    try:
        tpm.startup(TPM2_SU.CLEAR)
    finally:
        tpm.close()


if __name__ == "__main__":
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes

    # stest_save_load_context()
    # exit()
    start_up()
    # clear_memory() still not working
    delete_primary_key()
    pub_key = create_primary_key()
    with open("/smartminer/keys/pub_key.pem", "wb") as f:
        f.write(pub_key)

    message = "Hello World!"
    # 1. Create a hash object using a specific algorithm
    hash_object = hashlib.sha256()
    # 3. Update the hash object with the data
    hash_object.update(message.encode())
    # 4. Get the resulting digest in your preferred format
    # .digest() returns the hash as a bytes object
    digest_bytes = hash_object.digest()

    # .hexdigest() returns the hash as a hexadecimal string
    digest_hex = hash_object.hexdigest()

    print(f"Data: {message}")
    print(f"Digest (bytes): {digest_bytes}")
    print(f"Digest (hex string): {digest_hex}")
    signature = sign(digest_bytes)
    print(f"Signature: {signature}")

    public_key = serialization.load_pem_public_key(pub_key)

    # Verify the signature
    try:
        public_key.verify(
            signature,
            message.encode(),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        print("The signature is valid.")
    except Exception as e:
        print(f"The signature is invalid.{e}")
