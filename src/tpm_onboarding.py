import logging
from cryptography import x509

from tpm2_pytss import ESAPI, TPM2B_PUBLIC, TPMT_SYM_DEF, TPM2_ALG, TPMU_SYM_KEY_BITS, TPMU_SYM_MODE, ESYS_TR, TPM2_SE, \
    TPMA_SESSION, TPMS_RSA_PARMS, TPMS_ECC_PARMS, TPMT_SIG_SCHEME, TPMT_KDF_SCHEME, TPMT_PUBLIC, TPM2_HANDLE, \
    TSS2_Exception, TPML_PCR_SELECTION, TPM2_ALG_ID, TPMS_PCR_SELECTION, TPMT_SYM_DEF_OBJECT, TPMT_RSA_SCHEME, \
    TPMU_SIG_SCHEME, TPMS_SIGNATURE_RSA, TPMU_ASYM_SCHEME, TPMU_PUBLIC_PARMS, TPMU_PUBLIC_ID, TPM2B_PUBLIC_KEY_RSA, \
    TPMS_SCHEME_HASH, TPMA_OBJECT
from tpm2_pytss.utils import create_ek_template, NVReadEK
from cryptography.hazmat.primitives import serialization

logger = logging.getLogger(__name__)


def get_ek_certificate(tcti) -> dict[str, bytes | str] | None:
    try:

        with ESAPI(tcti=tcti) as esapi:
            logging.debug("✅ Connected to TPM.")

            logging.debug("🔑 Creating EK template using the high-level function...")
            nv_read_callback = NVReadEK(esapi)
            # We use our conceptual function to demonstrate the pattern
            ek_cert_bytes, ek_public_template = create_ek_template(
                # ektype='EK-ECC256',
                ektype='EK-RSA2048',
                nv_read_cb=nv_read_callback
            )

            logging.debug("  > Function executed successfully.")

            # --- Step 3: Use the results ---
            ek_cert = x509.load_der_x509_certificate(ek_cert_bytes)
            pem_bytes = ek_cert.public_bytes(serialization.Encoding.PEM)
            pem_str = pem_bytes.decode("ascii")
            logging.debug("\n--- EK Certificate Details (from callback result) ---")
            logging.debug(f"Subject: {ek_cert.subject.rfc4514_string()}")
            logging.debug(f"Issuer:  {ek_cert.issuer.rfc4514_string()}")
            logging.debug(f"Serial Number:  {ek_cert.serial_number}")
            logging.debug("---------------------------------------------------\n")
            logging.debug(f"Pem format: \n {pem_str}")
            logging.debug("Public Template created successfully.")

            pub = TPM2B_PUBLIC(ek_public_template)
            logging.debug(f"Public template: {pub}")
            return {
                "ek_certificate": ek_cert_bytes,
                "ek_serial_number": str(ek_cert.serial_number),
            }
    except Exception as e:
        logging.error(f"An error occurred: {e}")


# Example persistent handle for a pre-existing EK (must match environment setup)
EK_PERSISTENT_HANDLE = 0x1C00002

PERSISTENT_AK_HANDLE = 0x81000001

# Owner/Platform handle and authorization for persistence (for EvictControl)
# NOTE: In production, Owner Auth should be managed securely. Using ESYS_TR.OWNER
# assumes default authorization is configured or applied later.
OWNER_HANDLE = ESYS_TR.OWNER

# --- Key Template Definitions ---

# TCG-compliant AK Attributes: restricted, sign, fixedtpm, fixedparent, sensitiveorigin




def setup_ek_policy_session(ectx, ek_handle):
    """
        Establishes an authorized policy session bound to the Endorsement Hierarchy (EH)
        for use with commands requiring EK authorization (Create, Load, ActivateCredential).
        Note: This session is single-use and must be re-run for each command.
        """
    print("-> Setting up new EK Policy Session...")

    # Define session symmetric parameters (e.g., XOR/SHA256 for key, AES-CFB for mode)
    sym = TPMT_SYM_DEF(
        algorithm=TPM2_ALG.XOR,
        keyBits=TPMU_SYM_KEY_BITS(exclusiveOr=TPM2_ALG.SHA256),
        mode=TPMU_SYM_MODE(aes=TPM2_ALG.CFB),
    )

    # Start the policy session
    session = ectx.start_auth_session(
        tpm_key=ek_handle,
        bind=ESYS_TR.NONE,
        session_type=TPM2_SE.POLICY,
        symmetric=sym,
        auth_hash=TPM2_ALG.SHA256,
    )

    # Bind the session to the Endorsement Hierarchy's authorization secret
    # This assumes the EH authorization is being used (e.g., policySecret)
    nonce = ectx.trsess_get_nonce_tpm(session)
    expiration = -(10 * 365 * 24 * 60 * 60)  # Set expiration far in the future

    # Authorize session against ESYS_TR.ENDORSEMENT
    ectx.policy_secret(
        ESYS_TR.ENDORSEMENT,
        session,
        nonce,
        b"",
        b"",
        expiration
    )

    # Set session attributes for parameter encryption/decryption
    ectx.trsess_set_attributes(session, TPMA_SESSION.ENCRYPT | TPMA_SESSION.DECRYPT)

    print("-> EK Policy Session established successfully.")
    return session


def create_ak_template(algorithm=TPM2_ALG.RSA):
    """
    Creates a TCG-compliant TPM2B_PUBLIC structure for the Attestation Key.
    """
    name_alg = TPM2_ALG.SHA256

    # Define parameters based on key type (RSA or ECC)
    if algorithm == TPM2_ALG.RSA:
        parms = TPMU_PUBLIC_PARMS(
            rsaDetail=TPMS_RSA_PARMS(
                symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),  # AKs are for signing, not encrypting
                scheme=TPMT_RSA_SCHEME(
                    scheme=TPM2_ALG.RSASSA,
                    details=TPMU_ASYM_SCHEME(
                        anySig=TPMS_SCHEME_HASH(hashAlg=TPM2_ALG.SHA256)
                    )
                ),
                keyBits=2048,
                exponent=0,

            )
        )
    elif algorithm == TPM2_ALG.ECC:
        parms = TPMS_ECC_PARMS(
            symmetric=TPMT_SYM_DEF(scheme=TPM2_ALG.NULL),
            scheme=TPMT_SIG_SCHEME(scheme=TPM2_ALG.ECDSA, details={'hashAlg': TPM2_ALG.SHA256}),
            curveID=TPM2_ALG.NIST_P256,
            kdf=TPMT_KDF_SCHEME(scheme=TPM2_ALG.NULL),
        )
    else:
        raise ValueError("Unsupported key algorithm for AK template.")

    AK_ATTRIBUTES_STRING = TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT | TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.USERWITHAUTH | TPMA_OBJECT.RESTRICTED | TPMA_OBJECT.SIGN_ENCRYPT

    # Construct the public key structure with mandatory attributes
    public_area = TPMT_PUBLIC(
        type=algorithm,
        nameAlg=name_alg,
        objectAttributes=AK_ATTRIBUTES_STRING,
        parameters=parms,
        unique=TPMU_PUBLIC_ID(rsa=TPM2B_PUBLIC_KEY_RSA(buffer=b'\0' * 256))
    )

    # Return as TPM2B_PUBLIC (standard output format for templates)
    return TPM2B_PUBLIC(publicArea=public_area)

def create_srk_template():
    # Standard RSA SRK attributes:
    # restricted | decrypt | fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth
    obj_attrs = (TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT |
                 TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.USERWITHAUTH |
                 TPMA_OBJECT.RESTRICTED | TPMA_OBJECT.DECRYPT)

    return TPM2B_PUBLIC(
        publicArea=TPMT_PUBLIC(
            type=TPM2_ALG.RSA,
            nameAlg=TPM2_ALG.SHA256,
            objectAttributes=obj_attrs,
            parameters=TPMU_PUBLIC_PARMS(
                rsaDetail=TPMS_RSA_PARMS(
                    symmetric=TPMT_SYM_DEF_OBJECT(
                        algorithm=TPM2_ALG.AES,
                        keyBits=128,
                        mode=TPM2_ALG.CFB
                    ),
                    scheme=TPMT_RSA_SCHEME(scheme=TPM2_ALG.NULL),
                    keyBits=2048,
                    exponent=0
                )
            ),
            unique=TPMU_PUBLIC_ID(rsa=TPM2B_PUBLIC_KEY_RSA(buffer=b'\0'*256))
        )
    )

def create_and_load_ak(tcti=None):
    """
    Executes the full AK creation and loading workflow via ESAPI.
    """
    try:
        # 1. Initialize ESAPI context
        with ESAPI(tcti=tcti) as ectx:
            print("--- Stage 1: Context and EK Reference ---")
            # Clear startup in a simulator environment for reproducibility (optional but helpful)
            # ectx.startup(TPM2_SU.CLEAR)

            # Reference the EK using its persistent handle
            ek_handle = ectx.tr_from_tpmpublic(TPM2_HANDLE(EK_PERSISTENT_HANDLE))
            print(f"EK Handle: {ek_handle} referenced (0x{EK_PERSISTENT_HANDLE:x})")
            srk_template = create_srk_template()
            srk_handle = ectx.create_primary(in_public=srk_template, primary_handle=ESYS_TR.RH_OWNER)
            print(f"SRK created as parent. Handle: {srk_handle}")
            # --- Preparatory Step: Create AK Template ---
            # Define AK as RSA 2048 key with restricted|sign attributes
            ak_public_template = create_ak_template(TPM2_ALG.RSA)
            print(f"AK Template defined with attributes: {ak_public_template.publicArea.objectAttributes}")

            # 2. Create the AK
            print("\n--- Stage 2: TPM2_Create (Generating AK) ---")

            # Setup session for Create command (consumes session)
            # session_create = setup_ek_policy_session(ectx, ek_handle)

            # Generate the AK key material, wrapped by the EK
            ak_priv, ak_pub, creation_data, creation_hash, creation_ticket = ectx.create(
                parent_handle=srk_handle,
                in_sensitive=None,
                in_public=ak_public_template,
                # session1=session_create
            )
            print("AK created successfully. Key blobs generated.")
            print(f"AK Public Name: {ak_pub.get_name().hex()}")

            # 3. Load the AK
            print("\n--- Stage 3: TPM2_Load (Activating AK) ---")

            # Setup new session for Load command (consumes session)
            #session_load = setup_ek_policy_session(ectx, ek_handle)

            # Load the wrapped private key blob, confirming EK residency
            ak_handle_transient = ectx.load(
                ek_handle,
                ak_priv,
                ak_pub,
                #session1=session_load
            )
            print(f"AK loaded successfully. Transient Handle: {ak_handle_transient}")

            # 4. Optional: Persist the AK for permanent use

            print(f"\n--- Stage 4: TPM2_EvictControl (Persisting AK at 0x{PERSISTENT_AK_HANDLE:x}) ---")

            # NOTE: EvictControl requires Owner/Platform authorization.
            # Assuming Owner authorization is set up externally or session is simplified for this demo.

            # If the transient handle is already persistent, evict it first (cleanup)
            try:
                ectx.evict_control(OWNER_HANDLE, ESYS_TR(PERSISTENT_AK_HANDLE), 0)
                print(f"Pre-existing key at 0x{PERSISTENT_AK_HANDLE:x} evicted (cleanup).")
            except TSS2_Exception as e:
                # Ignore if object doesn't exist
                if "objectHandle" not in str(e):
                    raise

            # Persist the newly loaded key
            ectx.evict_control(
                OWNER_HANDLE,
                ak_handle_transient,
                PERSISTENT_AK_HANDLE,
                #session1=ESYS_TR.PASSWORD  # Using default password auth for Owner for simplicity
            )
            print(f"AK persisted successfully to persistent handle 0x{PERSISTENT_AK_HANDLE:x}")
    except TSS2_Exception as e:
        print(f"\nERROR: TPM operation failed: {e}")


def generate_quote(nonce: bytes = b"RemoteAttestationChallenge",
                   ak_public_path: str = "ak.pub",
                   ak_private_path: str = "ak.priv") -> tuple[bytes, bytes]:
    """
    This function loads a pre-existing Attestation Key (AK),
    uses it to sign a quote over PCRs 0-9 (SHA256) with the
    provided nonce, and returns the attestation data and signature.

    Args:
        nonce: The challenge (random bytes) sent by the server.
        ak_public_path: Path to the saved public blob of the AK.
        ak_private_path: Path to the saved private blob of the AK.

    Returns:
        A tuple of (attest_data, signature_blob).
    """

    try:
        # 1. Initialize ESAPI context
        with ESAPI() as ectx:
            # 5. Validation: Demonstrate AK functionality via Quoting
            print("\n--- Stage 5: TPM2_Quote (Validating AK) ---")

            # Since the AK is 'restricted', use TPM2_ALG.NULL scheme
            quote_scheme = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL)

            # 3. Define PCR selection for SHA256, PCRs 0-9
            # Byte 0: 0xFF covers PCRs 0,1,2,3,4,5,6,7
            # Byte 1: 0x03 covers PCRs 8,9
            # Byte 2: 0x00 covers no more
            pcr_selection = TPML_PCR_SELECTION(
                count=1,
                pcrSelections=[
                    TPMS_PCR_SELECTION(
                        hash=TPM2_ALG_ID.SHA256,
                        sizeofSelect=3,
                        pcrSelect=[0xFF, 0x03, 0x00]
                    )
                ]
            )

            # Reference the now persistent AK handle for signing
            ak_handle_persisted = ectx.tr_from_tpmpublic(TPM2_HANDLE(PERSISTENT_AK_HANDLE))

            # Perform the quote
            quoted_attest, signature_struct = ectx.quote(
                sign_handle=ak_handle_persisted,
                qualifying_data=nonce,
                in_scheme=quote_scheme,
                pcr_select=pcr_selection
            )

            print("AK successfully used to generate a TPM Quote.")
            print(f"Quote signature size: {len(signature_struct.signature.rsassa.sig)}")

            # Cleanup the transient handle used for persistence
            ectx.tr_close(ak_handle_persisted)
    except TSS2_Exception as e:
        print(f"\nERROR: TPM operation failed: {e}")


import os

if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    var1 = os.environ.get("TSS2_TCTI", None)
    # ret = get_ek_certificate(tcti=var1)
    # print(ret)
    create_and_load_ak(tcti=var1)
