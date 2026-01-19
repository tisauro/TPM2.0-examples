from tpm2_pytss import *
import logging

REGISTRATION_NV_INDEX = 0x1500019
NV_SIZE = 1

log = logging.getLogger(__name__)

def read_registration_flag() -> bool:
    tpm = None
    try:
        tpm = ESAPI()

        # 3. Read the NVRAM contents
        # The esapi.nvread() method reads the data.
        # The arguments are:
        #   - auth_handle: The handle used to authorize the command (e.g., TPM2_RH.OWNER).
        #   - nv_index_handle: The handle of the NV index to read.
        #   - size: The number of bytes to read. For a full read, use the defined size.
        #   - offset: The starting offset.
        #   - auth_password: The authorization password for the read.
        log.debug(f"Reading from NV index: 0x{REGISTRATION_NV_INDEX:x}")

        # Obtain a TR handle for the NV index
        nv_handle = TPM2_HANDLE(REGISTRATION_NV_INDEX)
        nv_tr = tpm.tr_from_tpmpublic(nv_handle)

        # Get NV public info to know the correct size to read
        nv_pub, _name = tpm.nv_read_public(nv_tr)
        size_to_read = int(nv_pub.nvPublic.dataSize)

        nvram_buf = tpm.nv_read(
            nv_index=nv_tr,
            size=size_to_read,
            offset=0,
            auth_handle=ESYS_TR.OWNER,
        )

        # Convert to bytes if a TPM2B buffer is returned
        nvram_data = bytes(nvram_buf) if not isinstance(nvram_buf, (bytes, bytearray)) else nvram_buf

        try:
            log.debug(f"NVRAM data (text): {nvram_data.decode('utf-8')}")
            return nvram_data.decode('utf-8') == '1'
        except UnicodeDecodeError:
            log.error("NVRAM data is not valid UTF-8 text.")
            return False
    except TSS2_Exception as e:
        log.error(f"Error reading NVRAM: {e}")
        return False
    finally:
        if tpm is not None:
            tpm.close()


def define_registration_area() -> None:
    tpm = None
    try:
        # 1. Initialize the ESAPI context
        tpm = ESAPI()

        # 2. Define the NV index public parameters
        # Set the size to 1 byte
        tpmsa_public = TPMS_NV_PUBLIC(
            nvIndex=TPM2_HANDLE(REGISTRATION_NV_INDEX),
            nameAlg=TPM2_ALG.SHA256,
            dataSize=NV_SIZE,
            attributes=TPMA_NV.OWNERWRITE | TPMA_NV.WRITEDEFINE | TPMA_NV.OWNERREAD,
            # authPolicy=,
        )
        nv_public = TPM2B_NV_PUBLIC(
            #size=sys.getsizeof(tpmsa_public),
            nvPublic=tpmsa_public,
        )

        # 3. Define the NV index using esapi.nv_define_space()
        tpm.nv_define_space(
            auth=None,
            public_info=nv_public,
            auth_handle=ESYS_TR.OWNER,
            # auth_password=OWNER_PASSWORD,
        )
        log.info(f"Successfully defined 1-byte NV index at handle: 0x{REGISTRATION_NV_INDEX:x}")

    except TSS2_Exception as e:
        log.error(f"Error defining NVRAM: {e}")
    finally:
        if tpm is not None:
            tpm.close()

def undefine_registration_area() -> None:
    tpm = None
    try:
        tpm = ESAPI()
        # Obtain a TR handle for the NV index to be undefined
        nv_handle = TPM2_HANDLE(REGISTRATION_NV_INDEX)
        nv_tr = tpm.tr_from_tpmpublic(nv_handle)

        # Undefine the NV index space with OWNER authorization
        tpm.nv_undefine_space(auth_handle=ESYS_TR.OWNER, nv_index=nv_tr)
        log.info(f"Successfully undefined NV index at handle: 0x{REGISTRATION_NV_INDEX:x}")
    except TSS2_Exception as e:
        log.error(f"Error undefining NVRAM: {e}")
    finally:
        if tpm is not None:
            tpm.close()

def set_registration_flag() -> bool:
    tpm = None
    try:
        tpm = ESAPI()
        # Obtain a TR handle for the NV index
        nv_handle = TPM2_HANDLE(REGISTRATION_NV_INDEX)
        nv_tr = tpm.tr_from_tpmpublic(nv_handle)
        tpm.nv_write(
            nv_index=nv_tr,
            data=b'1',
            offset=0,
            auth_handle=ESYS_TR.OWNER,
        )
        log.debug(f"Successfully set NV index: 0x{nv_tr:x}")
        return True
    except TSS2_Exception as e:
        log.error(f"Error setting NVRAM: {e}")
        return False
    finally:
        if tpm is not None:
            tpm.close()

def lock_registration_area() -> None:
    tpm = None
    try:
        tpm = ESAPI()
        nv_handle = TPM2_HANDLE(REGISTRATION_NV_INDEX)
        nv_tr = tpm.tr_from_tpmpublic(nv_handle)
        tpm.nv_write_lock(
            nv_index=nv_tr,
            auth_handle=ESYS_TR.OWNER,
        )
    except TSS2_Exception as e:
        log.error(f"Error setting NVRAM: {e}")
    finally:
        if tpm is not None:
            tpm.close()


if __name__ == "__main__":
     # define_registration_area()
     # set_registration_flag()
    # res = read_registration_flag()
    # assert res
    # lock_registration_area()
    # set_registration_flag()
    # res = read_registration_flag()
    # assert res
    undefine_registration_area()
