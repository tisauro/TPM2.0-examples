#
# Import the tpm2_pytss libraries
#
import os
from tpm2_pytss import *

if __name__ == '__main__':
    #
    # Make a connection to a TPM and use the ESAPI interface
    # tcti=None means that the pytss libraries will search for an available TCTI
    var1 = os.environ.get("TSS2_TCTI", None)
    with ESAPI(tcti=var1) as tpm:

        #
        # Send a startup message, just in case (actually this is because I'm using the IBM SW TPM and haven't started it properly)
        #
        #tpm.startup(TPM2_SU.CLEAR)
        #
        r = tpm.get_random( 8 )
        print("type is ",type(r))
        print("r    is ",str(r))
        print("as int  ",int(str(r),16))

