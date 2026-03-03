# LibrePKCS11 API

A Java API for interacting with PKCS#11 devices (HSMs and software tokens) using the Foreign Function & Memory API (FFM). This library provides a high-level interface for key management, object search, and cryptographic operations.

---

# License

This project is licensed under the MIT License – see the [LICENSE](LICENSE) file for details.

Use at your own risk. The author is not responsible for any damages or losses.

# Hardware Security Modules (HSM)

There are many different kinds of HSMs available. I only had access to 

- a NitroKey HSM2 (or compatible)
- a Software Emulator (SoftHSM2)

Each of them has several limitations.

## Limitations of NitroKey HSM2

The Nitrokey HSM2 does not support all of the pkcs11 mechanisms. The following only mentions some topics

- encryption is not available
- when using the device for signing there is a mode to use RSA signatures with "built-in" hashing however the same does not apply to elliptic curves - if you want to sign data with ECDSA you have to provide the hashed data yourself


- SoftHSM2 supports most of the mechanisms, however it does not run well on Windows


---

# ⚠️ Platform Notes

- **Linux is strongly recommended**: All functionality is only tested on Linux.  
- **Windows is not supported**: Using Windows often leads to JVM crashes due to native PKCS#11 driver interactions and FFM limitations. Development and testing should be performed on Linux.  
- SoftHSM2 and OpenSC drivers have known issues under Windows. For reliable results, use Linux.

To avoid frustration and endless debugging sessions DO NOT use Windows

---

# Known Bugs

No bugs currently known for Linux.


# Architecture

The API consists of three layers

- a native layer (Native API) which provides functions similar to the native pkcs#11 functions in C
- a core layer (Core API) on top of the native layer to provide abstractions in Java but still very similar to the C functions. This consists of several classes
- a convenience layer (Client API) which provides convenience methods for the most used methods

DO NOT use the native layer directly. To avoid direct access to the native functions the native layer is also in the coreapi package but there is no direct access to them

## Native layer

The native layer only consists of an interface INativeApi and its implementation NativeApi

## Core layer

To reduce complexity the core layer consists of several packages 

- coreapi
- digest
- encryption
- signature



## Client API


# Key Caveats

- **Pointer management**: When using the FFM API, care must be taken with memory segment lifetimes.  
- **`CKR_ACTION_PROHIBITED`**: This return code can indicate multiple conditions (e.g., locked keys). Handle with caution and consider specific exceptions if appropriate.  
- **Locked Keys**: Some HSMs support key locking. Attempting to delete a locked key will fail with `CKR_ACTION_PROHIBITED`.  

---

# Usage Recommendations

- Only use **Linux-based environments** for development and testing.
  
- Use the Client API for high-level operations, for mid-level operations you can use the following classes rsp. interfaces

    - ICoreApi
    - IDigestService
    - IEncryptionService
    - ISignatureService
    - IKeyService
  
- Low-level calls are wrapped in the 'NativeApi' - do not use them directly

- Always check the session authentication before performing sensitive operations.  

---

# Missing functions

- C_CopyObject
- C_EncryptMessage
- C_DecryptMessage
- SignMessage
- VerifyMessage
- DigestKey
- DeriveKey
- GetOperationState
- SetOperationState
- WaitForSlotEvent
- CloseAllSessions
- GetFunctionStatus
- CancelFunction
- CopyObjectInit
- DeriveKeyInit

# Setting up Tokens

In this chapter you'll find short descriptions how to set up SoftHSM2 and a NitroKey HSM2

## Setting up SoftHSM2

Please make sure that SoftHSM2 is installed correctly on your system and that all relevant files are present and readable.

In SoftHSM2 you can have multiple tokens, each identified by a slot id.

In order to set up a token in SoftHSM2, you need to run the following command:

softhsm2-util --init-token --free --label "Test Token"

You are then prompted twice for a SO-pin (pin for the security officer) and also twice for the user pin.

After entering the pins the command generates a new slot in your software HSM and assigns it a random slot id.

You can of course choose any label name you like, as long as it meets the criteria for label names.
Please note that the label name is not checked if it already exists - SoftHSM2 will gladly create more than one token with the same label.

If you wish to delete a token afterwards you need to use either the label or the serial number. In case you have more than one token with the same label you'll have to use the serial no.

After the command has completed you can then list your tokens by issuing the following command:

softhsm2-util --show-slots

You will then get something like:

Slot 942212769<br>
    Slot info:<br>
        Description:      SoftHSM slot ID 0x382906a1<br>
        Manufacturer ID:  SoftHSM project<br>
        Hardware version: 2.6<br>
        Firmware version: 2.6<br>
        Token present:    yes<br>
    Token info:<br>
        Manufacturer ID:  SoftHSM project<br>
        Model:            SoftHSM v2<br>
        Hardware version: 2.6<br>
        Firmware version: 2.6<br>
        Serial number:    e3b8f57eb82906a1<br>
        Initialized:      yes<br>
        User PIN init.:   yes<br>
        Label:            Test Token<br>
        
        
Slot 1<br>
    Slot info:<br>
        Description:      SoftHSM slot ID 0x1<br>
        Manufacturer ID:  SoftHSM project<br>
        Hardware version: 2.6<br>
        Firmware version: 2.6<br>
        Token present:    yes<br>
    Token info:<br>
        Manufacturer ID:  SoftHSM project<br>
        Model:            SoftHSM v2<br>
        Hardware version: 2.6<br>
        Firmware version: 2.6<br>
        Serial number:<br>
        Initialized:      no<br>
        User PIN init.:   no<br>
        Label:<br>


The first slot (942212769) is initialized and ready to use, however the second one is not set up.
To use the first slot you need to use the Slot id 942212769.


## Setting up NitroKey HSM2

---


## Examples

```java
// Search for secret keys
Pkcs11KeyQuery query = new Pkcs11KeyQuery().classType(Pkcs11Constants.CKO_SECRET_KEY);
List<Long> keys = keyService.findKeyHandles(query);

for (Long keyHandle : keys) {
    System.out.println("Found key handle: " + keyHandle);
}
