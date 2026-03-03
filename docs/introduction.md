# Introduction to LibrePkcs11 API

LibrePkcs11 API is a Java API for interacting with PKCS#11 devices (HSMs and software tokens) using the Foreign Function & Memory API (FFM). This library provides a high-level interface for key management, object search, and cryptographic operations. It performs the operations by accessing the functions of the underlying C library using the Foreign Function & Memory API (FFM-API) from Java.

Since the FFM-API is only mature starting with JDK24 you'll need at least JDK 24 (or higher).

To use this API you'll also need a Hardware Security Module (HSM) which supports PKCS11.

## Architecture

You'll find an overview of the architecture in the architecture document.

---

## Limitations

LibrePkcs11 supports most API calls from the PKCS11 standard. 

Not supported functions are 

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


However even if a function is supported that does not mean that the API supports all of the features (mechanisms) of the Pkcs11 standard (see limitations of your HSM).


## Hardware Security Modules (HSM)

There are many different kinds of HSMs available. I only have access to 

- a NitroKey HSM2 (or compatible)
- a Software Emulator (SoftHSM2)

Each of them has limitations which may be a problem or not depending on what you're aiming to do. To see the PKCS11 mechanismus supported by your device there is usually a way to get this by running the installed software e. g. pkcs11-tool).

### Limitations of NitroKey HSM2

The Nitrokey HSM2 does not support all of the pkcs11 mechanisms. The following only mentions some topics

- encryption is not available
- creation of AES keys is not supported


### Limitations of SoftHSM2

- when using the device for signing there is a mode to use RSA signatures with "built-in" hashing however the same does not apply to elliptic curves - if you want to sign data with ECDSA you have to provide "prehashed" data 
- SoftHSM2 supports most of the mechanisms, however it does not run well on Windows


## Source code

The API is a maven project and includes all dependencies needed. It contains both the source code as code for testing and demo sources.

The class LibrePkcs11Demo contains many example calls, so you should start here to see some of the possibilities.




