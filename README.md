# LibrePKCS11 API V2 (v1.0.0)

A Java API for interacting with PKCS#11 devices (HSMs and software tokens) using the Foreign Function & Memory API (FFM). This library provides a high-level interface for key management, object search, and cryptographic operations.

Supported PKCS#11 version: v3.0 

---

# License

This project is licensed under the MIT License – see the [LICENSE](LICENSE) file for details.

Use at your own risk. The author is not responsible for any damages or losses.


# Differences to LibrePkcs11 V1 (v0.1.0)


## Supported PKCS#11 version

Now all functions of PKCS#11 version 3.0 are supported


## Session handling

The session is no longer kept in the client API layer. Instead it is passed as a parameter. I experienced troubles with sessions where the user was logged out automatically and the session was converted into a read-only session.
To avoid this I decided to pass the session as a separate parameter leaving it up to de developer to open short-lived sessions. 

This also concerns the services (IDigestService, IEncryptionService, ISignatureService, IKeyService) - everywhere you need a session you have to pass it in.

## Serial number vs. slot id

In LibrePkcs11 v1 the slot id was used in the configuration to identify the slot. However the slot id might change if you have multiple devices connected. Therefore I decided to use the serial number in the configuration, since the serial number
will not change.

# Hardware Security Modules (HSM)

There are many different kinds of HSMs available. I only had access to 

- a NitroKey HSM2 (or compatible)
- a Software Emulator (SoftHSM2) - please note that SoftHSM2 only supports PKCS#11 V 2.4

Each of them has several limitations.

## Limitations of NitroKey HSM2

The Nitrokey HSM2 does not support all of the pkcs11 mechanisms. The following only mentions some topics

- encryption is not available
- when using the device for signing there is a mode to use RSA signatures with "built-in" hashing however the same does not apply to elliptic curves - if you want to sign data with ECDSA you have to provide the hashed data yourself


- SoftHSM2 supports most of the mechanisms, however it does not run well on Windows.
- SoftHSM2 only supports PKCS#11 V 2.4


---

# ⚠️ Platform Notes

- **Linux is strongly recommended**: All functionality is only tested on Linux.  
- **Windows is not supported**: Using Windows often leads to JVM crashes due to native PKCS#11 driver interactions and FFM limitations. Development and testing should be performed on Linux.  
- SoftHSM2 and OpenSC drivers have known issues under Windows. For reliable results, use Linux.

To avoid frustration and endless debugging sessions DO NOT use Windows

---

# Supported PKCS#11 version

As of now PKCS# 11 V 3.0 is supported. However this does only concern the core API. There is no support for those functions in the client API (see Architecture).

Since I have limited access to devices I can not test all of the functions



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


# Usage

Warning - if you try to run the example found in LibrePkcs11Demo using Windows it will crash. LibrePkcs11 does not support Windows, only very basic stuff (querying device information) will work.


## Example for getting system information

The complete example can be found in the file LibrePkcs11Demo.java. This class also shows how to 

### Configuration 

	private Pkcs11ConnectConfig configHsm = new Pkcs11ConnectConfig(
			"/usr/local/lib/opensc-pkcs11.so",   // path to the shared pkcs11 library
			"your device serial number", 
			true,                                // read/write session 
			UserType.USER,                       // login as a USER
			"/etc/librepki/hsm.pin");            // path to the file containing the pin

You may also define a config file and then load the configuration from this file
			
{
  "modulePath"   : "/usr/local/lib/opensc-pkcs11.so",
  "serialNumber" : "your device serial number",
  "readWrite"    : true,
  "userType"     : "USER",
  "pinFile"      : "/etc/librepki/hsm.pin"
}			

### Create an instance of the client API

		IPkcs11ClientApi clientApi = null;
		Pkcs11ClientFactory factory = new Pkcs11ClientFactory();
		
		clientApi = factory.connect(configHsm); 

### Open a session

Now you can open a session as described the the configuration by using a try-with-resources statement. Next you can show some infos on the used token		
     
     try(Pkcs11Session session = clientApi.openSession(configHsm))
     {
       showInfos(session, clientApi);  
     }
	 catch(Pkcs11Exception e)
	 {
		e.printStackTrace();
	 }
    finally
    {
    }

Since Pkcs11Session implements AutoClosable, the session will be closed automatically when using a try-with-resources-statement, otherwise you have to call close yourself. Therefore I recommend opening the session with a try-with-resources-stament.
   

## Example for searching for key handles

	// Search for secret keys
	Pkcs11KeyQuery query = new Pkcs11KeyQuery().classType(Pkcs11Constants.CKO_SECRET_KEY);
	List<Long> keys = keyService.findKeyHandles(session, query);
	
	for (Long keyHandle : keys) 
	{
	    System.out.println("Found key handle: " + keyHandle);
	}
