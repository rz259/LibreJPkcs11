# Getting started

## Configuration

First you'll need a valid configuration for your HSM. You have to create a Pkcs11ConnectionConfig. You have to provide several parameters

- path to your shared library for your HSM
- the slot id you want to use
- a parameter indicating if you want to open a read/write- session (if you try to create keys you need to use true, otherwise you can use false)
- the UserType - either USER or SO (Security Officer)
- path to a file where you pin is stored - you can set the rights for the file so that only legitimate users can access it

There are two ways for creating a configuration:

### Programmatic configuration

For a NitroKey HSM2 (or comparable) 

	private Pkcs11ConnectConfig configLinuxNitroHsm2 = new Pkcs11ConnectConfig("/usr/local/lib/opensc-pkcs11.so",
	    "DEVICE SERIALNUMBER", true, UserType.USER, "/etc/librepki/hsm.pin");

If you are using SoftHSM2: 

	private Pkcs11ConnectConfig configLinuxSoftHsm2 = new Pkcs11ConnectConfig("/usr/lib/softhsm/libsofthsm2.so", 
			"DEVICE SERIANLNUMBER", true, UserType.USER, "/etc/librepki/softhsm2.pin");
	    
### Configuration file

You can also create	a configuration file, which contains the before mentioned parameters in a JSON format

NitroKey HSM2 (nitrohsm2.config):

{
  "modulePath"  : "/usr/local/lib/opensc-pkcs11.so",
  "serialNumber": "DEVICE SERIALNUMBER",
  "readWrite"   : true,
  "userType"    : "USER",
  "pinFile"     : "/etc/librepki/hsm.pin"
}

SoftHSM2 (softhsm2.config):

{
  "modulePath" : "/usr/lib/softhsm/libsofthsm2.so",
  "serialNumber": "DEVICE SERIALNUMBER",
  "readWrite"  : true,
  "userType"   : "USER",
  "pinFile"    : "/etc/librepki/softhsm2.pin"
}
	    
	    
Pay attention to the slot id, of you are using SoftHSM2 - the first slot is certainly not 0, but probably a very high number (like 290970634L in my case) - you have to check your slot it using softhsm2-util. And of course you have to set the correct paths for your shared library and your pin file

	
## Creating a ClientApi

Now you can create the instance for the client api:

    Pkcs11ClientFactory factory = new Pkcs11ClientFactory();
	IPkcs11ClientApi clientApi = factory.connect(config);

  
If you are using a configuration file you can create the client api similarly:

    Pkcs11ClientFactory factory = new Pkcs11ClientFactory();
    Pkcs11ConnectConfigPconfig = Pkcs11ConnectConfig.fromFile("YOUR CONFIGURATION FILENAME");
	IPkcs11ClientApi clientApi = factory.connect(config);

 
  
And now you're ready to write your first pkcs11 program.

For example you can query the Cryptoki version

    Pkcs11Info info = clientApi.getInfo();
 	
Here's how to get a list of available slots 	

	 List<Pkcs11Slot> slotList = clientApi.getSlotList();
	 System.out.println("Slot list:");
	 for (Pkcs11Slot slot : slotList)
	 {
	 	System.out.println(slot.getSlotId() + ": " + slot.getManufacturerId());
	 }
		
And if you want to know more about your token		
		
	 Pkcs11TokenInfo tokenInfo = clientApi.getTokenInfo(slotId);		
    System.out.println("Tokenlabel : " + tokenInfo.getLabel());
    System.out.println("Token hardware version : " + tokenInfo.getHardwareVersion());
    System.out.println("Token firmware version : " + tokenInfo.getFirmwareVersion());

When you try do use a certain function (rsp. mechanism) it is always a good idea to check, if the mechanism is supported by your HSM. To check you can use the method

 	public boolean isMechanismSupported(long requestedMechanism)
 	
 from the ClientApi-interface


 The functions we have used up to now don't need a session, so it was easy to call those functions (getSlotList, getInfo, ...).

 However must of the functions need a session, so you first have to acquire a session. The following code shows how to do that:

 		try(Pkcs11Session session = clientApi.openSession(config))
		{
  	      System.out.println("creating key service");
	  	  keyService = clientApi.createKeyService();

  		  System.out.println("creating signature service");
		  signatureServiceRSA = clientApi.createSignatureService(Pkcs11Constants.CKM_RSA_PKCS);
		  signatureServiceEC = clientApi.createSignatureService(Pkcs11Constants.CKM_ECDSA);
          // now you can use the services to create keys and sign data

        }
Since you create the session in a try-with-resources-statement the session will be automatically closed when you are done with your code.

 
  	

## Tests

There are also some JUNIT tests in the API available - it is also a good idea to run them and see what happens. However these tests are suitable only for SoftHSM2, since they also contain tests for encryption and encryption is not supported for the Nitro HSM2.

	
	