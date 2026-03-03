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
	    0, true, UserType.USER, "/etc/librepki/hsm.pin");

If you are using SoftHSM2: 

	private Pkcs11ConnectConfig configLinuxSoftHsm2 = new Pkcs11ConnectConfig("/usr/lib/softhsm/libsofthsm2.so", 
			290970634L, true, UserType.USER, "/etc/librepki/softhsm2.pin");
	    
### Configuration file

You can also create	a configuration file, which contains the before mentioned parameters in a JSON format

NitroKey HSM2 (nitrohsm2.config):

{
  "modulePath"  : "/usr/local/lib/opensc-pkcs11.so",
  "slotId"      : 0,
  "readWrite"   : true,
  "userType"    : "USER",
  "pinFile"     : "/etc/librepki/hsm.pin"
}

SoftHSM2 (softhsm2.config):

{
  "modulePath" : "/usr/lib/softhsm/libsofthsm2.so",
  "slotId"     : 942212769,
  "readWrite"  : true,
  "userType"   : "USER",
  "pinFile"    : "/etc/librepki/softhsm2.pin"
}
	    
	    
Pay attention to the slot id, of you are using SoftHSM2 - the first slot is certainly not 0, but probably a very high number (like 290970634L in my case) - you have to check your slot it using softhsm2-util. And of course you have to set the correct paths for your shared library and your pin file

	
## Creating a ClientApi

Now you can create the instance for the client api:

    IPkcs11ClientApi clientApi = Pkcs11ClientApi.connect(config);
  
If you are using a configuration file you can create the client api similarly:

    IPkcs11ClientApi clientApi = Pkcs11ClientApi.connect("softhsm2.config");

or 

    IPkcs11ClientApi clientApi = Pkcs11ClientApi.connect("nitrohsm2.config");
  
  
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
		
	 Pkcs11TokenInfo tokenInfo = clientApi.getTokenInfo();		
    System.out.println("Tokenlabel : " + tokenInfo.getLabel());
    System.out.println("Token hardware version : " + tokenInfo.getHardwareVersion());
    System.out.println("Token firmware version : " + tokenInfo.getFirmwareVersion());

When you try do use a certain function (rsp. mechanism) it is always a good idea to check, if the mechanism is supported by your HSM. To check you can use the method

 	public boolean isMechanismSupported(long requestedMechanism)
 	
 from the ClientApi-interface
 
  	

## Tests

There are also some JUNIT tests in the API available - it is also a good idea to run them and see what happens. However these tests are suitable only for SoftHSM2, since they also contain tests for encryption and encryption is not supported for the Nitro HSM2.

	
	