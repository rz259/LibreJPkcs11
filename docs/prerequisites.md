# Prerequisites

- an HSM (either SoftHSM2 or a real HSM) that supports PKCS11
- drivers and software installed (e. g. pkcs11-tool which comes with opensc)
- a Linux system 
- Java JDK 24 or higher installed on your Linux machine
- HSM must be set up and you'll need to know where the shared library is located and you'll need to know the user pin 

LibrePkcs11 only supports Linux systems - Windows does not work with LibrePkcs11, since all calls regarding key search and creation do not work correctly with Windows. This is due to problems with the passing of the parameters to functions and applies especially to functions which take structures as input parameters (e. g. search operations, creation of keys, etc.)

Do not waste your time trying to run LibrePkcs11 under Windows - I have already wasted my time;-)

However if you still want to run it using Windows and find a way to accomplish this, I'll be glad to hear about it;-)



