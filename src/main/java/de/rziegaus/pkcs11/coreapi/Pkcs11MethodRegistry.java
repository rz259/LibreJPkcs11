package de.rziegaus.pkcs11.coreapi;

import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CANCELFUNCTION;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CLOSEALLSESSIONS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CLOSESESSION;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_COPYOBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CREATE_OBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTDIGESTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTMESSAGE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTMESSAGEBEGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTMESSAGENEXT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTVERIFYUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DERIVEKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DESTROY_OBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGEST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTENCRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTMESSAGE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTMESSAGEBEGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTMESSAGENEXT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FINALIZE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_FINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_INIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATEKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATEKEYPAIR;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATERANDOM;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETATTRIBUTEVALUE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETFUNCTIONLIST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETFUNCTIONSTATUS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETMECHANISMINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETMECHANISMLIST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETOBJECTSIZE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETOPERATIONSTATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETSESSIONINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETSLOTINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETSLOTLIST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETTOKENINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GET_INFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITIALIZE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITPIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITTOKEN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_LOGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_LOGINUSER;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_LOGOUT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_MESSAGEDECRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_MESSAGEENCRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_MESSAGESIGNINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_MESSAGEVERIFYINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_OPENSESSION;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SEEDRANDOM;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SESSIONCANCEL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SETOPERATIONSTATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SETPIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNENCRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNMESSAGE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNMESSAGEBEGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNMESSAGENEXT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNRECOVER;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNRECOVERINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_UNWRAPKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYMESSAGE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYMESSAGEBEGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYMESSAGENEXT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYRECOVER;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYRECOVERINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_WAITFORSLOTEVENT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_WRAPKEY;
import static de.rziegaus.pkcs11.common.Pkcs11Types.JAVA_CK_ULONG;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.HashMap;
import java.util.Map;
import java.util.NoSuchElementException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import de.rziegaus.pkcs11.exception.Pkcs11Exception;

public final class Pkcs11MethodRegistry
{
	private final Linker linker;
	private final SymbolLookup lookup;
	private Map<String, Pkcs11Function> pkcs11Functions = new HashMap<>();
	private static Logger logger = LogManager.getLogger(Pkcs11MethodRegistry.class);
	

	public Pkcs11MethodRegistry(SymbolLookup lookup, Linker linker)
	{
		this.linker = linker;
		this.lookup = lookup;

    addMethod(C_GET_INFO, 
    		ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.ADDRESS);   // CK_INFO
    
		addMethod(C_INITIALIZE,     
				ValueLayout.JAVA_LONG,  // rc
				ValueLayout.ADDRESS);   // initialization args
		
		addMethod(C_FINALIZE,        
				ValueLayout.JAVA_LONG,  // rc
				ValueLayout.ADDRESS);   // reserved 
    
		addMethod(C_GETSLOTLIST,    
				ValueLayout.JAVA_LONG,  // rc
				ValueLayout.JAVA_BYTE,  // include information only for tokens that are present (true/false) 
		    ValueLayout.ADDRESS,    // slot list
		    ValueLayout.ADDRESS);   // no of found slots
		
		addMethod(C_GETSLOTINFO,    
				ValueLayout.JAVA_LONG,  // rc
				ValueLayout.JAVA_LONG,  // slot Id
		    ValueLayout.ADDRESS);   // slot information
		
		addMethod(C_GETTOKENINFO,    
				ValueLayout.JAVA_LONG,  // rc
				ValueLayout.JAVA_LONG,  // slot Id
		    ValueLayout.ADDRESS);   // token information
		
		
		addMethod(C_OPENSESSION, 
				ValueLayout.JAVA_LONG, // rc
		    ValueLayout.JAVA_LONG, // slotId
		    ValueLayout.JAVA_LONG, // flags
		    ValueLayout.ADDRESS,   // Application
		    ValueLayout.ADDRESS,   // Notify
		    ValueLayout.ADDRESS);  // Session
		
		addMethod(C_CLOSEALLSESSIONS, 
				ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.JAVA_LONG); // slotId

		addMethod(C_CLOSESESSION, 
				ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.JAVA_LONG); // sessionId
		

		addMethod(C_COPYOBJECT, 
				ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.JAVA_LONG,  // sessionId
		    ValueLayout.JAVA_LONG,  // hObject
		    ValueLayout.ADDRESS,    // pTemplate
		    ValueLayout.JAVA_LONG,  // ulCount
		    ValueLayout.ADDRESS);   // hpNewObject
		
		addMethod(C_LOGIN,
				ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.JAVA_LONG,  // session
		    ValueLayout.JAVA_LONG,  // user type
		    ValueLayout.ADDRESS,    // pin
		    ValueLayout.JAVA_LONG); // pin length
		
		addMethod(C_LOGOUT, 
				ValueLayout.JAVA_LONG,  // rc
		    ValueLayout.JAVA_LONG); // sessionId
		
		addMethod(C_FIND_OBJECTS_INIT, 
				JAVA_LONG,              // rc
				JAVA_LONG,              // session 
				ADDRESS,                // template array
				ValueLayout.JAVA_INT);         // count
		
		addMethod(C_FIND_OBJECTS,   
				JAVA_LONG,              // rc 
				JAVA_LONG,              // session
				ADDRESS,                // object handles
				JAVA_LONG,              // max objects to retrieve
		    ADDRESS);               // not of objects retrieved
		
		addMethod(C_FIND_OBJECTS_FINAL, 
				JAVA_LONG,             // rc
				JAVA_LONG);            // session

		addMethod(C_DESTROY_OBJECT, 
				JAVA_LONG,             // rc 
				JAVA_LONG,             // session id    
				JAVA_CK_ULONG);        // hObject

		addMethod(C_CREATE_OBJECT, 
				JAVA_LONG,             // rc 
				JAVA_LONG,             // session id    
				ADDRESS,               // template
				JAVA_LONG,             // count
				ADDRESS                // key handle
		);
		
    addMethod(C_GETATTRIBUTEVALUE, 
				ValueLayout.JAVA_LONG, // Rückgabewert CK_RV
		    ValueLayout.JAVA_LONG, // hSession
		    ValueLayout.JAVA_LONG, // hObject
		    ValueLayout.ADDRESS,   // CK_ATTRIBUTE_PTR pTemplate
		    ValueLayout.JAVA_LONG  // CK_ULONG ulCount		
		    );
    
		addMethod(C_GENERATEKEYPAIR, 
				JAVA_LONG,             // rc 
				JAVA_LONG,             // session id
				ADDRESS,               // mechanism
		    ADDRESS,               // template for public key 
		    JAVA_CK_ULONG,         // no of entries for public key template 
		    ADDRESS,               // template for private  key
		    JAVA_CK_ULONG,         // no of entries for private key template 
		    ADDRESS,               // handle for public key
		    ADDRESS);              // handle for private key

		addMethod(C_GENERATEKEY, 
				JAVA_LONG,             // rc 
				JAVA_LONG,         // session id
				ADDRESS,               // mechanism
		    ADDRESS,               // template for key 
		    JAVA_LONG,         // no of entries for key template 
		    ADDRESS);              // handle for key
		
		
		// Methods for signing data
		addMethod(C_SIGNINIT,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
				ADDRESS,               // mechanism
				JAVA_CK_ULONG);        // key handle


		addMethod(C_SIGN,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data
				JAVA_CK_ULONG,         // data length
		    ADDRESS,               // signature
				ADDRESS);              // signature length
		
				
		addMethod(C_SIGNUPDATE,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data (partial data)
				JAVA_CK_ULONG);        // length of partial data
		    
		addMethod(C_SIGNFINAL,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // signature 
				ADDRESS);              // length of signature
		

		// Methods for verifying data
		addMethod(C_VERIFYINIT,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
				ADDRESS,               // mechanism
				JAVA_CK_ULONG);        // key handle


		addMethod(C_VERIFY,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data
				JAVA_CK_ULONG,         // data length
		    ADDRESS,               // signature
				JAVA_CK_ULONG);        // signature length
		
				
		addMethod(C_VERIFYUPDATE,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data (partial data)
				JAVA_CK_ULONG);        // length of partial data
		    
		addMethod(C_VERIFYFINAL,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // signature 
				JAVA_CK_ULONG);        // length of signature
		
    // encryption functions
		addMethod(C_ENCRYPTINIT,
				JAVA_LONG,             // rc
				JAVA_CK_ULONG,         // sessionId
				ADDRESS,               // mechanism
				JAVA_CK_ULONG);        // Key handle
		
		addMethod(C_ENCRYPT,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // plaintext 
				JAVA_CK_ULONG,         // plaintext length
		    ADDRESS,               // encryptedData
				ADDRESS);              // length of encryptedData
		
		addMethod(C_ENCRYPTUPDATE,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data (partial data)
				JAVA_CK_ULONG,         // length of partial data
				ADDRESS,               // encrypted data (part)
				ADDRESS);              // size of encrypted data 


		addMethod(C_ENCRYPTFINAL,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // last encrypted part  
				ADDRESS);              // length of last encrypted part
		
		

    // decryption functions
		addMethod(C_DECRYPTINIT,
				JAVA_LONG,             // rc
				JAVA_CK_ULONG,         // sessionId
				ADDRESS,               // mechanism
				JAVA_CK_ULONG);        // Key handle

		
		addMethod(C_DECRYPT,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // encrypted data 
				JAVA_CK_ULONG,         // encryped data length
		    ADDRESS,               // plaintext
				ADDRESS);              // length of plaintext

		
		addMethod(C_DECRYPTUPDATE,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // encrypted data (partial data)
				JAVA_CK_ULONG,         // length of encrypted partial data
				ADDRESS,               // decrypted data (part)
				ADDRESS);              // size of decrypted data 

		addMethod(C_DECRYPTFINAL,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // last plaintext part  
				ADDRESS);              // length of last plaintext part

		// digest functions
		addMethod(C_DIGESTINIT,
				JAVA_LONG,             // rc
				JAVA_CK_ULONG,         // sessionId
				ADDRESS);              // mechanism
		
		addMethod(C_DIGEST,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data to digest 
				JAVA_CK_ULONG,         // length of data to digest
		    ADDRESS,               // message digest
				ADDRESS);              // length of digest
		
		addMethod(C_DIGESTUPDATE,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // data (partial data)
				JAVA_CK_ULONG);        // length of partial data


		addMethod(C_DIGESTFINAL,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // session id
		    ADDRESS,               // message digest  
				ADDRESS);              // length of message digest

		addMethod(C_GETMECHANISMLIST,
			JAVA_LONG,               // rc 
			JAVA_LONG,               // slot id
	    ADDRESS,                 // mechanism list  
			ADDRESS);                // length of mechanism list

		addMethod(C_GETMECHANISMINFO,
				JAVA_LONG,             // rc 
				JAVA_CK_ULONG,         // slot id
		    JAVA_CK_ULONG,         // mechanism type  
				ADDRESS);              // mechanism info

		addMethod(C_WRAPKEY,
				JAVA_LONG,             // rc
				JAVA_LONG,             // sessionId
				ADDRESS,               // mechanism
		    JAVA_LONG,             // wrapping key  
				JAVA_LONG,             // key to be wrapped
				ADDRESS,               // wrapped key
				ADDRESS);              // length of wrapped key

		addMethod(C_UNWRAPKEY,
				JAVA_LONG,             // rc 
				JAVA_LONG,             // sessionId
				ADDRESS,               // mechanism
		    JAVA_LONG,             // unwrapping key  
				ADDRESS,               // wrapped key
				JAVA_LONG,             // length of wrapped key    
				ADDRESS,               // template for key generation
				JAVA_LONG,             // attribute count
				ADDRESS);              // unwrapped key


		addMethod(C_INITTOKEN,
				JAVA_LONG,             // rc
				JAVA_LONG,             // slot id
				ADDRESS,               // PIN
		    JAVA_LONG,             // PIN length  
				ADDRESS);              // label

		
		addMethod(C_INITPIN,
				JAVA_LONG,             // rc
				JAVA_LONG,             // sessionId
				ADDRESS,               // PIN
		    JAVA_LONG);            // PIN length   

		
		addMethod(C_SETPIN,
				JAVA_LONG,             // rc
				JAVA_LONG,             // sessionId
				ADDRESS,               // old PIN
		    JAVA_LONG,             // old PIN length   
				ADDRESS,               // new PIN
		    JAVA_LONG);            // new PIN length   

		addMethod(C_SEEDRANDOM,
				JAVA_LONG,             // rc
				JAVA_LONG,             // sessionId
				ADDRESS,               // seed data
		    JAVA_LONG);            // length of seed   

		addMethod(C_GENERATERANDOM,
				JAVA_LONG,             // rc
				JAVA_LONG,             // sessionId
				ADDRESS,               // random bytes
		    JAVA_LONG);            // length random data   
		
		
		// NEW
		
		addMethod(C_GETFUNCTIONLIST,
        JAVA_LONG,   // rc
        ADDRESS);    // ppFunctionList

		addMethod(C_GETSESSIONINFO,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS);    // pInfo
		
		addMethod(C_GETOPERATIONSTATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pOperationState
		        ADDRESS);    // pulOperationStateLen
		
		addMethod(C_SETOPERATIONSTATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pOperationState
		        JAVA_LONG,   // ulOperationStateLen
		        JAVA_LONG,   // hEncryptionKey
		        JAVA_LONG);  // hAuthenticationKey
		
		addMethod(C_GETOBJECTSIZE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        JAVA_LONG,   // object
		        ADDRESS);    // pulSize
		
		addMethod(C_GETFUNCTIONSTATUS,
		        JAVA_LONG,   // rc
		        JAVA_LONG);  // session
		
		addMethod(C_CANCELFUNCTION,
		        JAVA_LONG,   // rc
		        JAVA_LONG);  // session
		
		addMethod(C_WAITFORSLOTEVENT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // flags
		        ADDRESS,     // pSlot
		        ADDRESS);    // pReserved
		
		addMethod(C_DIGESTKEY,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        JAVA_LONG);  // hKey
		
		addMethod(C_SIGNRECOVERINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG);  // hKey
		
		addMethod(C_SIGNRECOVER,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pData
		        JAVA_LONG,   // ulDataLen
		        ADDRESS,     // pSignature
		        ADDRESS);    // pulSignatureLen
		
		addMethod(C_VERIFYRECOVERINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG);  // hKey
		
		addMethod(C_VERIFYRECOVER,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pSignature
		        JAVA_LONG,   // ulSignatureLen
		        ADDRESS,     // pData
		        ADDRESS);    // pulDataLen
		
		addMethod(C_DIGESTENCRYPTUPDATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pPart
		        JAVA_LONG,   // ulPartLen
		        ADDRESS,     // pEncryptedPart
		        ADDRESS);    // pulEncryptedPartLen
		
		addMethod(C_DECRYPTDIGESTUPDATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pEncryptedPart
		        JAVA_LONG,   // ulEncryptedPartLen
		        ADDRESS,     // pPart
		        ADDRESS);    // pulPartLen
		
		addMethod(C_SIGNENCRYPTUPDATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pPart
		        JAVA_LONG,   // ulPartLen
		        ADDRESS,     // pEncryptedPart
		        ADDRESS);    // pulEncryptedPartLen
		
		addMethod(C_DECRYPTVERIFYUPDATE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pEncryptedPart
		        JAVA_LONG,   // ulEncryptedPartLen
		        ADDRESS,     // pPart
		        ADDRESS);    // pulPartLen
		
		addMethod(C_DERIVEKEY,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG,   // hBaseKey
		        ADDRESS,     // pTemplate
		        ADDRESS);    // pulDerivedKey
		
		addMethod(C_LOGINUSER,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        JAVA_LONG,   // userType
		        ADDRESS,     // pPin
		        JAVA_LONG,   // ulPinLen
		        ADDRESS,     // pReserved
		        JAVA_LONG);  // flags
		
		
		addMethod(C_SESSIONCANCEL,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        JAVA_LONG);  // flags
		
		addMethod(C_MESSAGEENCRYPTINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG,   // hKey
		        ADDRESS);    // pParameter
		
		addMethod(C_ENCRYPTMESSAGE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS,     // pEncryptedMessage
		        JAVA_LONG,   // pulEncryptedMessageLen
		        JAVA_LONG,   // flags
		        ADDRESS,     // pLastEncryptedPart
		        ADDRESS);    // pulLastEncryptedPartLen
		
		addMethod(C_ENCRYPTMESSAGEBEGIN,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS);    // pParameter
		
		addMethod(C_ENCRYPTMESSAGENEXT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pPart
		        JAVA_LONG,   // ulPartLen
		        ADDRESS,     // pEncryptedPart
		        JAVA_LONG,   // pulEncryptedPartLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastEncryptedPart
		        ADDRESS);    // pulLastEncryptedPartLen
		
		addMethod(C_MESSAGEDECRYPTINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG,   // hKey
		        ADDRESS);    // pParameter
		
		addMethod(C_DECRYPTMESSAGE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pEncryptedMessage
		        JAVA_LONG,   // ulEncryptedMessageLen
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // pulMessageLen
		        JAVA_LONG,   // flags
		        ADDRESS,     // pLastPart
		        ADDRESS);    // pulLastPartLen
		
		addMethod(C_DECRYPTMESSAGEBEGIN,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pEncryptedMessage
		        JAVA_LONG,   // ulEncryptedMessageLen
		        ADDRESS);    // pParameter
		
		addMethod(C_DECRYPTMESSAGENEXT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pEncryptedPart
		        JAVA_LONG,   // ulEncryptedPartLen
		        ADDRESS,     // pPart
		        JAVA_LONG,   // pulPartLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastPart
		        ADDRESS);    // pulLastPartLen
		
		addMethod(C_MESSAGESIGNINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG,   // hKey
		        ADDRESS);    // pParameter
		
		addMethod(C_SIGNMESSAGE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS,     // pSignature
		        JAVA_LONG,   // pulSignatureLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastSignaturePart
		        ADDRESS);    // pulLastSignaturePartLen
		
		addMethod(C_SIGNMESSAGEBEGIN,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS);    // pParameter
		
		addMethod(C_SIGNMESSAGENEXT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pPart
		        JAVA_LONG,   // ulPartLen
		        ADDRESS,     // pSignaturePart
		        ADDRESS,     // pulSignaturePartLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastSignaturePart
		        ADDRESS);    // pulLastSignaturePartLen
		
		addMethod(C_MESSAGEVERIFYINIT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMechanism
		        JAVA_LONG,   // hKey
		        ADDRESS);    // pParameter
		
		addMethod(C_VERIFYMESSAGE,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS,     // pSignature
		        JAVA_LONG,   // ulSignatureLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastPart
		        ADDRESS);    // pulLastPartLen
		
		addMethod(C_VERIFYMESSAGEBEGIN,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pMessage
		        JAVA_LONG,   // ulMessageLen
		        ADDRESS);    // pParameter
		
		addMethod(C_VERIFYMESSAGENEXT,
		        JAVA_LONG,   // rc
		        JAVA_LONG,   // session
		        ADDRESS,     // pPart
		        JAVA_LONG,   // ulPartLen
		        ADDRESS,     // pSignaturePart
		        ADDRESS,     // pulSignaturePartLen
		        ADDRESS,     // pParameter
		        ADDRESS,     // pLastSignaturePart
		        ADDRESS);    // pulLastSignaturePartLen		
		
	}


	private void addMethod(String name, MethodHandle handle)
	{
		if (pkcs11Functions.get(name) != null) 
		{
	    throw new IllegalStateException("Method '" + name + "' already exists in map.");
		}
		if (handle != null)
		{
		  pkcs11Functions.put(name, new Pkcs11Function(name, handle));
		}
	}
		
	
	public MethodHandle getMethodHandle(String name)
	{
		return pkcs11Functions.get(name).handle();
	}

	
	
	private MethodHandle lookupMethod(String methodName, MemoryLayout resultLayout, MemoryLayout... argumentsLayout)
	{
		try
		{
			MethodHandle methodHandle = linker.downcallHandle(lookup.find(methodName).orElseThrow(),
			    FunctionDescriptor.of(resultLayout, argumentsLayout));
	
			return methodHandle;
		}
		catch (NoSuchElementException e)
		{
			throw new Pkcs11Exception("no such method : " + methodName);
		}		
	}
	
	private MethodHandle addMethod(String methodName, MemoryLayout resultLayout, MemoryLayout... argumentsLayout)
	{
		MethodHandle methodHandle = null;
		try
		{
			methodHandle = lookupMethod(methodName, resultLayout, argumentsLayout);
		  addMethod(methodName, methodHandle);
		}
		catch (Pkcs11Exception e)
		{
			 logger.trace(e.getMessage());
		}
		return methodHandle;
	}	
	
	public record Pkcs11Function(String name, MethodHandle handle) {}

	
}
