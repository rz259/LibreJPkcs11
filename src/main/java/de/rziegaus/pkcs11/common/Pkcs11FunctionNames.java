package de.rziegaus.pkcs11.common;

public class Pkcs11FunctionNames
{
	public static final String C_GET_INFO              = "C_GetInfo";
  public static final String C_INITIALIZE            = "C_Initialize";
  public static final String C_FINALIZE              = "C_Finalize";
  public static final String C_GETSLOTLIST           = "C_GetSlotList";
  public static final String C_GETSLOTINFO           = "C_GetSlotInfo";
  public static final String C_GETTOKENINFO           = "C_GetTokenInfo";
  public static final String C_OPENSESSION           = "C_OpenSession";
  public static final String C_CLOSESESSION          = "C_CloseSession";
  public static final String C_LOGIN                 = "C_Login";
  public static final String C_LOGOUT                = "C_Logout";
  public static final String C_FIND_OBJECTS_INIT     = "C_FindObjectsInit";
  public static final String C_FIND_OBJECTS          = "C_FindObjects";
  public static final String C_FIND_OBJECTS_FINAL    = "C_FindObjectsFinal";
  public static final String C_CREATE_OBJECT         = "C_CreateObject";
  public static final String C_DESTROY_OBJECT        = "C_DestroyObject";
  
  public static final String C_GETATTRIBUTEVALUE     = "C_GetAttributeValue";
  public static final String C_SETATTRIBUTEVALUE     = "C_SetAttributeValue";
  public static final String C_GENERATEKEYPAIR       = "C_GenerateKeyPair";
  public static final String C_GENERATEKEY           = "C_GenerateKey";

  public static final String C_SIGNINIT              = "C_SignInit";
  public static final String C_SIGN                  = "C_Sign";
  public static final String C_SIGNUPDATE            = "C_SignUpdate";
  public static final String C_SIGNFINAL             = "C_SignFinal";
  
  public static final String C_VERIFYINIT            = "C_VerifyInit";
  public static final String C_VERIFY                = "C_Verify";
  public static final String C_VERIFYUPDATE          = "C_VerifyUpdate";
  public static final String C_VERIFYFINAL           = "C_VerifyFinal";
  
  public static final String C_ENCRYPTINIT           = "C_EncryptInit";
  public static final String C_ENCRYPT               = "C_Encrypt";
  public static final String C_ENCRYPTUPDATE         = "C_EncryptUpdate";
  public static final String C_ENCRYPTFINAL          = "C_EncryptFinal";
  
  public static final String C_DECRYPTINIT           = "C_DecryptInit"; 
  public static final String C_DECRYPT               = "C_Decrypt";
  public static final String C_DECRYPTUPDATE         = "C_DecryptUpdate";
  public static final String C_DECRYPTFINAL          = "C_DecryptFinal";

  public static final String C_DIGESTINIT            = "C_DigestInit"; 
  public static final String C_DIGEST                = "C_Digest";
  public static final String C_DIGESTUPDATE          = "C_DigestUpdate";
  public static final String C_DIGESTFINAL           = "C_DigestFinal";
  
  public static final String C_GETMECHANISMLIST      = "C_GetMechanismList"; 
  public static final String C_GETMECHANISMINFO      = "C_GetMechanismInfo";
  
  public static final String C_WRAPKEY               = "C_WrapKey";
  public static final String C_UNWRAPKEY             = "C_UnwrapKey";
  
  public static final String C_INITTOKEN             = "C_InitToken";
  public static final String C_INITPIN               = "C_InitPIN";
  public static final String C_SETPIN                = "C_SetPIN";
  
  public static final String C_SEEDRANDOM            = "C_SeedRandom";
  public static final String C_GENERATERANDOM        = "C_GenerateRandom";
  
  
  // new 
  public static final String C_COPYOBJECT            = "C_CopyObject";
  public static final String C_CLOSEALLSESSIONS      = "C_CloseAllSessions";
  
  public static final String C_GETFUNCTIONLIST        = "C_GetFunctionList";
  public static final String C_GETSESSIONINFO         = "C_GetSessionInfo";
  public static final String C_GETOPERATIONSTATE      = "C_GetOperationState";
  public static final String C_SETOPERATIONSTATE      = "C_SetOperationState";
  public static final String C_GETOBJECTSIZE          = "C_GetObjectSize";
  public static final String C_GETFUNCTIONSTATUS      = "C_GetFunctionStatus";
  public static final String C_CANCELFUNCTION         = "C_CancelFunction";
  public static final String C_WAITFORSLOTEVENT       = "C_WaitForSlotEvent";
  public static final String C_DIGESTKEY              = "C_DigestKey";
  public static final String C_SIGNRECOVERINIT        = "C_SignRecoverInit";
  public static final String C_SIGNRECOVER            = "C_SignRecover";
  public static final String C_VERIFYRECOVERINIT      = "C_VerifyRecoverInit";
  public static final String C_VERIFYRECOVER          = "C_VerifyRecover";
  public static final String C_DIGESTENCRYPTUPDATE    = "C_DigestEncryptUpdate";
  public static final String C_DECRYPTDIGESTUPDATE    = "C_DecryptDigestUpdate";
  public static final String C_SIGNENCRYPTUPDATE      = "C_SignEncryptUpdate";
  public static final String C_DECRYPTVERIFYUPDATE    = "C_DecryptVerifyUpdate";
  public static final String C_DERIVEKEY              = "C_DeriveKey";
  public static final String C_LOGINUSER              = "C_LoginUser";
  public static final String C_SESSIONCANCEL          = "C_SessionCancel";
  public static final String C_MESSAGEENCRYPTINIT     = "C_MessageEncryptInit";
  public static final String C_ENCRYPTMESSAGE         = "C_EncryptMessage";
  public static final String C_ENCRYPTMESSAGEBEGIN    = "C_EncryptMessageBegin";
  public static final String C_ENCRYPTMESSAGENEXT     = "C_EncryptMessageNext";
  public static final String C_MESSAGEDECRYPTINIT     = "C_MessageDecryptInit";
  public static final String C_DECRYPTMESSAGE         = "C_DecryptMessage";
  public static final String C_DECRYPTMESSAGEBEGIN    = "C_DecryptMessageBegin";
  public static final String C_DECRYPTMESSAGENEXT     = "C_DecryptMessageNext";
  public static final String C_MESSAGESIGNINIT        = "C_MessageSignInit";
  public static final String C_SIGNMESSAGE            = "C_SignMessage";
  public static final String C_SIGNMESSAGEBEGIN       = "C_SignMessageBegin";
  public static final String C_SIGNMESSAGENEXT        = "C_SignMessageNext";
  public static final String C_MESSAGEVERIFYINIT      = "C_MessageVerifyInit";
  public static final String C_VERIFYMESSAGE          = "C_VerifyMessage";
  public static final String C_VERIFYMESSAGEBEGIN     = "C_VerifyMessageBegin";
  public static final String C_VERIFYMESSAGENEXT      = "C_VerifyMessageNext";
  
}
