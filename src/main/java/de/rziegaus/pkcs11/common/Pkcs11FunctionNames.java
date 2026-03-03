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
}
