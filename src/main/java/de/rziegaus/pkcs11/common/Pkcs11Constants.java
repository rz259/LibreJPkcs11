package de.rziegaus.pkcs11.common;

public interface Pkcs11Constants
{
  public static final int CK_TRUE  = 1;
  public static final int CK_FALSE = 0;
	
	// User types
  public static int CKU_SO = 0;
  public static int CKU_USER = 1;
  public static int CKU_CONTEXT_SPECIFIC = 2;
  
  public static final int CKG_MGF1_SHA256       = 0x00000002;
	//CK_OBJECT_CLASS
	
  public static final int CKO_DATA              = 0x00000000;
  public static final int CKO_CERTIFICATE       = 0x00000001;
	public static final int CKO_PUBLIC_KEY        = 0x00000002;
	public static final int CKO_PRIVATE_KEY       = 0x00000003;
	public static final int CKO_SECRET_KEY        = 0x00000004;
	public static final int CKO_HW_FEATURE        = 0x00000005;
	public static final int CKO_DOMAIN_PARAMETERS = 0x00000006;
	public static final int CKO_MECHANISM         = 0x00000007;
	public static final int CKO_OTP_KEY           = 0x00000008;
	public static final int CKO_VENDOR_DEFINED    = 0x80000000;
	
	
	//CK_KEY_TYPE
	public static final int  CKK_RSA                = 0x00000000;
	public static final int  CKK_DSA                = 0x00000001;
	public static final int  CKK_DH                 = 0x00000002;
	public static final int  CKK_EC                 = 0x00000003;
	public static final int  CKK_X9_42_DH           = 0x00000004;
	public static final int  CKK_KEA                = 0x00000005;
	public static final int  CKK_GENERIC_SECRET     = 0x00000010;
	public static final int  CKK_RC2                = 0x00000011;
	public static final int  CKK_RC4                = 0x00000012;
	public static final int  CKK_DES                = 0x00000013;
	public static final int  CKK_DES2               = 0x00000014;
	public static final int  CKK_DES3               = 0x00000015;
	public static final int  CKK_CAST               = 0x00000016;
	public static final int  CKK_CAST3              = 0x00000017;
	public static final int  CKK_CAST128            = 0x00000018; 
	public static final int  CKK_RC5                = 0x00000019; 
	public static final int  CKK_IDEA               = 0x0000001A; 
	public static final int  CKK_SKIPJACK           = 0x0000001B; 
	public static final int  CKK_BATON              = 0x0000001C; 
	public static final int  CKK_JUNIPER            = 0x0000001D; 
	public static final int  CKK_CDMF               = 0x0000001E; 
	public static final int  CKK_AES                = 0x0000001F; 
	public static final int  CKK_BLOWFISH           = 0x00000020; 
	public static final int  CKK_TWOFISH            = 0x00000021; 
	public static final int  CKK_SECURID            = 0x00000022; 
	public static final int  CKK_HOTP               = 0x00000023; 
	public static final int  CKK_ACTI               = 0x00000024; 
	public static final int  CKK_CAMELLIA           = 0x00000025; 
	public static final int  CKK_ARIA               = 0x00000026; 
	
	public static final int CKF_RW_SESSION          = 0x00000002;
	public static final int CKF_SERIAL_SESSION      = 0x00000004;
	public static final int CKF_ARRAY_ATTRIBUTE     = 0x40000000;
	
  // CKA_ATTRIBUTE types
	public static final int  CKA_CLASS           = 0x00000000;
	public static final int  CKA_TOKEN           = 0x00000001;
	public static final int  CKA_PRIVATE         = 0x00000002;
	public static final int  CKA_LABEL           = 0x00000003;
	public static final int  CKA_APPLICATION     = 0x00000010;
	public static final int  CKA_VALUE           = 0x00000011;
	public static final int  CKA_OBJECT_ID       = 0x00000012;
	public static final int  CKA_CERTIFICATE_TYPE= 0x00000080;
	public static final int  CKA_ISSUER          = 0x00000081;
	public static final int  CKA_SERIAL_NUMBER   = 0x00000082;
	public static final int  CKA_AC_ISSUER       = 0x00000083;
	public static final int  CKA_OWNER           = 0x00000084;
	public static final int  CKA_ATTR_TYPES      = 0x00000085;
	public static final int  CKA_TRUSTED         = 0x00000086;
	public static final int  CKA_CERTIFICATE_CATEGORY        = 0x00000087;
	public static final int  CKA_JAVA_MIDP_SECURITY_DOMAIN   = 0x00000088;
	public static final int  CKA_URL                         = 0x00000089;
	public static final int  CKA_HASH_OF_SUBJECT_PUBLIC_KEY  = 0x0000008A;
	public static final int  CKA_HASH_OF_ISSUER_PUBLIC_KEY   = 0x0000008B;
	public static final int  CKA_NAME_HASH_ALGORITHM         = 0x0000008C;
	public static final int  CKA_CHECK_VALUE                 = 0x00000090;
	
	
	public static final int  CKA_KEY_TYPE                    = 0x00000100;
	public static final int  CKA_SUBJECT                     = 0x00000101;
	public static final int  CKA_ID               					 = 0x00000102;
	public static final int  CKA_SENSITIVE                   = 0x00000103;
	public static final int  CKA_ENCRYPT                     = 0x00000104;
	public static final int  CKA_DECRYPT                     = 0x00000105;
	public static final int  CKA_WRAP                        = 0x00000106;
	public static final int  CKA_UNWRAP           					 = 0x00000107;
	public static final int  CKA_SIGN                        = 0x00000108;
	public static final int  CKA_SIGN_RECOVER                = 0x00000109;
	public static final int  CKA_VERIFY                      = 0x0000010A;
	public static final int  CKA_VERIFY_RECOVER              = 0x0000010B;
	public static final int  CKA_DERIVE                      = 0x0000010C;
	public static final int  CKA_START_DATE                  = 0x00000110;
	public static final int  CKA_END_DATE                    = 0x00000111;
	public static final int  CKA_MODULUS                     = 0x00000120;
	public static final int  CKA_MODULUS_BITS                = 0x00000121;
	public static final int  CKA_PUBLIC_EXPONENT             = 0x00000122;
	public static final int  CKA_PRIVATE_EXPONENT            = 0x00000123;
	public static final int  CKA_PRIME_1                     = 0x00000124;
	public static final int  CKA_PRIME_2                     = 0x00000125;
	public static final int  CKA_EXPONENT_1                  = 0x00000126;
	public static final int  CKA_EXPONENT_2                  = 0x00000127;
	public static final int  CKA_COEFFICIENT                 = 0x00000128;
	public static final int  CKA_PUBLIC_KEY_INFO             = 0x00000129;
	public static final int  CKA_PRIME                       = 0x00000130;
	public static final int  CKA_SUBPRIME                    = 0x00000131;
	public static final int  CKA_BASE                        = 0x00000132;
	public static final int  CKA_PRIME_BITS                  = 0x00000133;
	public static final int  CKA_SUBPRIME_BITS               = 0x00000134;
	public static final int  CKA_SUB_PRIME_BITS              = CKA_SUBPRIME_BITS;

	public static final int  CKA_VALUE_BITS                  = 0x00000160;
	public static final int  CKA_VALUE_LEN                   = 0x00000161;
	public static final int  CKA_EXTRACTABLE                 = 0x00000162;
	public static final int  CKA_LOCAL                       = 0x00000163;
	public static final int  CKA_NEVER_EXTRACTABLE           = 0x00000164;
	public static final int  CKA_ALWAYS_SENSITIVE            = 0x00000165;
	public static final int  CKA_KEY_GEN_MECHANISM           = 0x00000166;

	public static final int  CKA_MODIFIABLE                  = 0x00000170;
	public static final int  CKA_COPYABLE                    = 0x00000171;
	public static final int  CKA_DESTROYABLE                 = 0x00000172;

	public static final int  CKA_EC_PARAMS                   = 0x00000180;
	public static final int  CKA_EC_POINT                    = 0x00000181;

	public static final int  CKA_SECONDARY_AUTH              = 0x00000200; /* Deprecated */
	public static final int  CKA_AUTH_PIN_FLAGS              = 0x00000201; /* Deprecated */
	public static final int  CKA_ALWAYS_AUTHENTICATE         = 0x00000202;

	public static final int  CKA_WRAP_WITH_TRUSTED           = 0x00000210;
	public static final int  CKA_WRAP_TEMPLATE               = (CKF_ARRAY_ATTRIBUTE | 0x00000211);
	public static final int  CKA_UNWRAP_TEMPLATE             = (CKF_ARRAY_ATTRIBUTE | 0x00000212);
	public static final int  CKA_DERIVE_TEMPLATE             = (CKF_ARRAY_ATTRIBUTE | 0x00000213);

	public static final int  CKA_OTP_FORMAT                  = 0x00000220;
	public static final int  CKA_OTP_LENGTH                  = 0x00000221;
	public static final int  CKA_OTP_TIME_INTERVAL           = 0x00000222;
	public static final int  CKA_OTP_USER_FRIENDLY_MODE      = 0x00000223;
	public static final int  CKA_OTP_CHALLENGE_REQUIREMENT   = 0x00000224;
	public static final int  CKA_OTP_TIME_REQUIREMENT        = 0x00000225;
	public static final int  CKA_OTP_COUNTER_REQUIREMENT     = 0x00000226;
	public static final int  CKA_OTP_PIN_REQUIREMENT         = 0x00000227;
	public static final int  CKA_OTP_COUNTER                 = 0x0000022E;
	public static final int  CKA_OTP_TIME                    = 0x0000022F;
	public static final int  CKA_OTP_USER_IDENTIFIER         = 0x0000022A;
	public static final int  CKA_OTP_SERVICE_IDENTIFIER      = 0x0000022B;
	public static final int  CKA_OTP_SERVICE_LOGO            = 0x0000022C;
	public static final int  CKA_OTP_SERVICE_LOGO_TYPE       = 0x0000022D;

	public static final int  CKA_GOSTR3410_PARAMS            = 0x00000250;
	public static final int  CKA_GOSTR3411_PARAMS            = 0x00000251;
	public static final int  CKA_GOST28147_PARAMS            = 0x00000252;

	public static final int  CKA_HW_FEATURE_TYPE             = 0x00000300;
	public static final int  CKA_RESET_ON_INIT               = 0x00000301;
	public static final int  CKA_HAS_RESET                   = 0x00000302;

	public static final int  CKA_PIXEL_X                     = 0x00000400;
	public static final int  CKA_PIXEL_Y                     = 0x00000401;
	public static final int  CKA_RESOLUTION                  = 0x00000402;
	public static final int  CKA_CHAR_ROWS                   = 0x00000403;
	public static final int  CKA_CHAR_COLUMNS                = 0x00000404;
	public static final int  CKA_COLOR                       = 0x00000405;
	public static final int  CKA_BITS_PER_PIXEL              = 0x00000406;
	
	public static final int  CKA_CHAR_SETS                   = 0x00000480;
	public static final int  CKA_ENCODING_METHODS            = 0x00000481;
	public static final int  CKA_MIME_TYPES                  = 0x00000482;
	
	public static final int  CKA_MECHANISM_TYPE              = 0x00000500;
	public static final int  CKA_REQUIRED_CMS_ATTRIBUTES     = 0x00000501;
	public static final int  CKA_DEFAULT_CMS_ATTRIBUTES      = 0x00000502;
	public static final int  CKA_SUPPORTED_CMS_ATTRIBUTES    = 0x00000503;
	
	public static final int  CKA_ALLOWED_MECHANISMS          = (CKF_ARRAY_ATTRIBUTE | 0x00000600);

	public static final int  CKA_VENDOR_DEFINED              = 0x80000000;
	
	public static final int CKM_RSA_PKCS_KEY_PAIR_GEN        = 0x00000000;
	public static final int CKM_RSA_PKCS                     = 0x00000001;
	public static final int CKM_RSA_9796                     = 0x00000002;
	public static final int CKM_RSA_X_509                    = 0x00000003;
	public static final int CKM_MD2_RSA_PKCS                 = 0x00000004;
	public static final int CKM_MD5_RSA_PKCS                 = 0x00000005;
	public static final int CKM_SHA1_RSA_PKCS                = 0x00000006;
	public static final int CKM_RIPEMD128_RSA_PKCS           = 0x00000007;
	public static final int CKM_RIPEMD160_RSA_PKCS           = 0x00000008;
	public static final int CKM_RSA_PKCS_OAEP                = 0x00000009;

	public static final int CKM_RSA_X9_31_KEY_PAIR_GEN       = 0x0000000A;
	public static final int CKM_RSA_X9_31                    = 0x0000000B;
	public static final int CKM_SHA1_RSA_X9_31               = 0x0000000C;
	public static final int CKM_RSA_PKCS_PSS                 = 0x0000000D;
	public static final int CKM_SHA1_RSA_PKCS_PSS            = 0x0000000E;

	public static final int CKM_DSA_KEY_PAIR_GEN             = 0x00000010;
	public static final int CKM_DSA                          = 0x00000011;
	public static final int CKM_DSA_SHA1                     = 0x00000012;
	public static final int CKM_DSA_SHA224                   = 0x00000013;
	public static final int CKM_DSA_SHA256                   = 0x00000014;
	public static final int CKM_DSA_SHA384                   = 0x00000015;
	public static final int CKM_DSA_SHA512                   = 0x00000016;

	public static final int CKM_DH_PKCS_KEY_PAIR_GEN         = 0x00000020;
	public static final int CKM_DH_PKCS_DERIVE               = 0x00000021;

	public static final int CKM_X9_42_DH_KEY_PAIR_GEN        = 0x00000030;
	public static final int CKM_X9_42_DH_DERIVE              = 0x00000031;
	public static final int CKM_X9_42_DH_HYBRID_DERIVE       = 0x00000032;
	public static final int CKM_X9_42_MQV_DERIVE             = 0x00000033;

	public static final int CKM_SHA256_RSA_PKCS              = 0x00000040;
	public static final int CKM_SHA384_RSA_PKCS              = 0x00000041;
	public static final int CKM_SHA512_RSA_PKCS              = 0x00000042;
	public static final int CKM_SHA256_RSA_PKCS_PSS          = 0x00000043;
	public static final int CKM_SHA384_RSA_PKCS_PSS          = 0x00000044;
	public static final int CKM_SHA512_RSA_PKCS_PSS          = 0x00000045;
	public static final int CKM_SHA224_RSA_PKCS              = 0x00000046;
	public static final int CKM_SHA224_RSA_PKCS_PSS          = 0x00000047;
	public static final int CKM_SHA512_224                   = 0x00000048;
	public static final int CKM_SHA512_224_HMAC              = 0x00000049;
	public static final int CKM_SHA512_224_HMAC_GENERAL      = 0x0000004A;
	public static final int CKM_SHA512_224_KEY_DERIVATION    = 0x0000004B;
	public static final int CKM_SHA512_256                   = 0x0000004C;
	public static final int CKM_SHA512_256_HMAC              = 0x0000004D;
	public static final int CKM_SHA512_256_HMAC_GENERAL      = 0x0000004E;
	public static final int CKM_SHA512_256_KEY_DERIVATION    = 0x0000004F;

	public static final int CKM_SHA512_T                     = 0x00000050;
	public static final int CKM_SHA512_T_HMAC                = 0x00000051;
	public static final int CKM_SHA512_T_HMAC_GENERAL        = 0x00000052;
	public static final int CKM_SHA512_T_KEY_DERIVATION      = 0x00000053;

	public static final int CKM_RC2_KEY_GEN                = 0x00000100;
	public static final int CKM_RC2_ECB                    = 0x00000101;
	public static final int CKM_RC2_CBC                    = 0x00000102;
	public static final int CKM_RC2_MAC                    = 0x00000103;

	public static final int CKM_RC2_MAC_GENERAL            = 0x00000104;
	public static final int CKM_RC2_CBC_PAD                = 0x00000105;

	public static final int CKM_RC4_KEY_GEN                = 0x00000110;
	public static final int CKM_RC4                        = 0x00000111;
	public static final int CKM_DES_KEY_GEN                = 0x00000120;
	public static final int CKM_DES_ECB                    = 0x00000121;
	public static final int CKM_DES_CBC                    = 0x00000122;
	public static final int CKM_DES_MAC                    = 0x00000123;

	public static final int CKM_DES_MAC_GENERAL            = 0x00000124;
	public static final int CKM_DES_CBC_PAD                = 0x00000125;

	public static final int CKM_DES2_KEY_GEN               = 0x00000130;
	public static final int CKM_DES3_KEY_GEN               = 0x00000131;
	public static final int CKM_DES3_ECB                   = 0x00000132;
	public static final int CKM_DES3_CBC                   = 0x00000133;
	public static final int CKM_DES3_MAC                   = 0x00000134;
 
	public static final int CKM_DES3_MAC_GENERAL           = 0x00000135;
	public static final int CKM_DES3_CBC_PAD               = 0x00000136;
	public static final int CKM_DES3_CMAC_GENERAL          = 0x00000137;
	public static final int CKM_DES3_CMAC                  = 0x00000138;
	public static final int CKM_CDMF_KEY_GEN               = 0x00000140;
	public static final int CKM_CDMF_ECB                   = 0x00000141;
	public static final int CKM_CDMF_CBC                   = 0x00000142;
	public static final int CKM_CDMF_MAC                   = 0x00000143;
	public static final int CKM_CDMF_MAC_GENERAL           = 0x00000144;
	public static final int CKM_CDMF_CBC_PAD               = 0x00000145;

	public static final int CKM_DES_OFB64                  = 0x00000150;
	public static final int CKM_DES_OFB8                   = 0x00000151;
	public static final int CKM_DES_CFB64                  = 0x00000152;
	public static final int CKM_DES_CFB8                   = 0x00000153;

	public static final int CKM_MD2                        = 0x00000200;

	public static final int CKM_MD2_HMAC                   = 0x00000201;
	public static final int CKM_MD2_HMAC_GENERAL           = 0x00000202;

	public static final int CKM_MD5                        = 0x00000210;
 
	public static final int CKM_MD5_HMAC                   = 0x00000211;
	public static final int CKM_MD5_HMAC_GENERAL           = 0x00000212;

	public static final int CKM_SHA_1                      = 0x00000220;

	public static final int CKM_SHA_1_HMAC                 = 0x00000221;
	public static final int CKM_SHA_1_HMAC_GENERAL         = 0x00000222;

	public static final int CKM_RIPEMD128                  = 0x00000230;
	public static final int CKM_RIPEMD128_HMAC             = 0x00000231;
	public static final int CKM_RIPEMD128_HMAC_GENERAL     = 0x00000232;
	public static final int CKM_RIPEMD160                  = 0x00000240;
	public static final int CKM_RIPEMD160_HMAC             = 0x00000241;
	public static final int CKM_RIPEMD160_HMAC_GENERAL     = 0x00000242;

	public static final int CKM_SHA256                     = 0x00000250;
	public static final int CKM_SHA256_HMAC                = 0x00000251;
	public static final int CKM_SHA256_HMAC_GENERAL        = 0x00000252;
	public static final int CKM_SHA224                     = 0x00000255;
	public static final int CKM_SHA224_HMAC                = 0x00000256;
	public static final int CKM_SHA224_HMAC_GENERAL        = 0x00000257;
	public static final int CKM_SHA384                     = 0x00000260;
	public static final int CKM_SHA384_HMAC                = 0x00000261;
	public static final int CKM_SHA384_HMAC_GENERAL        = 0x00000262;
	public static final int CKM_SHA512                     = 0x00000270;
	public static final int CKM_SHA512_HMAC                = 0x00000271;
	public static final int CKM_SHA512_HMAC_GENERAL        = 0x00000272;
	public static final int CKM_SECURID_KEY_GEN            = 0x00000280;
	public static final int CKM_SECURID                    = 0x00000282;
	public static final int CKM_HOTP_KEY_GEN               = 0x00000290;
	public static final int CKM_HOTP                       = 0x00000291;
	public static final int CKM_ACTI                       = 0x000002A0;
	public static final int CKM_ACTI_KEY_GEN               = 0x000002A1;
 
	public static final int CKM_CAST_KEY_GEN               = 0x00000300;
	public static final int CKM_CAST_ECB                   = 0x00000301;
	public static final int CKM_CAST_CBC                   = 0x00000302;
	public static final int CKM_CAST_MAC                   = 0x00000303;
	public static final int CKM_CAST_MAC_GENERAL           = 0x00000304;
	public static final int CKM_CAST_CBC_PAD               = 0x00000305;
	public static final int CKM_CAST3_KEY_GEN              = 0x00000310;
	public static final int CKM_CAST3_ECB                  = 0x00000311;
	public static final int CKM_CAST3_CBC                  = 0x00000312;
	public static final int CKM_CAST3_MAC                  = 0x00000313;
	public static final int CKM_CAST3_MAC_GENERAL          = 0x00000314;
	public static final int CKM_CAST3_CBC_PAD              = 0x00000315;
	/* Note that CAST128 and CAST5 are the same algorithm */
	public static final int CKM_CAST5_KEY_GEN              = 0x00000320;
	public static final int CKM_CAST128_KEY_GEN            = 0x00000320;
	public static final int CKM_CAST5_ECB                  = 0x00000321;
	public static final int CKM_CAST128_ECB                = 0x00000321;
	public static final int CKM_CAST128_CBC                = 0x00000322;
	public static final int CKM_CAST128_MAC                = 0x00000323;
	public static final int CKM_CAST128_MAC_GENERAL        = 0x00000324;
	public static final int CKM_CAST128_CBC_PAD            = 0x00000325;
	public static final int CKM_RC5_KEY_GEN                = 0x00000330;
	public static final int CKM_RC5_ECB                    = 0x00000331;
	public static final int CKM_RC5_CBC                    = 0x00000332;
	public static final int CKM_RC5_MAC                    = 0x00000333;
	public static final int CKM_RC5_MAC_GENERAL            = 0x00000334;
	public static final int CKM_RC5_CBC_PAD                = 0x00000335;
	public static final int CKM_IDEA_KEY_GEN               = 0x00000340;
	public static final int CKM_IDEA_ECB                   = 0x00000341;
	public static final int CKM_IDEA_CBC                   = 0x00000342;
	public static final int CKM_IDEA_MAC                   = 0x00000343;
	public static final int CKM_IDEA_MAC_GENERAL           = 0x00000344;
	public static final int CKM_IDEA_CBC_PAD               = 0x00000345;
	public static final int CKM_GENERIC_SECRET_KEY_GEN     = 0x00000350;
	public static final int CKM_CONCATENATE_BASE_AND_KEY   = 0x00000360;
	public static final int CKM_CONCATENATE_BASE_AND_DATA  = 0x00000362;
	public static final int CKM_CONCATENATE_DATA_AND_BASE  = 0x00000363;
	public static final int CKM_XOR_BASE_AND_DATA          = 0x00000364;
	public static final int CKM_EXTRACT_KEY_FROM_KEY       = 0x00000365;
	public static final int CKM_SSL3_PRE_MASTER_KEY_GEN    = 0x00000370;
	public static final int CKM_SSL3_MASTER_KEY_DERIVE     = 0x00000371;
	public static final int CKM_SSL3_KEY_AND_MAC_DERIVE    = 0x00000372;

	public static final int CKM_SSL3_MASTER_KEY_DERIVE_DH  = 0x00000373;
	public static final int CKM_TLS_PRE_MASTER_KEY_GEN     = 0x00000374;
	public static final int CKM_TLS_MASTER_KEY_DERIVE      = 0x00000375;
	public static final int CKM_TLS_KEY_AND_MAC_DERIVE     = 0x00000376;
	public static final int CKM_TLS_MASTER_KEY_DERIVE_DH   = 0x00000377;

	public static final int CKM_TLS_PRF                    = 0x00000378;

	public static final int CKM_SSL3_MD5_MAC               = 0x00000380;
	public static final int CKM_SSL3_SHA1_MAC              = 0x00000381;
	public static final int CKM_MD5_KEY_DERIVATION         = 0x00000390;
	public static final int CKM_MD2_KEY_DERIVATION         = 0x00000391;
	public static final int CKM_SHA1_KEY_DERIVATION        = 0x00000392;

	public static final int CKM_SHA256_KEY_DERIVATION      = 0x00000393;
	public static final int CKM_SHA384_KEY_DERIVATION      = 0x00000394;
	public static final int CKM_SHA512_KEY_DERIVATION      = 0x00000395;
	public static final int CKM_SHA224_KEY_DERIVATION      = 0x00000396;

	public static final int CKM_PBE_MD2_DES_CBC            = 0x000003A0;
	public static final int CKM_PBE_MD5_DES_CBC            = 0x000003A1;
	public static final int CKM_PBE_MD5_CAST_CBC           = 0x000003A2;
	public static final int CKM_PBE_MD5_CAST3_CBC          = 0x000003A3;
	public static final int CKM_PBE_MD5_CAST128_CBC        = 0x000003A4;
	public static final int CKM_PBE_SHA1_CAST128_CBC       = 0x000003A5;
	public static final int CKM_PBE_SHA1_RC4_128           = 0x000003A6;
	public static final int CKM_PBE_SHA1_RC4_40            = 0x000003A7;
	public static final int CKM_PBE_SHA1_DES3_EDE_CBC      = 0x000003A8;
	public static final int CKM_PBE_SHA1_DES2_EDE_CBC      = 0x000003A9;
	public static final int CKM_PBE_SHA1_RC2_128_CBC       = 0x000003AA;
	public static final int CKM_PBE_SHA1_RC2_40_CBC        = 0x000003AB;

	public static final int CKM_PKCS5_PBKD2                = 0x000003B0;

	public static final int CKM_PBA_SHA1_WITH_SHA1_HMAC    = 0x000003C0;

	public static final int CKM_WTLS_PRE_MASTER_KEY_GEN        = 0x000003D0;
	public static final int CKM_WTLS_MASTER_KEY_DERIVE         = 0x000003D1;
	public static final int CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC  = 0x000003D2;
	public static final int CKM_WTLS_PRF                       = 0x000003D3;
	public static final int CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE = 0x000003D4;
	public static final int CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE = 0x000003D5;

	public static final int CKM_TLS10_MAC_SERVER               = 0x000003D6;
	public static final int CKM_TLS10_MAC_CLIENT               = 0x000003D7;
	public static final int CKM_TLS12_MAC                      = 0x000003D8;
	public static final int CKM_TLS12_KDF                      = 0x000003D9;
	public static final int CKM_TLS12_MASTER_KEY_DERIVE        = 0x000003E0;
	public static final int CKM_TLS12_KEY_AND_MAC_DERIVE       = 0x000003E1;
	public static final int CKM_TLS12_MASTER_KEY_DERIVE_DH     = 0x000003E2;
	public static final int CKM_TLS12_KEY_SAFE_DERIVE          = 0x000003E3;
	public static final int CKM_TLS_MAC                        = 0x000003E4;
	public static final int CKM_TLS_KDF                        = 0x000003E5;

	public static final int CKM_KEY_WRAP_LYNKS            = 0x00000400;
	public static final int CKM_KEY_WRAP_SET_OAEP         = 0x00000401;

	public static final int CKM_CMS_SIG                   = 0x00000500;
	public static final int CKM_KIP_DERIVE                = 0x00000510;
	public static final int CKM_KIP_WRAP                  = 0x00000511;
	public static final int CKM_KIP_MAC                   = 0x00000512;

	public static final int CKM_CAMELLIA_KEY_GEN          = 0x00000550;
	public static final int CKM_CAMELLIA_ECB              = 0x00000551;
	public static final int CKM_CAMELLIA_CBC              = 0x00000552;
	public static final int CKM_CAMELLIA_MAC              = 0x00000553;
	public static final int CKM_CAMELLIA_MAC_GENERAL      = 0x00000554;
	public static final int CKM_CAMELLIA_CBC_PAD          = 0x00000555;
	public static final int CKM_CAMELLIA_ECB_ENCRYPT_DATA = 0x00000556;
	public static final int CKM_CAMELLIA_CBC_ENCRYPT_DATA = 0x00000557;
	public static final int CKM_CAMELLIA_CTR              = 0x00000558;

	public static final int CKM_ARIA_KEY_GEN              = 0x00000560;
	public static final int CKM_ARIA_ECB                  = 0x00000561;
	public static final int CKM_ARIA_CBC                  = 0x00000562;
	public static final int CKM_ARIA_MAC                  = 0x00000563;
	public static final int CKM_ARIA_MAC_GENERAL          = 0x00000564;
	public static final int CKM_ARIA_CBC_PAD              = 0x00000565;
	public static final int CKM_ARIA_ECB_ENCRYPT_DATA     = 0x00000566;
	public static final int CKM_ARIA_CBC_ENCRYPT_DATA     = 0x00000567;

	public static final int CKM_SEED_KEY_GEN              = 0x00000650;
	public static final int CKM_SEED_ECB                  = 0x00000651;
	public static final int CKM_SEED_CBC                  = 0x00000652;
	public static final int CKM_SEED_MAC                  = 0x00000653;
	public static final int CKM_SEED_MAC_GENERAL          = 0x00000654;
	public static final int CKM_SEED_CBC_PAD              = 0x00000655;
	public static final int CKM_SEED_ECB_ENCRYPT_DATA     = 0x00000656;
	public static final int CKM_SEED_CBC_ENCRYPT_DATA     = 0x00000657;

	public static final int CKM_SKIPJACK_KEY_GEN          = 0x00001000;
	public static final int CKM_SKIPJACK_ECB64            = 0x00001001;
	public static final int CKM_SKIPJACK_CBC64            = 0x00001002;
	public static final int CKM_SKIPJACK_OFB64            = 0x00001003;
	public static final int CKM_SKIPJACK_CFB64            = 0x00001004;
	public static final int CKM_SKIPJACK_CFB32            = 0x00001005;
	public static final int CKM_SKIPJACK_CFB16            = 0x00001006;
	public static final int CKM_SKIPJACK_CFB8             = 0x00001007;
	public static final int CKM_SKIPJACK_WRAP             = 0x00001008;
	public static final int CKM_SKIPJACK_PRIVATE_WRAP     = 0x00001009;
	public static final int CKM_SKIPJACK_RELAYX           = 0x0000100a;
	public static final int CKM_KEA_KEY_PAIR_GEN          = 0x00001010;
	public static final int CKM_KEA_KEY_DERIVE            = 0x00001011;
	public static final int CKM_KEA_DERIVE                = 0x00001012;
	public static final int CKM_FORTEZZA_TIMESTAMP        = 0x00001020;
	public static final int CKM_BATON_KEY_GEN             = 0x00001030;
	public static final int CKM_BATON_ECB128              = 0x00001031;
	public static final int CKM_BATON_ECB96               = 0x00001032;
	public static final int CKM_BATON_CBC128              = 0x00001033;
	public static final int CKM_BATON_COUNTER             = 0x00001034;
	public static final int CKM_BATON_SHUFFLE             = 0x00001035;
	public static final int CKM_BATON_WRAP                = 0x00001036;

	public static final int CKM_EC_KEY_PAIR_GEN           = 0x00001040;

	public static final int CKM_ECDSA                     = 0x00001041;
	public static final int CKM_ECDSA_SHA1                = 0x00001042;
	public static final int CKM_ECDSA_SHA224              = 0x00001043;
	public static final int CKM_ECDSA_SHA256              = 0x00001044;
	public static final int CKM_ECDSA_SHA384              = 0x00001045;
	public static final int CKM_ECDSA_SHA512              = 0x00001046;

	public static final int CKM_ECDH1_DERIVE              = 0x00001050;
	public static final int CKM_ECDH1_COFACTOR_DERIVE     = 0x00001051;
	public static final int CKM_ECMQV_DERIVE              = 0x00001052;

	public static final int CKM_ECDH_AES_KEY_WRAP         = 0x00001053;
	public static final int CKM_RSA_AES_KEY_WRAP          = 0x00001054;

	public static final int CKM_JUNIPER_KEY_GEN           = 0x00001060;
	public static final int CKM_JUNIPER_ECB128            = 0x00001061;
	public static final int CKM_JUNIPER_CBC128            = 0x00001062;
	public static final int CKM_JUNIPER_COUNTER           = 0x00001063;
	public static final int CKM_JUNIPER_SHUFFLE           = 0x00001064;
	public static final int CKM_JUNIPER_WRAP              = 0x00001065;
	public static final int CKM_FASTHASH                  = 0x00001070;

	public static final int CKM_AES_KEY_GEN               = 0x00001080;
	public static final int CKM_AES_ECB                   = 0x00001081;
	public static final int CKM_AES_CBC                   = 0x00001082;
	public static final int CKM_AES_MAC                   = 0x00001083;
	public static final int CKM_AES_MAC_GENERAL           = 0x00001084;
	public static final int CKM_AES_CBC_PAD               = 0x00001085;
	public static final int CKM_AES_CTR                   = 0x00001086;
	public static final int CKM_AES_GCM                   = 0x00001087;
	public static final int CKM_AES_CCM                   = 0x00001088;
	public static final int CKM_AES_CTS                   = 0x00001089;
	public static final int CKM_AES_CMAC                  = 0x0000108A;
	public static final int CKM_AES_CMAC_GENERAL          = 0x0000108B;

	public static final int CKM_AES_XCBC_MAC              = 0x0000108C;
	public static final int CKM_AES_XCBC_MAC_96           = 0x0000108D;
	public static final int CKM_AES_GMAC                  = 0x0000108E;

	public static final int CKM_BLOWFISH_KEY_GEN          = 0x00001090;
	public static final int CKM_BLOWFISH_CBC              = 0x00001091;
	public static final int CKM_TWOFISH_KEY_GEN           = 0x00001092;
	public static final int CKM_TWOFISH_CBC               = 0x00001093;
	public static final int CKM_BLOWFISH_CBC_PAD          = 0x00001094;
	public static final int CKM_TWOFISH_CBC_PAD           = 0x00001095;

	public static final int CKM_DES_ECB_ENCRYPT_DATA      = 0x00001100;
	public static final int CKM_DES_CBC_ENCRYPT_DATA      = 0x00001101;
	public static final int CKM_DES3_ECB_ENCRYPT_DATA     = 0x00001102;
	public static final int CKM_DES3_CBC_ENCRYPT_DATA     = 0x00001103;
	public static final int CKM_AES_ECB_ENCRYPT_DATA      = 0x00001104;
	public static final int CKM_AES_CBC_ENCRYPT_DATA      = 0x00001105;

	public static final int CKM_GOSTR3410_KEY_PAIR_GEN    = 0x00001200;
	public static final int CKM_GOSTR3410                 = 0x00001201;
	public static final int CKM_GOSTR3410_WITH_GOSTR3411  = 0x00001202;
	public static final int CKM_GOSTR3410_KEY_WRAP        = 0x00001203;
	public static final int CKM_GOSTR3410_DERIVE          = 0x00001204;
	public static final int CKM_GOSTR3411                 = 0x00001210;
	public static final int CKM_GOSTR3411_HMAC            = 0x00001211;
	public static final int CKM_GOST28147_KEY_GEN         = 0x00001220;
	public static final int CKM_GOST28147_ECB             = 0x00001221;
	public static final int CKM_GOST28147                 = 0x00001222;
	public static final int CKM_GOST28147_MAC             = 0x00001223;
	public static final int CKM_GOST28147_KEY_WRAP        = 0x00001224;

	public static final int CKM_DSA_PARAMETER_GEN         = 0x00002000;
	public static final int CKM_DH_PKCS_PARAMETER_GEN     = 0x00002001;
	public static final int CKM_X9_42_DH_PARAMETER_GEN    = 0x00002002;
	public static final int CKM_DSA_PROBABLISTIC_PARAMETER_GEN   = 0x00002003;
	public static final int CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN   = 0x00002004;

	public static final int CKM_AES_OFB                   = 0x00002104;
	public static final int CKM_AES_CFB64                 = 0x00002105;
	public static final int CKM_AES_CFB8                  = 0x00002106;
	public static final int CKM_AES_CFB128                = 0x00002107;

	public static final int CKM_AES_CFB1                  = 0x00002108;
	public static final int CKM_AES_KEY_WRAP              = 0x00002109;    /* WAS: 0x00001090 */
	public static final int CKM_AES_KEY_WRAP_PAD          = 0x0000210A;    /* WAS: 0x00001091 */

	public static final int CKM_RSA_PKCS_TPM_1_1          = 0x00004001;
	public static final int CKM_RSA_PKCS_OAEP_TPM_1_1     = 0x00004002;

	public static final int CKM_VENDOR_DEFINED            = 0x80000000;
	
  public static final int CKZ_DATA_SPECIFIED            = 0x00000001;	
	
}
