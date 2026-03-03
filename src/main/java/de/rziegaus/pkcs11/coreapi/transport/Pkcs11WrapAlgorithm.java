package de.rziegaus.pkcs11.coreapi.transport;


public enum Pkcs11WrapAlgorithm
{
	AES_KEY_WRAP, // CKM_AES_KEY_WRAP
	AES_KEY_WRAP_PAD, // CKM_AES_KEY_WRAP_PAD
	RSA_OAEP_SHA256 // CKM_RSA_PKCS_OAEP with SHA-256
}	
