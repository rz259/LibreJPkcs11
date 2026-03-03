package de.rziegaus.pkcs11.coreapi.transport;

import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.security.interfaces.RSAPublicKey;

import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeyImportSpec;

public interface Pkcs11KeyImportExportService
{
	byte[] exportWrappedKey(Pkcs11Key keyToExport, Pkcs11KeyExportOptions options);
	long  importWrappedKey(byte[] wrappedKeyBlob, Pkcs11AesKeyImportSpec importSepc);
	void  exportWrappedKeyToFile(Pkcs11Key keyToExport, Pkcs11KeyExportOptions options, Path outFile, OpenOption... openOptions);
	long importWrappedKeyFromFile(Pkcs11AesKeyImportSpec options, Path inFile);
	void importRsaPublicKey(RSAPublicKey rsaPub, String label, byte[] id);
	void importAesUnwrappingKey(byte[] rawAesKey, String label, byte[] id);
}
