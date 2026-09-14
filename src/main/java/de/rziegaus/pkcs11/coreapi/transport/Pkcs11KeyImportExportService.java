package de.rziegaus.pkcs11.coreapi.transport;

import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.security.interfaces.RSAPublicKey;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeyImportSpec;

public interface Pkcs11KeyImportExportService
{
	byte[] exportWrappedKey(Pkcs11Session session, Pkcs11Key keyToExport, Pkcs11KeyExportOptions options);
	long  importWrappedKey(Pkcs11Session session, byte[] wrappedKeyBlob, Pkcs11AesKeyImportSpec importSepc);
	void  exportWrappedKeyToFile(Pkcs11Session session, Pkcs11Key keyToExport, Pkcs11KeyExportOptions options, Path outFile, OpenOption... openOptions);
	long importWrappedKeyFromFile(Pkcs11Session session, Pkcs11AesKeyImportSpec options, Path inFile);
	void importRsaPublicKey(Pkcs11Session session, RSAPublicKey rsaPub, String label, byte[] id);
	void importAesUnwrappingKey(Pkcs11Session session, byte[] rawAesKey, String label, byte[] id);
}
