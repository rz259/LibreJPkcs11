package de.rziegaus.pkcs11.coreapi.transport;

import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_CLASS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_DECRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_ENCRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_ID;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_KEY_TYPE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_LABEL;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_MODULUS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_PRIVATE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_PUBLIC_EXPONENT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_SIGN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_TOKEN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_UNWRAP;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_VALUE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_VERIFY;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_WRAP;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_AES;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_AES_KEY_WRAP;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_AES_KEY_WRAP_PAD;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKO_SECRET_KEY;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;
import de.rziegaus.pkcs11.coreapi.Pkcs11Mechanism;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;
import de.rziegaus.pkcs11.key.Pkcs11KeyUsage;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeyImportSpec;

public class Pkcs11DefaultKeyImportExportService implements Pkcs11KeyImportExportService
{

	private final IPkcs11NativeApi nativeApi;

	public Pkcs11DefaultKeyImportExportService(IPkcs11NativeApi nativeApi)
	{
		this.nativeApi = Objects.requireNonNull(nativeApi, "nativeApi");
	}

	@Override
	public byte[] exportWrappedKey(Pkcs11Session session, Pkcs11Key keyToExport, Pkcs11KeyExportOptions options)
	{
		Objects.requireNonNull(keyToExport, "keyToExport");
		Objects.requireNonNull(options, "options");
		long keyHandleToExport = keyToExport.getKeyHandle();
		try (Arena arena = Arena.ofConfined())
		{
			long wrappingKey = resolveWrappingKeyHandle(options.getWrappingKeyHandle(), options.getWrappingKeyLabel(),
			    options.getWrappingKeyId());
			MemorySegment mech = createMechanismFor(options.getAlgorithm(), options.getRsaOaepParams(), arena);

			long sId = session.getSessionId();

			// 1) Länge bestimmen
			MemorySegment pLen = arena.allocate(JAVA_LONG);
			nativeApi.wrapKey(sId, mech, wrappingKey, keyHandleToExport, MemorySegment.NULL, pLen);
			int len = Math.toIntExact(pLen.get(JAVA_LONG, 0));

			// 2) Buffer allokieren & wrap
			MemorySegment out = arena.allocate(JAVA_BYTE, len);
			nativeApi.wrapKey(sId, mech, wrappingKey, keyHandleToExport, out, pLen);
			int actual = Math.toIntExact(pLen.get(JAVA_LONG, 0));
			return out.asSlice(0, actual).toArray(JAVA_BYTE);
		}
	}

	@Override
	public long importWrappedKey(Pkcs11Session session, byte[] wrappedKey, Pkcs11AesKeyImportSpec importSpec)
	{
		Objects.requireNonNull(wrappedKey, "wrappedKey");
		Objects.requireNonNull(importSpec, "importSpec");
		try (Arena arena = Arena.ofConfined())
		{
			long wrappingKey = resolveWrappingKeyHandle(importSpec.getWrappingKeyHandle(), importSpec.getLabel(),
			    importSpec.getKeyId());
			MemorySegment mech = createMechanismFor(importSpec.getWrapAlgorithm(), importSpec.getRsaOaepParams(), arena);

			IPkcs11Attribute[] tpl = createTemplate(importSpec);
			MemorySegment templateSeg = Pkcs11AttributeFactory.toTemplate(arena, tpl);

			MemorySegment pNewKey = arena.allocate(JAVA_LONG);
			MemorySegment in = arena.allocateFrom(JAVA_BYTE, wrappedKey);

			long sId = session.getSessionId();
			nativeApi.unwrapKey(sId, mech, wrappingKey, in, wrappedKey.length, templateSeg, tpl.length, pNewKey);
			return pNewKey.get(JAVA_LONG, 0);
		}
	}

	
	// ---------- Helpers ----------

	private long resolveWrappingKeyHandle(Long handle, String label, byte[] id)
	{
		if (handle != null && handle.longValue() > 0)
			return handle;

		// Fallback: suche nach Label oder ID via C_FindObjects
		Pkcs11KeyQuery q = new Pkcs11KeyQuery();
		q.withKeyClass(KeyClass.SECRET_KEY); // typischerweise AES als KEK; ggf. offen lassen
		if (label != null)
			q.withLabel(label);
		if (id != null)
			q.withId(id);

		List<Long> matches = findKeyHandles(q);
		if (matches.isEmpty())
		{
			throw new Pkcs11Exception("Wrapping key not found (label/id/handle missing or no match).");
		}
		if (matches.size() > 1)
		{
			throw new Pkcs11Exception("Wrapping key not unique (multiple matches for given selector).");
		}
		return matches.get(0);
	}

	/** Mappt das High-Level-Enum auf deinen Mechanism-Segment. */
	private MemorySegment createMechanismFor(Pkcs11WrapAlgorithm algo, Pkcs11RsaOaepParams oaep, Arena arena)
	{
		switch (algo)
		{
			case AES_KEY_WRAP:
				return Pkcs11Mechanism.create(CKM_AES_KEY_WRAP, MemorySegment.NULL, 0, arena).segment();
			case AES_KEY_WRAP_PAD:
				return Pkcs11Mechanism.create(CKM_AES_KEY_WRAP_PAD, MemorySegment.NULL, 0, arena).segment();
			case RSA_OAEP_SHA256:
				// baue CK_RSA_PKCS_OAEP_PARAMS in native Layout
				return Pkcs11Mechanism.createRsaOaepSha256(oaep, arena).segment(); // <- Implementiere in deinem Pkcs11Mechanism
			default:
				throw new UnsupportedOperationException("Unsupported algorithm: " + algo);
		}
	}

	/**
	 * Wenn kein fertiges Template mitgegeben ist, baue eines aus den
	 * Builder-Feldern.
	 */
	private IPkcs11Attribute[] createTemplate(Pkcs11AesKeyImportSpec importSpec)
	{
	    List<IPkcs11Attribute> attrs = new ArrayList<>();

	    // --- Standard-Attribute ---
	    attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_CLASS, Pkcs11Constants.CKO_SECRET_KEY));
	    attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_KEY_TYPE, Pkcs11Constants.CKK_AES));

	    if (importSpec.getKeySize() > 0) {
	        attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_VALUE_LEN, importSpec.getKeySize() / 8));
	    }

	    // Token & Privacy
	    attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_TOKEN, true));
	    attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_PRIVATE, true));
	    attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_EXTRACTABLE, importSpec.isExtractable()));

			if (importSpec.getLabel() != null)
			{
				attrs.add(Pkcs11AttributeFactory.fromUtf8String(Pkcs11Constants.CKA_LABEL, importSpec.getLabel()));
			}
			if (importSpec.getKeyId() != null)
			{
				attrs.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_ID, importSpec.getKeyId()));
			}

	    // --- Usages aus getUsages() ---
	    EnumSet<Pkcs11KeyUsage> usages = importSpec.getUsages();
	    if (usages != null && !usages.isEmpty()) {
	        addUsageAttributes(attrs, usages);
	    }

	    if (attrs.isEmpty()) {
	        throw new Pkcs11Exception("No attributes provided for AES key import.");
	    }

	    return attrs.toArray(IPkcs11Attribute[]::new);
	}

	private static void addUsageAttributes(List<IPkcs11Attribute> attrs, EnumSet<Pkcs11KeyUsage> usages)
	{
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_ENCRYPT, usages.contains(Pkcs11KeyUsage.ENCRYPT)));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_DECRYPT, usages.contains(Pkcs11KeyUsage.DECRYPT)));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_WRAP, usages.contains(Pkcs11KeyUsage.WRAP)));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_UNWRAP, usages.contains(Pkcs11KeyUsage.UNWRAP)));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_SIGN, usages.contains(Pkcs11KeyUsage.SIGN)));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_VERIFY, usages.contains(Pkcs11KeyUsage.VERIFY)));
	}

	
	// ---- Stelle sicher, dass du diese Methode schon hast (oder implementiere sie
	// analog deiner bisherigen Suche) ----
	private List<Long> findKeyHandles(Pkcs11KeyQuery query)
	{
		// Delegiere an deinen bestehenden Such-Flow (C_FindObjectsInit / C_FindObjects
		// / ...).
		// Absichtlich nicht implementiert, weil du sie bereits in deinem Projekt hast.
		throw new UnsupportedOperationException("Implement findKeyHandles(query) using your existing search.");
	}

	@Override
	public void exportWrappedKeyToFile(Pkcs11Session session, Pkcs11Key key, Pkcs11KeyExportOptions options, Path outFile, OpenOption... openOptions)
	{
		Objects.requireNonNull(key, "key");
		
    try
    {
      byte [] keyBytes = exportWrappedKey(session, key, options);
    	saveToFile(keyBytes, outFile, openOptions);
    }
    catch (IOException e)
    {
    	throw new Pkcs11Exception("Could not export key to file " + outFile.toString(), e);
    }
	}

	@Override
	public long importWrappedKeyFromFile(Pkcs11Session session, Pkcs11AesKeyImportSpec importSpec, Path inFile)
	{
		try
		{
      byte [] keyBytes = readFromFile(inFile);
      return importWrappedKey(session, keyBytes, importSpec);
		}
		catch (IOException e)
		{
			throw new Pkcs11Exception("Could not read from file " + inFile.toString(), e);
		}
	}
	
	// import static de.rziegaus.pkcs11.coreapi.Pkcs11Constants.*; // CKA_*, CKO_*, CKK_* …

	private static byte[] toUnsigned(BigInteger bi) 
	{
	    byte[] b = bi.toByteArray();
	    // führendes 0x00 entfernen (zwecks „unsigned“)
	    return (b.length > 1 && b[0] == 0x00) ? java.util.Arrays.copyOfRange(b, 1, b.length) : b;
	}

	public void importRsaPublicKey(Pkcs11Session session, RSAPublicKey rsaPub, String label, byte[] id)
	{
		try (Arena arena = Arena.ofConfined())
		{
			java.util.List<IPkcs11Attribute> attrs = new java.util.ArrayList<>();

			// Objekt-Typ
			attrs.add(Pkcs11AttributeFactory.fromLong(CKA_CLASS, KeyClass.PUBLIC_KEY.getValue()));
			attrs.add(Pkcs11AttributeFactory.fromLong(CKA_KEY_TYPE, KeyType.RSA.getValue()));

			// Persistenz & Sichtbarkeit
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_TOKEN, true)); // store in HSM
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_PRIVATE, false));

			// Usage (für Wrap sinnvoll; viele Tokens erwarten zusätzlich ENCRYPT)
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_WRAP, true));
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_ENCRYPT, true));

			// Identifikation
			if (label != null)
				attrs.add(Pkcs11AttributeFactory.fromUtf8String(CKA_LABEL, label));
			if (id != null)
				attrs.add(Pkcs11AttributeFactory.fromByteArray(CKA_ID, id));

			// Schlüsselmaterial
			attrs.add(Pkcs11AttributeFactory.fromByteArray(CKA_MODULUS, toUnsigned(rsaPub.getModulus())));
			attrs.add(Pkcs11AttributeFactory.fromByteArray(CKA_PUBLIC_EXPONENT, toUnsigned(rsaPub.getPublicExponent())));

			MemorySegment template = Pkcs11AttributeFactory.toTemplate(arena, attrs);
			MemorySegment keySeg = arena.allocate(ValueLayout.JAVA_LONG, 1);

			nativeApi.createObject(session.getSessionId(), template, attrs.size(), keySeg);
		}
	}
	
	
	public void importAesUnwrappingKey(Pkcs11Session session, byte[] rawAesKey, String label, byte[] id)
	{
		try (Arena arena = Arena.ofConfined())
		{
			java.util.List<IPkcs11Attribute> attrs = new ArrayList<>();

			attrs.add(Pkcs11AttributeFactory.fromLong(CKA_CLASS, CKO_SECRET_KEY));
			attrs.add(Pkcs11AttributeFactory.fromLong(CKA_KEY_TYPE, CKK_AES));

			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_TOKEN, true));
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_PRIVATE, true));

			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_UNWRAP, true));
			attrs.add(Pkcs11AttributeFactory.fromBoolean(CKA_DECRYPT, true));

			if (label != null)
				attrs.add(Pkcs11AttributeFactory.fromUtf8String(CKA_LABEL, label));
			if (id != null)
				attrs.add(Pkcs11AttributeFactory.fromByteArray(CKA_ID, id));

			attrs.add(Pkcs11AttributeFactory.fromByteArray(CKA_VALUE, rawAesKey));

			MemorySegment template = Pkcs11AttributeFactory.toTemplate(arena, attrs);
			MemorySegment keySeg = arena.allocate(ValueLayout.JAVA_LONG, 1);
			
			nativeApi.createObject(session.getSessionId(), template, attrs.size(), keySeg);
		}
	}

	private void saveToFile(byte [] keyBytes, Path outFile, OpenOption... openOptions) throws IOException
	{
		Files.write(outFile, keyBytes, openOptions);
	}
	
	private byte [] readFromFile(Path inFile) throws IOException
	{
		byte [] keyBytes = Files.readAllBytes(inFile);
		return keyBytes;
	}
	
}
