package de.rziegaus.pkcs11.coreapi.encryption;

import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_AES_CBC_PAD;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_AES_GCM;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Mechanism;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.Pkcs11SecretKey;

public class Pkcs11EncryptionService implements IPkcs11EncryptionService
{
  private final IPkcs11NativeApi nativeApi;
  private       Pkcs11AesParams params;
  
	public Pkcs11EncryptionService(IPkcs11NativeApi nativeApi)
	{
		this.nativeApi = nativeApi;
	}
	
	@Override
	public void encryptInit(Pkcs11Session session, Pkcs11SecretKey secretKey, Pkcs11AesParams params)
	{
		try (Arena arena = Arena.ofConfined())
		{
			Pkcs11Mechanism mechanism = null;

			this.params = params;
			switch (params.getMode())
			{
				case CBC -> {
			    MemorySegment ivSegment = arena.allocateFrom(ValueLayout.JAVA_BYTE, params.getIv());
			    mechanism = Pkcs11Mechanism.create(CKM_AES_CBC_PAD, ivSegment, ivSegment.byteSize(), arena);
				}
				
				case GCM -> {
					Pkcs11_CK_GCM_PARAMS gcmParams = new Pkcs11_CK_GCM_PARAMS(
							params.getIv(), 
							params.getAad(),
					    params.getTagLength());
		
					MemorySegment gcmSegment = gcmParams.toSegment(arena);
					mechanism = Pkcs11Mechanism.create(CKM_AES_GCM, gcmSegment, gcmSegment.byteSize(), arena);
				}
				default -> throw new IllegalArgumentException("Unsupported AES mode: " + params.getMode());
				
			}
			
			nativeApi.encryptInit(session.getSessionId(), mechanism.segment(), secretKey.getKeyHandle());
		}
	}


	
	@Override
	public byte[] encrypt(Pkcs11Session session, byte[] plainText)
	{
		try (Arena arena = Arena.ofConfined())
		{
			int estimatedOutLen;
			switch (params.getMode()) {
			    case CBC -> {
			        int blockSize = 16;
			        estimatedOutLen = ((plainText.length + blockSize - 1) / blockSize) * blockSize;
			    }
			    case GCM, CCM -> {
			        int tagLen = params.getTagLength() / 8;
			        estimatedOutLen = plainText.length + tagLen;
			    }
			    case CTR -> estimatedOutLen = plainText.length;
			    default -> estimatedOutLen = plainText.length + 16; // konservativ
			}			
			
			MemorySegment inputSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, plainText);
			MemorySegment outputSeg = arena.allocate(estimatedOutLen);
			MemorySegment pEncryptedLen = arena.allocate(ValueLayout.JAVA_LONG);

			pEncryptedLen.set(ValueLayout.JAVA_LONG, 0, estimatedOutLen);

			nativeApi.encrypt(session.getSessionId(), inputSeg, plainText.length, outputSeg, pEncryptedLen);
			int actualLen = (int) pEncryptedLen.get(ValueLayout.JAVA_LONG, 0);
			return outputSeg.asSlice(0, actualLen).toArray(ValueLayout.JAVA_BYTE);
		}
	}



	@Override
	public byte[] encryptUpdate(Pkcs11Session session, byte[] plainTextPart)
	{
		throw new UnsupportedOperationException("Not yet implemented");
	}

	@Override
	public byte[] encryptFinal(Pkcs11Session session, byte[] encryptedData)
	{
		throw new UnsupportedOperationException("Not yet implemented");
	}

	@Override
	public void decryptInit(Pkcs11Session session, Pkcs11SecretKey secretKey, Pkcs11AesParams params)
	{
		try (Arena arena = Arena.ofConfined())
		{
			Pkcs11Mechanism mechanism;

			switch (params.getMode())
			{
				case CBC -> {
					MemorySegment iv = arena.allocateFrom(ValueLayout.JAVA_BYTE, params.getIv());
					mechanism = Pkcs11Mechanism.create(CKM_AES_CBC_PAD, iv, iv.byteSize(), arena);
				}
				case GCM -> {
					Pkcs11_CK_GCM_PARAMS gcmParams = new Pkcs11_CK_GCM_PARAMS(params.getIv(), params.getAad(), params.getTagLength());
					MemorySegment gcmSeg = gcmParams.toSegment(arena);
					mechanism = Pkcs11Mechanism.create(CKM_AES_GCM, gcmSeg, gcmSeg.byteSize(), arena);
				}
				default -> throw new IllegalArgumentException("Unsupported AES mode: " + params.getMode());
			}

			nativeApi.decryptInit(session.getSessionId(), mechanism.segment(), secretKey.getKeyHandle());
		}
	}

	@Override
	public byte[] decrypt(Pkcs11Session session, byte[] input)
	{
		try (Arena arena = Arena.ofConfined())
		{
			// get length of output buffer
			MemorySegment pDecryptedLen = arena.allocate(ValueLayout.JAVA_LONG);
			MemorySegment inSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, input);

			nativeApi.decrypt(session.getSessionId(), inSeg, input.length, MemorySegment.NULL, pDecryptedLen);

			long outLen = pDecryptedLen.get(ValueLayout.JAVA_LONG, 0);
			MemorySegment outSeg = arena.allocate(outLen);

			// decrypt
			nativeApi.decrypt(session.getSessionId(), inSeg, input.length, outSeg, pDecryptedLen);

			int actualLen = (int) pDecryptedLen.get(ValueLayout.JAVA_LONG, 0);
			return outSeg.asSlice(0, actualLen).toArray(ValueLayout.JAVA_BYTE);
		}
	}

	@Override
	public byte[] decryptUpdate(Pkcs11Session session, byte[] encryptedTextPart)
	{
		throw new UnsupportedOperationException("Not yet implemented");
	}

	@Override
	public byte[] decryptFinal(Pkcs11Session session, byte[] plainText)
	{
		throw new UnsupportedOperationException("Not yet implemented");
	}

}
