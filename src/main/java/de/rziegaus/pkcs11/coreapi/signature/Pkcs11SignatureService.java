package de.rziegaus.pkcs11.coreapi.signature;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Mechanism;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.utils.Pkcs11FFM_Helper;

public class Pkcs11SignatureService implements IPkcs11SignatureService
{
  private IPkcs11NativeApi nativeApi;
  private int              algorithm;
  
	public Pkcs11SignatureService( 
			IPkcs11NativeApi nativeApi, 
			int algorithm)
	{
		this.nativeApi = nativeApi;
		this.algorithm = algorithm;
	}
	
	@Override
	public void signInit(Pkcs11Session session, Pkcs11Key key)
	{
 	  long keyHandle = key.getKeyHandle();
	 	long sessionHandle = session.getSessionId();
	 	try(Arena arena = Arena.ofConfined())
	 	{
		  Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(algorithm, MemorySegment.NULL, 0, arena);
		  nativeApi.signInit(sessionHandle, mechanism.segment(), keyHandle);
	 	}
	}

	
	 @Override
   public byte[] sign(Pkcs11Session session, byte[] data, Pkcs11Key key) 
	 { 
		 long sessionHandle = session.getSessionId();
		 try (Arena arena = Arena.ofConfined()) 
		 {
		    signInit(session, key);

		    // calculate and allocate necessary memory  
		    MemorySegment dataBuffer = Pkcs11FFM_Helper.allocateArray(arena, data);
		    MemorySegment signatureLengthSegment = arena.allocate(ValueLayout.JAVA_LONG); 
		    signatureLengthSegment.set(ValueLayout.JAVA_LONG, 0, 0L);		    
		    nativeApi.sign(sessionHandle, dataBuffer, MemorySegment.NULL, signatureLengthSegment);
		    
		    // now sign
		    long signatureLength = signatureLengthSegment.get(ValueLayout.JAVA_LONG, 0);
		    MemorySegment signatureSegment = arena.allocate(ValueLayout.JAVA_BYTE, signatureLength);
		    nativeApi.sign(sessionHandle, dataBuffer, signatureSegment, signatureLengthSegment);
		    byte[] signature = new byte[(int) signatureLength];
		    signatureSegment.asByteBuffer().get(signature);		    
		    return signature;
		 }		 
	 }

	 @Override
   public byte[] signDigest(Pkcs11Session session, byte[] data, Pkcs11Key key)
   {
  	 return sign(session, data, key);
   }
	 
		@Override
		public void signUpdate(Pkcs11Session session, byte[] data)
		{
      long sessionHandle = session.getSessionId();
			try (Arena arena = Arena.ofConfined())
			{
		    MemorySegment dataBuffer = Pkcs11FFM_Helper.allocateArray(arena, data);
   			nativeApi.signUpdate(sessionHandle, dataBuffer, data.length);
			}
		}

		@Override
		public byte[] signFinal(Pkcs11Session session)
		{
      long sessionHandle = session.getSessionId();
			try (Arena arena = Arena.ofConfined())
			{
				// first get length of signature
		    MemorySegment signatureLengthSegment = arena.allocate(ValueLayout.JAVA_LONG); 
		    signatureLengthSegment.set(ValueLayout.JAVA_LONG, 0, 0L);		    
   			nativeApi.signFinal(sessionHandle, MemorySegment.NULL, signatureLengthSegment);

   			// now allocate memory for signature call signFinal
		    long signatureLength = signatureLengthSegment.get(ValueLayout.JAVA_LONG, 0);
		    MemorySegment signatureSegment = arena.allocate(ValueLayout.JAVA_BYTE, signatureLength);
		    nativeApi.signFinal(sessionHandle, signatureSegment, signatureLengthSegment);
		    byte[] signature = new byte[(int) signatureLength];
		    signatureSegment.asByteBuffer().get(signature);		    
		    return signature;
			}
		}

		@Override
		public void verifyInit(Pkcs11Session session, Pkcs11Key key)
		{
			long sessionHandle = session.getSessionId();
			long keyHandle = key.getKeyHandle();
			try(Arena arena = Arena.ofConfined())
			{
		    Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(algorithm, MemorySegment.NULL, 0, arena);
		    nativeApi.verifyInit(sessionHandle, mechanism.segment(), keyHandle);
			}
		}
		
   @Override
   public boolean verify(Pkcs11Session session, byte[] data, byte[] signature, Pkcs11Key key) 
   {
		 long sessionHandle = session.getSessionId();
		 try (Arena arena = Arena.ofConfined()) 
		 {
			  // first call VerifyInit
		    verifyInit(session, key);

		    // then call verify
		    MemorySegment dataBuffer = Pkcs11FFM_Helper.allocateArray(arena, data);
		    MemorySegment signatureBuffer = Pkcs11FFM_Helper.allocateArray(arena, signature);

		    try
		    {
		      nativeApi.verify(sessionHandle, dataBuffer, signatureBuffer);
		    }
		    catch (Exception e)
		    {
		    	return false;
		    }
		    return true;
		 }		 
   }


	 @Override
   public boolean verifyDigest(Pkcs11Session session, byte[] data,  byte[] signature, Pkcs11Key key)
   {
  	 return verify(session, data, signature, key);
   }


	@Override
	public void verifyUpdate(Pkcs11Session session, byte[] data)
	{
    long sessionHandle = session.getSessionId();
		try (Arena arena = Arena.ofConfined())
		{
	    MemorySegment dataBuffer = Pkcs11FFM_Helper.allocateArray(arena, data);
 			nativeApi.verifyUpdate(sessionHandle, dataBuffer, data.length);
		}	
	}

	@Override
	public boolean verifyFinal(Pkcs11Session session, byte[] signature)
	{
    long sessionHandle = session.getSessionId();
		try (Arena arena = Arena.ofConfined())
		{
	    MemorySegment signatureBuffer = Pkcs11FFM_Helper.allocateArray(arena, signature);
	    try
	    {
 			  nativeApi.verifyFinal(sessionHandle, signatureBuffer, signature.length);
	    }
	    catch (Exception e)
	    {
	    	return false;
	    }
	    return true;
		}	
	}
	
}
