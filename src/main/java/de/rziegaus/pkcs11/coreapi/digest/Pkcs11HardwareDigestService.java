package de.rziegaus.pkcs11.coreapi.digest;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Mechanism;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.utils.Pkcs11FFM_Helper;

public class Pkcs11HardwareDigestService implements IPkcs11DigestService
{
  private Pkcs11Session session;
  private IPkcs11NativeApi nativeApi;
  private long          algorithm;
  
	public Pkcs11HardwareDigestService(Pkcs11Session session, IPkcs11NativeApi nativeApi, long algorithm)
	{
		this.session = session;
		this.nativeApi = nativeApi;
		this.algorithm = algorithm;
	}

	@Override
	public void digestInit()
	{
		long sessionId = session.getSessionId();
		
	 	try(Arena arena = Arena.ofConfined())
	 	{
		  Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(algorithm, MemorySegment.NULL, 0, arena);
   		nativeApi.digestInit(sessionId, mechanism.segment());
	 	}
	}


	@Override
	public byte[] digest(byte[] message)
	{
		long sessionId = session.getSessionId();
		
		digestInit();
		try (Arena arena = Arena.ofConfined())
		{
			// get length of digest
	    MemorySegment messageBuffer = Pkcs11FFM_Helper.allocateArray(arena, message);
	    MemorySegment digestLengthSegment = arena.allocate(ValueLayout.JAVA_LONG);
		  nativeApi.digest(sessionId, messageBuffer, message.length, MemorySegment.NULL, digestLengthSegment);
		  
		  // now call digest function 
		  long digestLength = digestLengthSegment.getAtIndex(ValueLayout.JAVA_LONG, 0);
	    MemorySegment digestBuffer = arena.allocate(digestLength);
		  nativeApi.digest(sessionId, messageBuffer, message.length, digestBuffer, digestLengthSegment);
		  
	    byte[] digest = new byte[(int) digestLength];
	    digestBuffer.asByteBuffer().get(digest);		    
	    return digest;
		}
	}
	
	@Override
	public void digestUpdate(byte[] messagePart)
	{
		long sessionId = session.getSessionId();
		
		try(Arena arena = Arena.ofConfined())
		{
	    MemorySegment messageBuffer = Pkcs11FFM_Helper.allocateArray(arena, messagePart);
	    nativeApi.digestUpdate(sessionId, messageBuffer, messagePart.length);
		}
	}

	@Override
	public byte[] digestFinal()
	{
		long sessionId = session.getSessionId();
		
		try(Arena arena = Arena.ofConfined())
		{
			// first get length needed memory for digest
	    MemorySegment digestLengthSegment = arena.allocate(ValueLayout.JAVA_LONG_UNALIGNED, 1);
	    nativeApi.digestFinal(sessionId, MemorySegment.NULL, digestLengthSegment);
	    
		  // now call digest function 
		  long digestLength = digestLengthSegment.getAtIndex(ValueLayout.JAVA_LONG, 0);
	    MemorySegment digestBuffer = arena.allocate(digestLength);
		  nativeApi.digestFinal(sessionId, digestBuffer, digestLengthSegment);
		  
	    byte[] digest = new byte[(int) digestLength];
	    digestBuffer.asByteBuffer().get(digest);		    
	    return digest;
		}
	}

}
