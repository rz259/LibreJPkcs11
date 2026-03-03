package de.rziegaus.pkcs11.coreapi.digest;

import java.util.List;

import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;

public final class Pkcs11DigestServiceFactory
{

	public static IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism,
	    IPkcs11CoreApi coreApi, IPkcs11NativeApi nativeApi)
	{
		if (isHardwareDigestSupported(mechanism, coreApi, session))
		{
			return new Pkcs11HardwareDigestService(session, nativeApi, mechanism);
		}
		else
		{
			return new Pkcs11SoftwareDigestService(mechanism);
		}
	}
	
	public static IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism, boolean useHardwareHSM,
	    IPkcs11NativeApi nativeApi)
	{
		if (useHardwareHSM)
		{
			return new Pkcs11HardwareDigestService(session, nativeApi, mechanism);
		}
		else
		{
			return new Pkcs11SoftwareDigestService(mechanism);
		}
	}
	

	private static boolean isHardwareDigestSupported(int mechanism, IPkcs11CoreApi coreApi, Pkcs11Session session)
	{
		List<Long> supportedMechanisms = coreApi.getMechanismList(session.getSlotId());
		boolean supported = supportedMechanisms.contains((long) mechanism);
		return supported;
	}

	private Pkcs11DigestServiceFactory()
	{
		// utility class – no instantiation
	}
}
