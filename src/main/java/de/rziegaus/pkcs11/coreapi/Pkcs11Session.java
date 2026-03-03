package de.rziegaus.pkcs11.coreapi;

import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;

public class Pkcs11Session implements AutoCloseable
{
	private final IPkcs11CoreApi coreApi;
	private final long sessionHandle;
	private final long slotId;
	private boolean authenticated = false;

	public Pkcs11Session(IPkcs11CoreApi coreApi, long sessionHandle, long slotId) 
	{
    this.coreApi   = coreApi;
    this.sessionHandle = sessionHandle;
    this.slotId = slotId;
    setAuthenticated(true);
  }

	public Pkcs11Session (IPkcs11CoreApi coreApi, long slotId, long flags, UserType userType, byte [] pin)
	{
		this.coreApi = coreApi;
		this.slotId = slotId;
		this.sessionHandle = coreApi.openSession(getSlotId(), flags);
		try
		{
		  coreApi.login(sessionHandle, userType, pin);
	    setAuthenticated(true);
		}
		catch (Pkcs11Exception e)
		{
	    setAuthenticated(false);
		}
	}
	
	public static Pkcs11Session openAndLogin(IPkcs11CoreApi coreApi, long slotId, UserType userType, byte [] pin, SessionFlag ... flags )
	{
		long sessionHandle = coreApi.openSession(slotId, flags);
		coreApi.login(sessionHandle, userType, pin);
		return new Pkcs11Session(coreApi, sessionHandle, slotId);
	}

	public long getSessionId()
	{
		return sessionHandle;
	}

	@Override
	public void close()
	{
		coreApi.logout(this);
		coreApi.closeSession(sessionHandle);
	}

	public long getSlotId()
	{
	  return slotId;	
	}
	
	
	public boolean isAuthenticated()
	{
		return authenticated;
	}

	public void setAuthenticated(boolean authenticated)
	{
		this.authenticated = authenticated;
	}
}
