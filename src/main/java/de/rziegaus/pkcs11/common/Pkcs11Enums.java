package de.rziegaus.pkcs11.common;

import java.util.EnumSet;

public class Pkcs11Enums
{

	public enum UserType
	{
		SO(Pkcs11Constants.CKU_SO), USER(Pkcs11Constants.CKU_USER);

		private final long value;

		UserType(long value)
		{
			this.value = value;
		}

		public long getValue()
		{
			return value;
		}
	}

	public enum SessionFlag
	{
		RW_SESSION(Pkcs11Constants.CKF_RW_SESSION), SERIAL_SESSION(Pkcs11Constants.CKF_SERIAL_SESSION);

		private final long value;

		SessionFlag(long value)
		{
			this.value = value;
		}

		public long getValue()
		{
			return value;
		}
		
	  public static long combine(SessionFlag... flags) 
	  {
      long mask = 0;
      for (SessionFlag f : flags) {
          mask |= f.value;
      }
      return mask;
    }


    public static long combine(EnumSet<SessionFlag> flags) 
    {
      long mask = 0;
      for (SessionFlag f : flags) {
          mask |= f.value;
      }
      return mask;
    }		
	}
	
	public enum KeyClass
	{
		DATA(0x00000000), 
		CERTIFICATE(0x00000001),
		PUBLIC_KEY(0x00000002),
		PRIVATE_KEY(0x00000003),
		SECRET_KEY(0x00000004),
		HW_FEATURE(0x00000005),
		DOMAIN_PARAMETERS(0x00000006),
		MECHANISM(0x00000007),
		OTP_KEY(0x00000008),
		VENDOR_DEFINED(0x80000000);
		

		private final long value;

		KeyClass(long value)
		{
			this.value = value;
		}

		public long getValue()
		{
			return value;
		}
	}

	public enum KeyType
	{
		RSA(0x00000000),
		DSA(0x00000001),
		DH(0x00000002),
		EC(0x00000003),
		X9_42_DH(0x00000004),
		KEY(0x00000005),
		GENERIC_SECRET(0x00000010),
		RC2(0x00000011),
		RC4(0x00000012),
		DES(0x00000013),
		DES2(0x00000014),
		DES3(0x00000015),
		CAST(0x00000016),
		CAST3(0x00000017),
		CAST128(0x00000018),
		RC5(0x00000019),
		IDEA(0x0000001A),
		SKIPJACK(0x0000001B),
		BATON(0x0000001C),
		JUNIPER(0x0000001D),
		CDMF(0x0000001E),
		AES(0x0000001F),
		BLOWFISH(0x00000020),
		TWOFISH(0x00000021),
		SECURID(0x00000022),
		HOTP(0x00000023),
		ACTI(0x00000024),
		CAMELLIA(0x00000025),
		ARIA(0x00000026);
		
		private final long value;

		KeyType(long value)
		{
			this.value = value;
		}

		public long getValue()
		{
			return value;
		}
	}

	
}
