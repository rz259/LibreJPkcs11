package de.rziegaus.pkcs11.utils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;

public class Pkcs11Utils
{
	private Pkcs11Utils()
	{
	}

	public static String bytesToHex(byte[] bytes)
	{
		StringBuilder sb = new StringBuilder();
		for (byte b : bytes)
		{
			sb.append(String.format("%02X", b));
		}
		return sb.toString().trim();
	}

	public static byte[] oidToDer(String oid) 
	{
		String[] parts = oid.split("\\.");
		ByteArrayOutputStream out = new ByteArrayOutputStream();

		int first = Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]);
		out.write(first);

		for (int i = 2; i < parts.length; i++)
		{
			int value = Integer.parseInt(parts[i]);
			ByteArrayOutputStream encoded = new ByteArrayOutputStream();
			encoded.write(value & 0x7F);
			value >>= 7;
			while (value > 0)
			{
				encoded.write(0x80 | (value & 0x7F));
				value >>= 7;
			}
			byte[] bytes = encoded.toByteArray();
			for (int j = bytes.length - 1; j >= 0; j--)
			{
				out.write(bytes[j]);
			}
		}

		byte[] oidBody = out.toByteArray();
		ByteArrayOutputStream der = new ByteArrayOutputStream();
		der.write(0x06); // ASN.1 OID tag
		der.write(oidBody.length);
		try
		{
			der.write(oidBody);
		}
		catch (IOException e)
		{
		}
		return der.toByteArray();
	}
	
	public static String derToOid(byte[] der)
	{
		if (der == null || der.length == 0)
		{
			throw new IllegalArgumentException("DER-encoded OID is null or empty");
		}

		int firstByte = der[0] & 0xFF;
		int first = firstByte / 40;
		int second = firstByte % 40;

		StringBuilder oid = new StringBuilder();
		oid.append(first).append('.').append(second);

		long value = 0;
		for (int i = 1; i < der.length; i++)
		{
			int b = der[i] & 0xFF;
			value = (value << 7) | (b & 0x7F);
			if ((b & 0x80) == 0)
			{ // end of number
				oid.append('.').append(value);
				value = 0;
			}
		}
		return oid.toString();
	}
	
	public static String derOidToString(byte[] der)
	{
		if (der == null || der.length < 3 || der[0] != 0x06)
		{
			throw new IllegalArgumentException("Not a valid DER OID");
		}

		int length = der[1] & 0xFF;
		if (length != der.length - 2)
		{
			throw new IllegalArgumentException("Invalid DER length");
		}

		StringBuilder sb = new StringBuilder();
		int firstByte = der[2] & 0xFF;
		sb.append(firstByte / 40).append('.').append(firstByte % 40);

		long value = 0;
		for (int i = 3; i < der.length; i++)
		{
			int b = der[i] & 0xFF;
			value = (value << 7) | (b & 0x7F);
			if ((b & 0x80) == 0)
			{ 
				// last byte of element
				sb.append('.').append(value);
				value = 0;
			}
		}

		return sb.toString();
	}	
	
	public static byte[] concatBytes(byte[] a, byte[] b) 
	{
    byte[] result = new byte[a.length + b.length];
    System.arraycopy(a, 0, result, 0, a.length);
    System.arraycopy(b, 0, result, a.length, b.length);
    return result;
  }
	
  public static void checkIfSessionAuthenticated(Pkcs11Session session)
  {
  	if (session.isAuthenticated() == false)
  	{
  		throw new IllegalStateException("User is not authenticated");
  	}
  }

	public static byte[] readPinFile(String path)
	{
		Path pinPath = Paths.get(path);
		byte[] pinBytes;

		try
		{
			pinBytes = Files.readAllBytes(pinPath);
			return pinBytes;
		}
		catch (IOException e)
		{
			return new byte[0];
		}
	}
	
  public static String getOS()
  {
 		return System.getProperty("os.name");
  }
  
  public static boolean isWindows()
  {
  	return getOS().startsWith("Windows");
  }
  
  public static boolean isLinux()
  {
  	return getOS().startsWith("Linux");
  }
  
}
