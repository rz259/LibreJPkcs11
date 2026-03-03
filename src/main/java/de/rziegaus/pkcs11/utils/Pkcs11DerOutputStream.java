package de.rziegaus.pkcs11.utils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;

public class Pkcs11DerOutputStream extends DataOutputStream
{
	public Pkcs11DerOutputStream(OutputStream out)
	{
		super(out);
	}

	public void writeInteger(BigInteger i) throws IOException
	{
		byte[] val = i.toByteArray();
		write(0x02); // INTEGER tag
		write(val.length); // length
		write(val);
	}

	public void writeSequence(BigInteger r, BigInteger s) throws IOException
	{
		ByteArrayOutputStream content = new ByteArrayOutputStream();
		Pkcs11DerOutputStream inner = new Pkcs11DerOutputStream(content);
		inner.writeInteger(r);
		inner.writeInteger(s);
		byte[] seq = content.toByteArray();
		write(0x30); // SEQUENCE tag
		write(seq.length); // length
		write(seq);
	}
}