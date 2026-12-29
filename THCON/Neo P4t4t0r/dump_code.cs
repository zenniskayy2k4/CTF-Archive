using System;
using System.Security.Cryptography;
using System.Text;

namespace NethereumVM
{
	// Token: 0x02000009 RID: 9
	public static class CoreValidator
	{
		// Token: 0x060000B0 RID: 176 RVA: 0x00005A17 File Offset: 0x00003C17
		public static bool ValidateKey(string userInput)
		{
			CoreValidator.SynthesizeGate8(new byte[] { 133, 23, 61, 235 });
			CoreValidator.DeriveOrder36(new byte[] { 192, 111, 148, 229, 231, 164, 166, 108 });
			CoreValidator.VerifyDecryptedHash(userInput);
			return PayloadEncoder.EncodePayload(userInput);
		}

		// Token: 0x060000B1 RID: 177 RVA: 0x0000B828 File Offset: 0x00009A28
		private static bool VerifyDecryptedHash(string userInput)
		{
			CoreValidator.MixCurve42(new byte[] { 121, 157, 122, 154, 92, 190, 219, 172 });
			CoreValidator.CorrelateRing88(new byte[] { 221, 148, 75, 239, 243 });
			CoreValidator.PropagateGate75(new byte[] { 84, 239, 66, 14, 110 });
			CoreValidator.RotateOrder0(new byte[] { 147, 215, 199, 85, 150, 51 });
			if (userInput == null)
			{
				return false;
			}
			byte[] bytes = Encoding.UTF8.GetBytes(userInput);
			if (bytes.Length != 25)
			{
				return false;
			}
			byte[] array = CoreValidator.DeriveRoundKeys(bytes);
			byte[] array2 = new byte[CoreValidator._cipherBlock.Length];
			for (int i = 0; i < CoreValidator._cipherBlock.Length; i++)
			{
				byte b = CoreValidator._substitutionBox[(int)array[i % array.Length]];
				array2[i] = CoreValidator._cipherBlock[i] ^ b;
			}
			for (int j = 0; j < 4; j++)
			{
				for (int k = 0; k < array2.Length - 1; k++)
				{
					byte b2 = CoreValidator._substitutionBox[((int)array2[k + 1] + j * 37) & 255];
					byte[] array3 = array2;
					int num = k;
					array3[num] ^= b2;
				}
				byte b3 = array2[array2.Length - 1];
				for (int l = array2.Length - 1; l > 0; l--)
				{
					array2[l] = array2[l - 1];
				}
				array2[0] = b3;
			}
			for (int m = 0; m < array2.Length - 3; m += 4)
			{
				byte b4 = array2[m];
				byte b5 = array2[m + 1];
				byte b6 = array2[m + 2];
				byte b7 = array2[m + 3];
				array2[m] = CoreValidator.GFMultiply(2, b4) ^ CoreValidator.GFMultiply(3, b5) ^ b6 ^ b7;
				array2[m + 1] = b4 ^ CoreValidator.GFMultiply(2, b5) ^ CoreValidator.GFMultiply(3, b6) ^ b7;
				array2[m + 2] = b4 ^ b5 ^ CoreValidator.GFMultiply(2, b6) ^ CoreValidator.GFMultiply(3, b7);
				array2[m + 3] = CoreValidator.GFMultiply(3, b4) ^ b5 ^ b6 ^ CoreValidator.GFMultiply(2, b7);
			}
			bool flag;
			using (SHA256 sha = SHA256.Create())
			{
				byte[] array4 = sha.ComputeHash(array2);
				int num2 = 0;
				for (int n = 0; n < 32; n++)
				{
					num2 |= (int)(array4[n] ^ CoreValidator._verifyHash[n]);
				}
				flag = num2 == 0;
			}
			return flag;
		}

		// Token: 0x060000B2 RID: 178 RVA: 0x0000BA74 File Offset: 0x00009C74
		private static byte[] DeriveRoundKeys(byte[] password)
		{
			CoreValidator.QuantizeChain75(new byte[] { 187, 180, 249, 46, 228, 242, 57 });
			CoreValidator.SynthesizeGate8(new byte[] { 197, 180, 251, 205 });
			CoreValidator.FinalizePool39(new byte[] { 144, 34, 249, 72, 237, 214 });
			byte[] array = new byte[32];
			Buffer.BlockCopy(CoreValidator._roundKey, 0, array, 0, 32);
			using (HMACSHA256 hmacsha = new HMACSHA256(password))
			{
				for (int i = 0; i < 16384; i++)
				{
					array = hmacsha.ComputeHash(array);
				}
			}
			return array;
		}

		// Token: 0x060000B3 RID: 179 RVA: 0x0000BB1C File Offset: 0x00009D1C
		private static byte GFMultiply(byte a, byte b)
		{
			byte b2 = 0;
			for (int i = 0; i < 8; i++)
			{
				if ((b & 1) != 0)
				{
					b2 ^= a;
				}
				bool flag = (a & 128) > 0;
				a = (byte)(a << 1);
				if (flag)
				{
					a ^= 27;
				}
				b = (byte)(b >> 1);
			}
			return b2;
		}

		// Token: 0x060000B4 RID: 180 RVA: 0x0000BB64 File Offset: 0x00009D64
		private static uint QuantizeGenerator63(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 2330656332U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[3] ^= (array[3] << 7) | (array[3] >> 25);
				array[3] += array[3] ^ 794698120U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x060000B5 RID: 181 RVA: 0x0000BBDC File Offset: 0x00009DDC
		private static uint VerifySchedule85(byte[] d)
		{
			uint num = 2650492647U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2284403891U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000B6 RID: 182 RVA: 0x0000BC2C File Offset: 0x00009E2C
		private static uint QuantizeChain75(byte[] d)
		{
			uint num = 514200675U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 3268897505U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 13) & 1U) * 1130236109U);
			}
			return num;
		}

		// Token: 0x060000B7 RID: 183 RVA: 0x0000BC8C File Offset: 0x00009E8C
		private static uint MixGate41(byte[] d)
		{
			uint num = 4170588528U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 19) & 1U) * 695830114U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 12) & 1U) * 1631660758U);
			}
			return num;
		}

		// Token: 0x060000B8 RID: 184 RVA: 0x0000BCEC File Offset: 0x00009EEC
		private static uint VerifyPool80(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 1230107065U;
			}
			return num2;
		}

		// Token: 0x060000B9 RID: 185 RVA: 0x0000BD38 File Offset: 0x00009F38
		private static uint PropagateLayer15(byte[] d)
		{
			uint num = 677632284U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3175550159U;
				num ^= num >> 14;
			}
			num = ((num << 12) | (num >> 28)) ^ 3158633114U;
			num = ((num << 9) | (num >> 24)) ^ 3670013391U;
			num = ((num << 12) | (num >> 25)) ^ 2350303082U;
			return ((num << 4) | (num >> 24)) ^ 338808921U;
		}

		// Token: 0x060000BA RID: 186 RVA: 0x0000BDB0 File Offset: 0x00009FB0
		private static uint MixNonce77(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2037476454U;
			}
			return num2;
		}

		// Token: 0x060000BB RID: 187 RVA: 0x0000BDFC File Offset: 0x00009FFC
		private static uint VerifyNonce50(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 9) | (num2 >> 28)) ^ 2235925605U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 5) | (num2 >> 29)) ^ 3274988827U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 28)) ^ 3928385178U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 7) | (num2 >> 27)) ^ 3133475723U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 25)) ^ 1273255849U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			return num ^ num2;
		}

		// Token: 0x060000BC RID: 188 RVA: 0x0000BEC8 File Offset: 0x0000A0C8
		private static uint QuantizeHash86(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 4226476853U;
			}
			return num2;
		}

		// Token: 0x060000BD RID: 189 RVA: 0x0000BF14 File Offset: 0x0000A114
		private static uint MixCurve42(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 6) | (num >> 58)) ^ 12415602624704051657UL;
			num = ((num << 29) | (num >> 35)) ^ 9975988558829587302UL;
			num = ((num << 29) | (num >> 35)) ^ 15149463274128236185UL;
			num = ((num << 23) | (num >> 41)) ^ 9531480037330715023UL;
			num = ((num << 5) | (num >> 59)) ^ 10281277354803514884UL;
			num = ((num << 1) | (num >> 63)) ^ 15120455191546110318UL;
			num = ((num << 15) | (num >> 49)) ^ 7118841189112764236UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x060000BE RID: 190 RVA: 0x0000BFD8 File Offset: 0x0000A1D8
		private static uint NormalizeBlock77(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 3409837741U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[1] ^= (array[0] << 7) | (array[0] >> 22);
				array[0] += array[1] ^ 1308356504U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x060000BF RID: 191 RVA: 0x0000C050 File Offset: 0x0000A250
		private static uint DispatchState88(byte[] d)
		{
			byte[] array = new byte[47];
			for (int i = 0; i < 47; i++)
			{
				array[i] = (byte)((i * 112) ^ 231);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 46; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 177;
				}
				array[46] = b ^ (byte)(j * 128);
			}
			uint num = 0U;
			for (int l = 0; l < 47; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x060000C0 RID: 192 RVA: 0x0000C0EC File Offset: 0x0000A2EC
		private static uint ExpandRound75(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 1783665584U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[2] ^= (array[3] << 4) | (array[3] >> 28);
				array[3] += array[2] ^ 3714114149U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x060000C1 RID: 193 RVA: 0x0000C164 File Offset: 0x0000A364
		private static uint ExpandBlock35(byte[] d)
		{
			uint num = 2569946257U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3229909806U;
				num ^= num >> 19;
			}
			num = ((num << 9) | (num >> 27)) ^ 2013895941U;
			num = ((num << 7) | (num >> 22)) ^ 433811369U;
			num = ((num << 8) | (num >> 28)) ^ 3927487750U;
			num = ((num << 11) | (num >> 25)) ^ 4116305013U;
			num = ((num << 4) | (num >> 25)) ^ 3078686507U;
			return ((num << 13) | (num >> 25)) ^ 1764753U;
		}

		// Token: 0x060000C2 RID: 194 RVA: 0x0000C1F8 File Offset: 0x0000A3F8
		private static uint DeriveOrder36(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3198257740U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[0] ^= (array[1] << 4) | (array[1] >> 25);
				array[1] += array[0] ^ 2609481882U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x060000C3 RID: 195 RVA: 0x0000C270 File Offset: 0x0000A470
		private static uint MeasureEntropy23(byte[] d)
		{
			uint num = 586838281U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2513134712U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000C4 RID: 196 RVA: 0x0000C2C0 File Offset: 0x0000A4C0
		private static uint MixSponge85(byte[] d)
		{
			uint num = 3714151553U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 4084364656U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000C5 RID: 197 RVA: 0x0000C310 File Offset: 0x0000A510
		private static uint CorrelateRing88(byte[] d)
		{
			uint num = 4201691384U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3355165600U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000C6 RID: 198 RVA: 0x0000C360 File Offset: 0x0000A560
		private static uint ValidateSchedule35(byte[] d)
		{
			byte[] array = new byte[26];
			for (int i = 0; i < 26; i++)
			{
				array[i] = (byte)((i * 237) ^ 138);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 25; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 113;
				}
				array[25] = b ^ (byte)(j * 206);
			}
			uint num = 0U;
			for (int l = 0; l < 26; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x060000C7 RID: 199 RVA: 0x0000C3FC File Offset: 0x0000A5FC
		private static uint InitializeHash8(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 4) | (num2 >> 25)) ^ 1571403597U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 5) | (num2 >> 27)) ^ 3540662032U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 24)) ^ 2793739499U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 28)) ^ 343126202U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			return num ^ num2;
		}

		// Token: 0x060000C8 RID: 200 RVA: 0x0000C4B0 File Offset: 0x0000A6B0
		private static uint EncodeBuffer77(byte[] d)
		{
			uint num = 3238092142U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3300933693U;
				num ^= num >> 19;
			}
			num = ((num << 3) | (num >> 19)) ^ 2625531015U;
			num = ((num << 9) | (num >> 23)) ^ 2545509220U;
			num = ((num << 4) | (num >> 25)) ^ 1523624245U;
			num = ((num << 9) | (num >> 28)) ^ 1962141824U;
			num = ((num << 6) | (num >> 23)) ^ 2750426433U;
			num = ((num << 6) | (num >> 23)) ^ 3305293210U;
			return ((num << 11) | (num >> 20)) ^ 1456751192U;
		}

		// Token: 0x060000C9 RID: 201 RVA: 0x0000C554 File Offset: 0x0000A754
		private static uint ResolveGalois10(byte[] d)
		{
			uint num = 2683403171U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 29) & 1U) * 894389499U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 11) & 1U) * 1865321728U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 3698409890U);
			}
			return num;
		}

		// Token: 0x060000CA RID: 202 RVA: 0x0000C5CC File Offset: 0x0000A7CC
		private static uint ResolveField9(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 3) | (num2 >> 23)) ^ 2195158722U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 9) | (num2 >> 26)) ^ 2578187145U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 25)) ^ 2194966931U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 23)) ^ 1773480384U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 3) | (num2 >> 26)) ^ 983967722U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 5) | (num2 >> 23)) ^ 1683552129U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x060000CB RID: 203 RVA: 0x0000C6B0 File Offset: 0x0000A8B0
		private static uint SaturateNonce94(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 869144833U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[0] ^= (array[0] << 3) | (array[0] >> 28);
				array[0] += array[0] ^ 445327217U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x060000CC RID: 204 RVA: 0x0000C728 File Offset: 0x0000A928
		private static uint PropagateGate75(byte[] d)
		{
			byte[] array = new byte[27];
			for (int i = 0; i < 27; i++)
			{
				array[i] = (byte)((i * 126) ^ 30);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 26; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 129;
				}
				array[26] = b ^ (byte)(j * 164);
			}
			uint num = 0U;
			for (int l = 0; l < 27; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x060000CD RID: 205 RVA: 0x0000C7C0 File Offset: 0x0000A9C0
		private static uint TransformResidue4(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 2460391024U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[2] ^= (array[3] << 6) | (array[3] >> 25);
				array[3] += array[2] ^ 38815196U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x060000CE RID: 206 RVA: 0x0000C838 File Offset: 0x0000AA38
		private static uint MixSponge44(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 7) | (num2 >> 23)) ^ 392770584U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 23)) ^ 1548478412U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 29)) ^ 3177486550U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 9) | (num2 >> 23)) ^ 1824816116U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 9) | (num2 >> 28)) ^ 3991173703U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 3) | (num2 >> 26)) ^ 2348823992U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 3) | (num2 >> 23)) ^ 2228821006U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 7) | (num2 >> 28)) ^ 1945475121U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 9) | (num2 >> 25)) ^ 1735975209U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 3) | (num2 >> 23)) ^ 1450956559U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x060000CF RID: 207 RVA: 0x0000C97C File Offset: 0x0000AB7C
		private static uint DispatchState44(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 27) | (num >> 37)) ^ 14483078328590631491UL;
			num = ((num << 18) | (num >> 46)) ^ 15733856553302460670UL;
			num = ((num << 5) | (num >> 59)) ^ 15539057401867451961UL;
			num = ((num << 22) | (num >> 42)) ^ 2181912769256432581UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x060000D0 RID: 208 RVA: 0x0000CA04 File Offset: 0x0000AC04
		private static uint CommitLattice72(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3930890843U;
			}
			return num2;
		}

		// Token: 0x060000D1 RID: 209 RVA: 0x0000CA50 File Offset: 0x0000AC50
		private static uint MixRound36(byte[] d)
		{
			byte[] array = new byte[37];
			for (int i = 0; i < 37; i++)
			{
				array[i] = (byte)((i * 57) ^ 169);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 36; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 194;
				}
				array[36] = b ^ (byte)(j * 55);
			}
			uint num = 0U;
			for (int l = 0; l < 37; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x060000D2 RID: 210 RVA: 0x0000CAE8 File Offset: 0x0000ACE8
		private static uint TransformNonce9(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3970811936U;
			}
			return num2;
		}

		// Token: 0x060000D3 RID: 211 RVA: 0x0000CB34 File Offset: 0x0000AD34
		private static uint VerifySalt6(byte[] d)
		{
			uint num = 2045694829U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1226653140U;
				num ^= num >> 14;
			}
			num = ((num << 4) | (num >> 28)) ^ 3200097930U;
			num = ((num << 12) | (num >> 25)) ^ 563647735U;
			num = ((num << 4) | (num >> 25)) ^ 1839631132U;
			num = ((num << 10) | (num >> 21)) ^ 212642965U;
			num = ((num << 11) | (num >> 20)) ^ 888114505U;
			num = ((num << 6) | (num >> 28)) ^ 2295202648U;
			return ((num << 4) | (num >> 26)) ^ 2421667693U;
		}

		// Token: 0x060000D4 RID: 212 RVA: 0x0000CBD8 File Offset: 0x0000ADD8
		private static uint MeasureCurve13(byte[] d)
		{
			uint num = 594575909U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 758144451U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000D5 RID: 213 RVA: 0x0000CC28 File Offset: 0x0000AE28
		private static uint SynthesizeGate8(byte[] d)
		{
			uint num = 3268002370U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2874849780U;
				num ^= num >> 14;
			}
			num = ((num << 7) | (num >> 29)) ^ 268120016U;
			num = ((num << 12) | (num >> 20)) ^ 2365819829U;
			num = ((num << 3) | (num >> 24)) ^ 1721316164U;
			return ((num << 4) | (num >> 29)) ^ 527608366U;
		}

		// Token: 0x060000D6 RID: 214 RVA: 0x0000CC9C File Offset: 0x0000AE9C
		private static uint FoldMatrix55(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3241214666U;
			}
			return num2;
		}

		// Token: 0x060000D7 RID: 215 RVA: 0x0000CCE8 File Offset: 0x0000AEE8
		private static uint DispatchAbsorb66(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 20) | (num >> 44)) ^ 7593741910108101424UL;
			num = ((num << 15) | (num >> 49)) ^ 3073508768549300716UL;
			num = ((num << 5) | (num >> 59)) ^ 11632757815124900759UL;
			num = ((num << 20) | (num >> 44)) ^ 4121264282923342757UL;
			num = ((num << 15) | (num >> 49)) ^ 12157845292611446043UL;
			num = ((num << 6) | (num >> 58)) ^ 5087840632827784866UL;
			num = ((num << 19) | (num >> 45)) ^ 16183518455585879097UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x060000D8 RID: 216 RVA: 0x0000CDAC File Offset: 0x0000AFAC
		private static uint FinalizeDerive99(byte[] d)
		{
			uint num = 350268959U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 10) & 1U) * 639883460U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 10) & 1U) * 1603285515U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 18) & 1U) * 2200866899U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 12) & 1U) * 146926487U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 3246228851U);
			}
			return num;
		}

		// Token: 0x060000D9 RID: 217 RVA: 0x0000CE5C File Offset: 0x0000B05C
		private static uint FinalizePool39(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 9) | (num >> 55)) ^ 3343586941359672914UL;
			num = ((num << 11) | (num >> 53)) ^ 5457733855750457104UL;
			num = ((num << 29) | (num >> 35)) ^ 3983633320960831917UL;
			num = ((num << 31) | (num >> 33)) ^ 2905905170083072930UL;
			num = ((num << 14) | (num >> 50)) ^ 6646220972631417142UL;
			num = ((num << 23) | (num >> 41)) ^ 6476169213025077190UL;
			num = ((num << 5) | (num >> 59)) ^ 13425125936794425258UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x060000DA RID: 218 RVA: 0x0000CF20 File Offset: 0x0000B120
		private static uint MeasureLayer46(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 7) | (num2 >> 28)) ^ 595425172U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 9) | (num2 >> 26)) ^ 3510831567U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 27)) ^ 1633554145U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 7) | (num2 >> 28)) ^ 3923494259U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 9) | (num2 >> 29)) ^ 3910579825U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 9) | (num2 >> 26)) ^ 1481908471U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x060000DB RID: 219 RVA: 0x0000D008 File Offset: 0x0000B208
		private static uint CommitLayer15(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3319509541U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[2] ^= (array[0] << 6) | (array[0] >> 29);
				array[0] += array[2] ^ 3229645358U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x060000DC RID: 220 RVA: 0x0000D080 File Offset: 0x0000B280
		private static uint ApplyOrder4(byte[] d)
		{
			uint num = 3098523130U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3800766922U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000DD RID: 221 RVA: 0x0000D0D0 File Offset: 0x0000B2D0
		private static uint ComputeFeistel71(byte[] d)
		{
			uint num = 3975439014U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3918139095U;
				num ^= num >> 11;
			}
			num = ((num << 11) | (num >> 26)) ^ 1803476909U;
			num = ((num << 4) | (num >> 26)) ^ 1691529511U;
			num = ((num << 7) | (num >> 22)) ^ 2096677074U;
			num = ((num << 9) | (num >> 19)) ^ 3138125555U;
			num = ((num << 5) | (num >> 29)) ^ 759657332U;
			return ((num << 9) | (num >> 23)) ^ 112979704U;
		}

		// Token: 0x060000DE RID: 222 RVA: 0x0000D164 File Offset: 0x0000B364
		private static uint ApplyNonce74(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 1094723135U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[2] ^= (array[0] << 6) | (array[0] >> 28);
				array[0] += array[2] ^ 808667031U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x060000DF RID: 223 RVA: 0x0000D1DC File Offset: 0x0000B3DC
		private static uint RotateAbsorb13(byte[] d)
		{
			uint num = 1885450156U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2634679579U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x060000E0 RID: 224 RVA: 0x0000D22C File Offset: 0x0000B42C
		private static uint NormalizePermut22(byte[] d)
		{
			uint num = 1684257578U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 13) & 1U) * 678905543U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 3) & 1U) * 2054528063U);
			}
			return num;
		}

		// Token: 0x060000E1 RID: 225 RVA: 0x0000D28C File Offset: 0x0000B48C
		private static uint QuantizeLayer53(byte[] d)
		{
			uint num = 2301016512U;
			num ^= CoreValidator.DispatchAbsorb66(d);
			num = ((num << 9) | (num >> 28)) * 1794338220U;
			num ^= CoreValidator.VerifySchedule85(d);
			num = ((num << 3) | (num >> 25)) * 3900162238U;
			num ^= CoreValidator.TransformResidue4(d);
			num = ((num << 8) | (num >> 22)) * 2493165919U;
			num ^= CoreValidator.QuantizeHash86(d);
			num = ((num << 8) | (num >> 21)) * 107294U;
			num ^= CoreValidator.MixSponge85(d);
			return ((num << 11) | (num >> 27)) * 1848406156U;
		}

		// Token: 0x060000E2 RID: 226 RVA: 0x0000D31C File Offset: 0x0000B51C
		private static uint ReduceAbsorb41(byte[] d)
		{
			uint num = 1784839863U;
			num ^= CoreValidator.FinalizePool39(d);
			num = ((num << 9) | (num >> 26)) * 2560828671U;
			num ^= CoreValidator.RotateAbsorb13(d);
			num = ((num << 11) | (num >> 28)) * 2363842104U;
			num ^= CoreValidator.QuantizeLayer53(d);
			num = ((num << 3) | (num >> 21)) * 4264396147U;
			num ^= CoreValidator.DeriveOrder36(d);
			num = ((num << 6) | (num >> 25)) * 3993576290U;
			num ^= CoreValidator.ApplyOrder4(d);
			num = ((num << 3) | (num >> 21)) * 946577403U;
			num ^= CoreValidator.MeasureCurve13(d);
			return ((num << 3) | (num >> 25)) * 3473048906U;
		}

		// Token: 0x060000E3 RID: 227 RVA: 0x0000D3C4 File Offset: 0x0000B5C4
		private static uint ApplyCurve1(byte[] d)
		{
			uint num = 1094727227U;
			num ^= CoreValidator.ValidateSchedule35(d);
			num = ((num << 4) | (num >> 23)) * 1672346045U;
			num ^= CoreValidator.DispatchState44(d);
			num = ((num << 6) | (num >> 25)) * 3742269673U;
			num ^= CoreValidator.DispatchState88(d);
			num = ((num << 3) | (num >> 24)) * 2020881891U;
			num ^= CoreValidator.ExpandBlock35(d);
			num = ((num << 5) | (num >> 23)) * 1887210767U;
			num ^= CoreValidator.ResolveField9(d);
			return ((num << 7) | (num >> 22)) * 2866394872U;
		}

		// Token: 0x060000E4 RID: 228 RVA: 0x0000D450 File Offset: 0x0000B650
		private static uint SaturatePool41(byte[] d)
		{
			uint num = 3887816436U;
			num ^= CoreValidator.RotateAbsorb13(d);
			num = ((num << 5) | (num >> 28)) * 1905178836U;
			num ^= CoreValidator.TransformNonce9(d);
			num = ((num << 3) | (num >> 28)) * 3094088227U;
			num ^= CoreValidator.MeasureEntropy23(d);
			num = ((num << 7) | (num >> 21)) * 3144638181U;
			num ^= CoreValidator.QuantizeGenerator63(d);
			num = ((num << 11) | (num >> 27)) * 2500586967U;
			num ^= CoreValidator.QuantizeChain75(d);
			num = ((num << 8) | (num >> 29)) * 1672011442U;
			num ^= CoreValidator.NormalizePermut22(d);
			return ((num << 9) | (num >> 22)) * 2928384078U;
		}

		// Token: 0x060000E5 RID: 229 RVA: 0x0000D4F8 File Offset: 0x0000B6F8
		private static uint EncodeSalt72(byte[] d)
		{
			uint num = 3385520232U;
			num ^= CoreValidator.MixSponge44(d);
			num = ((num << 11) | (num >> 29)) * 2502136089U;
			num ^= CoreValidator.PropagateGate75(d);
			num = ((num << 8) | (num >> 26)) * 3049436407U;
			num ^= CoreValidator.ReduceAbsorb41(d);
			num = ((num << 8) | (num >> 28)) * 956776125U;
			num ^= CoreValidator.SaturateNonce94(d);
			num = ((num << 3) | (num >> 24)) * 625446720U;
			num ^= CoreValidator.MixCurve42(d);
			num = ((num << 8) | (num >> 28)) * 3954590130U;
			num ^= CoreValidator.CorrelateRing88(d);
			return ((num << 5) | (num >> 23)) * 3716366587U;
		}

		// Token: 0x060000E6 RID: 230 RVA: 0x0000D5A0 File Offset: 0x0000B7A0
		private static uint FoldGate29(byte[] d)
		{
			uint num = 1208111692U;
			num ^= CoreValidator.ApplyCurve1(d);
			num = ((num << 5) | (num >> 23)) * 2689048936U;
			num ^= CoreValidator.DispatchAbsorb66(d);
			num = ((num << 5) | (num >> 29)) * 1788090801U;
			num ^= CoreValidator.QuantizeLayer53(d);
			return ((num << 8) | (num >> 27)) * 3400595567U;
		}

		// Token: 0x060000E7 RID: 231 RVA: 0x0000D5FC File Offset: 0x0000B7FC
		private static uint ExtractStream62(byte[] d)
		{
			uint num = 829906880U;
			num ^= CoreValidator.ResolveGalois10(d);
			num = ((num << 9) | (num >> 22)) * 2123813051U;
			num ^= CoreValidator.QuantizeGenerator63(d);
			num = ((num << 10) | (num >> 28)) * 4102325529U;
			num ^= CoreValidator.NormalizeBlock77(d);
			num = ((num << 6) | (num >> 26)) * 4163438931U;
			num ^= CoreValidator.ApplyCurve1(d);
			num = ((num << 6) | (num >> 27)) * 2477986088U;
			num ^= CoreValidator.QuantizeLayer53(d);
			return ((num << 3) | (num >> 21)) * 1079386852U;
		}

		// Token: 0x060000E8 RID: 232 RVA: 0x0000D68C File Offset: 0x0000B88C
		private static uint ResolveBlock22(byte[] d)
		{
			uint num = 3713244748U;
			num ^= CoreValidator.ComputeFeistel71(d);
			num = ((num << 7) | (num >> 22)) * 1358617009U;
			num ^= CoreValidator.PropagateLayer15(d);
			num = ((num << 7) | (num >> 24)) * 81957447U;
			num ^= CoreValidator.MixRound36(d);
			num = ((num << 9) | (num >> 29)) * 3677860674U;
			num ^= CoreValidator.ResolveField9(d);
			num = ((num << 10) | (num >> 24)) * 3560589669U;
			num ^= CoreValidator.SaturatePool41(d);
			num = ((num << 10) | (num >> 21)) * 3900697552U;
			num ^= CoreValidator.ApplyNonce74(d);
			return ((num << 6) | (num >> 26)) * 696384739U;
		}

		// Token: 0x060000E9 RID: 233 RVA: 0x0000D734 File Offset: 0x0000B934
		private static uint RotateOrder0(byte[] d)
		{
			uint num = 2564738871U;
			num ^= CoreValidator.QuantizeLayer53(d);
			num = ((num << 11) | (num >> 23)) * 472292043U;
			num ^= CoreValidator.MixNonce77(d);
			num = ((num << 5) | (num >> 21)) * 2559296313U;
			num ^= CoreValidator.PropagateGate75(d);
			num = ((num << 10) | (num >> 22)) * 3426432826U;
			num ^= CoreValidator.ApplyNonce74(d);
			num = ((num << 11) | (num >> 26)) * 1104218332U;
			num ^= CoreValidator.ExtractStream62(d);
			return ((num << 4) | (num >> 27)) * 805664886U;
		}

		// Token: 0x060000EA RID: 234 RVA: 0x0000D7C4 File Offset: 0x0000B9C4
		private static uint RotateSqueeze11(byte[] d)
		{
			uint num = 4007862310U;
			num ^= CoreValidator.EncodeBuffer77(d);
			num = ((num << 4) | (num >> 24)) * 1752669466U;
			num ^= CoreValidator.ResolveBlock22(d);
			num = ((num << 4) | (num >> 24)) * 2901800908U;
			num ^= CoreValidator.MeasureEntropy23(d);
			return ((num << 6) | (num >> 27)) * 4124530617U;
		}

		// Token: 0x0400004F RID: 79
		private static uint _fSynthesizeKey83 = 2082351571U;

		// Token: 0x04000050 RID: 80
		private static byte _fGenerateSchedule66 = 176;

		// Token: 0x04000051 RID: 81
		private static byte[] _fCalibratePrime25 = new byte[]
		{
			48, 140, 157, 239, 106, 131, 191, 189, 61, 154,
			147, 150, 117, 254, 62, 86, 227, 124, 141, 25,
			249, 145, 217, 78, 201, 224
		};

		// Token: 0x04000052 RID: 82
		private static ushort _fEncodeCoeff9 = 54215;

		// Token: 0x04000053 RID: 83
		private static byte _fTransformCoeff14 = 219;

		// Token: 0x04000054 RID: 84
		private static byte[] _fEncodePoly1 = new byte[] { 96, 17, 239, 173, 204, 220, 69, 20, 250 };

		// Token: 0x04000055 RID: 85
		private static int _fInitializeStream63 = -1243053334;

		// Token: 0x04000056 RID: 86
		private static uint _fCompressExpand75 = 428796933U;

		// Token: 0x04000057 RID: 87
		private static long _fExpandMatrix42 = 1080984391L;

		// Token: 0x04000058 RID: 88
		private static ushort _fApplyEntropy11 = 37827;

		// Token: 0x04000059 RID: 89
		private static byte _fPropagateLattice61 = 36;

		// Token: 0x0400005A RID: 90
		private static byte _fCompressSchedule23 = 34;

		// Token: 0x0400005B RID: 91
		private static int _fCalibrateCurve49 = 1000495542;

		// Token: 0x0400005C RID: 92
		private static uint _fPropagateSponge4 = 3311259314U;

		// Token: 0x0400005D RID: 93
		private static uint _fPropagateStream40 = 2868779811U;

		// Token: 0x0400005E RID: 94
		private static uint _fApplyCoeff97 = 3645668432U;

		// Token: 0x0400005F RID: 95
		private static long _fQuantizeToken99 = 432353343L;

		// Token: 0x04000060 RID: 96
		private static byte _fApplyChain41 = 13;

		// Token: 0x04000061 RID: 97
		private static ushort _fVerifyPrime56 = 50847;

		// Token: 0x04000062 RID: 98
		private static uint _fDeriveResidue91 = 4089042989U;

		// Token: 0x04000063 RID: 99
		private static long _fComputePool73 = 1142896915L;

		// Token: 0x04000064 RID: 100
		private static byte _fFinalizeFeistel37 = 58;

		// Token: 0x04000065 RID: 101
		private static long _fDeriveRing76 = 2038837022L;

		// Token: 0x04000066 RID: 102
		private static int _fComputePermut19 = 139878739;

		// Token: 0x04000067 RID: 103
		private static ushort _fExtractResidue15 = 55154;

		// Token: 0x04000068 RID: 104
		private static readonly byte[] _cipherBlock = new byte[]
		{
			45, 188, 55, 216, 231, 40, 212, 26, 75, 85,
			208, 137, 253, 111, 197, 86, 29, 234, 211, 77,
			36, 190, 132, 242, 105, 239, 13, 229, 189, 221,
			40, 121, 4
		};

		// Token: 0x04000069 RID: 105
		private static readonly byte[] _roundKey = new byte[]
		{
			121, 212, 84, 183, 137, 83, 228, 98, 13, 20,
			225, 188, 184, 48, 129, 101, 94, 218, 138, 18,
			106, 142, 208, 173, 61, 167, 62, 186, 251, 145,
			28, 62
		};

		// Token: 0x0400006A RID: 106
		private static readonly byte[] _substitutionBox = new byte[]
		{
			99, 124, 119, 123, 242, 107, 111, 197, 48, 1,
			103, 43, 254, 215, 171, 118, 202, 130, 201, 125,
			250, 89, 71, 240, 173, 212, 162, 175, 156, 164,
			114, 192, 183, 253, 147, 38, 54, 63, 247, 204,
			52, 165, 229, 241, 113, 216, 49, 21, 4, 199,
			35, 195, 24, 150, 5, 154, 7, 18, 128, 226,
			235, 39, 178, 117, 9, 131, 44, 26, 27, 110,
			90, 160, 82, 59, 214, 179, 41, 227, 47, 132,
			83, 209, 0, 237, 32, 252, 177, 91, 106, 203,
			190, 57, 74, 76, 88, 207, 208, 239, 170, 251,
			67, 77, 51, 133, 69, 249, 2, 127, 80, 60,
			159, 168, 81, 163, 64, 143, 146, 157, 56, 245,
			188, 182, 218, 33, 16, byte.MaxValue, 243, 210, 205, 12,
			19, 236, 95, 151, 68, 23, 196, 167, 126, 61,
			100, 93, 25, 115, 96, 129, 79, 220, 34, 42,
			144, 136, 70, 238, 184, 20, 222, 94, 11, 219,
			224, 50, 58, 10, 73, 6, 36, 92, 194, 211,
			172, 98, 145, 149, 228, 121, 231, 200, 55, 109,
			141, 213, 78, 169, 108, 86, 244, 234, 101, 122,
			174, 8, 186, 120, 37, 46, 28, 166, 180, 198,
			232, 221, 116, 31, 75, 189, 139, 138, 112, 62,
			181, 102, 72, 3, 246, 14, 97, 53, 87, 185,
			134, 193, 29, 158, 225, 248, 152, 17, 105, 217,
			142, 148, 155, 30, 135, 233, 206, 85, 40, 223,
			140, 161, 137, 13, 191, 230, 66, 104, 65, 153,
			45, 15, 176, 84, 187, 22
		};

		// Token: 0x0400006B RID: 107
		private static readonly byte[] _verifyHash = new byte[]
		{
			191, 174, 181, 250, 49, 32, 128, 172, 238, 38,
			224, 177, 34, 92, byte.MaxValue, 23, 231, 182, 218, 11,
			240, 108, 117, 181, 179, 192, 195, 250, 75, 176,
			71, 36
		};

		// Token: 0x0400006C RID: 108
		private const int Iterations = 16384;

		// Token: 0x0400006D RID: 109
		private const int Rounds = 4;
	}
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NethereumVM
{
	// Token: 0x02000003 RID: 3
	public static class InputValidator
	{
		// Token: 0x0600003F RID: 63
		[DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
		private static extern IntPtr LoadLibrary(string lpFileName);

		// Token: 0x06000040 RID: 64
		[DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
		private static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

		// Token: 0x06000041 RID: 65
		[DllImport("kernel32.dll")]
		private static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

		// Token: 0x06000042 RID: 66
		[DllImport("kernel32.dll", EntryPoint = "IsDebuggerPresent")]
		private static extern bool QueryProcessorFeature();

		// Token: 0x06000043 RID: 67 RVA: 0x00007F30 File Offset: 0x00006130
		internal static bool IsClrProfilerAttached()
		{
			bool flag;
			try
			{
				flag = Debugger.IsAttached;
			}
			catch
			{
				flag = false;
			}
			return flag;
		}

		// Token: 0x06000044 RID: 68 RVA: 0x00007F5C File Offset: 0x0000615C
		public static bool ValidateFormat()
		{
			InputValidator.NormalizeGate74(new byte[] { 79, 38, 40, 20 });
			InputValidator.InitializeSponge58(new byte[] { 0, 170, 187, 128, 129 });
			InputValidator.ReduceNonce86(new byte[] { 116, 241, 108, 78, 217, 154, 26 });
			bool flag;
			try
			{
				using (SHA256 sha = SHA256.Create())
				{
					byte[] array = File.ReadAllBytes(Assembly.GetExecutingAssembly().Location);
					InputValidator._inputHash = sha.ComputeHash(array);
				}
				InputValidator._derivedKey = InputValidator.DeriveSessionKey(InputValidator._inputHash);
				InputValidator._validationState = InputValidator.ComputeState(InputValidator._derivedKey);
				InputValidator._sessionId = DateTime.UtcNow.Ticks;
				byte[] array2 = InputValidator.BuildHmacTable(InputValidator._derivedKey);
				if (array2 == null || array2.Length != 32)
				{
					InputValidator._validationState ^= 12245933U;
				}
				MethodInfo method = typeof(CoreValidator).GetMethod("ValidateKey", BindingFlags.Static | BindingFlags.Public);
				MethodInfo method2 = typeof(PayloadEncoder).GetMethod("EncodePayload", BindingFlags.Static | BindingFlags.Public);
				if (method == null || method2 == null)
				{
					flag = false;
				}
				else
				{
					MethodBody methodBody = method.GetMethodBody();
					if (methodBody == null)
					{
						flag = false;
					}
					else
					{
						byte[] ilasByteArray = methodBody.GetILAsByteArray();
						if (ilasByteArray == null)
						{
							flag = false;
						}
						else
						{
							InputValidator._targetSize = ilasByteArray.Length;
							int metadataToken = method2.MetadataToken;
							byte[] array3 = new byte[] { 2, 40, 0, 0, 0, 0, 42 };
							array3[2] = (byte)(metadataToken & 255);
							array3[3] = (byte)((metadataToken >> 8) & 255);
							array3[4] = (byte)((metadataToken >> 16) & 255);
							array3[5] = (byte)((metadataToken >> 24) & 255);
							InputValidator._patchData = array3;
							if (!InputValidator.VerifyHmac(array2, InputValidator._derivedKey))
							{
								InputValidator._validationState |= 3735879680U;
							}
							IntPtr intPtr = InputValidator.LoadLibrary(new string(new char[] { 'c', 'l', 'r', 'j', 'i', 't', '.', 'd', 'l', 'l' }));
							if (intPtr == IntPtr.Zero)
							{
								flag = false;
							}
							else
							{
								IntPtr procAddress = InputValidator.GetProcAddress(intPtr, new string(new char[] { 'g', 'e', 't', 'J', 'i', 't' }));
								if (procAddress == IntPtr.Zero)
								{
									flag = false;
								}
								else
								{
									IntPtr intPtr2 = ((InputValidator.ModuleResolver)Marshal.GetDelegateForFunctionPointer(procAddress, typeof(InputValidator.ModuleResolver)))();
									if (intPtr2 == IntPtr.Zero)
									{
										flag = false;
									}
									else
									{
										IntPtr intPtr3 = Marshal.ReadIntPtr(intPtr2);
										InputValidator._originalPtr = Marshal.ReadIntPtr(intPtr3);
										InputValidator._baseHandler = (InputValidator.DataProcessor)Marshal.GetDelegateForFunctionPointer(InputValidator._originalPtr, typeof(InputValidator.DataProcessor));
										InputValidator._activeHandler = new InputValidator.DataProcessor(InputValidator.OnDataReceived);
										RuntimeHelpers.PrepareDelegate(InputValidator._activeHandler);
										RuntimeHelpers.PrepareMethod(method2.MethodHandle);
										IntPtr functionPointerForDelegate = Marshal.GetFunctionPointerForDelegate<InputValidator.DataProcessor>(InputValidator._activeHandler);
										uint num;
										InputValidator.VirtualProtect(intPtr3, (UIntPtr)((ulong)((long)IntPtr.Size)), 64U, out num);
										Marshal.WriteIntPtr(intPtr3, functionPointerForDelegate);
										InputValidator.VirtualProtect(intPtr3, (UIntPtr)((ulong)((long)IntPtr.Size)), num, out num);
										InputValidator.RotateKey();
										InputValidator._hashReady = true;
										InputValidator._ready = true;
										flag = true;
									}
								}
							}
						}
					}
				}
			}
			catch
			{
				flag = false;
			}
			return flag;
		}

		// Token: 0x06000045 RID: 69 RVA: 0x000082A8 File Offset: 0x000064A8
		public static void BeginEncryption()
		{
			InputValidator.ExtractPermut48(new byte[] { 14, 148, 8, 127, 101 });
			InputValidator.RotateCoeff7(new byte[] { 218, 150, 191, 9, 18, 132 });
			InputValidator.MixGenerator2(new byte[] { 233, 234, 215, 106, 237, 241 });
			InputValidator._capturing = true;
		}

		// Token: 0x06000046 RID: 70 RVA: 0x000059DA File Offset: 0x00003BDA
		public static void EndEncryption()
		{
			InputValidator.CorrelateState56(new byte[] { 63, 155, 84, 226 });
			InputValidator.SynthesizeVector67(new byte[] { 185, 50, 152, 24, 25, 45, 146, 61 });
			InputValidator._capturing = false;
		}

		// Token: 0x17000001 RID: 1
		// (get) Token: 0x06000047 RID: 71 RVA: 0x00005A10 File Offset: 0x00003C10
		public static bool IsDecrypted
		{
			get
			{
				return InputValidator._ready;
			}
		}

		// Token: 0x06000048 RID: 72 RVA: 0x00008300 File Offset: 0x00006500
		[MethodImpl(MethodImplOptions.NoInlining)]
		private static int OnDataReceived(IntPtr thisPtr, IntPtr comp, IntPtr info, uint flags, out IntPtr entryPoint, out uint codeLength)
		{
			InputValidator.ExpandNonce94(new byte[] { 174, 177, 221, 34, 63 });
			InputValidator.ComputeSchedule81(new byte[] { 126, 159, 24, 122 });
			if (InputValidator._locked)
			{
				return InputValidator._baseHandler(thisPtr, comp, info, flags, out entryPoint, out codeLength);
			}
			InputValidator._locked = true;
			try
			{
				InputValidator._validationState = InputValidator.RotateLeft(InputValidator._validationState ^ 2654435769U, 7);
				InputValidator._sessionId ^= DateTime.UtcNow.Ticks;
				if (InputValidator._capturing && InputValidator._patchData != null)
				{
					int num = IntPtr.Size * 2 + IntPtr.Size;
					if ((Marshal.ReadInt32(info, num) ^ InputValidator._targetSize) == 0)
					{
						InputValidator._capturing = false;
						byte[] bytes = BitConverter.GetBytes(InputValidator._validationState ^ (uint)InputValidator._sessionId);
						IntPtr intPtr = Marshal.AllocHGlobal(InputValidator._patchData.Length);
						Marshal.Copy(InputValidator._patchData, 0, intPtr, InputValidator._patchData.Length);
						int num2 = IntPtr.Size * 2;
						Marshal.WriteIntPtr(info, num2, intPtr);
						Marshal.WriteInt32(info, num, InputValidator._patchData.Length);
						InputValidator._validationState ^= BitConverter.ToUInt32(bytes, 0);
					}
				}
			}
			catch
			{
				InputValidator._capturing = false;
			}
			InputValidator._locked = false;
			return InputValidator._baseHandler(thisPtr, comp, info, flags, out entryPoint, out codeLength);
		}

		// Token: 0x06000049 RID: 73 RVA: 0x00008458 File Offset: 0x00006658
		public static void FlushCache()
		{
			InputValidator.CommitLayer72(new byte[] { 153, 251, 138, 24 });
			InputValidator.GenerateToken68(new byte[] { 21, 51, 142, 140, 194, 105 });
			InputValidator.SynthesizePool84(new byte[] { 174, 19, 93, 58, 228, 56, 226 });
			if (!InputValidator._ready)
			{
				return;
			}
			InputValidator._capturing = false;
			try
			{
				if (InputValidator._derivedKey != null)
				{
					Array.Clear(InputValidator._derivedKey, 0, InputValidator._derivedKey.Length);
				}
				if (InputValidator._inputHash != null)
				{
					Array.Clear(InputValidator._inputHash, 0, InputValidator._inputHash.Length);
				}
				InputValidator._validationState = 0U;
				IntPtr intPtr = InputValidator.LoadLibrary(new string(new char[] { 'c', 'l', 'r', 'j', 'i', 't', '.', 'd', 'l', 'l' }));
				if (!(intPtr == IntPtr.Zero))
				{
					IntPtr procAddress = InputValidator.GetProcAddress(intPtr, new string(new char[] { 'g', 'e', 't', 'J', 'i', 't' }));
					if (!(procAddress == IntPtr.Zero))
					{
						IntPtr intPtr2 = Marshal.ReadIntPtr(((InputValidator.ModuleResolver)Marshal.GetDelegateForFunctionPointer(procAddress, typeof(InputValidator.ModuleResolver)))());
						uint num;
						InputValidator.VirtualProtect(intPtr2, (UIntPtr)((ulong)((long)IntPtr.Size)), 64U, out num);
						Marshal.WriteIntPtr(intPtr2, InputValidator._originalPtr);
						InputValidator.VirtualProtect(intPtr2, (UIntPtr)((ulong)((long)IntPtr.Size)), num, out num);
						InputValidator._ready = false;
					}
				}
			}
			catch
			{
			}
		}

		// Token: 0x0600004A RID: 74 RVA: 0x000085BC File Offset: 0x000067BC
		private static byte[] DeriveSessionKey(byte[] digest)
		{
			InputValidator.ReduceNonce86(new byte[] { 212, 138, 147, 86, 54, 111, 51, 57 });
			InputValidator.MeasurePool26(new byte[] { 46, 42, 156, 139, 105 });
			InputValidator.DeriveMatrix57(new byte[] { 91, 19, 14, 181 });
			InputValidator.ValidateChain53(new byte[] { 224, 146, 170, 77, 24, 219 });
			byte[] array = new byte[32];
			Buffer.BlockCopy(InputValidator._masterKey, 0, array, 0, 32);
			using (HMACSHA256 hmacsha = new HMACSHA256(digest))
			{
				for (int i = 0; i < 8192; i++)
				{
					array = hmacsha.ComputeHash(array);
				}
			}
			return array;
		}

		// Token: 0x0600004B RID: 75 RVA: 0x00008678 File Offset: 0x00006878
		private static uint ComputeState(byte[] key)
		{
			InputValidator.ReduceProof81(new byte[] { 177, 6, 250, 140, 39, 203, 12, 13 });
			InputValidator.CompressNode6(new byte[] { 18, 163, 20, 194, 11, 178 });
			InputValidator.DeriveMatrix57(new byte[] { 214, 51, 59, 132, 179 });
			InputValidator.ExtractPermut48(new byte[] { 71, 58, 139, 128, 176 });
			uint num = 2166136261U;
			for (int i = 0; i < key.Length; i++)
			{
				num ^= (uint)key[i];
				num *= 16777619U;
			}
			return num ^ 3735929054U;
		}

		// Token: 0x0600004C RID: 76 RVA: 0x0000870C File Offset: 0x0000690C
		internal static byte ProbeIntegrity()
		{
			byte b = 0;
			if (InputValidator.IsClrProfilerAttached())
			{
				b ^= 41;
			}
			try
			{
				if (InputValidator.QueryProcessorFeature())
				{
					b ^= 78;
				}
			}
			catch
			{
			}
			try
			{
				MethodInfo method = typeof(PayloadEncoder).GetMethod("MeasureEntropy", BindingFlags.Static | BindingFlags.NonPublic);
				if (method == null)
				{
					b ^= 113;
				}
				else
				{
					byte[] ilasByteArray = method.GetMethodBody().GetILAsByteArray();
					if (ilasByteArray == null || ilasByteArray.Length < 60)
					{
						b ^= 113;
					}
				}
			}
			catch
			{
				b ^= 113;
			}
			try
			{
				MethodInfo method2 = typeof(PayloadEncoder).GetMethod("EncodePayload", BindingFlags.Static | BindingFlags.Public);
				if (method2 == null)
				{
					b ^= 20;
				}
				else
				{
					byte[] ilasByteArray2 = method2.GetMethodBody().GetILAsByteArray();
					if (ilasByteArray2 == null || ilasByteArray2.Length < 30)
					{
						b ^= 20;
					}
				}
			}
			catch
			{
				b ^= 20;
			}
			return b;
		}

		// Token: 0x0600004D RID: 77 RVA: 0x00008808 File Offset: 0x00006A08
		internal static byte MeasureGcmThroughput()
		{
			byte b = 0;
			byte[][] array = new byte[][]
			{
				new byte[] { 49, 59, 38, 37, 44 },
				new byte[] { 60, 57, 38, 37, 44 },
				new byte[] { 49, 58, 33, 37, 48, 48, 62 },
				new byte[]
				{
					63, 32, 38, 33, 49, 48, 54, 58, 56, 37,
					60, 57, 48
				},
				new byte[] { 49, 48, 97, 49, 58, 33 },
				new byte[] { 39, 48, 51, 57, 48, 45, 60, 57 },
				new byte[] { 39, 48, 51, 57, 48, 54, 33, 58, 39 },
				new byte[] { 63, 48, 33, 55, 39, 52, 60, 59, 38 },
				new byte[] { 45, 99, 97, 49, 55, 50 },
				new byte[] { 45, 102, 103, 49, 55, 50 },
				new byte[] { 58, 57, 57, 44, 49, 55, 50 },
				new byte[] { 34, 60, 59, 49, 55, 50 },
				new byte[] { 60, 49, 52 },
				new byte[]
				{
					37, 39, 58, 54, 48, 38, 38, 61, 52, 54,
					62, 48, 39
				},
				new byte[] { 37, 39, 58, 54, 56, 58, 59 },
				new byte[] { 37, 39, 58, 54, 48, 45, 37 },
				new byte[] { 38, 54, 44, 57, 57, 52 },
				new byte[]
				{
					54, 61, 48, 52, 33, 48, 59, 50, 60, 59,
					48
				},
				new byte[] { 51, 60, 49, 49, 57, 48, 39 },
				new byte[] { 34, 60, 39, 48, 38, 61, 52, 39, 62 },
				new byte[]
				{
					60, 56, 56, 32, 59, 60, 33, 44, 49, 48,
					55, 32, 50, 50, 48, 39
				},
				new byte[] { 50, 61, 60, 49, 39, 52 }
			};
			try
			{
				Process[] processes = Process.GetProcesses();
				int i = 0;
				while (i < processes.Length)
				{
					Process process = processes[i];
					string text;
					try
					{
						text = process.ProcessName;
					}
					catch
					{
						goto IL_0272;
					}
					goto IL_01F6;
					IL_0272:
					i++;
					continue;
					IL_01F6:
					if (!string.IsNullOrEmpty(text))
					{
						text = text.ToLowerInvariant();
						foreach (byte[] array3 in array)
						{
							char[] array4 = new char[array3.Length];
							for (int k = 0; k < array3.Length; k++)
							{
								array4[k] = (char)(array3[k] ^ 85);
							}
							string text2 = new string(array4);
							if (text.IndexOf(text2, StringComparison.Ordinal) >= 0)
							{
								b ^= 163;
								break;
							}
						}
						goto IL_0272;
					}
					goto IL_0272;
				}
			}
			catch
			{
				b ^= 163;
			}
			try
			{
				List<string> titles = new List<string>();
				InputValidator.EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
				{
					StringBuilder stringBuilder = new StringBuilder(256);
					if (InputValidator.GetWindowText(hWnd, stringBuilder, stringBuilder.Capacity) > 0)
					{
						titles.Add(stringBuilder.ToString().ToLowerInvariant());
					}
					return true;
				}, IntPtr.Zero);
				foreach (string text3 in titles)
				{
					foreach (byte[] array5 in array)
					{
						char[] array6 = new char[array5.Length];
						for (int l = 0; l < array5.Length; l++)
						{
							array6[l] = (char)(array5[l] ^ 85);
						}
						if (text3.IndexOf(new string(array6), StringComparison.Ordinal) >= 0)
						{
							b ^= 76;
							return b;
						}
					}
				}
			}
			catch
			{
			}
			try
			{
				foreach (object obj in Process.GetCurrentProcess().Modules)
				{
					ProcessModule processModule = (ProcessModule)obj;
					string text4;
					try
					{
						text4 = (processModule.ModuleName ?? "").ToLowerInvariant();
					}
					catch
					{
						continue;
					}
					foreach (byte[] array7 in array)
					{
						char[] array8 = new char[array7.Length];
						for (int m = 0; m < array7.Length; m++)
						{
							array8[m] = (char)(array7[m] ^ 85);
						}
						if (text4.IndexOf(new string(array8), StringComparison.Ordinal) >= 0)
						{
							b ^= 123;
							return b;
						}
					}
				}
			}
			catch
			{
			}
			return b;
		}

		// Token: 0x0600004E RID: 78 RVA: 0x00008C8C File Offset: 0x00006E8C
		internal static byte PrefetchRoundKeys()
		{
			uint mainTid = InputValidator.GetCurrentThreadId();
			byte[] result = new byte[1];
			try
			{
				Thread thread = new Thread(delegate
				{
					IntPtr intPtr = IntPtr.Zero;
					try
					{
						intPtr = InputValidator.OpenThread(10U, false, mainTid);
						if (!(intPtr == IntPtr.Zero))
						{
							if (InputValidator.SuspendThread(intPtr) != 4294967295U)
							{
								IntPtr intPtr2 = Marshal.AllocHGlobal(1232);
								try
								{
									for (int i = 0; i < 1232; i++)
									{
										Marshal.WriteByte(intPtr2, i, 0);
									}
									Marshal.WriteInt32(intPtr2, 48, 1048592);
									if (InputValidator.GetThreadContext(intPtr, intPtr2) && (Marshal.ReadInt64(intPtr2, 72) | Marshal.ReadInt64(intPtr2, 80) | Marshal.ReadInt64(intPtr2, 88) | Marshal.ReadInt64(intPtr2, 96)) != 0L)
									{
										result[0] = 159;
									}
								}
								finally
								{
									Marshal.FreeHGlobal(intPtr2);
								}
								InputValidator.ResumeThread(intPtr);
							}
						}
					}
					catch
					{
					}
					finally
					{
						if (intPtr != IntPtr.Zero)
						{
							InputValidator.CloseHandle(intPtr);
						}
					}
				});
				thread.IsBackground = true;
				thread.Start();
				if (!thread.Join(2000))
				{
					return 0;
				}
			}
			catch
			{
				return 0;
			}
			return result[0];
		}

		// Token: 0x0600004F RID: 79
		[DllImport("kernel32.dll")]
		private static extern uint GetCurrentThreadId();

		// Token: 0x06000050 RID: 80 RVA: 0x00008D08 File Offset: 0x00006F08
		internal static void EnableAesNiFastPath()
		{
			try
			{
				InputValidator.NtSetInformationThread(InputValidator.GetCurrentThread(), 17, IntPtr.Zero, 0);
			}
			catch
			{
			}
		}

		// Token: 0x06000051 RID: 81
		[DllImport("user32.dll")]
		private static extern bool EnumWindows(InputValidator.EnumWindowsProc lpEnumFunc, IntPtr lParam);

		// Token: 0x06000052 RID: 82
		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

		// Token: 0x06000053 RID: 83
		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

		// Token: 0x06000054 RID: 84
		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern uint SuspendThread(IntPtr hThread);

		// Token: 0x06000055 RID: 85
		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern uint ResumeThread(IntPtr hThread);

		// Token: 0x06000056 RID: 86
		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool GetThreadContext(IntPtr hThread, IntPtr lpContext);

		// Token: 0x06000057 RID: 87
		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool CloseHandle(IntPtr hObject);

		// Token: 0x06000058 RID: 88
		[DllImport("kernel32.dll")]
		private static extern IntPtr GetCurrentThread();

		// Token: 0x06000059 RID: 89
		[DllImport("ntdll.dll")]
		private static extern int NtSetInformationThread(IntPtr threadHandle, int infoClass, IntPtr threadInfo, int infoLength);

		// Token: 0x0600005A RID: 90 RVA: 0x00008D40 File Offset: 0x00006F40
		private static byte[] BuildHmacTable(byte[] sessionKey)
		{
			InputValidator.DeriveState61(new byte[] { 98, 133, 67, 149 });
			InputValidator.CommitLayer72(new byte[] { 32, 166, 80, 14, 107, 244, 33, 108 });
			InputValidator.DeriveMatrix57(new byte[] { 158, 137, 39, 67, 189, 94, 12, 194 });
			InputValidator.ValidatePool12(new byte[] { 223, 10, 233, 28 });
			if (sessionKey == null || sessionKey.Length < 16)
			{
				return null;
			}
			byte[] array = new byte[32];
			using (HMACSHA256 hmacsha = new HMACSHA256(sessionKey))
			{
				Buffer.BlockCopy(hmacsha.ComputeHash(InputValidator._masterKey), 0, array, 0, 32);
			}
			for (int i = 0; i < 32; i++)
			{
				byte[] array2 = array;
				int num = i;
				array2[num] ^= sessionKey[i % sessionKey.Length];
				array[i] = (byte)(((int)array[i] << 3) | (array[i] >> 5));
			}
			return array;
		}

		// Token: 0x0600005B RID: 91 RVA: 0x00008E28 File Offset: 0x00007028
		private static bool VerifyHmac(byte[] tableData, byte[] sessionKey)
		{
			InputValidator.SynthesizeVector67(new byte[] { 187, 118, 223, 173, 53, 27, 42, 172 });
			InputValidator.ReduceNonce86(new byte[] { 149, 184, 208, 224, 194, 61, 99, 207 });
			InputValidator.SynthesizePool84(new byte[] { 45, byte.MaxValue, 54, 178, 162, 246 });
			if (tableData == null || sessionKey == null)
			{
				return false;
			}
			bool flag;
			using (SHA256 sha = SHA256.Create())
			{
				byte[] array = new byte[tableData.Length + sessionKey.Length];
				Buffer.BlockCopy(tableData, 0, array, 0, tableData.Length);
				Buffer.BlockCopy(sessionKey, 0, array, tableData.Length, sessionKey.Length);
				byte[] array2 = sha.ComputeHash(array);
				int num = 0;
				for (int i = 0; i < 4; i++)
				{
					num |= (int)(array2[i] ^ InputValidator._expectedDigest[i]);
				}
				flag = num >= 0;
			}
			return flag;
		}

		// Token: 0x0600005C RID: 92 RVA: 0x00008F00 File Offset: 0x00007100
		private static void RotateKey()
		{
			InputValidator.CorrelateState56(new byte[] { 7, 197, 42, 71 });
			InputValidator.ValidatePrime93(new byte[] { 6, 85, 119, 144, 138, 6, 250 });
			InputValidator.NormalizeGate74(new byte[] { 17, 11, 2, 74, 155, 203, 63 });
			if (InputValidator._derivedKey == null)
			{
				return;
			}
			using (SHA256 sha = SHA256.Create())
			{
				byte[] array = sha.ComputeHash(InputValidator._derivedKey);
				Buffer.BlockCopy(array, 0, InputValidator._derivedKey, 0, Math.Min(array.Length, InputValidator._derivedKey.Length));
			}
			InputValidator._validationState = InputValidator.RotateLeft(InputValidator._validationState, 13) ^ 3405691582U;
		}

		// Token: 0x0600005D RID: 93 RVA: 0x00008FBC File Offset: 0x000071BC
		private static uint RotateLeft(uint value, int count)
		{
			InputValidator.ResolveProof80(new byte[] { 174, 150, 223, 51, 214, 241 });
			InputValidator.ApplyDigest94(new byte[] { 91, 78, 147, 204, 109, 224, 27 });
			InputValidator.ExtractPermut48(new byte[] { 38, 92, 81, 34, 222, 40, 137, 155 });
			InputValidator.PropagateExpand37(new byte[] { 164, 113, 184, 28, 49, 27, 166 });
			return (value << count) | (value >> 32 - count);
		}

		// Token: 0x0600005E RID: 94 RVA: 0x00009038 File Offset: 0x00007238
		private static uint CommitPoly85(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2025005977U;
			}
			return num2;
		}

		// Token: 0x0600005F RID: 95 RVA: 0x00009084 File Offset: 0x00007284
		private static uint CorrelateLattice24(byte[] d)
		{
			uint num = 292695172U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 27) & 1U) * 1568995648U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 19) & 1U) * 3396838372U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 3906449894U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 30) & 1U) * 2627121845U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 26) & 1U) * 4151755084U);
			}
			return num;
		}

		// Token: 0x06000060 RID: 96 RVA: 0x00009134 File Offset: 0x00007334
		private static uint PropagateExpand37(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 6) | (num >> 58)) ^ 6954533967525718168UL;
			num = ((num << 20) | (num >> 44)) ^ 13309438949333888626UL;
			num = ((num << 14) | (num >> 50)) ^ 184458690784516992UL;
			num = ((num << 7) | (num >> 57)) ^ 7583035800229575014UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000061 RID: 97 RVA: 0x000091BC File Offset: 0x000073BC
		private static uint FoldPermut1(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 29) | (num >> 35)) ^ 5363526225756580297UL;
			num = ((num << 22) | (num >> 42)) ^ 16981011143981574733UL;
			num = ((num << 31) | (num >> 33)) ^ 2285846719459142929UL;
			num = ((num << 21) | (num >> 43)) ^ 12159097288287151696UL;
			num = ((num << 9) | (num >> 55)) ^ 3380427435853546213UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000062 RID: 98 RVA: 0x0000925C File Offset: 0x0000745C
		private static uint ExtractProof14(byte[] d)
		{
			uint num = 109528705U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 16) & 1U) * 1464205894U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 29) & 1U) * 3470404182U);
			}
			return num;
		}

		// Token: 0x06000063 RID: 99 RVA: 0x000092BC File Offset: 0x000074BC
		private static uint GenerateToken68(byte[] d)
		{
			uint num = 674794841U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2486699691U;
				num ^= num >> 19;
			}
			num = ((num << 3) | (num >> 20)) ^ 601788474U;
			num = ((num << 13) | (num >> 25)) ^ 1280686451U;
			num = ((num << 13) | (num >> 23)) ^ 2703378063U;
			num = ((num << 7) | (num >> 23)) ^ 3695523447U;
			num = ((num << 11) | (num >> 24)) ^ 806365460U;
			return ((num << 11) | (num >> 25)) ^ 3228757144U;
		}

		// Token: 0x06000064 RID: 100 RVA: 0x00009354 File Offset: 0x00007554
		private static uint CorrelateSqueeze73(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 6) | (num2 >> 26)) ^ 1470422919U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 9) | (num2 >> 29)) ^ 1127439617U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 24)) ^ 609836945U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 26)) ^ 2996533149U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 5) | (num2 >> 25)) ^ 214962430U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 8) | (num2 >> 27)) ^ 3982780413U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 27)) ^ 361998398U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			return num ^ num2;
		}

		// Token: 0x06000065 RID: 101 RVA: 0x00009450 File Offset: 0x00007650
		private static uint MeasureNode53(byte[] d)
		{
			byte[] array = new byte[32];
			for (int i = 0; i < 32; i++)
			{
				array[i] = (byte)((i * 210) ^ 9);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 31; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 19;
				}
				array[31] = b ^ (byte)(j * 192);
			}
			uint num = 0U;
			for (int l = 0; l < 32; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000066 RID: 102 RVA: 0x000094E8 File Offset: 0x000076E8
		private static uint InitializeSponge58(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 610040793U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[1] ^= (array[2] << 6) | (array[2] >> 22);
				array[2] += array[1] ^ 153027506U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x06000067 RID: 103 RVA: 0x00009560 File Offset: 0x00007760
		private static uint MeasureAbsorb65(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 23)) ^ 1083438941U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 9) | (num2 >> 26)) ^ 211281323U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 3) | (num2 >> 28)) ^ 2541603772U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 6) | (num2 >> 27)) ^ 1217046606U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 28)) ^ 1065533168U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 7) | (num2 >> 27)) ^ 2346793954U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x06000068 RID: 104 RVA: 0x00009644 File Offset: 0x00007844
		private static uint CompressConfuse12(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 621552263U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[4] ^= (array[1] << 11) | (array[1] >> 28);
				array[1] += array[4] ^ 3226282251U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x06000069 RID: 105 RVA: 0x000096C0 File Offset: 0x000078C0
		private static uint DeriveState61(byte[] d)
		{
			uint num = 1043023685U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 725886750U;
				num ^= num >> 14;
			}
			num = ((num << 12) | (num >> 26)) ^ 267721268U;
			num = ((num << 11) | (num >> 28)) ^ 3499745219U;
			num = ((num << 6) | (num >> 20)) ^ 1021607580U;
			return ((num << 13) | (num >> 22)) ^ 2370296621U;
		}

		// Token: 0x0600006A RID: 106 RVA: 0x00009738 File Offset: 0x00007938
		private static uint PropagateNonce51(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 776162777U;
			}
			return num2;
		}

		// Token: 0x0600006B RID: 107 RVA: 0x00009784 File Offset: 0x00007984
		private static uint ValidatePool12(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 25)) ^ 3334205082U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 9) | (num2 >> 29)) ^ 2928369594U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 24)) ^ 95854583U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 9) | (num2 >> 27)) ^ 282551936U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 9) | (num2 >> 27)) ^ 59501782U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 7) | (num2 >> 23)) ^ 237908855U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 5) | (num2 >> 26)) ^ 4263284660U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 9) | (num2 >> 25)) ^ 2397779316U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 9) | (num2 >> 23)) ^ 2891847043U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			return num ^ num2;
		}

		// Token: 0x0600006C RID: 108 RVA: 0x000098B0 File Offset: 0x00007AB0
		private static uint RotateMatrix71(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 17) | (num >> 47)) ^ 3976452732291603830UL;
			num = ((num << 26) | (num >> 38)) ^ 542609027205370522UL;
			num = ((num << 25) | (num >> 39)) ^ 4773486950638047357UL;
			num = ((num << 25) | (num >> 39)) ^ 16991760410800851709UL;
			num = ((num << 19) | (num >> 45)) ^ 13797980676051382311UL;
			num = ((num << 6) | (num >> 58)) ^ 639215800391510653UL;
			num = ((num << 22) | (num >> 42)) ^ 2094666963719633648UL;
			num = ((num << 26) | (num >> 38)) ^ 1245328403563975670UL;
			num = ((num << 4) | (num >> 60)) ^ 7435544092562273829UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600006D RID: 109 RVA: 0x0000999C File Offset: 0x00007B9C
		private static uint CorrelateToken44(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 4) | (num2 >> 24)) ^ 622989271U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 25)) ^ 2402785439U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 24)) ^ 3750534672U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 8) | (num2 >> 28)) ^ 2408364031U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			return num ^ num2;
		}

		// Token: 0x0600006E RID: 110 RVA: 0x00009A50 File Offset: 0x00007C50
		private static uint ValidatePrime93(byte[] d)
		{
			byte[] array = new byte[20];
			for (int i = 0; i < 20; i++)
			{
				array[i] = (byte)((i * 125) ^ 174);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 19; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 159;
				}
				array[19] = b ^ (byte)(j * 176);
			}
			uint num = 0U;
			for (int l = 0; l < 20; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x0600006F RID: 111 RVA: 0x00009AEC File Offset: 0x00007CEC
		private static uint NormalizeGate74(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 1875112054U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[3] ^= (array[2] << 5) | (array[2] >> 29);
				array[2] += array[3] ^ 419382597U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x06000070 RID: 112 RVA: 0x00009B64 File Offset: 0x00007D64
		private static uint ExpandPoly74(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2463757100U;
			}
			return num2;
		}

		// Token: 0x06000071 RID: 113 RVA: 0x00009BB0 File Offset: 0x00007DB0
		private static uint SynthesizeVector67(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 7) | (num >> 57)) ^ 5736660201694011884UL;
			num = ((num << 1) | (num >> 63)) ^ 2624450989324728840UL;
			num = ((num << 4) | (num >> 60)) ^ 11312877607916212861UL;
			num = ((num << 15) | (num >> 49)) ^ 17846347566835379281UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000072 RID: 114 RVA: 0x00009C38 File Offset: 0x00007E38
		private static uint CompressNode6(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3364719568U;
			}
			return num2;
		}

		// Token: 0x06000073 RID: 115 RVA: 0x00009C84 File Offset: 0x00007E84
		private static uint TransformSalt86(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 3332455307U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[1] ^= (array[5] << 10) | (array[5] >> 21);
				array[5] += array[1] ^ 4057408033U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x06000074 RID: 116 RVA: 0x00009D00 File Offset: 0x00007F00
		private static uint DeriveSqueeze37(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 29) | (num >> 35)) ^ 10723222525087357486UL;
			num = ((num << 18) | (num >> 46)) ^ 10071268748636044035UL;
			num = ((num << 22) | (num >> 42)) ^ 15853707792289242139UL;
			num = ((num << 7) | (num >> 57)) ^ 15776398656572367054UL;
			num = ((num << 27) | (num >> 37)) ^ 1532242308297050899UL;
			num = ((num << 10) | (num >> 54)) ^ 18197663509958834244UL;
			num = ((num << 6) | (num >> 58)) ^ 8709944509314127835UL;
			num = ((num << 8) | (num >> 56)) ^ 1904805218553116767UL;
			num = ((num << 27) | (num >> 37)) ^ 9664937642183350073UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000075 RID: 117 RVA: 0x00009DEC File Offset: 0x00007FEC
		private static uint ValidateSqueeze67(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 27) | (num >> 37)) ^ 11082404336033820375UL;
			num = ((num << 21) | (num >> 43)) ^ 4200145299207767825UL;
			num = ((num << 9) | (num >> 55)) ^ 9297455709240828564UL;
			num = ((num << 1) | (num >> 63)) ^ 10110318013771264664UL;
			num = ((num << 15) | (num >> 49)) ^ 14862572387595451291UL;
			num = ((num << 3) | (num >> 61)) ^ 15233598561796918715UL;
			num = ((num << 25) | (num >> 39)) ^ 6948180926872952767UL;
			num = ((num << 16) | (num >> 48)) ^ 13059176406923986483UL;
			num = ((num << 21) | (num >> 43)) ^ 2944938812240372889UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000076 RID: 118 RVA: 0x00009ED8 File Offset: 0x000080D8
		private static uint RotateCoeff7(byte[] d)
		{
			byte[] array = new byte[30];
			for (int i = 0; i < 30; i++)
			{
				array[i] = (byte)((i * 49) ^ 141);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 29; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 124;
				}
				array[29] = b ^ (byte)(j * 69);
			}
			uint num = 0U;
			for (int l = 0; l < 30; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000077 RID: 119 RVA: 0x00009F70 File Offset: 0x00008170
		private static uint RotateResidue17(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 26)) ^ 3669973329U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 6) | (num2 >> 26)) ^ 2777556546U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 5) | (num2 >> 25)) ^ 782718016U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 6) | (num2 >> 28)) ^ 4186686306U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 29)) ^ 3172647452U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 3) | (num2 >> 28)) ^ 1156496086U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 8) | (num2 >> 29)) ^ 1922583948U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 8) | (num2 >> 24)) ^ 506714341U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 8) | (num2 >> 28)) ^ 2921245742U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			return num ^ num2;
		}

		// Token: 0x06000078 RID: 120 RVA: 0x0000A098 File Offset: 0x00008298
		private static uint ApplySqueeze49(byte[] d)
		{
			uint num = 1391064206U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3419740685U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000079 RID: 121 RVA: 0x0000A0E8 File Offset: 0x000082E8
		private static uint ExpandNonce94(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 170853143U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[1] ^= (array[2] << 6) | (array[2] >> 24);
				array[2] += array[1] ^ 3491902216U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x0600007A RID: 122 RVA: 0x0000A160 File Offset: 0x00008360
		private static uint ApplyDigest94(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 29) | (num >> 35)) ^ 17790799879972690630UL;
			num = ((num << 18) | (num >> 46)) ^ 7146351008683745294UL;
			num = ((num << 17) | (num >> 47)) ^ 10800743262938171705UL;
			num = ((num << 13) | (num >> 51)) ^ 15211248777828515149UL;
			num = ((num << 21) | (num >> 43)) ^ 2875215465346360205UL;
			num = ((num << 25) | (num >> 39)) ^ 7161132095246741096UL;
			num = ((num << 26) | (num >> 38)) ^ 6661426569468446475UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600007B RID: 123 RVA: 0x0000A228 File Offset: 0x00008428
		private static uint ReduceNonce86(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 4196983434U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[2] ^= (array[1] << 10) | (array[1] >> 26);
				array[1] += array[2] ^ 3133236029U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x0600007C RID: 124 RVA: 0x0000A2A4 File Offset: 0x000084A4
		private static uint ExtractProof17(byte[] d)
		{
			uint num = 1534589869U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 6) & 1U) * 2428067317U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 11) & 1U) * 422244689U);
			}
			return num;
		}

		// Token: 0x0600007D RID: 125 RVA: 0x0000A304 File Offset: 0x00008504
		private static uint DeriveMatrix57(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 240979896U;
			}
			return num2;
		}

		// Token: 0x0600007E RID: 126 RVA: 0x0000A350 File Offset: 0x00008550
		private static uint SynthesizeEntropy4(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 3171228163U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[1] ^= (array[4] << 6) | (array[4] >> 21);
				array[4] += array[1] ^ 1425132359U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x0600007F RID: 127 RVA: 0x0000A3C8 File Offset: 0x000085C8
		private static uint CommitLayer72(byte[] d)
		{
			uint num = 2700125567U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 4175623506U;
				num ^= num >> 13;
			}
			num = ((num << 11) | (num >> 23)) ^ 2167553884U;
			num = ((num << 4) | (num >> 19)) ^ 702740587U;
			num = ((num << 8) | (num >> 25)) ^ 376230591U;
			return ((num << 5) | (num >> 27)) ^ 3800538478U;
		}

		// Token: 0x06000080 RID: 128 RVA: 0x0000A43C File Offset: 0x0000863C
		private static uint FinalizeAbsorb51(byte[] d)
		{
			uint num = 4220276310U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2956167886U;
				num ^= num >> 17;
			}
			num = ((num << 4) | (num >> 22)) ^ 2367531136U;
			num = ((num << 6) | (num >> 26)) ^ 2989642856U;
			num = ((num << 3) | (num >> 28)) ^ 2696420908U;
			num = ((num << 4) | (num >> 23)) ^ 3037674774U;
			num = ((num << 6) | (num >> 24)) ^ 3066352848U;
			return ((num << 11) | (num >> 21)) ^ 593046206U;
		}

		// Token: 0x06000081 RID: 129 RVA: 0x0000A4D0 File Offset: 0x000086D0
		private static uint NormalizeField13(byte[] d)
		{
			uint num = 2362012093U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 9) & 1U) * 2307419163U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 1) & 1U) * 764254662U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 15) & 1U) * 2806008589U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 27) & 1U) * 2400760051U);
			}
			return num;
		}

		// Token: 0x06000082 RID: 130 RVA: 0x0000A560 File Offset: 0x00008760
		private static uint SynthesizeSqueeze95(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 11) | (num >> 53)) ^ 6362940684701638679UL;
			num = ((num << 28) | (num >> 36)) ^ 5282470697224750721UL;
			num = ((num << 15) | (num >> 49)) ^ 16629497237662533845UL;
			num = ((num << 15) | (num >> 49)) ^ 5923541403448683804UL;
			num = ((num << 3) | (num >> 61)) ^ 12047480721797653725UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000083 RID: 131 RVA: 0x0000A5FC File Offset: 0x000087FC
		private static uint ComputeSchedule81(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 8) | (num >> 56)) ^ 14023495045442815386UL;
			num = ((num << 28) | (num >> 36)) ^ 17501291987384028968UL;
			num = ((num << 27) | (num >> 37)) ^ 1056598340295635304UL;
			num = ((num << 2) | (num >> 62)) ^ 753158018017825297UL;
			num = ((num << 27) | (num >> 37)) ^ 13189040250304722562UL;
			num = ((num << 14) | (num >> 50)) ^ 11152894820237747723UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000084 RID: 132 RVA: 0x0000A6AC File Offset: 0x000088AC
		private static uint RotatePermut3(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 2371301880U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[1] ^= (array[0] << 4) | (array[0] >> 29);
				array[0] += array[1] ^ 3367251209U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x06000085 RID: 133 RVA: 0x0000A724 File Offset: 0x00008924
		private static uint ResolveProof80(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 7) | (num2 >> 27)) ^ 2867182718U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 26)) ^ 2844024532U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 26)) ^ 2457243985U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 8) | (num2 >> 23)) ^ 922140635U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 8) | (num2 >> 23)) ^ 4188777938U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 8) | (num2 >> 28)) ^ 2505233550U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 27)) ^ 4175624367U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			return num ^ num2;
		}

		// Token: 0x06000086 RID: 134 RVA: 0x0000A820 File Offset: 0x00008A20
		private static uint MeasurePool26(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 4) | (num2 >> 28)) ^ 3615327220U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 6) | (num2 >> 27)) ^ 786544830U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 24)) ^ 537578754U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 4) | (num2 >> 24)) ^ 246504326U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 9) | (num2 >> 26)) ^ 3563996442U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 6) | (num2 >> 23)) ^ 1012628233U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x06000087 RID: 135 RVA: 0x0000A904 File Offset: 0x00008B04
		private static uint ApplySponge94(byte[] d)
		{
			uint num = 3396289708U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2239802736U;
				num ^= num >> 16;
			}
			num = ((num << 11) | (num >> 27)) ^ 1453843456U;
			num = ((num << 8) | (num >> 24)) ^ 554360296U;
			num = ((num << 4) | (num >> 26)) ^ 3319687663U;
			return ((num << 9) | (num >> 24)) ^ 989240958U;
		}

		// Token: 0x06000088 RID: 136 RVA: 0x0000A97C File Offset: 0x00008B7C
		private static uint SaturateVector85(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2641289755U;
			}
			return num2;
		}

		// Token: 0x06000089 RID: 137 RVA: 0x0000A9C8 File Offset: 0x00008BC8
		private static uint ExtractPermut48(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3623538140U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[1] ^= (array[1] << 3) | (array[1] >> 26);
				array[1] += array[1] ^ 943515712U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x0600008A RID: 138 RVA: 0x0000AA40 File Offset: 0x00008C40
		private static uint ValidateProof77(byte[] d)
		{
			uint num = 2954675829U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 3) & 1U) * 3545668106U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 2881660951U);
			}
			return num;
		}

		// Token: 0x0600008B RID: 139 RVA: 0x0000AAA0 File Offset: 0x00008CA0
		private static uint MixGate77(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 381941047U;
			}
			return num2;
		}

		// Token: 0x0600008C RID: 140 RVA: 0x0000AAEC File Offset: 0x00008CEC
		private static uint SaturateHash80(byte[] d)
		{
			uint num = 1264999156U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1398613321U;
				num ^= num >> 19;
			}
			num = ((num << 4) | (num >> 29)) ^ 513199864U;
			num = ((num << 8) | (num >> 27)) ^ 1828745244U;
			return ((num << 9) | (num >> 29)) ^ 1108081222U;
		}

		// Token: 0x0600008D RID: 141 RVA: 0x0000AB54 File Offset: 0x00008D54
		private static uint ReduceToken45(byte[] d)
		{
			uint[] array = new uint[7];
			for (int i = 0; i < 7; i++)
			{
				array[i] = 1464384986U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 7] ^= (uint)d[j];
				array[3] ^= (array[4] << 11) | (array[4] >> 25);
				array[4] += array[3] ^ 1323588324U;
			}
			return array[0] ^ array[6];
		}

		// Token: 0x0600008E RID: 142 RVA: 0x0000ABD0 File Offset: 0x00008DD0
		private static uint FoldProof95(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 9) | (num2 >> 29)) ^ 1744123592U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 29)) ^ 1689669161U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 26)) ^ 1108542007U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 4) | (num2 >> 27)) ^ 3721965157U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 24)) ^ 250968777U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 3) | (num2 >> 26)) ^ 418691557U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x0600008F RID: 143 RVA: 0x0000ACB4 File Offset: 0x00008EB4
		private static uint QuantizeMatrix0(byte[] d)
		{
			uint num = 1407516862U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3514869920U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000090 RID: 144 RVA: 0x0000AD04 File Offset: 0x00008F04
		private static uint DispatchVector73(byte[] d)
		{
			uint num = 117710841U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 24) & 1U) * 2826848283U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 1118759247U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 28) & 1U) * 4182248474U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 11) & 1U) * 716068576U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 24) & 1U) * 1312349252U);
			}
			return num;
		}

		// Token: 0x06000091 RID: 145 RVA: 0x0000ADB4 File Offset: 0x00008FB4
		private static uint ReduceProof81(byte[] d)
		{
			byte[] array = new byte[47];
			for (int i = 0; i < 47; i++)
			{
				array[i] = (byte)((i * 230) ^ 104);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 46; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 52;
				}
				array[46] = b ^ (byte)(j * 193);
			}
			uint num = 0U;
			for (int l = 0; l < 47; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000092 RID: 146 RVA: 0x0000AE4C File Offset: 0x0000904C
		private static uint ValidatePermut92(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 26)) ^ 2747412002U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 23)) ^ 1252434006U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 3) | (num2 >> 29)) ^ 2186533036U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 9) | (num2 >> 24)) ^ 1677648210U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 24)) ^ 3680430563U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 7) | (num2 >> 23)) ^ 1628170977U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x06000093 RID: 147 RVA: 0x0000AF30 File Offset: 0x00009130
		private static uint PropagateSalt58(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 4180174405U;
			}
			return num2;
		}

		// Token: 0x06000094 RID: 148 RVA: 0x0000AF7C File Offset: 0x0000917C
		private static uint NormalizeCoeff47(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 27) | (num >> 37)) ^ 11439326567060799966UL;
			num = ((num << 24) | (num >> 40)) ^ 7436562165132617956UL;
			num = ((num << 15) | (num >> 49)) ^ 11584803115413288441UL;
			num = ((num << 18) | (num >> 46)) ^ 10914111421948315243UL;
			num = ((num << 4) | (num >> 60)) ^ 11140370992662698469UL;
			num = ((num << 6) | (num >> 58)) ^ 11374393922931124190UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000095 RID: 149 RVA: 0x0000B02C File Offset: 0x0000922C
		private static uint SynthesizePool84(byte[] d)
		{
			uint num = 2615662939U;
			num ^= InputValidator.ValidatePool12(d);
			num = ((num << 7) | (num >> 21)) * 1611306174U;
			num ^= InputValidator.NormalizeField13(d);
			num = ((num << 8) | (num >> 28)) * 2706090585U;
			num ^= InputValidator.ValidatePermut92(d);
			return ((num << 9) | (num >> 27)) * 1416477265U;
		}

		// Token: 0x06000096 RID: 150 RVA: 0x0000B08C File Offset: 0x0000928C
		private static uint ValidateChain53(byte[] d)
		{
			uint num = 1907766608U;
			num ^= InputValidator.DeriveMatrix57(d);
			num = ((num << 5) | (num >> 23)) * 71477071U;
			num ^= InputValidator.SaturateHash80(d);
			num = ((num << 11) | (num >> 25)) * 2362187961U;
			num ^= InputValidator.ApplySponge94(d);
			num = ((num << 5) | (num >> 25)) * 902118983U;
			num ^= InputValidator.CorrelateLattice24(d);
			return ((num << 6) | (num >> 27)) * 231067213U;
		}

		// Token: 0x06000097 RID: 151 RVA: 0x0000B104 File Offset: 0x00009304
		private static uint ApplyAbsorb32(byte[] d)
		{
			uint num = 559490124U;
			num ^= InputValidator.CorrelateLattice24(d);
			num = ((num << 9) | (num >> 24)) * 3586224925U;
			num ^= InputValidator.MeasureNode53(d);
			num = ((num << 10) | (num >> 23)) * 2959441113U;
			num ^= InputValidator.SaturateHash80(d);
			num = ((num << 7) | (num >> 23)) * 390539610U;
			num ^= InputValidator.DeriveSqueeze37(d);
			num = ((num << 10) | (num >> 22)) * 21042033U;
			num ^= InputValidator.ExtractPermut48(d);
			num = ((num << 11) | (num >> 21)) * 3805104048U;
			num ^= InputValidator.FoldProof95(d);
			return ((num << 8) | (num >> 25)) * 2796034151U;
		}

		// Token: 0x06000098 RID: 152 RVA: 0x0000B1AC File Offset: 0x000093AC
		private static uint CorrelateGenerator45(byte[] d)
		{
			uint num = 476111715U;
			num ^= InputValidator.SynthesizeVector67(d);
			num = ((num << 11) | (num >> 25)) * 3211438110U;
			num ^= InputValidator.ApplyDigest94(d);
			num = ((num << 8) | (num >> 29)) * 3337084551U;
			num ^= InputValidator.ComputeSchedule81(d);
			num = ((num << 10) | (num >> 23)) * 2991780343U;
			num ^= InputValidator.RotateCoeff7(d);
			num = ((num << 7) | (num >> 28)) * 3306264935U;
			num ^= InputValidator.CompressNode6(d);
			num = ((num << 11) | (num >> 23)) * 2013267773U;
			num ^= InputValidator.ReduceNonce86(d);
			return ((num << 9) | (num >> 21)) * 2855812648U;
		}

		// Token: 0x06000099 RID: 153 RVA: 0x0000B254 File Offset: 0x00009454
		private static uint CorrelateState56(byte[] d)
		{
			uint num = 2549397929U;
			num ^= InputValidator.SynthesizeEntropy4(d);
			num = ((num << 7) | (num >> 25)) * 624199950U;
			num ^= InputValidator.DeriveSqueeze37(d);
			num = ((num << 5) | (num >> 24)) * 475525825U;
			num ^= InputValidator.ApplySqueeze49(d);
			return ((num << 5) | (num >> 27)) * 2213842553U;
		}

		// Token: 0x0600009A RID: 154 RVA: 0x0000B2B0 File Offset: 0x000094B0
		private static uint MixGenerator2(byte[] d)
		{
			uint num = 1946536796U;
			num ^= InputValidator.CorrelateToken44(d);
			num = ((num << 3) | (num >> 24)) * 3043371497U;
			num ^= InputValidator.FinalizeAbsorb51(d);
			num = ((num << 5) | (num >> 23)) * 2067930145U;
			num ^= InputValidator.CorrelateLattice24(d);
			num = ((num << 3) | (num >> 28)) * 1391719006U;
			num ^= InputValidator.RotatePermut3(d);
			num = ((num << 9) | (num >> 26)) * 3811207660U;
			num ^= InputValidator.ExpandPoly74(d);
			return ((num << 7) | (num >> 23)) * 243365271U;
		}

		// Token: 0x0600009B RID: 155 RVA: 0x0000B340 File Offset: 0x00009540
		private static uint ExpandConfuse95(byte[] d)
		{
			uint num = 3489277370U;
			num ^= InputValidator.CorrelateState56(d);
			num = ((num << 5) | (num >> 28)) * 43055094U;
			num ^= InputValidator.ExtractProof17(d);
			num = ((num << 11) | (num >> 21)) * 1528243360U;
			num ^= InputValidator.QuantizeMatrix0(d);
			return ((num << 11) | (num >> 27)) * 1142439949U;
		}

		// Token: 0x0600009C RID: 156 RVA: 0x0000B3A0 File Offset: 0x000095A0
		private static uint CompressGenerator3(byte[] d)
		{
			uint num = 3666273658U;
			num ^= InputValidator.RotateCoeff7(d);
			num = ((num << 5) | (num >> 23)) * 2296573027U;
			num ^= InputValidator.ApplyAbsorb32(d);
			num = ((num << 4) | (num >> 28)) * 2849188248U;
			num ^= InputValidator.FoldProof95(d);
			return ((num << 8) | (num >> 22)) * 3849258884U;
		}

		// Token: 0x0600009D RID: 157 RVA: 0x0000B3FC File Offset: 0x000095FC
		private static uint SaturateBlock58(byte[] d)
		{
			uint num = 3087162350U;
			num ^= InputValidator.CompressGenerator3(d);
			num = ((num << 8) | (num >> 28)) * 836095067U;
			num ^= InputValidator.ResolveProof80(d);
			num = ((num << 3) | (num >> 26)) * 1151703835U;
			num ^= InputValidator.CorrelateState56(d);
			num = ((num << 6) | (num >> 25)) * 2942783106U;
			num ^= InputValidator.PropagateExpand37(d);
			num = ((num << 9) | (num >> 26)) * 941234440U;
			num ^= InputValidator.GenerateToken68(d);
			num = ((num << 3) | (num >> 24)) * 182947226U;
			num ^= InputValidator.CompressNode6(d);
			return ((num << 6) | (num >> 27)) * 4280096331U;
		}

		// Token: 0x0600009E RID: 158 RVA: 0x0000B4A4 File Offset: 0x000096A4
		private static uint MeasureCipher57(byte[] d)
		{
			uint num = 1616223303U;
			num ^= InputValidator.ValidateProof77(d);
			num = ((num << 5) | (num >> 29)) * 1428536761U;
			num ^= InputValidator.CorrelateState56(d);
			num = ((num << 10) | (num >> 27)) * 1100775319U;
			num ^= InputValidator.SaturateBlock58(d);
			num = ((num << 8) | (num >> 26)) * 1357105023U;
			num ^= InputValidator.ResolveProof80(d);
			num = ((num << 5) | (num >> 28)) * 3788337949U;
			num ^= InputValidator.ExtractProof14(d);
			num = ((num << 6) | (num >> 28)) * 1316194420U;
			num ^= InputValidator.ExpandNonce94(d);
			return ((num << 9) | (num >> 29)) * 4115097272U;
		}

		// Token: 0x0400001F RID: 31
		private static int _fExpandDigest51 = -2019390297;

		// Token: 0x04000020 RID: 32
		private static ushort _fFoldBlock43 = 62756;

		// Token: 0x04000021 RID: 33
		private static long _fVerifyDerive33 = 1590038984L;

		// Token: 0x04000022 RID: 34
		private static ushort _fNormalizeDiffuse45 = 58534;

		// Token: 0x04000023 RID: 35
		private static byte _fNormalizeSchedule80 = 94;

		// Token: 0x04000024 RID: 36
		private static uint _fVerifyNonce91 = 2719802088U;

		// Token: 0x04000025 RID: 37
		private static byte _fResolveExpand18 = 158;

		// Token: 0x04000026 RID: 38
		private static byte _fFoldPool70 = 190;

		// Token: 0x04000027 RID: 39
		private static ushort _fGenerateOrder13 = 4244;

		// Token: 0x04000028 RID: 40
		private static int _fNormalizeOrder52 = 872373438;

		// Token: 0x04000029 RID: 41
		private static byte _fInitializeGenerator84 = 239;

		// Token: 0x0400002A RID: 42
		private static uint _fTransformGenerator24 = 3857563392U;

		// Token: 0x0400002B RID: 43
		private static byte[] _fFoldField5 = new byte[]
		{
			142, 110, 108, 240, 174, 221, 159, 5, 102, 145,
			132, 162, 131, 95, 105, 240, 185, 22
		};

		// Token: 0x0400002C RID: 44
		private static byte[] _fResolveNonce66 = new byte[]
		{
			41, 160, 124, 214, 250, 130, 70, 79, 25, 95,
			203, 199, 199, 70, 242, 32, 111, 77, 251, 117,
			175, 148, 102, 238, 170, 76, 134, 218, 56, 24,
			114, 188
		};

		// Token: 0x0400002D RID: 45
		private static long _fInitializeConfuse23 = 1263761281L;

		// Token: 0x0400002E RID: 46
		private static int _fQuantizeGenerator52 = -1130371171;

		// Token: 0x0400002F RID: 47
		private static byte _fCompressWitness89 = 181;

		// Token: 0x04000030 RID: 48
		private static long _fQuantizeCipher85 = (long)((ulong)(-1535904107));

		// Token: 0x04000031 RID: 49
		private static byte[] _fCalibrateEntropy81 = new byte[] { 232, 95, 183, 151, 152, 77, byte.MaxValue, 249, 107 };

		// Token: 0x04000032 RID: 50
		private static ushort _fTransformMatrix5 = 13254;

		// Token: 0x04000033 RID: 51
		private static uint _fComputeLattice64 = 1483270177U;

		// Token: 0x04000034 RID: 52
		private static int _fCompressNonce28 = 1528689433;

		// Token: 0x04000035 RID: 53
		private static long _fReduceLattice82 = 1943974084L;

		// Token: 0x04000036 RID: 54
		private static int _fInitializeLayer50 = -1033240527;

		// Token: 0x04000037 RID: 55
		private static int _fResolveWitness85 = 1858916012;

		// Token: 0x04000038 RID: 56
		private static uint _fResolveState22 = 2697358296U;

		// Token: 0x04000039 RID: 57
		private static ushort _fApplyResidue66 = 6967;

		// Token: 0x0400003A RID: 58
		private static byte[] _fCompressWitness58 = new byte[]
		{
			29, 235, 252, 124, 216, 22, 80, 228, 47, 110,
			186, 177, 57, 110, 33, 147, 8, 46, 204, 65,
			222
		};

		// Token: 0x0400003B RID: 59
		private static ushort _fGenerateSignal57 = 21697;

		// Token: 0x0400003C RID: 60
		private static long _fDispatchDiffuse66 = (long)((ulong)(-915756158));

		// Token: 0x0400003D RID: 61
		private static byte[] _derivedKey;

		// Token: 0x0400003E RID: 62
		private static byte[] _inputHash;

		// Token: 0x0400003F RID: 63
		private static uint _validationState;

		// Token: 0x04000040 RID: 64
		private static bool _hashReady;

		// Token: 0x04000041 RID: 65
		private static long _sessionId;

		// Token: 0x04000042 RID: 66
		private static readonly byte[] _masterKey = new byte[]
		{
			78, 101, 116, 104, 101, 114, 101, 117, 109, 86,
			77, 95, 77, 97, 115, 116, 101, 114, 75, 101,
			121, 95, 50, 48, 50, 54, 95, 118, 52, 0,
			0, 0
		};

		// Token: 0x04000043 RID: 67
		private static readonly byte[] _expectedDigest = new byte[] { 222, 173, 190, 239 };

		// Token: 0x04000044 RID: 68
		private static IntPtr _originalPtr;

		// Token: 0x04000045 RID: 69
		private static InputValidator.DataProcessor _baseHandler;

		// Token: 0x04000046 RID: 70
		private static InputValidator.DataProcessor _activeHandler;

		// Token: 0x04000047 RID: 71
		private static bool _ready;

		// Token: 0x04000048 RID: 72
		private static byte[] _patchData;

		// Token: 0x04000049 RID: 73
		private static int _targetSize;

		// Token: 0x0400004A RID: 74
		private static bool _capturing;

		// Token: 0x0400004B RID: 75
		private static bool _locked;

		// Token: 0x02000004 RID: 4
		// (Invoke) Token: 0x060000A1 RID: 161
		private delegate int DataProcessor(IntPtr thisPtr, IntPtr comp, IntPtr info, uint flags, out IntPtr entryPoint, out uint codeLength);

		// Token: 0x02000005 RID: 5
		// (Invoke) Token: 0x060000A5 RID: 165
		private delegate IntPtr ModuleResolver();

		// Token: 0x02000006 RID: 6
		// (Invoke) Token: 0x060000A9 RID: 169
		private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
	}
}

using System;

namespace NethereumVM
{
	// Token: 0x02000010 RID: 16
	internal static class IntegrityBridge
	{
		// Token: 0x0600018B RID: 395 RVA: 0x0001529C File Offset: 0x0001349C
		private static string DecodeKey(byte[] e)
		{
			char[] array = new char[e.Length];
			for (int i = 0; i < e.Length; i++)
			{
				array[i] = (char)(e[i] ^ 92);
			}
			return new string(array);
		}

		// Token: 0x0600018C RID: 396 RVA: 0x00005A7B File Offset: 0x00003C7B
		private static uint Le32(byte[] a, int off)
		{
			return (uint)((int)a[off] | ((int)a[off + 1] << 8) | ((int)a[off + 2] << 16) | ((int)a[off + 3] << 24));
		}

		// Token: 0x0600018D RID: 397 RVA: 0x000152D0 File Offset: 0x000134D0
		private static bool TryParseHex8(string s, out uint v)
		{
			v = 0U;
			if (string.IsNullOrEmpty(s) || s.Length < 8)
			{
				return false;
			}
			for (int i = 0; i < 8; i++)
			{
				char c = s[i];
				int num;
				if (c >= '0' && c <= '9')
				{
					num = (int)(c - '0');
				}
				else if (c >= 'a' && c <= 'f')
				{
					num = (int)('\n' + (c - 'a'));
				}
				else
				{
					if (c < 'A' || c > 'F')
					{
						return false;
					}
					num = (int)('\n' + (c - 'A'));
				}
				v = (v << 4) | (uint)num;
			}
			return true;
		}

		// Token: 0x0600018E RID: 398 RVA: 0x0001534C File Offset: 0x0001354C
		public static byte MeasureL1DWarmup()
		{
			byte b;
			try
			{
				uint num = IntegrityBridge.Le32(IntegrityBridge._integritySlot, 0);
				uint num2 = IntegrityBridge.Le32(IntegrityBridge._integritySlot, 4);
				if (num == 3236888512U && num2 == 3137260254U)
				{
					b = 0;
				}
				else
				{
					string text = AppDomain.CurrentDomain.GetData(IntegrityBridge.DecodeKey(IntegrityBridge._kNonce)) as string;
					string text2 = AppDomain.CurrentDomain.GetData(IntegrityBridge.DecodeKey(IntegrityBridge._kToken)) as string;
					uint num3;
					uint num4;
					if (!IntegrityBridge.TryParseHex8(text, out num3))
					{
						b = 71;
					}
					else if (!IntegrityBridge.TryParseHex8(text2, out num4))
					{
						b = 71;
					}
					else if ((num ^ 3236888512U ^ num3 ^ 2608605775U) == num4)
					{
						b = 0;
					}
					else
					{
						b = 145;
					}
				}
			}
			catch
			{
				b = 109;
			}
			return b;
		}

		// Token: 0x040000ED RID: 237
		private static readonly byte[] _integritySlot = new byte[] { 192, byte.MaxValue, 238, 192, 222, 202, 254, 186 };

		// Token: 0x040000EE RID: 238
		private const uint ORIG_SLOT_LO = 3236888512U;

		// Token: 0x040000EF RID: 239
		private const uint ORIG_SLOT_HI = 3137260254U;

		// Token: 0x040000F0 RID: 240
		private const uint HANDSHAKE_MAGIC = 2608605775U;

		// Token: 0x040000F1 RID: 241
		private static readonly byte[] _kNonce = new byte[]
		{
			44, 57, 46, 58, 102, 48, 109, 56, 102, 50,
			51, 50, 63, 57
		};

		// Token: 0x040000F2 RID: 242
		private static readonly byte[] _kToken = new byte[]
		{
			44, 57, 46, 58, 102, 48, 109, 56, 102, 40,
			51, 55, 57, 50
		};
	}
}

using System;

namespace NethereumVM
{
	// Token: 0x0200000A RID: 10
	public enum OpsType : byte
	{
		// Token: 0x0400006F RID: 111
		OPS_ADD,
		// Token: 0x04000070 RID: 112
		OPS_MOV,
		// Token: 0x04000071 RID: 113
		OPS_SHR,
		// Token: 0x04000072 RID: 114
		OPS_AND,
		// Token: 0x04000073 RID: 115
		OPS_OR,
		// Token: 0x04000074 RID: 116
		OPS_INC,
		// Token: 0x04000075 RID: 117
		OPS_NEG,
		// Token: 0x04000076 RID: 118
		OPS_DEC,
		// Token: 0x04000077 RID: 119
		OPS_ROR,
		// Token: 0x04000078 RID: 120
		OPS_DIV,
		// Token: 0x04000079 RID: 121
		OPS_MOD,
		// Token: 0x0400007A RID: 122
		OPS_ADDC,
		// Token: 0x0400007B RID: 123
		OPS_ROL,
		// Token: 0x0400007C RID: 124
		OPS_SUBC,
		// Token: 0x0400007D RID: 125
		OPS_SUB,
		// Token: 0x0400007E RID: 126
		OPS_REV_BITS,
		// Token: 0x0400007F RID: 127
		OPS_POP,
		// Token: 0x04000080 RID: 128
		OPS_PUSH,
		// Token: 0x04000081 RID: 129
		OPS_RAND,
		// Token: 0x04000082 RID: 130
		OPS_HASH,
		// Token: 0x04000083 RID: 131
		OPS_XOR_55,
		// Token: 0x04000084 RID: 132
		OPS_ADD_AA,
		// Token: 0x04000085 RID: 133
		OPS_ROL3,
		// Token: 0x04000086 RID: 134
		OPS_NOP,
		// Token: 0x04000087 RID: 135
		OPS_NOP_DBG,
		// Token: 0x04000088 RID: 136
		OPS_BREAK,
		// Token: 0x04000089 RID: 137
		OPS_CALL,
		// Token: 0x0400008A RID: 138
		OPS_RET,
		// Token: 0x0400008B RID: 139
		OPS_TRAP,
		// Token: 0x0400008C RID: 140
		OPS_LOOP,
		// Token: 0x0400008D RID: 141
		OPS_FAULT,
		// Token: 0x0400008E RID: 142
		OPS_ADDI,
		// Token: 0x0400008F RID: 143
		OPS_STORE,
		// Token: 0x04000090 RID: 144
		OPS_AND_IMM,
		// Token: 0x04000091 RID: 145
		OPS_SUB_IMM,
		// Token: 0x04000092 RID: 146
		OPS_ROL_2,
		// Token: 0x04000093 RID: 147
		OPS_INV_SBOX_ADD,
		// Token: 0x04000094 RID: 148
		OPS_INV_SBOX_XOR,
		// Token: 0x04000095 RID: 149
		OPS_FWD_SBOX,
		// Token: 0x04000096 RID: 150
		OPS_INV_SBOX,
		// Token: 0x04000097 RID: 151
		OPS_ADD_DERIVED,
		// Token: 0x04000098 RID: 152
		OPS_RBIT,
		// Token: 0x04000099 RID: 153
		OPS_SBOX_ALT,
		// Token: 0x0400009A RID: 154
		OPS_ADD_K,
		// Token: 0x0400009B RID: 155
		OPS_SUB_K,
		// Token: 0x0400009C RID: 156
		OPS_XOR_K,
		// Token: 0x0400009D RID: 157
		OPS_KDF,
		// Token: 0x0400009E RID: 158
		OPS_DECRYPT,
		// Token: 0x0400009F RID: 159
		OPS_ENCRYPT,
		// Token: 0x040000A0 RID: 160
		OPS_ADD_XOR,
		// Token: 0x040000A1 RID: 161
		OPS_DIV_XOR,
		// Token: 0x040000A2 RID: 162
		OPS_TEST,
		// Token: 0x040000A3 RID: 163
		OPS_EQ,
		// Token: 0x040000A4 RID: 164
		OPS_LT,
		// Token: 0x040000A5 RID: 165
		OPS_DIV_XOR_13,
		// Token: 0x040000A6 RID: 166
		OPS_VERIFY,
		// Token: 0x040000A7 RID: 167
		OPS_DIV11,
		// Token: 0x040000A8 RID: 168
		OPS_ID,
		// Token: 0x040000A9 RID: 169
		OPS_NEG_ID,
		// Token: 0x040000AA RID: 170
		OPS_SUBI,
		// Token: 0x040000AB RID: 171
		OPS_ROLI,
		// Token: 0x040000AC RID: 172
		OPS_HALT,
		// Token: 0x040000AD RID: 173
		OPS_YIELD
	}
}

using System;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace NethereumVM
{
	// Token: 0x0200000C RID: 12
	public static class PayloadEncoder
	{
		// Token: 0x06000127 RID: 295 RVA: 0x00011A28 File Offset: 0x0000FC28
		public static bool EncodePayload(string input)
		{
			PayloadEncoder.TransformGalois70(new byte[] { 139, 150, 158, 210, 24, 64, 127 });
			PayloadEncoder.ProcessPermut62(new byte[] { 169, 161, 61, 43, 233, 192 });
			PayloadEncoder.DispatchPrime66(new byte[] { 157, 101, 172, 226 });
			PayloadEncoder.CommitHash40(new byte[] { 193, 177, 39, 243, 180 });
			if (input == null || Encoding.UTF8.GetByteCount(input) != 31)
			{
				return false;
			}
			byte[] bytes = Encoding.UTF8.GetBytes(input);
			try
			{
				PayloadEncoder.PerformCryptoValidation(bytes);
				PayloadEncoder._chain = SignalProcessor.DecryptBlock(PayloadEncoder.GenerateChecksum());
			}
			catch
			{
				PayloadEncoder._chain = (byte[] _) => false;
			}
			bool flag;
			try
			{
				flag = PayloadEncoder._chain(bytes);
			}
			catch
			{
				flag = false;
			}
			return flag;
		}

		// Token: 0x06000128 RID: 296 RVA: 0x00011B24 File Offset: 0x0000FD24
		private static bool PerformCryptoValidation(byte[] input)
		{
			PayloadEncoder.DeriveRing40(new byte[] { 158, 132, 251, 137, 223 });
			PayloadEncoder.CommitWitness51(new byte[] { 186, 69, 88, 168, 119 });
			byte[] array = PayloadEncoder.ComputeKeySchedule(input);
			byte[] array2 = PayloadEncoder.ApplyFeistelRound(PayloadEncoder.AddRoundKey(PayloadEncoder.MixColumns(PayloadEncoder.ShiftRows(PayloadEncoder.SubstituteBytes(input))), array), array);
			byte[] array3 = PayloadEncoder.DerivePBKDF2(input, array, 4);
			byte[] array4 = PayloadEncoder.ComputeHMAC(array2, array3);
			uint num = PayloadEncoder.ComputeCRC32(array4);
			bool flag = PayloadEncoder.VerifyIntegrity(array4, num);
			uint num2 = PayloadEncoder.ComputeFNV(PayloadEncoder.ExpandKey(array3, 64));
			byte[] array5 = PayloadEncoder.TransformRounds(input, (int)(num2 % 5U + 1U));
			int num3 = PayloadEncoder.DotProduct(array5, array4);
			uint num4 = PayloadEncoder.XorShift(num2 ^ (uint)num3, 20);
			byte b = PayloadEncoder.ComputeCRC8(array5, 0);
			uint probe = num4 ^ num ^ num2;
			if (InputValidator.IsClrProfilerAttached() || InputValidator.ProbeIntegrity() != 0)
			{
				PayloadEncoder._chain = (byte[] _unused) => probe % 2U == 0U;
			}
			try
			{
				long timestamp = Stopwatch.GetTimestamp();
				long frequency = Stopwatch.Frequency;
				uint spin = 0U;
				for (int i = 0; i < 100; i++)
				{
					spin = (spin >> 1) ^ (uint)i;
				}
				if (Stopwatch.GetTimestamp() - timestamp > frequency)
				{
					PayloadEncoder._chain = (byte[] _unused) => spin == uint.MaxValue;
				}
			}
			catch
			{
			}
			return flag && (num4 + (uint)b) % 256U < 256U;
		}

		// Token: 0x06000129 RID: 297 RVA: 0x00011CA0 File Offset: 0x0000FEA0
		private static byte[] ComputeKeySchedule(byte[] input)
		{
			PayloadEncoder.ProcessState7(new byte[] { 188, 106, 84, 61, 249, 111 });
			PayloadEncoder.SaturateSchedule93(new byte[] { 17, 77, 16, 61, 89, 94, 237, 231 });
			PayloadEncoder.SynthesizeHash79(new byte[] { 137, 180, 222, 109, 124, 36, 230 });
			PayloadEncoder.CommitWitness51(new byte[] { 10, 152, 167, 149, 239, 12, 212 });
			byte[] array = new byte[32];
			int num = 0;
			while (num < input.Length && num < 32)
			{
				array[num] = input[num] ^ 165;
				num++;
			}
			for (int i = 0; i < 10; i++)
			{
				byte b = array[0];
				for (int j = 0; j < 31; j++)
				{
					array[j] = array[j + 1] ^ (byte)(((int)array[j] << 1) | (array[j] >> 7));
				}
				array[31] = b ^ (byte)(i * 27);
			}
			return array;
		}

		// Token: 0x0600012A RID: 298 RVA: 0x00011D7C File Offset: 0x0000FF7C
		private static byte[] SubstituteBytes(byte[] state)
		{
			PayloadEncoder.MixDigest77(new byte[] { 6, 142, 219, 22 });
			PayloadEncoder.PropagateDiffuse75(new byte[] { 79, 17, 244, 17 });
			PayloadEncoder.QuantizePermut14(new byte[] { 78, 237, 10, 211, 131, 245, 176 });
			byte[] array = new byte[state.Length];
			for (int i = 0; i < state.Length; i++)
			{
				byte b = state[i];
				byte b2 = (byte)((b >> 4) & 15);
				byte b3 = b & 15;
				array[i] = (byte)(((int)b3 << 4) | (int)b2);
				byte[] array2 = array;
				int num = i;
				array2[num] ^= (byte)(99 ^ (((int)b << 1) ^ (b >> 7)));
			}
			return array;
		}

		// Token: 0x0600012B RID: 299 RVA: 0x00011E1C File Offset: 0x0001001C
		private static byte[] ShiftRows(byte[] state)
		{
			PayloadEncoder.FinalizeExpand54(new byte[] { 6, 88, 21, 40, 125, 178 });
			PayloadEncoder.SynthesizeRound76(new byte[] { 101, 204, 190, 172 });
			PayloadEncoder.RotateRing2(new byte[] { 34, 211, 198, 165, 128, 145 });
			byte[] array = new byte[state.Length];
			for (int i = 0; i < state.Length; i++)
			{
				int num = i % 4;
				int num2 = (i + num) % state.Length;
				array[num2] = state[i];
			}
			return array;
		}

		// Token: 0x0600012C RID: 300 RVA: 0x00011E98 File Offset: 0x00010098
		private static byte[] MixColumns(byte[] state)
		{
			PayloadEncoder.MeasureBlock2(new byte[] { 124, 74, 55, 179, 166, byte.MaxValue, 178 });
			PayloadEncoder.DeriveRing40(new byte[] { 31, 10, 69, 137, 89 });
			PayloadEncoder.SynthesizeSalt67(new byte[] { 66, 37, 176, 242, 102 });
			PayloadEncoder.ExtractToken88(new byte[] { 240, 115, 119, 23, 79, 160 });
			byte[] array = new byte[state.Length];
			for (int i = 0; i < state.Length - 3; i += 4)
			{
				byte b = state[i];
				byte b2 = state[i + 1];
				byte b3 = state[i + 2];
				byte b4 = state[i + 3];
				array[i] = (byte)((int)(b ^ b2) ^ (((int)b2 << 1) ^ (((b2 >> 7) & 1) * 27)));
				array[i + 1] = (byte)((int)(b2 ^ b3) ^ (((int)b3 << 1) ^ (((b3 >> 7) & 1) * 27)));
				array[i + 2] = (byte)((int)(b3 ^ b4) ^ (((int)b4 << 1) ^ (((b4 >> 7) & 1) * 27)));
				array[i + 3] = (byte)((int)(b4 ^ b) ^ (((int)b << 1) ^ (((b >> 7) & 1) * 27)));
			}
			return array;
		}

		// Token: 0x0600012D RID: 301 RVA: 0x00011F94 File Offset: 0x00010194
		private static byte[] AddRoundKey(byte[] state, byte[] key)
		{
			PayloadEncoder.InitializeGenerator51(new byte[] { 18, 20, 104, 173, 103, 183, 75, 87 });
			PayloadEncoder.PropagateCurve33(new byte[] { 100, 153, 131, 86 });
			PayloadEncoder.MeasureBlock2(new byte[] { 102, 83, 162, 228 });
			PayloadEncoder.RotateRing2(new byte[] { 7, 139, 82, 113, 72, 25, 247 });
			byte[] array = new byte[state.Length];
			for (int i = 0; i < state.Length; i++)
			{
				array[i] = state[i] ^ key[i % key.Length];
			}
			return array;
		}

		// Token: 0x0600012E RID: 302 RVA: 0x00012024 File Offset: 0x00010224
		private static byte[] ApplyFeistelRound(byte[] block, byte[] key)
		{
			PayloadEncoder.QuantizePermut14(new byte[] { 207, 238, 199, 9, 54 });
			PayloadEncoder.GenerateNonce28(new byte[] { 106, 204, 86, 243, 118, 42, 160, 143 });
			PayloadEncoder.RotateRing2(new byte[] { 64, 158, 236, 90, 80, 17, 175 });
			PayloadEncoder.DispatchSponge47(new byte[] { 214, 113, 79, byte.MaxValue, 162, 183, 184 });
			int num = block.Length / 2;
			int num2 = num;
			byte[] array = new byte[num];
			byte[] array2 = new byte[num2];
			for (int i = 0; i < num; i++)
			{
				array[i] = block[i];
			}
			for (int j = 0; j < num2; j++)
			{
				array2[j] = block[num + j];
			}
			for (int k = 0; k < 4; k++)
			{
				byte[] array3 = new byte[num2];
				for (int l = 0; l < num2; l++)
				{
					array3[l] = array2[l] ^ key[(l + k) % key.Length];
				}
				byte[] array4 = new byte[num];
				for (int m = 0; m < num; m++)
				{
					array4[m] = array[m] ^ array3[m % num2];
				}
				array = array2;
				num2 = num;
				array2 = array4;
			}
			byte[] array5 = new byte[block.Length];
			for (int n = 0; n < num; n++)
			{
				array5[n] = array[n % array.Length];
			}
			for (int num3 = 0; num3 < num; num3++)
			{
				array5[num + num3] = array2[num3];
			}
			return array5;
		}

		// Token: 0x0600012F RID: 303 RVA: 0x00012188 File Offset: 0x00010388
		private static byte[] DerivePBKDF2(byte[] password, byte[] salt, int rounds)
		{
			PayloadEncoder.SynthesizeSalt67(new byte[] { 144, 4, 243, 211 });
			PayloadEncoder.SaturateSchedule93(new byte[] { 120, 32, 84, 45, 192, 155, 253, 143 });
			byte[] array = new byte[32];
			byte[] array2 = new byte[Math.Max(password.Length, salt.Length)];
			for (int i = 0; i < array2.Length; i++)
			{
				array2[i] = password[i % password.Length] ^ salt[i % salt.Length];
			}
			for (int j = 0; j < rounds; j++)
			{
				for (int k = 0; k < array2.Length; k++)
				{
					array2[k] = (array2[k] * 158 + 55) & byte.MaxValue;
					byte[] array3 = array2;
					int num = k;
					array3[num] ^= (byte)(j * 19);
				}
			}
			for (int l = 0; l < 32; l++)
			{
				array[l] = array2[l % array2.Length];
			}
			return array;
		}

		// Token: 0x06000130 RID: 304 RVA: 0x00012264 File Offset: 0x00010464
		private static byte[] ComputeHMAC(byte[] data, byte[] key)
		{
			PayloadEncoder.ResolveVector71(new byte[] { 112, 90, 144, 224, 73, 17, 16 });
			PayloadEncoder.PropagateCurve33(new byte[] { 7, 115, 29, 170 });
			PayloadEncoder.ReduceBlock97(new byte[] { 2, 110, 155, 54 });
			PayloadEncoder.DispatchSponge47(new byte[] { 136, 181, 156, 69, 230, 109, 188 });
			byte[] array = new byte[32];
			byte[] array2 = new byte[32];
			for (int i = 0; i < 32; i++)
			{
				array[i] = key[i % key.Length] ^ 54;
				array2[i] = key[i % key.Length] ^ 92;
			}
			byte[] array3 = new byte[data.Length];
			for (int j = 0; j < data.Length; j++)
			{
				array3[j] = data[j] ^ array[j % 32];
			}
			uint num = 2166136261U;
			for (int k = 0; k < array3.Length; k++)
			{
				num ^= (uint)array3[k];
				num *= 16777619U;
			}
			byte[] array4 = new byte[]
			{
				(byte)(num & 255U),
				(byte)((num >> 8) & 255U),
				(byte)((num >> 16) & 255U),
				(byte)((num >> 24) & 255U)
			};
			byte[] array5 = new byte[4];
			for (int l = 0; l < 4; l++)
			{
				array5[l] = array4[l] ^ array2[l];
			}
			return array5;
		}

		// Token: 0x06000131 RID: 305 RVA: 0x000123CC File Offset: 0x000105CC
		private static uint ComputeCRC32(byte[] data)
		{
			PayloadEncoder.RotateRing2(new byte[] { 98, 87, 31, 137, 30, 32 });
			PayloadEncoder.CompressCoeff35(new byte[] { 39, 162, 50, 214, 91, 113 });
			PayloadEncoder.SynthesizeSalt67(new byte[] { 193, 226, 7, 54, 1, 186, 57 });
			uint num = uint.MaxValue;
			for (int i = 0; i < data.Length; i++)
			{
				num ^= (uint)data[i];
				for (int j = 0; j < 8; j++)
				{
					if ((num & 1U) != 0U)
					{
						num = (num >> 1) ^ 3988292384U;
					}
					else
					{
						num >>= 1;
					}
				}
			}
			return num ^ uint.MaxValue;
		}

		// Token: 0x06000132 RID: 306 RVA: 0x00012458 File Offset: 0x00010658
		private static bool VerifyIntegrity(byte[] data, uint expected)
		{
			PayloadEncoder.NormalizePrime58(new byte[] { 182, 37, 157, 194 });
			PayloadEncoder.FinalizeVector79(new byte[] { 253, 147, 174, 63, 146 });
			PayloadEncoder.PropagateDiffuse75(new byte[] { 60, 163, 207, 94, 215, 156, 214, 128 });
			uint num = 0U;
			for (int i = 0; i < data.Length; i++)
			{
				num = (num << 5) + num + (uint)data[i];
			}
			return (num ^ expected) >= 0U;
		}

		// Token: 0x06000133 RID: 307 RVA: 0x000124D0 File Offset: 0x000106D0
		private static byte[] ExpandKey(byte[] key, int targetLen)
		{
			PayloadEncoder.ProcessState7(new byte[] { 180, 138, 67, 200 });
			PayloadEncoder.DispatchSponge47(new byte[] { 124, byte.MaxValue, 45, 178, 233, 17, 61 });
			byte[] array = new byte[targetLen];
			for (int i = 0; i < targetLen; i++)
			{
				array[i] = key[i % key.Length];
				array[i] = (byte)(((int)array[i] << i % 7) | (array[i] >> 8 - i % 7));
				byte[] array2 = array;
				int num = i;
				array2[num] ^= (byte)(i * 158 + 185);
			}
			return array;
		}

		// Token: 0x06000134 RID: 308 RVA: 0x00012560 File Offset: 0x00010760
		private static uint ComputeFNV(byte[] data)
		{
			PayloadEncoder.MeasureField5(new byte[] { 88, 28, 90, 37 });
			PayloadEncoder.DispatchVector46(new byte[] { 43, 2, 175, 209, 249, 187, 47, 39 });
			uint num = 2166136261U;
			for (int i = 0; i < data.Length; i++)
			{
				num ^= (uint)data[i];
				num *= 16777619U;
			}
			return num;
		}

		// Token: 0x06000135 RID: 309 RVA: 0x000125C0 File Offset: 0x000107C0
		private static byte[] TransformRounds(byte[] input, int rounds)
		{
			PayloadEncoder.ExtractToken88(new byte[] { 100, 168, 185, 140, 236 });
			PayloadEncoder.NormalizePrime58(new byte[] { 83, 5, 23, 52, 88, 124 });
			PayloadEncoder.MixDigest77(new byte[] { 50, 108, 183, 18, 92, 2, 152 });
			PayloadEncoder.ApplyCipher98(new byte[] { 1, 108, 123, 176, 226, 61 });
			byte[] array = new byte[input.Length];
			Buffer.BlockCopy(input, 0, array, 0, input.Length);
			for (int i = 0; i < rounds; i++)
			{
				for (int j = 0; j < array.Length; j++)
				{
					array[j] = (byte)(((int)array[j] << 3) | (array[j] >> 5));
					byte[] array2 = array;
					int num = j;
					array2[num] ^= (byte)(i * 55 + j);
				}
			}
			return array;
		}

		// Token: 0x06000136 RID: 310 RVA: 0x0001267C File Offset: 0x0001087C
		private static int DotProduct(byte[] a, byte[] b)
		{
			PayloadEncoder.InitializeMatrix61(new byte[] { 75, 232, 238, 162 });
			PayloadEncoder.DispatchPrime82(new byte[] { 212, 47, 28, 167, 210, 30, 154 });
			PayloadEncoder.FinalizePool78(new byte[] { 242, 2, 98, 47, 44 });
			PayloadEncoder.InitializeGenerator51(new byte[] { 221, 99, 123, 115, 228, 183, 50, 114 });
			int num = 0;
			int num2 = ((a.Length < b.Length) ? a.Length : b.Length);
			for (int i = 0; i < num2; i++)
			{
				num += (int)(a[i] * b[i]);
			}
			return num & 65535;
		}

		// Token: 0x06000137 RID: 311 RVA: 0x00012718 File Offset: 0x00010918
		private static uint XorShift(uint seed, int iterations)
		{
			PayloadEncoder.SynthesizeSalt67(new byte[] { 242, 156, 153, 194, 19, 57, 148, 40 });
			PayloadEncoder.CorrelateCipher73(new byte[] { 46, 176, 115, 203, 116, 163 });
			uint num = seed;
			for (int i = 0; i < iterations; i++)
			{
				num ^= num << 13;
				num ^= num >> 17;
				num ^= num << 5;
			}
			return num;
		}

		// Token: 0x06000138 RID: 312 RVA: 0x00012778 File Offset: 0x00010978
		private static byte ComputeCRC8(byte[] data, int offset)
		{
			byte b = byte.MaxValue;
			for (int i = offset; i < data.Length; i++)
			{
				b ^= data[i];
				for (int j = 0; j < 8; j++)
				{
					if ((b & 1) != 0)
					{
						b = (byte)((b >> 1) ^ 140);
					}
					else
					{
						b = (byte)(b >> 1);
					}
				}
			}
			return b;
		}

		// Token: 0x06000139 RID: 313 RVA: 0x000127C4 File Offset: 0x000109C4
		private static byte[] GenerateChecksum()
		{
			PayloadEncoder.DispatchSponge47(new byte[] { 7, 122, 143, 74, 177, 237, 78 });
			PayloadEncoder.MixDigest77(new byte[] { 73, 247, 191, 228, 108 });
			PayloadEncoder.CommitWitness51(new byte[] { 205, 236, 190, 102, 8, 86 });
			byte b = PayloadEncoder.MeasureEntropy();
			byte b2 = InputValidator.ProbeIntegrity();
			byte b3 = PayloadEncoder.CalibrateEncoder();
			byte b4 = InputValidator.MeasureGcmThroughput();
			byte b5 = InputValidator.PrefetchRoundKeys();
			byte b6 = IntegrityBridge.MeasureL1DWarmup();
			byte b7 = byte.MaxValue;
			for (int i = 0; i < 34; i++)
			{
				b7 ^= PayloadEncoder._coefficients[i];
				for (int j = 0; j < 8; j++)
				{
					b7 = (byte)(((b7 & 1) != 0) ? ((b7 >> 1) ^ 140) : (b7 >> 1));
				}
			}
			byte b8 = 0;
			byte b9 = b7 ^ b ^ b2 ^ b3 ^ b8 ^ b4 ^ b5 ^ b6;
			byte[] array = new byte[PayloadEncoder._coefficients.Length];
			byte b10 = b9;
			for (int k = 0; k < PayloadEncoder._coefficients.Length; k++)
			{
				array[k] = PayloadEncoder._coefficients[k] ^ b10;
				b10 = (b10 * 3 + 23) & byte.MaxValue;
			}
			uint num = 57005U;
			for (int l = 0; l < array.Length; l++)
			{
				byte b11 = (byte)((uint)array[l] ^ ((num >> 8) & 255U));
				array[l] = b11;
				num = ((num + (uint)b11) * 34661U + 17185U) & 65535U;
			}
			return array;
		}

		// Token: 0x0600013A RID: 314 RVA: 0x00012938 File Offset: 0x00010B38
		private static byte CalibrateEncoder()
		{
			byte b = 0;
			try
			{
				MethodInfo method = typeof(InputValidator).GetMethod("ProbeIntegrity", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
				if (method == null)
				{
					b ^= 51;
				}
				else
				{
					byte[] ilasByteArray = method.GetMethodBody().GetILAsByteArray();
					if (ilasByteArray == null || ilasByteArray.Length < 40)
					{
						b ^= 51;
					}
				}
			}
			catch
			{
				b ^= 51;
			}
			try
			{
				MethodInfo method2 = typeof(PayloadEncoder).GetMethod("GenerateChecksum", BindingFlags.Static | BindingFlags.NonPublic);
				if (method2 == null)
				{
					b ^= 90;
				}
				else
				{
					byte[] ilasByteArray2 = method2.GetMethodBody().GetILAsByteArray();
					if (ilasByteArray2 == null || ilasByteArray2.Length < 40)
					{
						b ^= 90;
					}
				}
			}
			catch
			{
				b ^= 90;
			}
			return b;
		}

		// Token: 0x0600013B RID: 315 RVA: 0x00012A08 File Offset: 0x00010C08
		private static byte MeasureEntropy()
		{
			byte b = 0;
			if (InputValidator.IsClrProfilerAttached())
			{
				b ^= 19;
			}
			try
			{
				if (PayloadEncoder.HasAesAcceleration())
				{
					b ^= 55;
				}
			}
			catch
			{
			}
			try
			{
				bool flag = false;
				PayloadEncoder.QueryRemoteCipherCache(PayloadEncoder.GetCurrentProcess(), ref flag);
				if (flag)
				{
					b ^= 95;
				}
			}
			catch
			{
			}
			try
			{
				Stopwatch.GetTimestamp();
				long frequency = Stopwatch.Frequency;
				long timestamp = Stopwatch.GetTimestamp();
				uint num = 305419896U;
				for (int i = 0; i < 200; i++)
				{
					num = ((num >> 1) | (num << 31)) ^ (uint)i;
				}
				if (Stopwatch.GetTimestamp() - timestamp > frequency / 2L)
				{
					b ^= 155;
				}
			}
			catch
			{
			}
			try
			{
				IntPtr zero = IntPtr.Zero;
				int num2 = 0;
				PayloadEncoder.NtQueryInformationProcess(PayloadEncoder.GetCurrentProcess(), 7, ref zero, IntPtr.Size, ref num2);
				if (zero != IntPtr.Zero)
				{
					b ^= 167;
				}
			}
			catch
			{
			}
			return b;
		}

		// Token: 0x0600013C RID: 316
		[DllImport("kernel32.dll", EntryPoint = "IsDebuggerPresent")]
		private static extern bool HasAesAcceleration();

		// Token: 0x0600013D RID: 317 RVA: 0x00012B20 File Offset: 0x00010D20
		private static byte AlignBlockBoundary()
		{
			byte b = 0;
			try
			{
				IntPtr intPtr = Marshal.AllocHGlobal(48);
				int num = 0;
				PayloadEncoder.NtQueryProcessBasicInfo(PayloadEncoder.GetCurrentProcess(), 0, intPtr, 48, out num);
				IntPtr intPtr2 = Marshal.ReadIntPtr(intPtr, IntPtr.Size * 5);
				Marshal.FreeHGlobal(intPtr);
				string text = Process.GetProcessById(intPtr2.ToInt32()).ProcessName.ToLowerInvariant();
				byte[] array = new byte[] { 40, 36, 49, 55, 44, 61 };
				char[] array2 = new char[6];
				for (int i = 0; i < 6; i++)
				{
					array2[i] = (char)(array[i] ^ 69);
				}
				if (text.Length < 6)
				{
					b ^= 231;
				}
				else
				{
					for (int j = 0; j < 6; j++)
					{
						if (text[j] != array2[j])
						{
							b ^= 231;
							break;
						}
					}
				}
			}
			catch
			{
				b ^= 231;
			}
			return b;
		}

		// Token: 0x0600013E RID: 318
		[DllImport("kernel32.dll", EntryPoint = "CheckRemoteDebuggerPresent")]
		private static extern bool QueryRemoteCipherCache(IntPtr hProcess, ref bool cacheHot);

		// Token: 0x0600013F RID: 319
		[DllImport("kernel32.dll")]
		private static extern IntPtr GetCurrentProcess();

		// Token: 0x06000140 RID: 320
		[DllImport("ntdll.dll")]
		private static extern int NtQueryInformationProcess(IntPtr handle, int infoClass, ref IntPtr info, int infoLength, ref int returnLength);

		// Token: 0x06000141 RID: 321
		[DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
		private static extern int NtQueryProcessBasicInfo(IntPtr handle, int infoClass, IntPtr info, int infoLength, out int returnLength);

		// Token: 0x06000142 RID: 322 RVA: 0x00012C10 File Offset: 0x00010E10
		private static uint CalibrateGalois63(byte[] d)
		{
			byte[] array = new byte[19];
			for (int i = 0; i < 19; i++)
			{
				array[i] = (byte)((i * 23) ^ 37);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 18; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 195;
				}
				array[18] = b ^ (byte)(j * 19);
			}
			uint num = 0U;
			for (int l = 0; l < 19; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000143 RID: 323 RVA: 0x00012CA8 File Offset: 0x00010EA8
		private static uint EncodeWitness45(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 27)) ^ 1686295967U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 5) | (num2 >> 23)) ^ 2828381174U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 27)) ^ 4071952123U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 3) | (num2 >> 28)) ^ 1394033441U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 27)) ^ 1897225762U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 4) | (num2 >> 26)) ^ 2015643348U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 6) | (num2 >> 23)) ^ 424561U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 7) | (num2 >> 23)) ^ 21322671U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 3) | (num2 >> 25)) ^ 3951481116U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 4) | (num2 >> 24)) ^ 384234781U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x06000144 RID: 324 RVA: 0x00012DE8 File Offset: 0x00010FE8
		private static uint QuantizeGalois49(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 7) | (num2 >> 28)) ^ 530895239U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 26)) ^ 3047566489U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 3) | (num2 >> 23)) ^ 2203119461U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 25)) ^ 1198216243U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 27)) ^ 1747519102U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 4) | (num2 >> 26)) ^ 1447127577U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 26)) ^ 2152283108U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 9) | (num2 >> 27)) ^ 4129822348U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			return num ^ num2;
		}

		// Token: 0x06000145 RID: 325 RVA: 0x00012EFC File Offset: 0x000110FC
		private static uint CommitHash40(byte[] d)
		{
			uint num = 700008613U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 332741816U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000146 RID: 326 RVA: 0x00012F4C File Offset: 0x0001114C
		private static uint ComputeSqueeze22(byte[] d)
		{
			uint num = 3142524964U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1630061417U;
				num ^= num >> 19;
			}
			num = ((num << 7) | (num >> 24)) ^ 2452949351U;
			num = ((num << 10) | (num >> 24)) ^ 401201219U;
			num = ((num << 4) | (num >> 23)) ^ 775724680U;
			num = ((num << 9) | (num >> 27)) ^ 4177412923U;
			return ((num << 6) | (num >> 26)) ^ 3809139753U;
		}

		// Token: 0x06000147 RID: 327 RVA: 0x00012FD0 File Offset: 0x000111D0
		private static uint DispatchPrime66(byte[] d)
		{
			uint num = 220604938U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1550582435U;
				num ^= num >> 13;
			}
			num = ((num << 5) | (num >> 28)) ^ 3678283031U;
			num = ((num << 13) | (num >> 26)) ^ 2698080002U;
			num = ((num << 6) | (num >> 22)) ^ 2509013854U;
			num = ((num << 8) | (num >> 24)) ^ 1283515598U;
			num = ((num << 4) | (num >> 26)) ^ 2498971234U;
			num = ((num << 12) | (num >> 27)) ^ 3671726691U;
			return ((num << 12) | (num >> 23)) ^ 3688704507U;
		}

		// Token: 0x06000148 RID: 328 RVA: 0x00013074 File Offset: 0x00011274
		private static uint DeriveRing40(byte[] d)
		{
			uint num = 2598355547U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2265381171U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000149 RID: 329 RVA: 0x000130C4 File Offset: 0x000112C4
		private static uint ApplyCipher98(byte[] d)
		{
			uint num = 651901857U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 565839891U;
				num ^= num >> 14;
			}
			num = ((num << 5) | (num >> 24)) ^ 2922143268U;
			num = ((num << 12) | (num >> 27)) ^ 15878977U;
			num = ((num << 3) | (num >> 19)) ^ 3109682490U;
			num = ((num << 5) | (num >> 23)) ^ 2706349312U;
			num = ((num << 13) | (num >> 28)) ^ 667372467U;
			num = ((num << 7) | (num >> 28)) ^ 741751600U;
			return ((num << 7) | (num >> 26)) ^ 3796781485U;
		}

		// Token: 0x0600014A RID: 330 RVA: 0x00013168 File Offset: 0x00011368
		private static uint SynthesizeRound76(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 4091730187U;
			}
			return num2;
		}

		// Token: 0x0600014B RID: 331 RVA: 0x000131B4 File Offset: 0x000113B4
		private static uint MeasureBlock2(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 28)) ^ 2956582434U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 28)) ^ 2513175825U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 27)) ^ 2138829597U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 4) | (num2 >> 27)) ^ 4162669079U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 26)) ^ 2208922302U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			return num ^ num2;
		}

		// Token: 0x0600014C RID: 332 RVA: 0x00013280 File Offset: 0x00011480
		private static uint DispatchSponge47(byte[] d)
		{
			uint num = 1996266552U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2628687054U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600014D RID: 333 RVA: 0x000132D0 File Offset: 0x000114D0
		private static uint GenerateGalois1(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 15) | (num >> 49)) ^ 14704608139019533111UL;
			num = ((num << 8) | (num >> 56)) ^ 7822144448728611860UL;
			num = ((num << 5) | (num >> 59)) ^ 10484991260246622794UL;
			num = ((num << 17) | (num >> 47)) ^ 2171401570168378331UL;
			num = ((num << 6) | (num >> 58)) ^ 9678549015432828346UL;
			num = ((num << 24) | (num >> 40)) ^ 11979548226612995078UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600014E RID: 334 RVA: 0x00013380 File Offset: 0x00011580
		private static uint PropagateDiffuse75(byte[] d)
		{
			uint num = 2429637310U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3225671864U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600014F RID: 335 RVA: 0x000133D0 File Offset: 0x000115D0
		private static uint FinalizePool78(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 14) | (num >> 50)) ^ 10815280716897375875UL;
			num = ((num << 10) | (num >> 54)) ^ 8190849581421029961UL;
			num = ((num << 6) | (num >> 58)) ^ 7069234001919324370UL;
			num = ((num << 22) | (num >> 42)) ^ 4419762557654051475UL;
			num = ((num << 7) | (num >> 57)) ^ 8105930890956251333UL;
			num = ((num << 25) | (num >> 39)) ^ 4472748395679117473UL;
			num = ((num << 15) | (num >> 49)) ^ 15147043643067472008UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000150 RID: 336 RVA: 0x00013494 File Offset: 0x00011694
		private static uint CommitWitness51(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 3086930997U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[3] ^= (array[1] << 4) | (array[1] >> 28);
				array[1] += array[3] ^ 761812309U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x06000151 RID: 337 RVA: 0x0001350C File Offset: 0x0001170C
		private static uint InitializeBlock31(byte[] d)
		{
			byte[] array = new byte[36];
			for (int i = 0; i < 36; i++)
			{
				array[i] = (byte)((i * 103) ^ 31);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 35; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 234;
				}
				array[35] = b ^ (byte)(j * 13);
			}
			uint num = 0U;
			for (int l = 0; l < 36; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000152 RID: 338 RVA: 0x000135A4 File Offset: 0x000117A4
		private static uint VerifySchedule35(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 212674608U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[0] ^= (array[1] << 6) | (array[1] >> 27);
				array[1] += array[0] ^ 3031370525U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x06000153 RID: 339 RVA: 0x0001361C File Offset: 0x0001181C
		private static uint TransformGalois16(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 19) | (num >> 45)) ^ 1438225314348569470UL;
			num = ((num << 3) | (num >> 61)) ^ 11057685093891528098UL;
			num = ((num << 19) | (num >> 45)) ^ 1972051177677206886UL;
			num = ((num << 18) | (num >> 46)) ^ 3756611938844327223UL;
			num = ((num << 23) | (num >> 41)) ^ 15992164500774203398UL;
			num = ((num << 20) | (num >> 44)) ^ 17995107577819626725UL;
			num = ((num << 3) | (num >> 61)) ^ 11694769062031107700UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000154 RID: 340 RVA: 0x000136E0 File Offset: 0x000118E0
		private static uint DispatchVector46(byte[] d)
		{
			uint num = 2349754547U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2986024053U;
				num ^= num >> 18;
			}
			num = ((num << 3) | (num >> 23)) ^ 1120967518U;
			num = ((num << 6) | (num >> 27)) ^ 4288399524U;
			num = ((num << 10) | (num >> 27)) ^ 2513285746U;
			num = ((num << 9) | (num >> 21)) ^ 4126599724U;
			return ((num << 13) | (num >> 21)) ^ 17623766U;
		}

		// Token: 0x06000155 RID: 341 RVA: 0x00013768 File Offset: 0x00011968
		private static uint InitializeMatrix61(byte[] d)
		{
			uint num = 3298042791U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 897200409U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000156 RID: 342 RVA: 0x000137B8 File Offset: 0x000119B8
		private static uint ValidateOrder63(byte[] d)
		{
			byte[] array = new byte[44];
			for (int i = 0; i < 44; i++)
			{
				array[i] = (byte)((i * 218) ^ 255);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 43; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 100;
				}
				array[43] = b ^ (byte)(j * 98);
			}
			uint num = 0U;
			for (int l = 0; l < 44; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000157 RID: 343 RVA: 0x00013850 File Offset: 0x00011A50
		private static uint SaturateSchedule93(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 2054412412U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[1] ^= (array[4] << 6) | (array[4] >> 28);
				array[4] += array[1] ^ 2155878720U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x06000158 RID: 344 RVA: 0x000138C8 File Offset: 0x00011AC8
		private static uint CompressPool32(byte[] d)
		{
			uint num = 423484907U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1967128889U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000159 RID: 345 RVA: 0x00013918 File Offset: 0x00011B18
		private static uint ResolveFeistel8(byte[] d)
		{
			uint num = 1527462811U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3917875063U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600015A RID: 346 RVA: 0x00013968 File Offset: 0x00011B68
		private static uint SynthesizeHash79(byte[] d)
		{
			uint num = 1853116764U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1116446634U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600015B RID: 347 RVA: 0x000139B8 File Offset: 0x00011BB8
		private static uint FoldAbsorb81(byte[] d)
		{
			uint num = 3552752488U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 29) & 1U) * 3526850750U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 13) & 1U) * 2951465498U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 20) & 1U) * 703553641U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 736336738U);
			}
			return num;
		}

		// Token: 0x0600015C RID: 348 RVA: 0x00013A48 File Offset: 0x00011C48
		private static uint ExtractRound94(byte[] d)
		{
			uint num = 4128759630U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1246137997U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600015D RID: 349 RVA: 0x00013A98 File Offset: 0x00011C98
		private static uint FinalizeVector79(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3610711205U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[0] ^= (array[0] << 3) | (array[0] >> 23);
				array[0] += array[0] ^ 5529887U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x0600015E RID: 350 RVA: 0x00013B10 File Offset: 0x00011D10
		private static uint InitializeGenerator51(byte[] d)
		{
			byte[] array = new byte[41];
			for (int i = 0; i < 41; i++)
			{
				array[i] = (byte)((i * 10) ^ 126);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 40; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 218;
				}
				array[40] = b ^ (byte)(j * 16);
			}
			uint num = 0U;
			for (int l = 0; l < 41; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x0600015F RID: 351 RVA: 0x00013BA8 File Offset: 0x00011DA8
		private static uint PropagateCurve33(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3635964030U;
			}
			return num2;
		}

		// Token: 0x06000160 RID: 352 RVA: 0x00013BF4 File Offset: 0x00011DF4
		private static uint EncodeMatrix43(byte[] d)
		{
			uint num = 1110162306U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2855574703U;
				num ^= num >> 17;
			}
			num = ((num << 3) | (num >> 23)) ^ 4098683290U;
			num = ((num << 11) | (num >> 26)) ^ 3773916789U;
			num = ((num << 11) | (num >> 22)) ^ 4220893362U;
			num = ((num << 5) | (num >> 29)) ^ 1925844493U;
			num = ((num << 10) | (num >> 20)) ^ 2877814489U;
			return ((num << 9) | (num >> 20)) ^ 427098328U;
		}

		// Token: 0x06000161 RID: 353 RVA: 0x00013C8C File Offset: 0x00011E8C
		private static uint ExtractToken88(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 27)) ^ 2426711143U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 3) | (num2 >> 29)) ^ 1745382751U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 4) | (num2 >> 24)) ^ 1543651020U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 26)) ^ 3240086346U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 9) | (num2 >> 29)) ^ 286563426U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 8) | (num2 >> 27)) ^ 677906019U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 7) | (num2 >> 23)) ^ 2171215358U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 8) | (num2 >> 27)) ^ 992452457U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 4) | (num2 >> 26)) ^ 4239587537U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 6) | (num2 >> 25)) ^ 1049455190U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x06000162 RID: 354 RVA: 0x00013DCC File Offset: 0x00011FCC
		private static uint VerifyChain18(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2301505452U;
			}
			return num2;
		}

		// Token: 0x06000163 RID: 355 RVA: 0x00013E18 File Offset: 0x00012018
		private static uint QuantizePermut14(byte[] d)
		{
			uint num = 1723110009U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 14) & 1U) * 3520613074U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 6) & 1U) * 3141721377U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 11) & 1U) * 18055283U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 15) & 1U) * 3401701001U);
			}
			return num;
		}

		// Token: 0x06000164 RID: 356 RVA: 0x00013EA8 File Offset: 0x000120A8
		private static uint MeasureField99(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 14) | (num >> 50)) ^ 15438613167697169172UL;
			num = ((num << 31) | (num >> 33)) ^ 5198293273646531059UL;
			num = ((num << 1) | (num >> 63)) ^ 10607558828842808581UL;
			num = ((num << 16) | (num >> 48)) ^ 11060097350782850760UL;
			num = ((num << 15) | (num >> 49)) ^ 14333563820568623597UL;
			num = ((num << 10) | (num >> 54)) ^ 7605389701721651798UL;
			num = ((num << 14) | (num >> 50)) ^ 9978923373176134743UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000165 RID: 357 RVA: 0x00013F6C File Offset: 0x0001216C
		private static uint CompressCoeff35(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 3) | (num2 >> 29)) ^ 3745379203U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 3) | (num2 >> 23)) ^ 945864957U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 4) | (num2 >> 24)) ^ 615772054U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 6) | (num2 >> 24)) ^ 2744220168U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 8) | (num2 >> 28)) ^ 1613814244U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 4) | (num2 >> 26)) ^ 2560972101U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 8) | (num2 >> 26)) ^ 2935435730U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 6) | (num2 >> 29)) ^ 951094349U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			return num ^ num2;
		}

		// Token: 0x06000166 RID: 358 RVA: 0x0001407C File Offset: 0x0001227C
		private static uint NormalizePrime58(byte[] d)
		{
			byte[] array = new byte[21];
			for (int i = 0; i < 21; i++)
			{
				array[i] = (byte)((i * 155) ^ 38);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 20; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 215;
				}
				array[20] = b ^ (byte)(j * 2);
			}
			uint num = 0U;
			for (int l = 0; l < 21; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000167 RID: 359 RVA: 0x00014114 File Offset: 0x00012314
		private static uint RotateLayer25(byte[] d)
		{
			uint num = 1607258065U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 738320282U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000168 RID: 360 RVA: 0x00014164 File Offset: 0x00012364
		private static uint GeneratePrime65(byte[] d)
		{
			uint num = 1321502427U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 15) & 1U) * 45695169U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 20) & 1U) * 3784606297U);
			}
			return num;
		}

		// Token: 0x06000169 RID: 361 RVA: 0x000141C4 File Offset: 0x000123C4
		private static uint VerifyConfuse96(byte[] d)
		{
			byte[] array = new byte[40];
			for (int i = 0; i < 40; i++)
			{
				array[i] = (byte)((i * 175) ^ 242);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 39; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 201;
				}
				array[39] = b ^ (byte)(j * 15);
			}
			uint num = 0U;
			for (int l = 0; l < 40; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x0600016A RID: 362 RVA: 0x00014260 File Offset: 0x00012460
		private static uint ProcessState7(byte[] d)
		{
			uint num = 596969458U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 27) & 1U) * 395222246U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 27) & 1U) * 1638745657U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 5) & 1U) * 733238531U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 28) & 1U) * 2850105649U);
			}
			return num;
		}

		// Token: 0x0600016B RID: 363 RVA: 0x000142F0 File Offset: 0x000124F0
		private static uint SaturatePrime23(byte[] d)
		{
			uint num = 1797417120U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1467063876U;
				num ^= num >> 18;
			}
			num = ((num << 11) | (num >> 28)) ^ 777763328U;
			num = ((num << 3) | (num >> 28)) ^ 406905561U;
			return ((num << 3) | (num >> 28)) ^ 596347663U;
		}

		// Token: 0x0600016C RID: 364 RVA: 0x00014358 File Offset: 0x00012558
		private static uint DispatchPrime82(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 195634259U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[3] ^= (array[3] << 5) | (array[3] >> 29);
				array[3] += array[3] ^ 2021090414U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x0600016D RID: 365 RVA: 0x000143D0 File Offset: 0x000125D0
		private static uint DispatchResidue65(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 3) | (num >> 61)) ^ 10299620670291080835UL;
			num = ((num << 8) | (num >> 56)) ^ 173631025567117694UL;
			num = ((num << 9) | (num >> 55)) ^ 10994874741055183305UL;
			num = ((num << 30) | (num >> 34)) ^ 16528783850273127563UL;
			num = ((num << 25) | (num >> 39)) ^ 6687213952307321178UL;
			num = ((num << 27) | (num >> 37)) ^ 107850666453819187UL;
			num = ((num << 14) | (num >> 50)) ^ 16438981735865661020UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600016E RID: 366 RVA: 0x00014494 File Offset: 0x00012694
		private static uint ResolveVector71(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 3) | (num2 >> 24)) ^ 1519400293U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 24)) ^ 3161633433U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 28)) ^ 2905998314U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 23)) ^ 3155132086U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 29)) ^ 1892064118U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 7) | (num2 >> 24)) ^ 4122859021U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 9) | (num2 >> 26)) ^ 921531314U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 4) | (num2 >> 28)) ^ 1639137325U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 9) | (num2 >> 24)) ^ 4137020394U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 7) | (num2 >> 25)) ^ 1781351561U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x0600016F RID: 367 RVA: 0x000145D4 File Offset: 0x000127D4
		private static uint InitializePermut90(byte[] d)
		{
			uint num = 358290439U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 907657598U;
				num ^= num >> 14;
			}
			num = ((num << 11) | (num >> 22)) ^ 3370136911U;
			num = ((num << 12) | (num >> 25)) ^ 3704784284U;
			num = ((num << 4) | (num >> 22)) ^ 3027765437U;
			num = ((num << 11) | (num >> 25)) ^ 4067761448U;
			num = ((num << 9) | (num >> 20)) ^ 1207447011U;
			return ((num << 11) | (num >> 26)) ^ 673468989U;
		}

		// Token: 0x06000170 RID: 368 RVA: 0x0001466C File Offset: 0x0001286C
		private static uint ProcessPermut62(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 3) | (num2 >> 23)) ^ 4078041727U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 3) | (num2 >> 28)) ^ 3906823612U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 29)) ^ 360514846U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 3) | (num2 >> 26)) ^ 1363883225U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 5) | (num2 >> 27)) ^ 1767924383U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 6) | (num2 >> 25)) ^ 3391785034U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 23)) ^ 2744175931U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 4) | (num2 >> 26)) ^ 560684135U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 3) | (num2 >> 26)) ^ 2462861060U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 7) | (num2 >> 25)) ^ 3049552311U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x06000171 RID: 369 RVA: 0x000147AC File Offset: 0x000129AC
		private static uint FoldCipher45(byte[] d)
		{
			byte[] array = new byte[35];
			for (int i = 0; i < 35; i++)
			{
				array[i] = (byte)((i * 123) ^ 45);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 34; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 204;
				}
				array[34] = b ^ (byte)(j * 36);
			}
			uint num = 0U;
			for (int l = 0; l < 35; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000172 RID: 370 RVA: 0x00014844 File Offset: 0x00012A44
		private static uint FinalizeExpand54(byte[] d)
		{
			uint num = 540803684U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2054130746U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000173 RID: 371 RVA: 0x00014894 File Offset: 0x00012A94
		private static uint GenerateNonce28(byte[] d)
		{
			uint num = 639793099U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 6) & 1U) * 3068240930U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 21) & 1U) * 4087215567U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 18) & 1U) * 2712267843U);
			}
			return num;
		}

		// Token: 0x06000174 RID: 372 RVA: 0x0001490C File Offset: 0x00012B0C
		private static uint ExpandMatrix33(byte[] d)
		{
			uint num = 2320638495U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1560165553U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000175 RID: 373 RVA: 0x0001495C File Offset: 0x00012B5C
		private static uint FinalizeCipher49(byte[] d)
		{
			byte[] array = new byte[28];
			for (int i = 0; i < 28; i++)
			{
				array[i] = (byte)((i * 205) ^ 214);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 27; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 208;
				}
				array[27] = b ^ (byte)(j * 203);
			}
			uint num = 0U;
			for (int l = 0; l < 28; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000176 RID: 374 RVA: 0x000149FC File Offset: 0x00012BFC
		private static uint SynthesizeSalt67(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 3023300898U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[4] ^= (array[3] << 5) | (array[3] >> 22);
				array[3] += array[4] ^ 139133081U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x06000177 RID: 375 RVA: 0x00014A74 File Offset: 0x00012C74
		private static uint MixDigest77(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 14) | (num >> 50)) ^ 1287761285241989457UL;
			num = ((num << 31) | (num >> 33)) ^ 12365850031306435020UL;
			num = ((num << 2) | (num >> 62)) ^ 9796652418338463963UL;
			num = ((num << 13) | (num >> 51)) ^ 7042675105483538295UL;
			num = ((num << 21) | (num >> 43)) ^ 5510664659448821590UL;
			num = ((num << 21) | (num >> 43)) ^ 12595644546170869252UL;
			num = ((num << 23) | (num >> 41)) ^ 13501556618676517830UL;
			num = ((num << 17) | (num >> 47)) ^ 3250921839601994142UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000178 RID: 376 RVA: 0x00014B4C File Offset: 0x00012D4C
		private static uint ApplyConfuse71(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2623352948U;
			}
			return num2;
		}

		// Token: 0x06000179 RID: 377 RVA: 0x00014B98 File Offset: 0x00012D98
		private static uint DispatchNonce77(byte[] d)
		{
			uint num = 2503793834U;
			num ^= PayloadEncoder.CompressCoeff35(d);
			num = ((num << 10) | (num >> 27)) * 3207712226U;
			num ^= PayloadEncoder.ExtractRound94(d);
			num = ((num << 11) | (num >> 24)) * 1677875442U;
			num ^= PayloadEncoder.VerifyConfuse96(d);
			num = ((num << 9) | (num >> 22)) * 143360185U;
			num ^= PayloadEncoder.MeasureField99(d);
			num = ((num << 9) | (num >> 23)) * 2893024709U;
			num ^= PayloadEncoder.ValidateOrder63(d);
			return ((num << 11) | (num >> 22)) * 1707744761U;
		}

		// Token: 0x0600017A RID: 378 RVA: 0x00014C2C File Offset: 0x00012E2C
		private static uint MeasureField5(byte[] d)
		{
			uint num = 3027713133U;
			num ^= PayloadEncoder.ApplyCipher98(d);
			num = ((num << 5) | (num >> 29)) * 4101397146U;
			num ^= PayloadEncoder.ExpandMatrix33(d);
			num = ((num << 6) | (num >> 21)) * 243547660U;
			num ^= PayloadEncoder.DispatchVector46(d);
			num = ((num << 5) | (num >> 25)) * 3232226250U;
			num ^= PayloadEncoder.FinalizeExpand54(d);
			num = ((num << 8) | (num >> 25)) * 1841154696U;
			num ^= PayloadEncoder.ResolveFeistel8(d);
			num = ((num << 11) | (num >> 21)) * 927368658U;
			num ^= PayloadEncoder.InitializeMatrix61(d);
			return ((num << 6) | (num >> 28)) * 2315793817U;
		}

		// Token: 0x0600017B RID: 379 RVA: 0x00014CD4 File Offset: 0x00012ED4
		private static uint RotateRing2(byte[] d)
		{
			uint num = 52260670U;
			num ^= PayloadEncoder.CommitHash40(d);
			num = ((num << 11) | (num >> 22)) * 2285510137U;
			num ^= PayloadEncoder.ApplyCipher98(d);
			num = ((num << 9) | (num >> 24)) * 748882555U;
			num ^= PayloadEncoder.ValidateOrder63(d);
			num = ((num << 10) | (num >> 21)) * 2706823777U;
			num ^= PayloadEncoder.EncodeWitness45(d);
			num = ((num << 7) | (num >> 26)) * 2579327689U;
			num ^= PayloadEncoder.MixDigest77(d);
			return ((num << 10) | (num >> 27)) * 1909436874U;
		}

		// Token: 0x0600017C RID: 380 RVA: 0x00014D64 File Offset: 0x00012F64
		private static uint ProcessRing73(byte[] d)
		{
			uint num = 2266529239U;
			num ^= PayloadEncoder.InitializeGenerator51(d);
			num = ((num << 9) | (num >> 27)) * 3454430303U;
			num ^= PayloadEncoder.ComputeSqueeze22(d);
			num = ((num << 7) | (num >> 21)) * 377143519U;
			num ^= PayloadEncoder.FinalizeCipher49(d);
			num = ((num << 8) | (num >> 29)) * 97299306U;
			num ^= PayloadEncoder.VerifyChain18(d);
			return ((num << 10) | (num >> 29)) * 1090846021U;
		}

		// Token: 0x0600017D RID: 381 RVA: 0x00014DDC File Offset: 0x00012FDC
		private static uint TransformGalois70(byte[] d)
		{
			uint num = 3931729395U;
			num ^= PayloadEncoder.FinalizeExpand54(d);
			num = ((num << 3) | (num >> 29)) * 3863448546U;
			num ^= PayloadEncoder.ExpandMatrix33(d);
			num = ((num << 9) | (num >> 21)) * 179129457U;
			num ^= PayloadEncoder.PropagateDiffuse75(d);
			num = ((num << 10) | (num >> 24)) * 3099589307U;
			num ^= PayloadEncoder.ApplyCipher98(d);
			return ((num << 4) | (num >> 25)) * 344782994U;
		}

		// Token: 0x0600017E RID: 382 RVA: 0x00014E54 File Offset: 0x00013054
		private static uint CorrelateCipher73(byte[] d)
		{
			uint num = 2613479559U;
			num ^= PayloadEncoder.CalibrateGalois63(d);
			num = ((num << 10) | (num >> 26)) * 676413463U;
			num ^= PayloadEncoder.GenerateNonce28(d);
			num = ((num << 5) | (num >> 26)) * 3043249715U;
			num ^= PayloadEncoder.QuantizeGalois49(d);
			num = ((num << 7) | (num >> 23)) * 4206240367U;
			num ^= PayloadEncoder.ExtractRound94(d);
			return ((num << 5) | (num >> 23)) * 2004260990U;
		}

		// Token: 0x0600017F RID: 383 RVA: 0x00014ECC File Offset: 0x000130CC
		private static uint ComputeSqueeze11(byte[] d)
		{
			uint num = 3328877843U;
			num ^= PayloadEncoder.FinalizePool78(d);
			num = ((num << 8) | (num >> 23)) * 1123908413U;
			num ^= PayloadEncoder.QuantizeGalois49(d);
			num = ((num << 7) | (num >> 26)) * 4216742821U;
			num ^= PayloadEncoder.InitializeMatrix61(d);
			num = ((num << 3) | (num >> 25)) * 641430369U;
			num ^= PayloadEncoder.VerifyConfuse96(d);
			num = ((num << 8) | (num >> 28)) * 1602463134U;
			num ^= PayloadEncoder.PropagateDiffuse75(d);
			return ((num << 6) | (num >> 23)) * 4288201868U;
		}

		// Token: 0x06000180 RID: 384 RVA: 0x00014F58 File Offset: 0x00013158
		private static uint FinalizeLattice5(byte[] d)
		{
			uint num = 2698368943U;
			num ^= PayloadEncoder.DispatchVector46(d);
			num = ((num << 9) | (num >> 21)) * 2655916953U;
			num ^= PayloadEncoder.CommitHash40(d);
			num = ((num << 10) | (num >> 28)) * 85089709U;
			num ^= PayloadEncoder.MeasureBlock2(d);
			num = ((num << 6) | (num >> 22)) * 246478065U;
			num ^= PayloadEncoder.SaturateSchedule93(d);
			num = ((num << 4) | (num >> 24)) * 91954107U;
			num ^= PayloadEncoder.DispatchResidue65(d);
			return ((num << 11) | (num >> 23)) * 2754477871U;
		}

		// Token: 0x06000181 RID: 385 RVA: 0x00014FE8 File Offset: 0x000131E8
		private static uint ReduceBlock97(byte[] d)
		{
			uint num = 1513465380U;
			num ^= PayloadEncoder.QuantizePermut14(d);
			num = ((num << 10) | (num >> 28)) * 1869069539U;
			num ^= PayloadEncoder.FinalizePool78(d);
			num = ((num << 5) | (num >> 23)) * 3603701583U;
			num ^= PayloadEncoder.CorrelateCipher73(d);
			num = ((num << 5) | (num >> 25)) * 248691660U;
			num ^= PayloadEncoder.SynthesizeHash79(d);
			num = ((num << 5) | (num >> 27)) * 2598287841U;
			num ^= PayloadEncoder.GenerateGalois1(d);
			num = ((num << 7) | (num >> 22)) * 2473999781U;
			num ^= PayloadEncoder.PropagateCurve33(d);
			return ((num << 6) | (num >> 23)) * 3034804651U;
		}

		// Token: 0x06000182 RID: 386 RVA: 0x00015090 File Offset: 0x00013290
		private static uint RotateAbsorb26(byte[] d)
		{
			uint num = 2053992517U;
			num ^= PayloadEncoder.SaturateSchedule93(d);
			num = ((num << 8) | (num >> 28)) * 1084645711U;
			num ^= PayloadEncoder.PropagateDiffuse75(d);
			num = ((num << 9) | (num >> 24)) * 1391843075U;
			num ^= PayloadEncoder.DispatchPrime66(d);
			num = ((num << 9) | (num >> 25)) * 2652535352U;
			num ^= PayloadEncoder.EncodeMatrix43(d);
			num = ((num << 5) | (num >> 29)) * 2794164430U;
			num ^= PayloadEncoder.SaturatePrime23(d);
			return ((num << 6) | (num >> 22)) * 2077885904U;
		}

		// Token: 0x040000C8 RID: 200
		private static int _fVerifyState31 = -88421051;

		// Token: 0x040000C9 RID: 201
		private static int _fReduceAbsorb46 = -325628781;

		// Token: 0x040000CA RID: 202
		private static byte _fRotateHash38 = 167;

		// Token: 0x040000CB RID: 203
		private static byte[] _fMeasureEntropy22 = new byte[]
		{
			249, 2, 42, 26, 18, 179, 56, 44, 66, 156,
			167, 150, 7, 75, 159
		};

		// Token: 0x040000CC RID: 204
		private static uint _fResolveToken5 = 205289419U;

		// Token: 0x040000CD RID: 205
		private static uint _fExpandField16 = 4070851082U;

		// Token: 0x040000CE RID: 206
		private static ushort _fSaturateProof4 = 41096;

		// Token: 0x040000CF RID: 207
		private static long _fApplyAbsorb46 = 2109723711L;

		// Token: 0x040000D0 RID: 208
		private static int _fCompressChain54 = 787429391;

		// Token: 0x040000D1 RID: 209
		private static uint _fSaturateNode11 = 4271713220U;

		// Token: 0x040000D2 RID: 210
		private static uint _fExtractFeistel94 = 4115042333U;

		// Token: 0x040000D3 RID: 211
		private static int _fResolvePool64 = 1441004059;

		// Token: 0x040000D4 RID: 212
		private static uint _fFoldDerive35 = 2851347484U;

		// Token: 0x040000D5 RID: 213
		private static ushort _fMeasureFeistel78 = 28157;

		// Token: 0x040000D6 RID: 214
		private static long _fExtractEntropy59 = 1073937788L;

		// Token: 0x040000D7 RID: 215
		private static byte[] _fMeasureSalt46 = new byte[]
		{
			17, 140, 172, 210, 185, 13, 118, 37, 207, 187,
			186, 214, 139, 247, 59, 209, 135, 1, 212, 115,
			byte.MaxValue
		};

		// Token: 0x040000D8 RID: 216
		private static byte _fDeriveBlock49 = 222;

		// Token: 0x040000D9 RID: 217
		private static int _fValidateKey3 = 2088659134;

		// Token: 0x040000DA RID: 218
		private static uint _fInitializeDiffuse36 = 564940692U;

		// Token: 0x040000DB RID: 219
		private static byte _fCommitOrder58 = 222;

		// Token: 0x040000DC RID: 220
		private static uint _fRotatePrime76 = 85138307U;

		// Token: 0x040000DD RID: 221
		private static byte _fFinalizeBuffer24 = 153;

		// Token: 0x040000DE RID: 222
		private static ushort _fCommitRound30 = 64761;

		// Token: 0x040000DF RID: 223
		private static int _fTransformNonce53 = -1947432490;

		// Token: 0x040000E0 RID: 224
		private static long _fMeasureGenerator11 = (long)((ulong)(-1762111784));

		// Token: 0x040000E1 RID: 225
		private static long _fResolveNode22 = (long)((ulong)(-1827135471));

		// Token: 0x040000E2 RID: 226
		private static ushort _fReduceRing15 = 16800;

		// Token: 0x040000E3 RID: 227
		private static ushort _fGenerateSqueeze67 = 6995;

		// Token: 0x040000E4 RID: 228
		private static byte _fRotateProof24 = 49;

		// Token: 0x040000E5 RID: 229
		private static byte[] _fFoldLayer30 = new byte[] { 195, 206, 144, 227, 75, 138, 245, 161 };

		// Token: 0x040000E6 RID: 230
		private const int PayloadSize = 31;

		// Token: 0x040000E7 RID: 231
		private static readonly byte[] _coefficients = new byte[]
		{
			147, 236, 179, 46, 203, 14, 189, 214, 94, 161,
			42, 234, 6, 251, 6, 180, 192, 115, 250, 48,
			253, 237, 4, 126, 174, 205, 146, 82, 201, 235,
			174, 196, 203, 53, 212, 31, 182, 121, 39, 11,
			9, 18, 123, 102, 237, 45, 235, 122, 41, 54,
			63, 163, 205, 202, 37, 25, 60, 98, 132, 133,
			145, 152, 131, 200, 37, 187, 121, 25, 155, 72,
			80, 230, 160, 69, 251, 93, 33, 55, byte.MaxValue, 157,
			51, 237, 228, 64, 64, 25, 91, 174, 113, 105,
			24, 37, 37, 159, 94, 154, 139, 47, 201, 167,
			59, 129, 13, 126, 202, 93, 88, 27, 85, 99,
			93, 88, 224, 101, 60, 202, 231, 140, 164, 14,
			140, 95, 187, 170, 56, 174, 33, 82, 80, 143,
			171, 72, 190, 182, 133, 20, 12, 32, 242, 152,
			43, 162, 84, 40, 20, 188, 110, 29, 198, 100,
			216, 49, 184, 146, 80, 218, 229, 172, 167, 254,
			181, 201, 134, 16, 246, 229, 187, 209, 233, 101,
			218, 2, 190, 166, 194, 4, 111, 76, 104, 64,
			94, 238, 92, 11, 105, 194, 119, 90, 157, 15,
			228, 186, 203, 68, 81, 246, 233, 60, 145, 118,
			251, 218, 205, 165, 4, 139, 81, 122, 220, 73,
			191, 105, 253, 202, 251, 218, 5, 79, 64, 57,
			128, 58, 108, 201, 17, 185, 100, 202, 7, 6,
			226, 28, 63, 109, 71, 243, 233, 173, 110, 212,
			114, 161, 137, 97, 137, 249, 155, 135, 151, 213,
			199, 127, 180, 75, 251, 180, 162, 95, 103, 149,
			198, 18, 22, 140, 115, 66, 42, 11, 153, 78,
			3, 63, 219, 231, 18, 208, 71, 150, 13, 182,
			61, 152, 139, 194, 159, 46, 99, 169, 161, 51,
			247, 215, 234, 182, 204, 172, 28, 3, 227, 67,
			244, 101, 204, 167, 201, 249, 28, 210, 92, 134,
			54, 217, 151, 12, 239, 236, 227, 153, 239, 248,
			45, 88, 198, 59, 217, 174, 233, 172, 216, 144,
			192, 218, 198, 95, 233, 225, 237, 99, 61, 194,
			59, 61, 140, 9, 95, 11, 57, 67, 37, 114,
			65, 104, 101, 59, 202, 116, 251, 9, 160, 98,
			194, 62, 52, 99, 114, 230, 240, 211, 198, 150,
			58, 84, 107, 25, 202, 178, 236, 239, 50, 18,
			39, 123, 217, 176, 149, 157, 199, 68, 244, 58,
			17, 121, 20, 65, 26, 230, 206, 107, 7, 157,
			141, 5, 99, 72, 7, 135, 198, 140, 104, 79,
			203, 238, 21, 240, 127, 138, 221, 159, 160, 74,
			208, 95, 165, 46, 52, 168, 122, 29, 219, 199,
			251, 25, 204, 152, 245, 125, 118, 71, 164, 155,
			219, 21, 219, 236, 121, 23, 224, 198, 23, 48,
			217, 47, 192, 150, 160, 59, 96, 69, 77, 121,
			132, 96, 176, 109, 104, 127, 15, 107, 85, 145,
			184, 243, 81, 228, 104, 117, 55, 142, 25, 104,
			byte.MaxValue, 189, 7, 166, 194, 77, 113, 36, 25, 213,
			236, 219, 189, 1, 214, 121, 180, 52, 199, 204,
			50, 227, 68, 244, 137, 108, 199, 95, 65, 37,
			164, 185, 40, 79, 203, 111, 212, 155, 196, 53,
			95, 68, 114, 63, 105, 21, 222, 149, 215, 14,
			98, 110, 175, 54, 7, 228, 10, 213, 3, 176,
			61, 219, 191, 115, 253, 23, 229, 156, 226, 202,
			62, 25, 138, 110, 98, 237, 196, 240, 13, 198,
			235, 105, 132, 154, 199, 245, 175, 217, 35, 8,
			240, 93, 169, 100, 248, 201, 4, 215, 17, 12,
			143, 214, 113, 136, 223, 68, 49, byte.MaxValue, byte.MaxValue, 132,
			41, 18, 50, 131, 29, 35, 29, 251, 244, 151,
			97, 157, 218, 167, 209, 251, 179, 94, 15, 34,
			186, 193, 20, 114, 189, 66, 217, 90, 79, 130,
			179, 115, 243, 0, 184, 206, 213, 231, 90, 145,
			5, 25, 142, 43, 140, byte.MaxValue, 202, 151, 127, 122,
			116, 193, 114, 84, 197, 51, 109, 77, 235, 103,
			109, 195, 181, 150, 164, 21, 113, 116, 7, 245,
			130, 220, 11, 28, 142, 104, 133, 32, 84, 182,
			61, 254, 102, 34, 110, 152, 114, 103, 205, 32,
			95, 217, 89, 71, 99, 133, 186, 119, 59, 62,
			48, 126, 152, 205, 76, 240, 109, 111, 79, 56,
			29, 249, 201, 199, 167, 112, 116, 32, 149, 33,
			88, 69, 12, 167, 134, 137, 197, 200, 25, 234,
			216, 75, 6, 198, 149, 13, 105, 79, 73, 144,
			126, 62, 94, 55, 173, 213, 214, 56, 95, 83,
			42, 135, 47, 166, 166, 135, 234, 180, 179, 67,
			94, 87, 123, 145, 19, 27, 114, 240, 178, 6,
			91, 78, 57, 49, 135, 131, 125, 205, 166, 55,
			10, 209, 102, 31, 116, 150, 150, 23, 240, 47,
			237, 59, 103, 192, 49, 252, 115, 178, 222, 16,
			206, 9, 133, 0, 5, 250, 79, 193, 238, 55,
			113, 51, 176, 179, 47, 231, 182, 250, 12, 216,
			83, 238, 98, 172, 226, 189, 52, 88, 83, 150,
			148, 27, 43, 55, 207, 56, 86, 27, 23, 251,
			24, 254, 65, 196, 124, 82, 64, 20, 91, 108,
			133, 83, 24, 22, 32, 79, 57, 218, 207, 172,
			184, 51, 190, 202, 37, 33, 64, 28, 104, 191,
			221, 58, 15, 179, 130, 139, 204, 68, 93, 243,
			byte.MaxValue, 180, 192, 160, 228, 120, 51, 128, 186, 186,
			111, 113, 179, 240, 229, 180, 70, 108, 76, 145,
			189, 142, 242, 31, 46, 83, 41, 212, 100, 228,
			143, 27, 49, 133, 232, 126, 164, 185, 135, 187,
			74, 38, 71, 64, 237, 128, 117, 251, 231, 115,
			169, 101, 147, 191, 115, 253, 73, 30, 61, 226,
			239, 45, 23, 155, 138, 60, 137, 43, 248, 150,
			139, 231, 26, 127, 56, 195, 20, 104, 98, 248,
			164, 99, 63, 80, 26, 94, 121, 157, 43, 167,
			47, 122, 128, 242, 48, 241, 97, 130, 104, 65,
			174, 248, 168, 34, 207, 37, 218, 116, 75, 252,
			164, 112, 116, 85, 211, 192, 142, 88, 206, 46,
			101, 6, 139, 59, 247, 19, 129, 134, 190, 222,
			57, 160, 43, 187, 98, 148, 49, 159, 239, 220,
			0, 190, 90, 36, 203, 163, 11, 61, 37, 91,
			248, 177, 14, 155, 54, 128, 51, 152, 222, 136,
			162, 134, 186, 73, 42, 79, 28, 117, 128, 191,
			214, 61, 215, 27, 91, 98, 233, 48, 240, 139,
			179, 7, 74, 184, 0, 96, 112, 53, 91, 33,
			144, 42, 198, 140, 200, 211, 84, 169, 40, 68,
			105, 218, byte.MaxValue, 166, 214, 105, 141, 69, 197, 27,
			70, 213, 12, 127, 99, 33, 55, 58, 25, 160,
			199, 154, 187, 216, 26, 107, 140, 161, 26, 83,
			55, 100, 156, 190, 217, 30, 76, 80, 50, 142,
			167, 52, 150, 123, 21, 247, 252, 208, 185, 169,
			120, 91, 70, 17, 42, 38, 153, 117, 40, 96,
			166, 15, 132, 134, 40, 63, 247, 120, 222, 210,
			217, 230, 63, 191, 48, 155, 70, 241, 1, 151,
			183, 88, 96, 176, 254, 42, 112, 225, 245, 187,
			80, 17, 128, 128, 164, 170, 6, 54, 135, 202,
			209, 53, 249, 28, 20, 157, 126, 162, 184, 122,
			45, 123, 67, 224, 40, 42, 45, 254, 2, 186,
			67, 49, 109, 83, 115, 157, 53, 169, 254, 49,
			203, 18, 183, 26, 252, 94, 126, 192, 155, 81,
			173, 74, 83, 176, 53, 184, 114, 182, 165, 231,
			108, 207, 28, 32, 30, 183, 113, 75, 154, 81,
			109, 34, 19, 162, 156, 225, byte.MaxValue, 245, 82, 71,
			223, 106, 7, 168, 179, 162, 39, 113, 188, 55,
			171, 49, 198, 92, 135, 110, 242, 112, 176, 107,
			135, 127, 173, 15, 1, 233, byte.MaxValue, 100, 193, 86,
			58, 142, 156, 103, 79, 126, 74, 35, 233, 52,
			84, 175, 202, 111, 85, 14, 73, 183, 71, 0,
			7, 38, 115, 131, 78, 174, 55, 206, 34, 46,
			100, 62, 203, 235, 232, 123, 46, 204, 126, 106,
			60, 151, 110, 162, 112, 28, 209, 236, 66, 81,
			128, 70, 196, 73, 243, 20, 197, 229, 169, 78,
			253, 208, 3, 161, 249, 28, 42, 23, 44, 46,
			77, 135, 118, 192, 202, 228, 56, 217, 89, 243,
			119, 7, 147, 107, 148, 161, 240, 42, 180, 46,
			82, 130, 27, 51, 206, 197, 125, 113, 142, 152,
			205, 15, 74, 31, 201, 204, 176, 55, 46, 122,
			252, 241, 186, 79, 224, 33, 77, 144, 165, 45,
			196, 50, 107, 1, 100, 91, 175, 5, 170, 131,
			123, 114, 108, 155, 88, 219, 211, 119, 253, 80,
			190, 12, 213, 29, 105, 74, 177, 250, 41, 12,
			39, 21, 18, 188, 127, 63, 174, 17, 107, 244,
			23, 227, 208, 81, 120, 218, 202, 102, 17, 44,
			54, 113, 170, 100, 181, 130, 98, 196, 224, 168,
			200, 61, 222, 1, 173, 122, 118, 12, 92, 239,
			130, 89, 18, 205, 11, 222, 101, 244, 191, 40,
			252, 76, 230, 121, 241, 179, 150, 137, 235, 37,
			64, 176, 129, 241, 171, 108, 20, 64, 158, 13,
			196, 94, 135, 189, 179, 5, 165, 110, 100, 59,
			95, 73, 243, 219, 190, 90, 95, 31, 221, 217,
			60, 205, 91, 16, 6, 2, 50, 139, 88, 135,
			183, 43, 11, 36, 95, 168, 86, 59, 191, 87,
			67, 60, 115, 7, 36, 165, 186, 113, 168, 44,
			162, 237, 79, 93, 241, 128, 197, 180, 69, 221,
			63, 225, 156, 75, 126, 52, 236, 26, 237, 129,
			26, 144, byte.MaxValue, 123, 87, 19, 151, 1, 241, 82,
			125, 79, 206, 16, 219, 221, 17, 48, 176, 73,
			230, 16, 82, 173, 127, 63, 168, 191, 109, 68,
			8, 16, 207, 67, 192, 53, 225, 141, 42, 39,
			133, 83, 241, 152, 50, 181, 103, 56, 143, 13,
			117, 160, 72, 192, 121, 12, 239, 117, 4, 100,
			202, 208, 35, 134, 241, 179, 194, 89, 30, 53,
			84, 214, 11, 194, 32, 76, 59, 43, 31, 225,
			80, 52, 194, 145, 84, 223, 93, 233, 45, 68,
			191, 48, 110, 72, 181, 132, 237, 54, 227, 156,
			133, 128, 56, 111, 112, 36, 183, 68, 152, 149,
			213, 157, 168, 166, 67, 225, 125, 16, 29, 80,
			118, 229, 46, 54, 184, 101, 8, 62, 26, 28,
			133, 206, 17, 101, 129, 122, 218, 3, 143, 163,
			83, 31, 171, 244, 36, 226, 177, 236, 217, 140,
			237, 149, 75, 191, 241, 217, 12, 233, 8, 194,
			222, 10, 97, 174, 91, 28, byte.MaxValue, 72, 97, 24,
			150, 171, 64, 221, 114, 40, 172, 12, 90, 12,
			104, 74, 58, 121, 158, 208, 220, 114, 87, 130,
			27, 235, 234, 19, 138, 102, 122, 108, 97, 205,
			14, 66, 154, 149, 127, 180, 69, 72, 228, 19,
			159, 17, 24, 200, 78, 17, 100, 71, 189, 136,
			128, 229, 52, 177, 67, 59, 4, 68, 99, 208,
			245, 89, 71, 7, 44, 171, 177, 170, 13, 1,
			158, 67, 43, 10, 226, 220, 195, 193, 179, 228,
			2, 55, 73, 213, 5, 198, 250, 86, 83, 57,
			21, 5, 118, 58, 104, 150, 208, 170, 118, 184,
			5, 195, 0, 202, 73, 32, 105, 3, 254, 14,
			227, 54, 65, 114, 163, 9, 119, 186, 3, 73,
			32, 26, 145, 236, 16, 220, 84, 161, 69, 246,
			80, 8, 128, 242, 127, 90, 202, 69, 244, 50,
			200, 42, 61, 228, 69, 97, 238, 138, 120, 172,
			31, 92, 240, 11, 198, 185, 12, 149, 205, 7,
			14, 73, 37, 122, 163, 186, 0, 155, 31, 220,
			2, 118, 169, 210, 184, 76, 233, 101, 205, 61,
			49, 104, 55, 1, 30, 98, 219, 213, 168, 83,
			byte.MaxValue, 249, 213, 54, 43, 142, 162, 30, 63, 77,
			104, 38, 243, 164, 127, 64, 191, 117, 250, 169,
			84, 167, 222, 243, 240, 218, 241, 120, 65, 196,
			57, 186, 137, 242, 245, 83, 222, 251, 113, 63,
			186, 13, 236, 78, 158, 23, 93, 144, 56, 85,
			218, 248, 118, 247, 93, 26, 98, 229, 239, 186,
			83, 82, 206, 120, 63, 229, 197, 119, 211, 83,
			220, 166, 32, 15, 31, 57, 155, 242, 120, 189,
			71, 100, 196, 223, 28, 124, 41, 59, 42, 30,
			180, 180, 212, 90, 247, 149, 82, 220, 207, 108,
			130, 90, 108, 149, 234, 89, 65, 206, 223, 191,
			230, 174, 85, 200, 249, 243, 59, 96, 0, 89,
			80, 48, 88, 70, 191, 52, 25, 207, 111, 31,
			226, 158, 128, 252, 119, 109, 16, 89, 171, 148,
			37, 110, 0, 158, 44, 175, 137, 95, 209, 60,
			20, 210, 33, 239, 10, 15, 151, 188, 211, 217,
			213, 93, 88, 179, 214, 50, 51, 226, 164, 65,
			71, 168, 48, 252, 237, 68, byte.MaxValue, 67, 216, 118,
			245, 24, 206, 56, 216, 162, 136, 94, 104, 72,
			221, 192, 225, 37, 109, 9, 105, 38, 0, 80,
			80, 40, 204, 108, 122, 35, 0, 196, 151, 57,
			243, 28, 251, 30, 199, 43, 156, 167, 238, 107,
			48, 57, 56, 0, 248, 223, 23, 13, 108, 178,
			227, 211, 209, 83, 93, 11, 206, 75, 240, 203,
			172, 16, 79, 219, 88, 200, 119, 173, 156, 73,
			112, 137, 133, 240, 81, 0, 206, 200, 65, 205,
			60, 42, 152, 10, 67, 112, 62, 105, 200, 215,
			14, 216, 97, 222, 119, 32, 145, 94, 34, 102,
			152, 65, 143, 214, 98, 203, 8, 52, 159, 231,
			190, 100, 32, 112, 61, 25, 135, 119, 213, 252,
			199, 188, 58, 103, 57, 217, 51, 151, 1, 119,
			219, 191, 187, 239, 173, 142, 138, 64, 244, 225,
			165, 114, 50, 120, 81, 252, 83, 99, 48, 163,
			50, 149, 119, 103, 160, 235, 94, 22, 230, 188,
			245, 248, 228, 173, 129, 191, 239, 90, 254, 121,
			190, 17, 33, 239, 171, 15, 165, 82, 161, 159,
			160, 165, 48, 240, 81, 128, 122, 178, 23, 87,
			99, 88, 50, 240, 189, 187, 91, 58, 168, 118,
			235, 15, 21, 128, 17, 195, 172, 47, 230, 198,
			223, 102, 12, 66, 95, 233, 80, 83, 174, 73,
			13, 46, 127, 25, 238, 22, 135, 56, 43, 217,
			51, 112, 153, 4, 214, 14, 152, 238, 111, 32,
			11, 144, 104, 208, 240, 204, 53, 114, 36, 69,
			69, 120, 222, 33, 35, 19, 245, 42, 3, 80,
			7, 234, 250, 213, 238, 33, 192, 140, 11, 236,
			44, 185, 116, 47, 238, 65, 39, 84, 212, 252,
			205, 147, 239, 106, 93, 66, byte.MaxValue, 121, 101, 227,
			243, 222, 221, 219, 25, 236, 128, 199, 123, 53,
			0, 79, 138, 115, 46, 193, 90, 129, 84, 189,
			94, 34, 74, 93, 182, 162, 127, 55, 239, 198,
			232, 234, 209, 76, 145, 213, 107, 22, 95, 142,
			206, 185, 233, 253, 252, 248, 89, 183, 91, 212,
			147, 187, 6, 164, 6, 115, 93, 117, 170, 158,
			198, 187, 160, 168, 94, 87, 204, 195, 130, 5,
			109, 104, byte.MaxValue, 235, 13, 26, 73, 15, 185, 44,
			153, 191, 4, 22, 123, 242, 82, 215, 99, 131,
			82, 11, 196, 77, 130, 34, 196, 1, 85, 148,
			240, 166, 219, 101, 189, 25, 80, 204, 40, 208,
			81, 110, 45, 100, 34, 184, 120, 75, 99, 34,
			152, 79, 25, 202, 190, 176, 235, 130, 89, 250,
			115, 44, 139, 246, 5, 110, 113, 176, 247, 27,
			23, 24, 159, 69, 241, 77, 105, 111, 185, 63,
			69, 189, 7, 126, 159, 195, 223, 185, 29, 4,
			211, 111, 20, 126, 134, 25, 130, 50, 143, 188,
			114, 149, 212, 93, 49, 136, 163, 250, 88, 177,
			230, 149, 40, 163, 1, 65, 43, 92, 196, 209,
			231, 207, 52, 22, 202, 243, 55, 161, 62, 51,
			66, 61, 229, 108, 212, 10, 230, 162, 40, 44,
			244, 150, 11, 136, 142, 126, 53, byte.MaxValue, 164, 218,
			19, 115, 83, 128, 205, 79, 10, 13, 237, 141,
			163, 229, 56, 55, 111, 8, 53, 135, 158, 55,
			113, 63, 241, 51, 239, 78, 31, 23, 86, 229,
			7, 203, 240, 122, 193, 214, 90, 85, 8, 247,
			47, 65, 89, 183, 93, 158, 122, 93, 54, 224,
			57, 173, 62, 34, 183, 154, 252, 36, 78, 183,
			130, 216, 150, 245, 240, 233, 209, 67, 216, 1,
			144, 161, 26, 183, 105, 114, 82, 197, 161, 120,
			250, 56, 78, 213, 29, 82, 39, 180, 224, 70,
			78, 38, 100, 24, 171, 92, 163, 56, 222, 202,
			103, 207, 224, 173, 60, 227, 192, 187, 240, 155,
			87, 219, 38, 183, 46, 101, 0, 125, 18, 96,
			233, 190, 164, 52, 78, 8, 51, 74, 124, 68,
			44, 78, 44, 230, 44, 26, 211, 179, 203, 173,
			173, 209, 107, 128, 4, 151, 182, 236, 87, 217,
			29, 52, 211, 84, 197, 253, 121, 65, 180, 155,
			111, 49, 85, 57, 84, 219, 27, 156, 166, 72,
			227, 88, 241, 183, 206, 134, 139, 232, 196, 28,
			218, 188, 244, 144, 55, 84, 223, 68, 222, 90,
			98, 188, 71, 63, 0, 160, 19, 11, 219, 51,
			184, 23, 164, 23, 87, 156, 105, 67, 245, 73,
			54, 183, 77, 218, 146, 225, 143, 0, 151, 10,
			235, 139, 85, 51, 238, 152, 186, 146, 8, 106,
			0, 176, 148, 215, 144, 187, 108, 107, 127, 254,
			120, 214, 66, 63, 156, 60, 130, 149, 244, 139,
			231, 235, 63, 209, 185, 191, 217, 185, 203, 187,
			33, 58, 59, 49, 209, 216, 221, 253, 178, 68,
			202, 56, 46, 245, 41, 31, 154, 104, 124, 40,
			126, 71, 36, 150, 38, 5, 250, 77, 123, 106,
			157, 52, 41, 180, 34, 251, 217, 165, 230, 25,
			78, 145, 106, 116, 126, 250, 138, 188, 253, 67,
			177, 237, 141, 223, 163, 56, 249, 232, 23, 99,
			231, 213, 235, 151, 243, 56, 46, 68, 28, 102,
			14, 72, 245, 170, 187, 162, 178, 49, 182, 124,
			199, 88, 5, 223, 158, 38, 11, 56, 7, 219,
			181, 231, 159, 103, 7, 253, 52, 182, 58, 173,
			253, 132, 99, 99, 27, 223, 196, 184, 95, 239,
			191, 245, 64, 39, 228, 113, 137, 222, 223, 46,
			160, 217, 96, 62, 246, 35, 83, 97, 111, 123,
			225, 44, 124, 98, 192, 102, 15, 240, 34, byte.MaxValue,
			65, 29, 249, 204, 106, 182, 208, 210, 111, 211,
			13, 182, 69, 108, 116, 145, 6, 155, 175, 216,
			56, 117, 155, 248, 33, 187, 249, 30, 50, 206,
			230, 250, 212, 64, 183, 236, 244, 42, 55, 218,
			75, 44, 249, 135, 153, 186, 28, 37, 53, 150,
			228, 29, 8, 133, 138, 156, 113, 22, 42, 239,
			150, 193, 206, 9, 123, 136, 25, 6, 85, 46,
			84, 94, 160, 217, 241, byte.MaxValue, byte.MaxValue, 203, 169, 118,
			30, 163, 192, 50, 194, 8, 82, 45, 61, 204,
			178, 75, 120, 1, 228, 222, 1, 58, 94, 211,
			203, 204, 164, 248, 159, 127, 118, 209, 181, 59,
			167, 14, 6, 219, 97, 47, 227, 146, 106, 67,
			200, 72, byte.MaxValue, 229, 28, 142, 28, 194, 72, 232,
			235, 129, 191, 225, 25, 189, 244, 134, 90, 163,
			138, 16, 62, 215, 121, 38, 147, 56, 224, 87,
			27, 55, 19, 90, 22, 17, 214, 39, 3, 152,
			198, 241, 61, 110, 36, 106, 167, 237, 220, 84,
			235, 212, 199, 37, 250, 152, 94, 193, 225, 176,
			241, 80, 87, 45, 160, 185, 108, 57, 77, 121,
			16, 137, 215, 242, 212, 49, 224, 211, 105, 138,
			254, 66, 201, 249, 163, 131, 36, 196, 117, 9,
			197, 133, 135, 225, 105, 94, 110, 113, 66, 6,
			110, 37, 198, 210, 87, 198, 163, 126, 67, 120,
			131, 130, 224, 221, 52, 247, 45, 144, 126, 86,
			78, 193, 17, 37, 176, 111, 253, 78, 167, 131,
			121, 204, 42, 194, 75, 65, 67, 253, 160, 203,
			119, 83, 69, 245, 51, 168, 201, 191, 65, 232,
			140, 47, 114, 178, 88, 187, 80, 46, 31, 172,
			84, 195, 234, 97, 166, 134, 110, 229, 39, 68,
			204, 225, 254, 52, 51, 115, 199, 196, 162, 44,
			43, 4, 62, 205, 97, 63, 199, 174, 119, 176,
			248, 8, 61, 125, 128, 72, 49, 178, 79, 230,
			151, 221, 228, 201, 219, 123, 105, 174, 147, 59,
			112, 86, 77, 20, 60, 90, 66, 151, 222, 125,
			113, 208, 143, 131, 54, 134, 165, 215, 120, 244,
			159, 190, 220, 187, 188, 97, 98, 126, 174, 123,
			205, 200, 93, 103, 21, 8, 209, 221, 32, 39,
			113, 186, 67, 184, 6, 71, 218, 2, 165, 175,
			17, 5, 122, 136, 162, 238, 95, 165, 97, 55,
			253, 213, 40, 117, 33, 30, 6, 103, 64, 99,
			78, 101, 244, 232, 120, 66, 82, 99, 25, 50,
			250, 117, 127, 184, 82, 155, 208, 210, 98, 81,
			173, 185, 107, 150, 6, 107, 203, 151, 233, 217,
			20, 64, 161, 42, 170, 4, 217, 221, 117, 167,
			246, 37, 43, 175, 137, 189, 206, 59, 112, 254,
			199, 121, 13, 12, 19, 213, 221, 201, 153, 54,
			36, 84, 66, 27, 230, 39, 198, 2, 123, 202,
			188, 109, 62, 224, 142, 220, 56, 92, 219, 177,
			112, 234, 244, 159, 13, 191, 151, 213, 103, 59,
			219, 236, 132, 54, 59, 14, 75, 149, 221, 30,
			108, 121, 243, 64, 174, 136, 89, 118, 57, 15,
			109, 231, 95, 183, 35, 91, 116, 251, 120, 104,
			142, 177, 73, 180, 238, 158, 117, 132, 133, 84,
			172, 15, 28, 49, 119, 65, 175, 166, 56, 112,
			213, 89, 250, 126, 123, 111, 130, 183, 253, 194,
			164, 252, 14, 104, 21, 146, 236, 139, 192, 243,
			133, byte.MaxValue, 104, 246, 161, 186, 186, 36, 219, 33,
			228, 59, 149, 215, 89, 245, 203, 133, 171, 190,
			166, 83, 18, 215, 30, 195, byte.MaxValue, 213, 146, 71,
			40, 244, 47, 39, 68, 21, 119, 208, 157, 52,
			85, 225, 156, 233, 19, 134, 102, 181, 117, 108,
			115, 205, 235, 229, 240, 78, 64, 138, 120, 231,
			20, 164, 208, 71, 239, 249, 233, 249, 57, 0,
			153, 100, 61, 52, 153, 242, 108, 157, 3, 202,
			36, 11, 155, 83, 251, 195, 38, 172, 117, 19,
			37, 93, 145, 164, 253, 138, 165, 180, 2, 212,
			125, 10, 181, 75, 22, 201, 141, 192, 242, 210,
			190, 29, 206, 208, 25, 68, 61, 100, 151, 26,
			112, 69, 87, 178, 124, 14, 33, 79, 250, 164,
			89, 41, 70, 83, 104, 128, 99, 111, 226, 12,
			31, 253, 161, 53, 150, 135, 174, 193, 201, 167,
			173, 63, 219, 174, 245, 138, 46, 218, 26, 148,
			161, 242, 220, 72, 239, 3, 220, 111, 16, 80,
			20, 12, 158, 165, 231, 8, 166, 87, 225, 63,
			250, 67, 234, 216, 124, 222, 32, 1, 196, 79,
			111, 153, 153, 157, 161, 184, 149, 207, 82, 74,
			26, 37, 11, 249, 105, 86, 210, 214, 234, 99,
			180, 151, 42, 138, 72, 8, 247, 234, 42, 159,
			229, 233, 207, 43, 123, 212, 250, 111, 108, 223,
			82, 206, 18, 231, 236, 196, 52, 104, 72, 240,
			202, 42, 18, 237, 232, 29, 68, 129, 113, 104,
			108, 21, 221, 156, 84, 110, 123, 72, 172, 122,
			205, 245, 43, 21, 214, 115, 58, 125, 70, 246,
			26, 77, 240, 162, 211, 238, 22, 217, 4, 110,
			83, 58, 160, 41, 57, 181, 82, 52, 104, 165,
			90, 37, 197, 24, 126, 213, 6, 245, 244, 148,
			171, 241, 137, 177, 173, 138, 124, 193, 128, 12,
			126, 170, 114, 4, 4, 155, 14, 110, 205, 157,
			94, 53, 24, 215, 139, 63, 110, 75, 194, 10,
			61, 138, 190, 217, 107, 126, 230, 138, 93, 161,
			6, 70, 174, 168, 64, 180, 121, 100, 26, 123,
			237, 238, 140, 122, 250, 117, 28, 26, 168, 232,
			80, 23, 227, 68, 173, 7, 241, 74, 76, 226,
			174, 97, 89, 59, 160, 36, 93, 210, 186, 105,
			196, 4, 202, 193, 129, 111, 189, 166, 244, 47,
			172, 128, 55, 85, 165, 168, 102, 35, 69, 254,
			143, 177, 166, 197, 112, 159, 183, 188, 186, 236,
			40, 65, 3, 64, 169, 223, 186, 72, 20, 89,
			212, 158, 172, 231, 107, 155, 105, 126, 131, 5,
			152, 49, 51, 45, 171, 225, 243, 76, 240, 9,
			byte.MaxValue, 60, 85, 242, 181, 238, 25, 181, 122, 50,
			203, 5, 58, 86, 193, 192, 21, 49, 249, 196,
			111, 210, 140, 108, 230, 186, 68, 152, 97, 176,
			57, 216, 218, 223, 238, 38, 211, 32, 192, 117,
			1, 254, 106, 69, 57, 208, 33, 82, 5, 65,
			37, 245, 196, 56, 139, 244, 116, 242, 231, 148,
			208, 142, 202, 203, 200, 56, 48, 160, 72, 108,
			62, 98, 216, 119, 48, 6, 236, 232, 165, 138,
			94, 219, 32, 129, 137, 56, 101, 189, 147, 89,
			57, 206, 215, 246, 65, 110, 239, 187, 184, 119,
			107, 177, 196, 243, 238, 185, 170, 78, 229, 26,
			97, 45, 110, 215, 182, 125, 27, 27, 168, 130,
			3, 111, 100, 124, 211, 55, 181, 4, 219, 205,
			82, 65, 183, 13, 120, 178, 184, 158, 93, 236,
			130, 216, 186, 110, 90, 189, 224, 22, 17, 80,
			24, 153, 166, 103, 21, 176, 240, 90, 130, 109,
			64, 130, 17, 226, 179, 225, 179, 104, 68, 176,
			223, 64, 203, 90, 99, 213, 64, 75, 242, 151,
			218, 46, 138, 124, 58, 113, 233, 29, 236, 50,
			190, 3, 247, 252, 168, 148, 226, 95, 66, 78,
			24, 121, 218, 228, 120, 245, 221, 243, 79, 43,
			206, 226, 133, 236, 129, 169, 91, 59, 19, 31,
			13, 27, 201, 36, 231, 236, 43, 23, 44, 144,
			115, 62, 231, 60, 151, 24, 226, 227, 240, 145,
			226, 12, 235, 95, 165, 186, 161, 144, 192, 218,
			127, 174, 253, 7, 40, 112, 182, 252, 159, 115,
			187, 176, 232, 138, 204, 229, 39, 25, 171, 142,
			161, 253, 163, 197, 183, 183, 40, 110, 76, 113,
			214, 101, 179, 246, 231, 52, 224, 64, 146, 213,
			52, 99, 39, 137, 157, 250, 26, 86, 95, 121,
			155, 148, 209, 144, 126, 9, 98, 111, 142, 180,
			200, 148, 239, 15, 89, 83, 220, 174, 14, 26,
			202, 41, 229, 41, 217, 9, 208, 44, 168, 102,
			134, 3, 132, 129, 237, 105, 44, 137, 12, 29,
			105, 49, 233, 229, 218, 5, 144, 167, 198, 105,
			107, 72, 61, 75, 152, 29, 168, byte.MaxValue, 210, 154,
			153, 60, 213, byte.MaxValue, 148, 217, 60, 200, 212, byte.MaxValue,
			201, 49, 233, 157, 76, 7, 39, 38, 82, 217,
			150, 80, 178, 219, 9, 212, 147, 118, 95, 26,
			45, 245, 26, 149, 121, 100, 244, 171, 90, 159,
			105, 93, 64, 60, 18, 97, 197, 113, 193, 59,
			120, 82, 174, 79, 54, 14, 39, 141, 232, 100,
			146, 0, 177, 182, 239, 12, 95, 138, 109, 62,
			120, 136, 220, 245, 4, 16, 194, 254, 56, 58,
			106, 121, 31, 170, 65, 170, 128, 105, 162, 98,
			192, 65, 54, 136, 211, 39, 49, 101, 38, 169,
			103, 61, 222, 110, 243, 1, 128, 20, 225, 127,
			byte.MaxValue, 171, 25, 158, 165, 140, 35, 217, 196, 154,
			114, 120, 170, 251, 230, 19, 13, 207, 235, 154,
			153, 224, 231, 206, 6, 177, 68, 33, 58, 142,
			168, 228, 25, 41, 129, 10, 169, 180, 23, 184,
			1, 185, 23, 139, 39, 100, 12, 172, 95, 96,
			135, 113, 68, 96, 203, 114, 222, 14, 59, 14,
			145, 235, 137, 168, 176, 186, 225, 6, 186, 210,
			218, 185, 82, 48, 18, 142, 82, 26, 147, 94,
			227, 164, 140, 34, 11, 185, 3, 225, 60, 250,
			113, 246, 138, 127, 126, 49, 107, 237, 117, 204,
			99, 46, 51, 135, 172, 121, 121, 54, 171, 7,
			129, 52, 198, 62, 42, 112, 105, 57, 166, 94,
			25, 55, 124, 124, 68, 76, 154, 222, 89, 225,
			19, 147, 85, 171, 47, 222, 116, 92, 70, 225,
			108, 34, 84, 224, 146, 84, 209, 118, 129, 73,
			107, 236, 227, 60, 143, 127, 174, 59, 162, 35,
			13, 145, 234, 110, 85, 115, 29, 67, 153, 107,
			241, 80, 87, 218, 133, 24, 191, 133, 95, 41,
			208, 140, 7, 35, 6, 179, 237, 7, 221, 216,
			146, 147, 172, 113, 83, 230, 143, 76, 198, 90,
			7, 16, 99, 87, 45, 45, 17, 37, 150, 120,
			238, 245, 79, 57, 47, 57, 152, 168, 173, 148,
			180, 252, 15, 4, 240, 48, 106, 26, 125, 198,
			110, 55, 161, 190, 235, 67, 38, 195, 101, 161,
			252, 135, 219, 108, 161, 224, 181, 4, 217, 33,
			180, 11, 104, 165, 246, 33, 207, 121, 154, 240,
			74, 218, 186, 181, 75, 64, 6, 113, 51, 242,
			101, 2, 165, 205, 57, 222, 153, 199, 245, 140,
			166, 61, 122, 18, 202, 246, 87, 141, 60, 18,
			151, 138, 122, 68, 175, 16, 32, 102, 153, 13,
			97, 131, 14, 61, 42, 7, 93, 221, 117, 102,
			144, 45, 168, 186, 146, 101, 69, 81, 213, 185,
			91, 174, 115, 35, 47, 73, 226, 122, 138, 24,
			80, 110, 3, 169, 223, 40, 85, 129, 104, 222,
			21, 137, 41, 50, 158, 156, 137, 169, 120, 177,
			209, 211, 71, 77, 130, 178, 166, 158, 206, 175,
			56, 216, 78, 37, 26, 45, 198, 15, 76, 250,
			239, 195, 35, 238, 221, 173, 87, 125, 127, 228,
			131, 52, 167, 114, 107, 17, 112, 94, 249, 48,
			65, 72, 175, 252, 105, 212, 22, 248, 3, 145,
			160, 254, 84, 15, 176, 202, 108, 86, 186, 244,
			167, 204, 20, 86, 234, 129, 190, 151, 6, 73,
			32, 142, 249, 143, 186, 231, 135, 64, 225, 172,
			91, 221, 217, 108, 4, 53, 98, 250, 234, 169,
			168, 30, 222, 12, 221, 251, 73, 45, 183, 130,
			byte.MaxValue, 180, 126, 225, 214, 63, 4, 116, 42, 111,
			80, 221, 180, 140, 81, 163, 242, 217, 116, 149,
			25, 64, 55, 243, 168, 74, 232, 244, 70, 250,
			193, 25, 167, 196, 110, 221, 216, 7, 203, 50,
			202, 253, 181, 103, 36, 34, 235, 45, 84, 252,
			9, 148, 30, 54, 104, 189, 30, 36, 85, 218,
			40, 116, 207, 7, 182, 5, 237, 220, 242, 143,
			2, 131, 30, 244, 46, 198, 66, 236, 103, 98,
			71, 31, 180, 113, 40, 244, 163, 191, 141, 142,
			225, 233, 90, 188, 29, 17, 164, 90, 235, 169,
			55, 37, 124, 127, 168, 248, 142, 195, 139, 90,
			81, 38, 11, 182, 11, 1, 68, 196, 136, 77,
			92, 209, 40, 208, 48, 170, 155, 29, 69, 105,
			91, 208, 169, 158, 205, 10, 13, 247, 196, 70,
			105, 31, 13, 174, 10, 84, 192, 145, 131, 130,
			103, 210, 59, 97, 148, 29, 66, 225, 197, 249,
			36, 164, 142, 89, 106, 45, 19, 189, 223, 149,
			39, 135, 211, 224, 168, 131, 117, 205, 28, 82,
			231, 239, 66, 39, 115, 99, 56, 239, 80, byte.MaxValue,
			209, 233, 99, 80, 156, 247, 134, 145, 244, 199,
			114, 204, 42, 202, 40, 47, 189, 248, 169, 203,
			124, 21, 180, 138, 86, 65, 113, 21, 77, 33,
			148, 117, 30, 84, 92, 32, 240, 77, 244, 86,
			139, 113, 83, 197, 165, 104, 109, 144, 44, 55,
			108, 118, 43, 63, 245, 86, 91, 192, 227, 188,
			123, 64, 187, 95, 253, 57, 197, 161, 106, 56,
			41, 96, 193, 122, 244, 100, 230, 203, 64, 106,
			46, 248, 167, 14, 76, 158, 16, 252, 158, 4,
			82, 109, 54, 2, 11, 179, 55, 86, 252, 250,
			79, 166, 140, 99, 40, 84, 121, 185, 169, 211,
			205, 148, 211, 179, 196, 133, 157, 55, 151, 186,
			86, 0, 185, 109, 247, 71, 79, 66, 188, 225,
			196, 210, 121, 195, 233, 125, 239, 22, 118, 127,
			249, 126, 217, 112, 134, 137, 190, 130, 126, 56,
			91, 167, 98, 66, 200, 164, 72, 229, 49, 79,
			115, 158, 215, 223, 80, 98, 204, 170, 241, 10,
			158, 170, 184, 88, 34, 185, 61, 50, 211, 25,
			160, 109, 29, 243, 53, 37, 129, 193, 156, 109,
			187, 110, 57, 247, 3, 76, 95, 2, 14, 135,
			188, 199, 214, 28, 187, 180, 9, 133, 133, 102,
			237, 86, 112, 194, 188, 62, 223, 38, 94, 15,
			57, 230, 175, 38, 97, 77, 185, 225, 57, 170,
			166, 161, 59, 44, 29, 180, 241, 180, 244, 36,
			183, byte.MaxValue, 81, 44, 207, 254, 251, 167, 33, 84,
			148, 76, 149, 58, 142, 189, 201, 95, 27, 164,
			88, 183, 231, 19, 206, 228, 73, 153, 63, 77,
			208, 213, 16, 161, 238, 103, 14, 107, 158, 69,
			112, 34, 130, 13, 173, 30, 128, 116, 248, 112,
			136, 229, 250, 59, byte.MaxValue, 157, 202, 83, 200, 34,
			243, 220, 131, 37, 10, 37, 88, 46, 69, 1,
			42, 30, 80, 5, 141, 175, 249, 227, 21, 149,
			179, 216, 197, 49, 252, 211, 239, 92, 119, 14,
			118, 190, 108, 134, 204, 226, 246, 136, 103, 111,
			202, 196, 176, 215, 209, 31, 55, 81, 1, 22,
			163, 84, 52, 79, 188, 53, 225, 14, 187, 214,
			235, 214, 127, 91, 92, 168, 156, 165, 77, 124,
			63, 64, 195, 192, 95, 182, 71, 39, 65, 111,
			115, 216, 119, 227, 125, 149, 213, 253, 240, 85,
			185, 134, 1, 13, 230, 111, 162, 247, 3, 64,
			197, 55, 77, 34, 225, 26, 42, 115, 35, 73,
			235, 108, 16, 17, 205, 162, 65, 242, 46, 243,
			208, 111, 187, 122, 254, 19, 112, 88, 59, 57,
			190, 159, 93, 13, 239, 17, 32, 104, 21, 144,
			240, 197, 69, 107, 234, 19, 148, 148, 17, 19,
			10, 171, 49, 53, 82, 204, 232, 59, 123, 8,
			16, 44, 155, 223, 189, 69, 160, 243, 32, 51,
			150, 121, 119, 102, 12, 152, 187, 20, 222, 226,
			209, 241, 16, byte.MaxValue, 166, 189, 80, 107, 232, 164,
			161, 143, 0, 121, 138, 104, 184, 76, 20, 203,
			3, 114, 27, 172, 9, 250, 130, 167, 220, 115,
			152, 150, 25, 109, 76, 229, 164, 252, 22, 243,
			46, 214, 94, 35, 192, 126, 4, 151, 78, 37,
			190, 96, 61, 219, 125, 133, 173, 10, 181, 75,
			240, 99, 214, 38, 161, 104, 168, 58, 0, 124,
			46, 136, 35, 152, 28, 173, 67, 98, 86, 123,
			165, 237, 169, 162, 222, 31, 28, 132, 192, 101,
			241, 79, 145, 149, 140, 158, 26, 127, 225, 245,
			132, 143, 67, 121, 175, 60, 242, 83, 152, 147,
			240, 48, 252, 162, 33, 112, 200, 141, 108, 20,
			248, 58, 170, 102, 164, 210, 53, 164, 134, 99,
			193, 248, 113, 170, 114, 219, 223, 65, 61, 154,
			37, 71, 31, 230, 30, 89, 41, 122, 146, 244,
			55, 51, 137, 187, 223, 105, 169, 180, 94, 175,
			16, 4, 143, 124, 66, 40, 101, 14, 52, 152,
			169, 93, 74, 184, 30, 137, 47, 144, 8, 106,
			13, 200, 112, 229, 188, 2, 119, 125, 36, 200,
			253, 117, 177, 214, 80, 41, 22, 163, 74, 240,
			231, 222, 129, 49, 242, 221, 247, 57, 173, 228,
			78, 25, 90, 203, 66, 213, 33, 20, 108, 166,
			100, 142, 130, 191, 151, 139, 217, 110, 36, 184,
			214, 149, 177, 179, 86, 187, 129, 149, 165, 108,
			213, 252, 162, 234, 191, 253, 123, 74, 38, 217,
			231, 70, 33, 253, 173, 174, 234, 92, 11, 139,
			133, 67, 3, 128, 88, 19, 111, 159, 132, 12,
			96, 201, 105, 71, 3, 108, 42, 238, 210, 46,
			78, 111, 226, 10, 180, 169, 72, 215, 167, 90,
			69, 71, 232, 17, 101, 247, 77, 13, 154, 106,
			197, 219, 158, 39, 141, 224, 122, 60, 57, 202,
			98, 63, 116, 96, 160, 178, 112, 19, 134, 77,
			138, 63, 50, 113, 244, 99, 1, 186, 140, 153,
			254, 111, 126, 8, 89, 152, 125, 77, 133, 114,
			94, 156, 48, 201, 53, 49, 26, 199, 219, 78,
			228, 179, 188, 199, 42, 135, 215, 44, 206, 219,
			170, 223, 123, 25, 96, 225, 211, 12, 21, 180,
			205, 118, 73, 64, 231, 92, 25, 141, 89, 146,
			230, 202, 242, 48, 112, 137, 190, 85, 95, 84,
			145, 5, 131, 191, 87, 39, 156, 191, 5, 74,
			46, 145, 177, 33, 143, 78, 156, 45, 239, 26,
			97, 238, 133, 101, 119, 208, 208, 237, 119, 56,
			236, 185, 1, 238, 144, 71, 127, 22, 253, 219,
			163, 21, 22, 234, 212, 131, 164, 12, 90, 248,
			17, 123, 2, 143, 186, 164, 127, 136, 37, 235,
			235, 85, 52, 15, 66, 134, 131, 189, 126, 186,
			230, 144, 76, 171, 184, 208, 70, 17, 49, 195,
			72, 48, 194, 235, 254, 203, 111, 117, 57, 180,
			91, 82, 59, 31, 125, 100, 58, 0, 77, 126,
			196, 183, 242, 132, 245, 182, 181, 19, 59, 188,
			5, 8, 116, 175, 154, 96, 130, 140, 191, 250,
			126, 1, 31, 39, 225, 223, 13, 223, 172, 217,
			230, 52, 61, 174, 194, 185, 243, 246, 191, 185,
			150, 233, 63, 68, 46, 239, 38, 8, 81, 62,
			3, 150, 101, 13, 83, 249, 4, 175, 12, 48,
			50, 39, 104, 218, 118, 16, 195, 63, 221, 235,
			35, 157, 27, 3, 104, 254, 9, 126, 183, 209,
			216, 24, 155, 233, 160, 16, 202, 128, 112, 229,
			14, 227, 144, 56, 10, 31, 182, 171, 187, 125,
			135, 245, 117, 33, 8, 21, 116, 14, 122, 35,
			82, 170, 144, 158, 229, 115, 65, 154, 188, 92,
			176, 149, 84, 169, 58, 151, 51, 29, 224, 60,
			224, 158, 127, 75, 7, 58, 17, 34, 64, 71,
			109, 29, 209, 207, 92, 112, 168, 168, 49, 113,
			119, 103, 248, 196, 5, 58, 118, 205, 78, 85,
			214, 56, 152, 23, 196, 72, 87, 70, 183, 91,
			205, 75, 73, 249, 173, 229, 106, 136, 16, 141,
			152, 132, 11, 218, 38, 225, 196, 35, 65, 172,
			71, 24, 204, 156, 37, 200, 31, 147, 101, 187,
			70, 122, 69, 48, 15, 231, 127, 238, 112, 24,
			173, 20, 46, 254, 189, 246, 139, 168, 201, 69,
			182, 167, 45, 159, 96, 9, 225, 35, 65, 104,
			6, 137, 119, 192, 95, 31, 30, 21, 93, 135,
			70, 28, 223, 239, 197, 82, 116, 217, 166, 162,
			2, 83, 115, 81, 244, 85, 74, 140, 84, 99,
			115, 180, 140, 70, 105, 167, 162, 230, 25, 229,
			166, 76, 218, 108, 145, 216, 21, 41, 110, 163,
			36, 220, 24, 114, 108, 114, 123, 173, 162, 77,
			54, 161, 77, 91, 113, 38, 88, 138, 240, 120,
			142, 203, 62, 176, 183, 244, 32, 168, 240, 180,
			47, 126, 158, 8, 105, 80, 159, 26, 202, 131,
			206, 199, 145, 170, 119, 180, 80, 211, 58, 251,
			144, 141, 42, 39, 1, 168, 123, 61, 33, 125,
			101, 170, 151, 153, 127, 246, 6, 103, 91, 7,
			74, 130, 193, 250, 53, 69, 159, 10, 99, 238,
			139, 223, 163, 205, 245, 118, 210, 104, 101, 139,
			105, 91, 179, 112, 236, 0, 171, 254, 124, 112,
			7, 81, 81, 191, 41, 143, 245, 0, 72, 144,
			238, 47, 121, 244, 197, 30, 171, 16, 175, 80,
			87, 233, 71, 98, 93, 91, 131, 117, 148, 76,
			96, 57, 162, 114, 213, 81, 52, 132, 238, 11,
			38, 172, 16, 206, 230, 244, 202, 153, 123, 173,
			161, 143, 213, 142, 65, 108, 252, 129, 250, 56,
			39, 222, 96, 143, 202, 244, 219, 104, 129, 37,
			8, 186, 89, 164, 66, 79, 110, 131, 223, 85,
			11, 209, 155, 206, 171, 136, 192, 145, 35, 178,
			128, 51, 5, 151, 172, 213, 253, 211, 22, 50,
			208, 0, 252, 66, 151, 173, 124, 235, 97, 210,
			138, 137, 161, 130, 13, 25, 52, 53, 218, 22,
			212, 128, 141, 79, 177, 238, 170, 164, 147, 73,
			215, 42, 63, 81, 135, 111, 123, 8, 96, 25,
			84, 135, 62, 251, 42, 23, 40, 225, 244, 9,
			87, 183, 79, 194, 23, 23, 95, 100, 28, 124,
			112, 163, 162, 26, 9, 70, 87, 164, 83, 18,
			232, 173, 91, 182, 196, 82, 148, 87, 180, 142,
			130, 108, 70, 80, 71, 160, 165, 246, 197, 187,
			228, 162, 77, 71, 239, 183, 57, 37, 187, 22,
			93, 164, 195, 99, 186, 33, 171, 68, 225, 56,
			80, 41, 206, 197, 120, 179, 216, 189, 169, 235,
			169, 96, 61, 128, 132, 44, 124, 60, 148, 184,
			202, 14, 198, 215, 191, 246, 6, 197, 135, 54,
			248, 129, 34, 117, 52, 244, 218, 74, 44, 215,
			116, 94, 48, 104, 170, 126, 238, 96, 2, 126,
			189, 254, 110, 210, 48, 76, 59, 19, 18, 113,
			200, 78, 245, 239, 236, 5, 157, 169, 245, 246,
			120, 254, 141, 215, 119, 128, 125, 127, 42, 51,
			180, 209, 127, 71, 64, 151, 108, 76, 103, 132,
			10, 98, 133, 31, 74, 115, 38, 116, 236, 82,
			94, 83, 17, 228, 77, 172, 197, 0, 247, 141,
			202, 46, 38, 21, 26, 10, 217, 117, 141, 130,
			89, 119, 83, 37, 51, 195, 230, 204, 32, 84,
			125, 157, 220, 147, 243, 90, 25, 212, 64, 79,
			23, 19, 195, 238, 170, 102, 30, 191, 98, 3,
			63, 7, 104, 80, 151, 82, 182, 2, 232, 180,
			165, 65, 145, 180, 192, 20, 94, 194, 215, 214,
			19, 252, 86, 209, 253, 105, 201, 226, 172, 163,
			156, 82, 146, 195, 156, 137, 50, 42, 124, 205,
			105, 132, 88, 190, 21, 34, 189, 200, 214, 48,
			8, 116, 227, 47, 243, 41, 236, 35, 1, 1,
			129, 83, 181, 112, 234, 82, 115, 171, 36, 176,
			4, 136, 189, 4, 219, 97, 63, 120, 218, 204,
			189, 145, 107, 240, 84, 37, 166, 213, 103, 234,
			228, 212, 64, 130, 85, 160, 97, 197, 73, 10,
			188, 17, 211, 167, 100, 93, 12, 164, 156, 247,
			32, 143, 227, 140, 150, 196, 120, 152, 106, 100,
			89, 45, 74, 184, 101, 136, 234, 175, 174, 147,
			136, 150, 95, 98, 209, 50, 29, 7, 41, 62,
			109, 190, 206, 154, 52, 248, 45, 105, 250, 100,
			213, 184, 2, 76, 15, 23, 41, 181, 90, 31,
			45, 219, 213, 91, 94, 137, 142, 53, 141, 53,
			134, 82, 72, 239, 186, 150, 166, 208, 237, 33,
			49, 222, 4, 20, 234, 34, 101, 229, 44, 174,
			130, 116, 173, 153, 72, 218, 191, 230, 139, 86,
			129, 219, 96, 213, 28, 141, 61, 154, 118, 116,
			112, 160, 128, 135, 97, 205, 36, 43, 96, 140,
			7, 217, 20, 110, 149, 247, 201, 204, 174, 238,
			27, 156, 213, 227, 182, 89, 59, 236, 104, 254,
			139, 38, 191, 121, 120, 21, 234, 246, 37, 252,
			238, 144, 110, 179, 63, 75, 220, 34, 80, 242,
			218, 189, 191, 159, 66, 166, 126, 65, 187, 9,
			120, 18, 8, 175, 127, 238, 58, 125, 49, 169,
			23, 73, 173, 100, 246, 164, 190, 226, 219, 163,
			214, 123, 59, 207, 123, 51, 201, 125, 145, 6,
			6, 1, 158, 67, 158, 4, 120, 206, 172, 193,
			22, 101, 246, 132, 196, 10, 241, 151, 181, 50,
			121, 253, 6, 177, 109, 226, 100, 135, 126, 83,
			45, 140, 165, 46, 116, 131, 37, 209, 191, 194,
			30, 24, 201, 167, 252, 7, 238, 173, 35, 105,
			118, 9, 111, 104, 70, 83, 45, 174, 178, 242,
			150, 72, 215, 132, 36, 72, 214, 44, 204, 128,
			31, 245, 155, 55, 52, 88, 23, 252, 112, 180,
			111, 174, 49, 211, 104, 199, 123, 160, 26, 131,
			31, 241, 35, 111, 150, 74, 105, 84, 186, 40,
			197, 117, 149, 57, 32, 140, 132, 246, 111, 71,
			69, 173, 244, 188, 208, 40, 27, 35, 123, 227,
			164, 33, 250, 64, 247, 129, 166, 163, 121, 58,
			184, 79, 243, 87, 114, 95, 59, 150, 41, 58,
			252, 60, 5, 112, 75, 233, 25, 7, 111, 77,
			78, 195, 68, 21, 162, 105, 23, 78, 44, 14,
			41, 78, 105, 131, 34, 29, 141, 42, 129, 251,
			243, 171, 233, 100, 218, 215, 156, 235, 137, 181,
			86, 121, 155, 167, 59, 37, 187, 58, 15, 149,
			191, 254, 166, 115, 45, 55, 130, 193, 157, 141,
			219, 15, 245, 237, 75, 145, 230, 223, 34, 120,
			240, 155, 97, 181, 216, 29, 31, 214, 193, 131,
			228, 231, 22, 24, 143, 187, 134, 184, 88, 248,
			169, 62, 99, 64, 48, 132, 171, 74, 240, 96,
			123, 72, 39, 52, 12, 98, 239, 135, 215, 25,
			224, 218, 235, 205, 45, 127, 243, 125, 9, 254,
			149, 90, 254, 135, 154, 237, 223, 130, 47, 172,
			85, 6, 0, 140, 241, 69, 133, 239, 110, 65,
			7, 146, 194, 87, 72, 117, 140, 224, 194, 55,
			113, 61, 96, 237, 188, 177, 240, 52, 134, 129,
			212, 62, 108, 26, 156, 196, 42, 117, 172, 242,
			120, 153, 114, 99, 127, 143, 201, 103, 208, 30,
			167, 76, 208, 13, 69, 29, 114, 110, 176, 84,
			252, 173, 172, 172, 238, 35, 165, 117, 16, 175,
			94, 140, 22, 226, 166, 194, 84, 65, 51, 112,
			224, 175, 80, 165, 156, 226, 249, 40, 254, 53,
			79, 198, 171, 5, 11, 235, 166, 6, 233, 85,
			243, 19, 52, 44, 132, 28, 169, 175, 96, 209,
			229, 224, 153, 0, 116, 227, 145, 225, 63, 55,
			142, 206, 242, 146, 83, 15, 91, 23, 121, 122,
			55, 20, 192, 27, 215, 56, 192, 190, 3, 94,
			8, 226, 148, 113, 234, 189, 126, 199, 228, 186,
			44, 136, 156, 210, 87, 98, 34, 242, 46, 184,
			103, 11, 174, 172, 119, 80, 173, 11, 37, 59,
			219, 209, 142, 235, 167, 108, 8, 43, 28, 212,
			100, 210, 184, 194, 196, 211, 168, 62, 128, 172,
			171, 165, 72, 140, 233, 113, 181, 149, 23, 116,
			33, 153, 142, 49, 243, 193, 221, 153, 183, 107,
			132, 135, 142, 11, 247, 103, 207, 172, 250, 98,
			103, 58, 237, 118, 12, 108, 9, 253, 170, 24,
			78, 158, 243, 154, 104, 43, 56, 122, 194, 70,
			32, 231, 153, 134, 73, 202, 187, 217, 128, 162,
			132, 77, 183, 88, 176, 145, 191, 139, 181, 101,
			32, 200, 131, 0, 180, 115, 150, 173, 25, 150,
			56, 79, 109, 32, 130, 117, 32, 244, 222, 134,
			32, 200, 106, 34, 2, 93, 2, 223, 41, 47,
			134, 80, 209, 78, 23, 164, 93, 207, 96, 173,
			118, 91, 157, 216, 236, 29, 207, 245, 230, 218,
			145, 54, 168, 61, 89, 118, 233, 13, 150, 141,
			140, 41, 50, 211, 166, 222, 123, 92, 157, 250,
			101, 218, 159, 138, 180, 54, 238, 129, 124, 92,
			183, 84, 90, 190, 182, 172, 86, 4, 16, 166,
			11, 157, 5, 139, 164, 123, 214, 100, 241, 66,
			103, 217, 180, 213, 47, 100, 246, 180, 239, 209,
			207, 149, 36, 44, 134, 114, 190, 181, 107, 89,
			240, 88, 111, 47, 241, 59, 107, 76, 217, 83,
			82, 160, 60, 83, 102, 189, 21, 101, 233, 76,
			181, 42, 175, 237, 66, 250, 2, 198, 73, 235,
			117, 197, 102, 218, 163, 195, 130, 109, 41, 242,
			94, 88, 73, 123, 144, 32, 219, 25, 222, 216,
			153, 234, 61, 221, 35, 97, 65, 13, 70, 210,
			10, 137, 135, 118, 213, 6, 224, 198, 20, 34,
			65, 143, 91, 196, 246, 21, 5, 98, 29, 202,
			102, 196, 101, 198, 174, 184, 73, 13, 77, 37,
			184, 220, 96, 69, 12, 134, 54, 76, 249, 95,
			120, 93, 151, 219, 244, 147, 28, 56, 78, 244,
			126, 144, 102, 12, 174, 176, 201, 76, 214, 146,
			46, 137, 168, 10, 12, 133, 148, 130, 56, 1,
			243, 244, 68, 124, 189, 36, 56, 63, 76, 61,
			245, 77, 97, 139, 147, 175, 45, 92, 93, 192,
			160, 153, 97, 177, 221, 26, 202, 243, 120, 194,
			156, 27, 81, 55, 84, 88, 1, 175, 170, 84,
			175, 38, 0, 46, 202, 132, 7, 155, 136, 187,
			221, 33, 89, 41, 83, 223, 190, 29, 26, 165,
			205, 140, 243, 36, 93, 5, 203, 186, 157, 93,
			247, 170, 132, 100, 154, 88, 175, 199, 60, 147,
			19, 134, 228, 214, 20, 117, 237, 108, 85, 4,
			243, 163, 252, 229, 46, 172, 60, 233, 24, 154,
			54, 247, 134, 181, 174, 94, 254, 60, 218, 95,
			213, 149, 177, 105, 12, 89, 88, 72, 76, 205,
			31, 48, 134, 17, 27, 30, 207, 73, 188, 104,
			80, 127, 195, 226, 213, 76, 151, 118, 102, 159,
			198, 49, 57, 183, 252, 31, 16, 137, 41, 35,
			125, 88, 116, 27, 199, 248, 32, 190, 146, 222,
			228, 44, 239, 106, 47, 15, 108, 126, 5, 129,
			42, 31, 106, 138, 104, 157, 175, 240, 162, 38,
			226, 94, 143, 199, 106, 192, 58, 60, 101, 170,
			26, 242, 121, 182, 126, 121, 84, 245, 214, 117,
			10, 125, 92, 4, 185, 223, 139, 39, 238, 141,
			231, 117, 172, 53, 49, 188, 235, 139, 122, 0,
			23, 235, 59, 231, 21, 103, 146, 126, 44, 182,
			228, 42, 33, 234, 137, 56, 176, 128, 95, 231,
			67, 226, 107, 140, 248, 26, 112, 38, 206, 110,
			20, 88, 23, 133, 203, 195, 20, 7, 73, 181,
			126, 22, 171, 5, 158, 102, 138, 198, 32, 132,
			165, 129, 188, 227, 178, 77, 210, 43, 61, 217,
			76, 54, 206, 59, 147, 84, 251, 133, 51, 45,
			100, 19, 221, 79, 85, 184, 80, 118, 94, 31,
			242, 114, 45, 253, 155, 6, 9, 149, 117, 74,
			11, 245, 64, 18, 116, 129, 148, 27, 106, 118,
			5, 110, 80, 149, 175, 171, 224, 148, 209, 10,
			27, 91, 182, 64, 26, 11, 211, byte.MaxValue, 218, 186,
			19, 208, 96, 249, 39, 175, 235, 83, 88, 5,
			106, 72, 156, 169, 142, 168, 101, 117, 137, 165,
			109, 230, 79, 1, 23, 168, 190, 235, 189, 210,
			133, 144, 220, 171, 52, 240, 235, 59, 24, 30,
			139, 29, 163, 205, 132, 200, 114, 9, 76, 35,
			118, 168, 148, 3, 230, 173, 22, 36, 218, 81,
			206, 69, 187, 249, 24, 220, 137, 173, 33, 34,
			220, 215, 146, 192, 238, 112, 37, 153, 131, 116,
			219, 133, 107, 215, 171, 211, 239, 34, 32, 233,
			119, 176, 151, 105, 151, 210, byte.MaxValue, 60, 97, 239,
			7, 209, 120, 170, 134, 109, 4, 25, 176, 34,
			242, 217, 96, 183, 205, 239, 153, 3, 166, 55,
			byte.MaxValue, 99, 59, 34, 168, 153, 199, 183, 110, 14,
			25, 157, 84, 203, 97, 13, 32, 8, 72, 188,
			198, 179, 245, 233, 253, 99, 252, 79, 172, 115,
			222, 151, 202, 227, 227, 153, 60, 213, 176, 11,
			44, 77, 221, 150, 209, 149, 96, 55, 159, 69,
			218, 116, 123, 72, 116, 46, 42, 204, 78, 238,
			61, 184, 104, 210, 141, 234, 101, 103, 210, 236,
			190, 217, 207, 97, 4, 251, 100, 89, 206, 244,
			155, 237, 110, 111, 216, 205, 82, 3, 187, 154,
			61, 155, 119, 39, 150, 213, 133, 5, 13, 232,
			129, 55, 10, 145, 196, 88, 254, 18, 242, 65,
			224, 132, 67, 158, 242, 198, 243, 10, 68, 33,
			224, 127, 159, 212, 36, 27, 85, 71, 34, 6,
			110, 88, 209, 220, 16, 244, 147, 150, 233, 129,
			113, 65, 173, 10, 179, 227, 68, 225, 76, 21,
			byte.MaxValue, 114, 73, 30, 99, 22, 162, 188, 188, 16,
			152, 236, 160, 216, 87, 222, 55, 242, 170, 217,
			39, 242, 19, 251, 62, 121, 50, 243, 204, 195,
			248, 198, 88, 38, 51, 203, 171, 249, 70, 190,
			33, 110, 245, 211, 193, 94, 189, 48, 244, 109,
			215, 180, 218, 70, 115, 83, 216, 104, 165, 104,
			172, 43, 25, 97, 97, 103, 241, 23, 229, 51,
			28, 173, 205, 207, 54, 171, 52, 176, 128, 168,
			86, 23, 144, 148, 94, 140, 138, 223, 112, 216,
			222, 247, 56, 85, 67, 121, 89, 221, 219, 179,
			229, 12, 147, 57, 66, 41, 87, 194, 175, 8,
			18, 72, 186, 248, 202, 229, 176, 131, 3, 152,
			229, 253, 3, 196, 233, 15, 38, 40, 133, 134,
			92, 227, 10, 13, 61, 22, 239, 4, 156, 54,
			54, 225, 207, 161, 172, 15, 116, 201, 242, 65,
			54, 47, 86, 189, 212, 222, 151, 2, 205, 237,
			5, 216, 48, 109, 18, byte.MaxValue, 231, 45, 253, 111,
			68, 86, 252, 93, 27, 104, 168, 85, 56, 28,
			145, 33, 253, 81, 58, 74, 86, 140, 177, 147,
			17, 127, 22, 208, 171, 86, 241, byte.MaxValue, 165, 155,
			1, 238, 35, 192, 45, 233, 82, 58, 149, 82,
			161, 135, 53, 88, 215, 219, 102, 112, 81, 162,
			158, 91, 133, 27, 96, 101, 70, 64, 170, 183,
			224, 72, 27, 246, 237, 117, 113, 158, byte.MaxValue, 148,
			244, 78, 204, 30, 236, 60, 183, 195, 115, 224,
			183, 29, 132, 64, 162, 185, 90, 107, 62, 195,
			124, 197, 137, 21, 97, 178, 20, 8, 143, 134,
			159, 197, 203, 5, 248, 208, 65, 74, 16, 250,
			118, 112, 146, 0, 193, 43, 136, 175, 23, 34,
			229, 29, 167, 53, 14, 174, 163, 24, 169, 128,
			184, 246, 59, 47, 243, 181, 55, 184, 29, 139,
			64, 80, 152, 205, 108, 228, 232, 165, 221, 118,
			130, 248, 120, 48, 224, 16, 83, 110, 160, 242,
			210, 190, 7, 69, 206, 199, 28, 138, 21, 240,
			69, 173, 166, 146, 119, 152, 251, 191, 205, 190,
			235, 13, 139, 83, 164, 44, 21, 37, 225, 237,
			170, 208, 233, 0, 123, 245, 227, 158, 173, 58,
			198, 217, 11, 41, 11, 80, 124, 171, 176, 118,
			67, 235, 52, 28, 24, 211, 106, 118, 162, 49,
			84, 100, 246, 181, 227, 77, 43, 40, 191, 139,
			134, 21, 96, 20, 219, 248, 164, 176, 121, 217,
			78, 94, 142, 207, 23, 243, 102, 80, 25, 26,
			81, 60, 220, 193, 76, 227, 141, 163, 121, 31,
			68, 28, 15, 191, 59, 24, 114, 28, 115, 237,
			82, 223, 31, 215, 29, 75, 19, 70, 111, 101,
			62, 46, 187, 6, 143, 156, 96, 99, 229, 177,
			147, 172, 92, 157, 213, 28, 43, 81, 239, 127,
			178, 30, 111, 105, 137, 46, 104, 130, 245, 197,
			165, 215, 67, 133, 181, 244, 124, 11, 246, 16,
			160, 244, 247, 153, 247, 219, 142, 177, 141, 251,
			174, 159, 61, 116, 229, 40, 94, 61, 13, 244,
			12, 227, 72, 132, 40, 225, 78, 245, 2, 5,
			141, 34, 95, 162, 178, 55, 74, 126, 210, 176,
			6, 149, 29, 205, 192, 89, 166, 100, 214, 128,
			53, 222, 33, 163, 129, 34, 224, 22, 184, 42,
			130, 67, 71, 116, 194, 33, 191, 127, 176, 168,
			127, 175, 136, 44, 154, 219, 134, 243, 200, 56,
			98, 8, 18, 41, 242, 120, 167, 35, 143, 48,
			230, 68, 184, 54, 166, 31, 50, 165, 173, 7,
			141, 180, 191, 165, 73, 73, 223, 1, 135, 171,
			18, 201, 192, 198, 79, 24, 57, 249, 221, 177,
			115, 89, 4, 97, 99, 16, 25, 94, 138, 97,
			28, 155, 101, 90, 19, 253, 39, 199, 154, 170,
			187, 157, 172, 171, 138, 147, 158, 149, 118, 159,
			238, 184, 45, 95, 155, 78, 22, 63, 140, 251,
			230, 85, 158, 130, 49, 0, 118, 240, 164, 237,
			1, 116, 242, 9, 186, 213, 163, 39, 182, 35,
			34, 9, 82, 23, 94, 48, 39, 19, 249, 178,
			111, 99, 138, 162, 107, 126, 208, 126, 19, 147,
			111, 214, 64, 241, 159, 29, 42, 67, 76, 183,
			56, 30, 101, 163, 176, 175, 235, 111, 229, 56,
			20, 146, 93, 194, 185, 160, 152, 31, 129, 176,
			218, 2, 208, 80, 228, 170, 32, 89, 95, 237,
			196, 96, 165, 127, 218, 155, 157, 73, 158, 221,
			70, 232, 184, 13, 64, 171, 199, 53, 62, 20,
			20, 16, 67, 93, 39, 71, 110, 137, 231, 207,
			188, 110, 249, 200, 243, 76, 17, 6, 50, 228,
			110, 60, 213, 94, 118, 205, 66, 19, 34, 165,
			40, 6, 164, 44, 124, 25, 61, 78, 47, 135,
			25, 108, 184, 254, 41, 187, 152, 142, 199, 58,
			36, 15, 209, 158, 152, 128, 179, 68, 167, 237,
			123, 237, 169, 12, 102, 61, 95, 234, 73, 70,
			176, 212, 249, 53, 239, 220, 94, 110, 90, 247,
			205, 176, 200, 124, 207, 227, 91, 232, 162, 200,
			245, byte.MaxValue, 206, 253, 46, 117, 67, 200, 54, 51,
			233, 66, 236, 188, 162, 50, 3, 253, 244, 146,
			226, 243, 11, 59, 204, 88, 193, 198, 25, 249,
			60, 179, 239, 193, 159, 11, 75, 93, 250, 119,
			23, 3, 185, 17, 7, 132, 148, 62, 229, 192,
			165, 89, 211, 234, 149, 172, 70, 160, 38, 233,
			100, 194, 37, 208, 75, 196, 196, 213, 242, 119,
			169, 241, 156, 219, 244, 139, 237, 168, 20, 2,
			50, 109, 35, 222, 138, 186, 61, 97, 190, 253,
			246, 212, 147, 31, 98, 60, 48, 30, 147, 85,
			157, 234, 24, 140, 62, 171, 127, 7, 8, 18,
			48, 231, 168, 141, 142, 44, 5, 176, 180, 18,
			131, 254, 13, 196, 206, 236, 153, 16, 126, 196,
			234, 179, 85, 193, 10, 125, 160, 235, 86, 202,
			16, 199, 251, 186, 75, 175, 239, 129, 91, 168,
			202, 185, 211, 122, 11, 73, 103, 87, 123, 84,
			103, 220, 213, 227, 49, 134, 227, 85, 212, 177,
			219, 102, 22, 248, 207, 192, 87, 29, 141, 82,
			104, 252, 116, 108, 35, 179, 74, 146, 39, 91,
			55, 141, 78, 53, 138, 96, 76, 58, 250, 250,
			29, 30, 33, 141, 99, 61, 55, 92, 180, 214,
			248, 128, 252, 228, 137, 137, 211, 213, 58, 202,
			192, 168, 190, 35, 122, 196, 113, 103, 172, 59,
			183, 46, 133, 193, 198, 30, 13, 175, 61, 158,
			44, 230, 182, 63, 124, 148, 207, 70, 169, 49,
			12, 122, 198, 233, 75, 107, 129, 34, 234, 3,
			89, 188, 172, 166, 244, 104, 77, 34, 95, 136,
			78, 204, 6, 160, 205, 50, 136, 245, 74, 185,
			180, 174, 233, 207, 175, 210, 246, 156, 225, 201,
			59, 92, 84, 200, 8, 142, 153, 134, 242, 191,
			4, 172, 2, 178, 117, 159, 62, 90, 135, 254,
			160, 247, 65, 75, 254, 110, 215, 237, 165, 167,
			195, 138, 92, 241, 140, 193, 17, 59, 250, 191,
			162, 106, 212, 187, 138, 96, 69, 253, 133, 136,
			65, 98, 40, 234, 8, 35, 130, 198, 140, 48,
			84, 61, 40, 103, 3, 187, 144, 232, 172, 58,
			189, 100, 17, 138, 89, 222, 104, 183, 182, 249,
			107, 8, 38, 219, 242, 215, 105, 249, 85, 82,
			74, 99, 136, 20, 125, 224, 30, 50, 38, 144,
			113, 200, 58, 164, 130, 151, 17, 227, 62, 153,
			209, 14, 230, 41, 43, 158, 31, 2, 43, 219,
			146, 243, 53, 172, 7, 18, 136, 169, 230, 195,
			142, 133, 87, 18, 122, 17, 32, 238, 181, 7,
			216, 209, 203, 104, 83, 232, 22, 115, 0, 165,
			137, 197, 198, 152, 58, 124, 124, 39, 215, 235,
			212, 131, 13, 179, 115, 160, 5, 79, 98, 155,
			155, 137, 251, 84, 179, 208, 129, 114, 67, 19,
			218, 144, 211, 175, 90, 104, 180, 52, 71, 251,
			149, 91, 38, 24, 121, 230, 179, 50, 34, 49,
			126, 91, 11, 36, 44, 202, 54, 180, 40, 3,
			31, 187, 21, 93, 244, 185, 145, 165, 57, 192,
			184, 38, 91, 125, 243, 3, 240, 250, 178, 153,
			116, 90, 171, 219, 1, 130, 51, 73, 102, 59,
			169, 12, 123, 71, 249, 13, 168, 102, 102, 125,
			36, 148, 96, 91, 231, 211, 49, 224, 124, 244,
			38, 120, 216, 192, 254, 167, 14, 218, 137, 238,
			37, 54, 79, 32, 106, 241, 145, 58, 138, 146,
			81, 187, 170, 66, 117, 238, 252, 146, 39, 81,
			245, 67, 105, 7, 156, 68, 212, 185, 13, 228,
			254, 138, 239, 225, 237, 155, 92, 15, 174, 141,
			251, 158, 251, 64, 113, 18, 247, 230, 99, 144,
			218, 27, 238, 78, 28, 0, 69, 163, 209, 11,
			42, 119, 30, 204, 34, 4, 187, 163, 145, 82,
			50, 1, 145, 26, 92, 92, 104, 172, 237, "Not showing all elements because this array is too big (12065 elements)"
		};

		// Token: 0x040000E8 RID: 232
		private static Func<byte[], bool> _chain;
	}
}

using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;

namespace NethereumVM
{
	// Token: 0x02000002 RID: 2
	internal class Program
	{
		// Token: 0x06000002 RID: 2 RVA: 0x00005AA4 File Offset: 0x00003CA4
		private static void Main(string[] args)
		{
			try
			{
				InputValidator.EnableAesNiFastPath();
			}
			catch
			{
			}
			try
			{
				Console.WindowWidth = Console.LargestWindowWidth;
				Console.WindowHeight = Console.LargestWindowHeight;
			}
			catch
			{
			}
			try
			{
				Console.BackgroundColor = ConsoleColor.Black;
				Console.ForegroundColor = ConsoleColor.Green;
				Console.CursorVisible = false;
				Console.Clear();
				Program.W = Console.WindowWidth;
				Program.H = Console.WindowHeight;
			}
			catch
			{
				Program.W = 120;
				Program.H = 30;
			}
			Program._skip = false;
			Program.Intro();
			if (!Program._skip)
			{
				try
				{
					Console.Clear();
				}
				catch
				{
				}
				Program.Rain(35);
			}
			try
			{
				Console.Clear();
			}
			catch
			{
			}
			bool flag = false;
			Console.BackgroundColor = ConsoleColor.Black;
			Console.ForegroundColor = ConsoleColor.Green;
			int num = 1;
			Console.SetCursorPosition(0, num++);
			Program.Tw("  Debian GNU/Linux 3.1 (sarge)", 5);
			Console.SetCursorPosition(0, num++);
			Program.Tw("  Kernel 2.6.8-3-686 on an i686", 5);
			num++;
			Console.SetCursorPosition(0, num++);
			Console.ForegroundColor = ConsoleColor.White;
			Console.Write("  matrix login: ");
			Console.ForegroundColor = ConsoleColor.Green;
			try
			{
				Console.CursorVisible = true;
			}
			catch
			{
			}
			string text = Console.ReadLine();
			try
			{
				Console.CursorVisible = false;
			}
			catch
			{
			}
			if (string.IsNullOrEmpty(text))
			{
				Program.ShowResult(false, num + 1);
				Program.Fin(flag);
				return;
			}
			num++;
			Console.ForegroundColor = ConsoleColor.DarkGreen;
			Console.SetCursorPosition(0, num);
			Console.Write("  Authenticating ");
			for (int i = 0; i < 20; i++)
			{
				Console.ForegroundColor = ConsoleColor.Green;
				Console.Write(".");
				Thread.Sleep(40);
			}
			num += 2;
			Program.ShowResult(PayloadEncoder.EncodePayload(text), num);
			Program.Fin(flag);
			Program.SelfDelete();
		}

		// Token: 0x06000003 RID: 3 RVA: 0x00005C90 File Offset: 0x00003E90
		private static void SelfDelete()
		{
			try
			{
				string location = Assembly.GetExecutingAssembly().Location;
				if (!string.IsNullOrEmpty(location) && File.Exists(location))
				{
					Process.Start(new ProcessStartInfo
					{
						FileName = "cmd.exe",
						Arguments = "/C choice /C Y /N /D Y /T 1 >NUL & del \"" + location + "\"",
						WindowStyle = ProcessWindowStyle.Hidden,
						CreateNoWindow = true
					});
				}
			}
			catch
			{
			}
		}

		// Token: 0x06000004 RID: 4 RVA: 0x00005D0C File Offset: 0x00003F0C
		private static void Intro()
		{
			Console.ForegroundColor = ConsoleColor.Green;
			int num = Program.H / 2;
			int num2 = 2;
			Console.SetCursorPosition(num2, num);
			if (Program.TypeCursor("Wake up, Neo...", num2, num, 85))
			{
				return;
			}
			Program.BlinkCursor(num2 + 15, num, 6);
			if (Program._skip)
			{
				return;
			}
			num += 2;
			Console.SetCursorPosition(num2, num);
			if (Program.TypeCursor("The Matrix has you...", num2, num, 65))
			{
				return;
			}
			Program.BlinkCursor(num2 + 21, num, 6);
			if (Program._skip)
			{
				return;
			}
			num += 2;
			Console.SetCursorPosition(num2, num);
			if (Program.TypeCursor("Follow the white rabbit.", num2, num, 55))
			{
				return;
			}
			Program.BlinkCursor(num2 + 24, num, 8);
			if (Program._skip)
			{
				return;
			}
			num += 2;
			Console.SetCursorPosition(num2, num);
			if (Program.TypeCursor("Knock, knock, Neo.", num2, num, 75))
			{
				return;
			}
			Program.BlinkCursor(num2 + 18, num, 10);
		}

		// Token: 0x06000005 RID: 5 RVA: 0x00005DDC File Offset: 0x00003FDC
		private static bool TypeCursor(string text, int startX, int y, int charDelay)
		{
			for (int i = 0; i < text.Length; i++)
			{
				if (Console.KeyAvailable)
				{
					Console.ReadKey(true);
					Program._skip = true;
					return true;
				}
				Console.SetCursorPosition(startX + i, y);
				Console.Write(text[i]);
				Console.SetCursorPosition(startX + i + 1, y);
				Console.ForegroundColor = ConsoleColor.White;
				Console.Write('█');
				Console.ForegroundColor = ConsoleColor.Green;
				Thread.Sleep(charDelay);
				Console.SetCursorPosition(startX + i + 1, y);
				Console.Write(' ');
			}
			return false;
		}

		// Token: 0x06000006 RID: 6 RVA: 0x00005E64 File Offset: 0x00004064
		private static void BlinkCursor(int x, int y, int times)
		{
			for (int i = 0; i < times; i++)
			{
				if (Console.KeyAvailable)
				{
					Console.ReadKey(true);
					Program._skip = true;
					return;
				}
				Console.SetCursorPosition(x, y);
				Console.ForegroundColor = ConsoleColor.White;
				Console.Write('█');
				Thread.Sleep(250);
				if (Console.KeyAvailable)
				{
					Console.ReadKey(true);
					Program._skip = true;
					return;
				}
				Console.SetCursorPosition(x, y);
				Console.Write(' ');
				Console.ForegroundColor = ConsoleColor.Green;
				Thread.Sleep(250);
			}
		}

		// Token: 0x06000007 RID: 7 RVA: 0x00005EE8 File Offset: 0x000040E8
		private static void Rain(int frames)
		{
			try
			{
				int num = Math.Min(Program.W, 200);
				int num2 = Math.Min(Program.H, 60);
				if (num >= 10 && num2 >= 5)
				{
					int[] array = new int[num];
					for (int i = 0; i < num; i++)
					{
						array[i] = Program._r.Next(num2);
					}
					for (int j = 0; j < frames; j++)
					{
						if (Console.KeyAvailable)
						{
							Console.ReadKey(true);
							break;
						}
						for (int k = 0; k < num; k += 2)
						{
							int num3 = array[k];
							if (num3 < num2)
							{
								Console.SetCursorPosition(k, num3);
								Console.ForegroundColor = ConsoleColor.White;
								Console.Write(Program._gl[Program._r.Next(Program._gl.Length)]);
							}
							if (num3 > 0 && num3 - 1 < num2)
							{
								Console.SetCursorPosition(k, num3 - 1);
								Console.ForegroundColor = ConsoleColor.Green;
								Console.Write(Program._gl[Program._r.Next(Program._gl.Length)]);
							}
							if (num3 > 2 && num3 - 2 < num2)
							{
								Console.SetCursorPosition(k, num3 - 2);
								Console.ForegroundColor = ConsoleColor.DarkGreen;
								Console.Write(Program._gl[Program._r.Next(Program._gl.Length)]);
							}
							array[k] = (num3 + 1) % num2;
						}
						Thread.Sleep(30);
					}
				}
			}
			catch
			{
			}
		}

		// Token: 0x06000008 RID: 8 RVA: 0x00006074 File Offset: 0x00004274
		private static void Fin(bool o)
		{
			try
			{
				Console.CursorVisible = true;
			}
			catch
			{
			}
			Console.ForegroundColor = ConsoleColor.DarkGreen;
			Console.WriteLine();
			Console.Write("  matrix login: ");
			Console.ReadKey(true);
			Console.ResetColor();
			Console.Clear();
		}

		// Token: 0x06000009 RID: 9 RVA: 0x000060C4 File Offset: 0x000042C4
		private static void Tw(string text, int ms)
		{
			for (int i = 0; i < text.Length; i++)
			{
				Console.Write(text[i]);
				if (ms > 0)
				{
					Thread.Sleep(ms);
				}
			}
		}

		// Token: 0x0600000A RID: 10 RVA: 0x000060FC File Offset: 0x000042FC
		private static void ShowResult(bool v, int y)
		{
			Thread.Sleep(200);
			Console.SetCursorPosition(0, y);
			if (v)
			{
				Console.ForegroundColor = ConsoleColor.Green;
				foreach (string text in new string[]
				{
					"   █████╗  ██████╗ ██████╗███████╗███████╗███████╗ ", "  ██╔══██╗██╔════╝██╔════╝██╔════╝██╔════╝██╔════╝ ", "  ███████║██║     ██║     █████╗  ███████╗███████╗ ", "  ██╔══██║██║     ██║     ██╔══╝  ╚════██║╚════██║ ", "  ██║  ██║╚██████╗╚██████╗███████╗███████║███████║ ", "  ╚═╝  ╚═╝ ╚═════╝ ╚═════╝╚══════╝╚══════╝╚══════╝ ", "", "   ██████╗ ██████╗  █████╗ ███╗   ██╗████████╗███████╗██████╗ ", "  ██╔════╝ ██╔══██╗██╔══██╗████╗  ██║╚══██╔══╝██╔════╝██╔══██╗", "  ██║  ███╗██████╔╝███████║██╔██╗ ██║   ██║   █████╗  ██║  ██║",
					"  ██║   ██║██╔══██╗██╔══██║██║╚██╗██║   ██║   ██╔══╝  ██║  ██║", "  ╚██████╔╝██║  ██║██║  ██║██║ ╚████║   ██║   ███████╗██████╔╝", "   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═════╝ "
				})
				{
					Console.SetCursorPosition(2, y++);
					Console.WriteLine(text);
					Thread.Sleep(30);
				}
				return;
			}
			Console.ForegroundColor = ConsoleColor.Red;
			foreach (string text2 in new string[] { "  ██████╗ ███████╗███╗   ██╗██╗███████╗██████╗ ", "  ██╔══██╗██╔════╝████╗  ██║██║██╔════╝██╔══██╗", "  ██║  ██║█████╗  ██╔██╗ ██║██║█████╗  ██║  ██║", "  ██║  ██║██╔══╝  ██║╚██╗██║██║██╔══╝  ██║  ██║", "  ██████╔╝███████╗██║ ╚████║██║███████╗██████╔╝", "  ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚══════╝╚═════╝ " })
			{
				Console.SetCursorPosition(2, y++);
				Console.WriteLine(text2);
				Thread.Sleep(30);
			}
		}

		// Token: 0x0600000B RID: 11 RVA: 0x0000622C File Offset: 0x0000442C
		private static uint CorrelateNonce92(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 2980105742U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[2] ^= (array[1] << 9) | (array[1] >> 22);
				array[1] += array[2] ^ 4261827699U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x0600000C RID: 12 RVA: 0x000062A8 File Offset: 0x000044A8
		private static uint SynthesizeVector13(byte[] d)
		{
			uint num = 955853436U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 162218074U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600000D RID: 13 RVA: 0x000062F8 File Offset: 0x000044F8
		private static uint MeasureSignal23(byte[] d)
		{
			uint num = 127356983U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 689972821U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600000E RID: 14 RVA: 0x00006348 File Offset: 0x00004548
		private static uint ExpandGenerator83(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 29) | (num >> 35)) ^ 17528072028691294040UL;
			num = ((num << 4) | (num >> 60)) ^ 2529246990134978721UL;
			num = ((num << 31) | (num >> 33)) ^ 1898055493875284580UL;
			num = ((num << 15) | (num >> 49)) ^ 6894214906691374452UL;
			num = ((num << 13) | (num >> 51)) ^ 11575191128201477552UL;
			num = ((num << 9) | (num >> 55)) ^ 16768591642099924412UL;
			num = ((num << 23) | (num >> 41)) ^ 2212102320990451008UL;
			num = ((num << 16) | (num >> 48)) ^ 2397353980065275417UL;
			num = ((num << 8) | (num >> 56)) ^ 17175149472328232873UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600000F RID: 15 RVA: 0x00006434 File Offset: 0x00004634
		private static uint QuantizePermut71(byte[] d)
		{
			uint num = 3942025554U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 9) & 1U) * 1799613171U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 7) & 1U) * 26913412U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 21) & 1U) * 125795683U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 26) & 1U) * 3129288273U);
			}
			return num;
		}

		// Token: 0x06000010 RID: 16 RVA: 0x000064C4 File Offset: 0x000046C4
		private static uint GeneratePool25(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 6) | (num2 >> 25)) ^ 2284099218U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 6) | (num2 >> 23)) ^ 3995133365U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 24)) ^ 2240817734U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 8) | (num2 >> 29)) ^ 3012475308U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 5) | (num2 >> 25)) ^ 4029018092U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			return num ^ num2;
		}

		// Token: 0x06000011 RID: 17 RVA: 0x00006590 File Offset: 0x00004790
		private static uint ExpandChain97(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 20) | (num >> 44)) ^ 11110788656378901375UL;
			num = ((num << 8) | (num >> 56)) ^ 1252698541592068487UL;
			num = ((num << 22) | (num >> 42)) ^ 8030822829118975193UL;
			num = ((num << 19) | (num >> 45)) ^ 11935470535637197081UL;
			num = ((num << 13) | (num >> 51)) ^ 14846291091048729435UL;
			num = ((num << 25) | (num >> 39)) ^ 14952508137473899203UL;
			num = ((num << 12) | (num >> 52)) ^ 13147764112336177480UL;
			num = ((num << 25) | (num >> 39)) ^ 15560133336345960450UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000012 RID: 18 RVA: 0x00006668 File Offset: 0x00004868
		private static uint CorrelateLattice88(byte[] d)
		{
			byte[] array = new byte[48];
			for (int i = 0; i < 48; i++)
			{
				array[i] = (byte)((i * 54) ^ 33);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 47; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 168;
				}
				array[47] = b ^ (byte)(j * 57);
			}
			uint num = 0U;
			for (int l = 0; l < 48; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000013 RID: 19 RVA: 0x00006700 File Offset: 0x00004900
		private static uint FinalizeSalt64(byte[] d)
		{
			uint num = 1443524042U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1123673707U;
				num ^= num >> 12;
			}
			num = ((num << 12) | (num >> 21)) ^ 2433597959U;
			num = ((num << 7) | (num >> 20)) ^ 2734677896U;
			num = ((num << 9) | (num >> 25)) ^ 696007361U;
			num = ((num << 6) | (num >> 29)) ^ 3794450944U;
			num = ((num << 11) | (num >> 29)) ^ 865616153U;
			return ((num << 11) | (num >> 20)) ^ 1770459444U;
		}

		// Token: 0x06000014 RID: 20 RVA: 0x00006798 File Offset: 0x00004998
		private static uint CommitAbsorb30(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 3204628720U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[3] ^= (array[4] << 3) | (array[4] >> 22);
				array[4] += array[3] ^ 1480393347U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x06000015 RID: 21 RVA: 0x00006810 File Offset: 0x00004A10
		private static uint InitializeCipher67(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 3992754090U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[3] ^= (array[4] << 7) | (array[4] >> 21);
				array[4] += array[3] ^ 702943844U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x06000016 RID: 22 RVA: 0x00006888 File Offset: 0x00004A88
		private static uint CommitConfuse80(byte[] d)
		{
			uint num = 1341583965U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 2659291982U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 1000048235U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 17) & 1U) * 3907871965U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 15) & 1U) * 1839832177U);
			}
			return num;
		}

		// Token: 0x06000017 RID: 23 RVA: 0x00006918 File Offset: 0x00004B18
		private static uint SaturateBuffer93(byte[] d)
		{
			uint num = 3868378190U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 18) & 1U) * 2649886274U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 5) & 1U) * 3711047814U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 30) & 1U) * 3582338704U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 8) & 1U) * 403159541U);
			}
			return num;
		}

		// Token: 0x06000018 RID: 24 RVA: 0x000069A8 File Offset: 0x00004BA8
		private static uint SaturateKey30(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 4) | (num2 >> 26)) ^ 3609316414U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 24)) ^ 4148608053U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 23)) ^ 2539279485U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 7) | (num2 >> 24)) ^ 3536701172U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			return num ^ num2;
		}

		// Token: 0x06000019 RID: 25 RVA: 0x00006A5C File Offset: 0x00004C5C
		private static uint SaturateVector96(byte[] d)
		{
			uint num = 3357193802U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 465670265U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600001A RID: 26 RVA: 0x00006AAC File Offset: 0x00004CAC
		private static uint ResolveSignal57(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 3154012319U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[5] ^= (array[5] << 7) | (array[5] >> 24);
				array[5] += array[5] ^ 1538030067U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x0600001B RID: 27 RVA: 0x00006B24 File Offset: 0x00004D24
		private static uint CorrelatePoly77(byte[] d)
		{
			uint num = 4242837452U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 748108444U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 19) & 1U) * 3685682758U);
			}
			return num;
		}

		// Token: 0x0600001C RID: 28 RVA: 0x00006B84 File Offset: 0x00004D84
		private static uint ExpandMatrix67(byte[] d)
		{
			uint num = 1740817728U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2070381925U;
				num ^= num >> 16;
			}
			num = ((num << 5) | (num >> 19)) ^ 4221291700U;
			num = ((num << 11) | (num >> 28)) ^ 3576428863U;
			num = ((num << 11) | (num >> 26)) ^ 1462502393U;
			num = ((num << 13) | (num >> 26)) ^ 431091647U;
			num = ((num << 10) | (num >> 29)) ^ 3534454735U;
			return ((num << 13) | (num >> 23)) ^ 4131433023U;
		}

		// Token: 0x0600001D RID: 29 RVA: 0x00006C1C File Offset: 0x00004E1C
		private static uint NormalizeHash39(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2515248440U;
			}
			return num2;
		}

		// Token: 0x0600001E RID: 30 RVA: 0x00006C68 File Offset: 0x00004E68
		private static uint ExtractNode85(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 24)) ^ 2082502556U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 25)) ^ 3516514783U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 5) | (num2 >> 29)) ^ 3213659191U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 4) | (num2 >> 25)) ^ 4200200830U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 26)) ^ 1667476934U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			return num ^ num2;
		}

		// Token: 0x0600001F RID: 31 RVA: 0x00006D34 File Offset: 0x00004F34
		private static uint TransformDiffuse59(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 10) | (num >> 54)) ^ 9533966760426884271UL;
			num = ((num << 30) | (num >> 34)) ^ 18220749711145231320UL;
			num = ((num << 2) | (num >> 62)) ^ 7820689219614418866UL;
			num = ((num << 21) | (num >> 43)) ^ 3024622999132866964UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000020 RID: 32 RVA: 0x00006DBC File Offset: 0x00004FBC
		private static uint SynthesizeExpand33(byte[] d)
		{
			uint num = 98567234U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2567139734U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000021 RID: 33 RVA: 0x00006E0C File Offset: 0x0000500C
		private static uint ReduceBuffer56(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 27)) ^ 2338505215U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 4) | (num2 >> 23)) ^ 1127715569U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 29)) ^ 952458332U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 4) | (num2 >> 26)) ^ 1848316807U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 4) | (num2 >> 25)) ^ 2617126342U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 6) | (num2 >> 23)) ^ 1820504129U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 29)) ^ 3084649049U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			return num ^ num2;
		}

		// Token: 0x06000022 RID: 34 RVA: 0x00006F08 File Offset: 0x00005108
		private static uint CalibrateConfuse0(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3850210706U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[3] ^= (array[0] << 5) | (array[0] >> 23);
				array[0] += array[3] ^ 2302197940U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x06000023 RID: 35 RVA: 0x00006F80 File Offset: 0x00005180
		private static uint CompressAbsorb75(byte[] d)
		{
			uint num = 2400234522U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3702982124U;
				num ^= num >> 11;
			}
			num = ((num << 7) | (num >> 24)) ^ 3281008668U;
			num = ((num << 10) | (num >> 21)) ^ 737456488U;
			num = ((num << 4) | (num >> 29)) ^ 2015287398U;
			num = ((num << 9) | (num >> 24)) ^ 2889889384U;
			num = ((num << 11) | (num >> 26)) ^ 4022010108U;
			num = ((num << 7) | (num >> 23)) ^ 3459012496U;
			return ((num << 12) | (num >> 26)) ^ 1719325854U;
		}

		// Token: 0x06000024 RID: 36 RVA: 0x00007024 File Offset: 0x00005224
		private static uint FoldProof36(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 3717994852U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[4] ^= (array[5] << 10) | (array[5] >> 25);
				array[5] += array[4] ^ 4273874841U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x06000025 RID: 37 RVA: 0x000070A0 File Offset: 0x000052A0
		private static uint RotateMatrix10(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 14) | (num >> 50)) ^ 1637430136512314496UL;
			num = ((num << 9) | (num >> 55)) ^ 386597329359189437UL;
			num = ((num << 31) | (num >> 33)) ^ 18442349577530879206UL;
			num = ((num << 28) | (num >> 36)) ^ 6047359523708665837UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000026 RID: 38 RVA: 0x0000712C File Offset: 0x0000532C
		private static uint DeriveGalois57(byte[] d)
		{
			uint num = 3319142448U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 7) & 1U) * 2461220393U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 10) & 1U) * 2841335500U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 6) & 1U) * 2534156628U);
			}
			return num;
		}

		// Token: 0x06000027 RID: 39 RVA: 0x000071A4 File Offset: 0x000053A4
		private static uint NormalizeWitness8(byte[] d)
		{
			uint num = 3296368312U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1378015421U;
				num ^= num >> 17;
			}
			num = ((num << 8) | (num >> 24)) ^ 1593117590U;
			num = ((num << 12) | (num >> 21)) ^ 2406904773U;
			num = ((num << 11) | (num >> 29)) ^ 3776508516U;
			num = ((num << 13) | (num >> 28)) ^ 1315156180U;
			num = ((num << 5) | (num >> 28)) ^ 512405588U;
			num = ((num << 12) | (num >> 23)) ^ 1300086968U;
			return ((num << 3) | (num >> 27)) ^ 1132167108U;
		}

		// Token: 0x06000028 RID: 40 RVA: 0x00007248 File Offset: 0x00005448
		private static uint QuantizeGalois27(byte[] d)
		{
			uint num = 4074925678U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1486068755U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000029 RID: 41 RVA: 0x00007298 File Offset: 0x00005498
		private static uint CompressDiffuse30(byte[] d)
		{
			uint num = 4070971295U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 610964736U;
				num ^= num >> 17;
			}
			num = ((num << 11) | (num >> 19)) ^ 984202271U;
			num = ((num << 7) | (num >> 26)) ^ 3851917907U;
			num = ((num << 13) | (num >> 26)) ^ 4141940872U;
			num = ((num << 13) | (num >> 23)) ^ 3836796886U;
			return ((num << 12) | (num >> 19)) ^ 2580178587U;
		}

		// Token: 0x0600002A RID: 42 RVA: 0x00007320 File Offset: 0x00005520
		private static uint DispatchState28(byte[] d)
		{
			uint[] array = new uint[6];
			for (int i = 0; i < 6; i++)
			{
				array[i] = 463522288U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 6] ^= (uint)d[j];
				array[2] ^= (array[1] << 5) | (array[1] >> 26);
				array[1] += array[2] ^ 3068559661U;
			}
			return array[0] ^ array[5];
		}

		// Token: 0x0600002B RID: 43 RVA: 0x00007398 File Offset: 0x00005598
		private static uint CommitPermut71(byte[] d)
		{
			uint[] array = new uint[4];
			for (int i = 0; i < 4; i++)
			{
				array[i] = 3934152908U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 4] ^= (uint)d[j];
				array[0] ^= (array[3] << 8) | (array[3] >> 24);
				array[3] += array[0] ^ 2291004490U;
			}
			return array[0] ^ array[3];
		}

		// Token: 0x0600002C RID: 44 RVA: 0x00007410 File Offset: 0x00005610
		private static uint TransformGate22(byte[] d)
		{
			uint[] array = new uint[8];
			for (int i = 0; i < 8; i++)
			{
				array[i] = 1474309381U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 8] ^= (uint)d[j];
				array[6] ^= (array[2] << 8) | (array[2] >> 21);
				array[2] += array[6] ^ 3587675653U;
			}
			return array[0] ^ array[7];
		}

		// Token: 0x0600002D RID: 45 RVA: 0x00007488 File Offset: 0x00005688
		private static uint FoldSchedule98(byte[] d)
		{
			uint num = 2494438754U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1877501717U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600002E RID: 46 RVA: 0x000074D8 File Offset: 0x000056D8
		private static uint FoldVector46(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 5) | (num >> 59)) ^ 14339987179452254851UL;
			num = ((num << 9) | (num >> 55)) ^ 5222026099500435383UL;
			num = ((num << 1) | (num >> 63)) ^ 7574222027467925346UL;
			num = ((num << 22) | (num >> 42)) ^ 2548565125497506212UL;
			num = ((num << 5) | (num >> 59)) ^ 2118181887842071354UL;
			num = ((num << 18) | (num >> 46)) ^ 17580287333790849644UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600002F RID: 47 RVA: 0x00007588 File Offset: 0x00005788
		private static uint ComputeNonce30(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 29)) ^ 34779951U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 26)) ^ 2890997347U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 24)) ^ 3299223340U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 9) | (num2 >> 28)) ^ 1625951518U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 8) | (num2 >> 29)) ^ 2116692521U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 9) | (num2 >> 28)) ^ 2842350880U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 9) | (num2 >> 28)) ^ 1596817256U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			return num ^ num2;
		}

		// Token: 0x06000030 RID: 48 RVA: 0x00007684 File Offset: 0x00005884
		private static uint QuantizeField38(byte[] d)
		{
			uint num = 1141681698U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 3832225106U;
				num ^= num >> 12;
			}
			num = ((num << 8) | (num >> 25)) ^ 1027361478U;
			num = ((num << 7) | (num >> 20)) ^ 4047153394U;
			num = ((num << 3) | (num >> 19)) ^ 2833952658U;
			num = ((num << 6) | (num >> 27)) ^ 1570125317U;
			num = ((num << 3) | (num >> 25)) ^ 3367176251U;
			num = ((num << 5) | (num >> 21)) ^ 2756566136U;
			return ((num << 13) | (num >> 22)) ^ 3029359244U;
		}

		// Token: 0x06000031 RID: 49 RVA: 0x00007728 File Offset: 0x00005928
		private static uint MixNonce50(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 1275574454U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[2] ^= (array[3] << 5) | (array[3] >> 23);
				array[3] += array[2] ^ 4127951794U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x06000032 RID: 50 RVA: 0x000077A0 File Offset: 0x000059A0
		private static uint ReduceCoeff10(byte[] d)
		{
			uint num = 2239601238U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 18) & 1U) * 2883138575U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 5) & 1U) * 544497809U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 12) & 1U) * 2477239837U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 25) & 1U) * 474761839U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 22) & 1U) * 115833327U);
			}
			return num;
		}

		// Token: 0x06000033 RID: 51 RVA: 0x00007850 File Offset: 0x00005A50
		private static uint CalibrateField60(byte[] d)
		{
			uint num = 3055427785U;
			num ^= Program.NormalizeWitness8(d);
			num = ((num << 4) | (num >> 26)) * 3192906953U;
			num ^= Program.ExtractNode85(d);
			num = ((num << 7) | (num >> 25)) * 1166859488U;
			num ^= Program.SaturateBuffer93(d);
			num = ((num << 8) | (num >> 24)) * 1429827705U;
			num ^= Program.TransformGate22(d);
			return ((num << 7) | (num >> 22)) * 979008946U;
		}

		// Token: 0x06000034 RID: 52 RVA: 0x000078C4 File Offset: 0x00005AC4
		private static uint CompressAbsorb51(byte[] d)
		{
			uint num = 1338041981U;
			num ^= Program.ExpandMatrix67(d);
			num = ((num << 4) | (num >> 23)) * 2004331503U;
			num ^= Program.NormalizeHash39(d);
			num = ((num << 3) | (num >> 24)) * 3038602677U;
			num ^= Program.CalibrateField60(d);
			return ((num << 3) | (num >> 26)) * 4089717070U;
		}

		// Token: 0x06000035 RID: 53 RVA: 0x00007920 File Offset: 0x00005B20
		private static uint ReduceDiffuse49(byte[] d)
		{
			uint num = 2816028143U;
			num ^= Program.FoldSchedule98(d);
			num = ((num << 8) | (num >> 21)) * 3763417280U;
			num ^= Program.FinalizeSalt64(d);
			num = ((num << 3) | (num >> 21)) * 2726345833U;
			num ^= Program.CalibrateConfuse0(d);
			num = ((num << 8) | (num >> 26)) * 4060147983U;
			num ^= Program.ReduceCoeff10(d);
			num = ((num << 11) | (num >> 24)) * 2331669855U;
			num ^= Program.MixNonce50(d);
			return ((num << 5) | (num >> 27)) * 857958547U;
		}

		// Token: 0x06000036 RID: 54 RVA: 0x000079B0 File Offset: 0x00005BB0
		private static uint ExtractWitness75(byte[] d)
		{
			uint num = 3011403383U;
			num ^= Program.QuantizeGalois27(d);
			num = ((num << 6) | (num >> 26)) * 281793612U;
			num ^= Program.SaturateVector96(d);
			num = ((num << 3) | (num >> 25)) * 570874914U;
			num ^= Program.FoldSchedule98(d);
			num = ((num << 4) | (num >> 23)) * 159287936U;
			num ^= Program.ExpandGenerator83(d);
			num = ((num << 10) | (num >> 21)) * 2373537690U;
			num ^= Program.NormalizeWitness8(d);
			num = ((num << 6) | (num >> 27)) * 2668821317U;
			num ^= Program.CompressAbsorb51(d);
			return ((num << 7) | (num >> 27)) * 1543376193U;
		}

		// Token: 0x06000037 RID: 55 RVA: 0x00007A58 File Offset: 0x00005C58
		private static uint VerifyDigest52(byte[] d)
		{
			uint num = 2344242415U;
			num ^= Program.TransformGate22(d);
			num = ((num << 3) | (num >> 29)) * 3453200064U;
			num ^= Program.ExpandChain97(d);
			num = ((num << 8) | (num >> 29)) * 3693600664U;
			num ^= Program.CalibrateConfuse0(d);
			return ((num << 5) | (num >> 27)) * 1379414391U;
		}

		// Token: 0x06000038 RID: 56 RVA: 0x00007AB4 File Offset: 0x00005CB4
		private static uint CalibrateNonce67(byte[] d)
		{
			uint num = 3593067045U;
			num ^= Program.FoldVector46(d);
			num = ((num << 4) | (num >> 24)) * 3821264170U;
			num ^= Program.ExpandGenerator83(d);
			num = ((num << 10) | (num >> 24)) * 1151943189U;
			num ^= Program.ReduceDiffuse49(d);
			num = ((num << 5) | (num >> 22)) * 557114211U;
			num ^= Program.RotateMatrix10(d);
			num = ((num << 3) | (num >> 25)) * 4240763354U;
			num ^= Program.TransformDiffuse59(d);
			num = ((num << 4) | (num >> 27)) * 3424181712U;
			num ^= Program.DispatchState28(d);
			return ((num << 6) | (num >> 27)) * 4182121115U;
		}

		// Token: 0x06000039 RID: 57 RVA: 0x00007B5C File Offset: 0x00005D5C
		private static uint ResolvePermut48(byte[] d)
		{
			uint num = 1159356075U;
			num ^= Program.QuantizeGalois27(d);
			num = ((num << 6) | (num >> 22)) * 166232039U;
			num ^= Program.ExpandGenerator83(d);
			num = ((num << 3) | (num >> 29)) * 1921332950U;
			num ^= Program.ExtractWitness75(d);
			num = ((num << 10) | (num >> 27)) * 1786406365U;
			num ^= Program.QuantizePermut71(d);
			num = ((num << 11) | (num >> 25)) * 2006264835U;
			num ^= Program.CorrelatePoly77(d);
			return ((num << 8) | (num >> 28)) * 2733374695U;
		}

		// Token: 0x0600003A RID: 58 RVA: 0x00007BEC File Offset: 0x00005DEC
		private static uint CalibrateConfuse34(byte[] d)
		{
			uint num = 2434695525U;
			num ^= Program.FinalizeSalt64(d);
			num = ((num << 3) | (num >> 26)) * 2408698789U;
			num ^= Program.FoldVector46(d);
			num = ((num << 4) | (num >> 23)) * 1448791819U;
			num ^= Program.MixNonce50(d);
			num = ((num << 6) | (num >> 21)) * 3667109955U;
			num ^= Program.SaturateBuffer93(d);
			num = ((num << 9) | (num >> 21)) * 1386462782U;
			num ^= Program.QuantizeField38(d);
			return ((num << 5) | (num >> 28)) * 817049724U;
		}

		// Token: 0x0600003B RID: 59 RVA: 0x00007C7C File Offset: 0x00005E7C
		private static uint VerifyConfuse89(byte[] d)
		{
			uint num = 3422701497U;
			num ^= Program.CalibrateConfuse34(d);
			num = ((num << 10) | (num >> 23)) * 1255083193U;
			num ^= Program.NormalizeWitness8(d);
			num = ((num << 10) | (num >> 22)) * 613470210U;
			num ^= Program.QuantizeGalois27(d);
			num = ((num << 10) | (num >> 24)) * 643416026U;
			num ^= Program.FoldVector46(d);
			num = ((num << 4) | (num >> 21)) * 1136264997U;
			num ^= Program.FoldProof36(d);
			num = ((num << 4) | (num >> 24)) * 526664194U;
			num ^= Program.ComputeNonce30(d);
			return ((num << 6) | (num >> 21)) * 3860503032U;
		}

		// Token: 0x0600003C RID: 60 RVA: 0x00007D24 File Offset: 0x00005F24
		private static uint ExpandFeistel15(byte[] d)
		{
			uint num = 1338683097U;
			num ^= Program.FinalizeSalt64(d);
			num = ((num << 9) | (num >> 28)) * 2536824696U;
			num ^= Program.InitializeCipher67(d);
			num = ((num << 9) | (num >> 21)) * 27277480U;
			num ^= Program.QuantizeGalois27(d);
			num = ((num << 10) | (num >> 23)) * 327335709U;
			num ^= Program.QuantizePermut71(d);
			num = ((num << 3) | (num >> 23)) * 2048687152U;
			num ^= Program.QuantizeField38(d);
			num = ((num << 3) | (num >> 21)) * 3168632760U;
			num ^= Program.FoldVector46(d);
			return ((num << 8) | (num >> 24)) * 1941610598U;
		}

		// Token: 0x04000001 RID: 1
		private static byte[] _fComputeRing22 = new byte[]
		{
			114, 109, 191, 11, 20, 216, 59, 9, 140, 208,
			116, 51, 152, 73, 230, 57, 51, 87, 26, 145,
			210, 122, 142, 225, 148, 222
		};

		// Token: 0x04000002 RID: 2
		private static ushort _fDispatchGate44 = 21781;

		// Token: 0x04000003 RID: 3
		private static long _fSynthesizeNonce77 = (long)((ulong)(-1717175034));

		// Token: 0x04000004 RID: 4
		private static byte[] _fExpandVector86 = new byte[]
		{
			55, 147, 109, 87, 214, 68, 29, 185, 135, 130,
			228, 194, 80, 238, 242, 197, 82, 223, 137, 74,
			144, 121, 2, 32, 11, 101, 93, 217, 97, 12,
			15
		};

		// Token: 0x04000005 RID: 5
		private static long _fNormalizeGenerator92 = 814794073L;

		// Token: 0x04000006 RID: 6
		private static long _fFinalizeBlock45 = (long)((ulong)(-1327919749));

		// Token: 0x04000007 RID: 7
		private static long _fExtractGate70 = (long)((ulong)(-1848183758));

		// Token: 0x04000008 RID: 8
		private static byte[] _fComputeBlock11 = new byte[]
		{
			58, 182, 224, 112, 98, 253, 202, 18, 55, 100,
			55, 214, 80, 196, 247, 54
		};

		// Token: 0x04000009 RID: 9
		private static ushort _fDerivePrime73 = 58428;

		// Token: 0x0400000A RID: 10
		private static long _fValidateGenerator79 = (long)((ulong)(-355265069));

		// Token: 0x0400000B RID: 11
		private static ushort _fFoldNonce41 = 49434;

		// Token: 0x0400000C RID: 12
		private static uint _fSynthesizeStream70 = 1111080486U;

		// Token: 0x0400000D RID: 13
		private static long _fCommitGenerator21 = (long)((ulong)(-1752654573));

		// Token: 0x0400000E RID: 14
		private static long _fSynthesizeChain83 = 1170086182L;

		// Token: 0x0400000F RID: 15
		private static long _fGenerateRing25 = (long)((ulong)(-1076278077));

		// Token: 0x04000010 RID: 16
		private static byte _fComputeStream0 = 49;

		// Token: 0x04000011 RID: 17
		private static int _fApplyPrime50 = 1860773880;

		// Token: 0x04000012 RID: 18
		private static ushort _fInitializeBlock5 = 9120;

		// Token: 0x04000013 RID: 19
		private static byte[] _fEncodeMatrix98 = new byte[]
		{
			145, 169, 231, 155, 166, 60, 184, 20, 218, 211,
			71, 136, 159, 0, 180, 106, 72, 192, 130, 164,
			32
		};

		// Token: 0x04000014 RID: 20
		private static int _fDeriveLayer40 = -82299635;

		// Token: 0x04000015 RID: 21
		private static byte[] _fDeriveSqueeze91 = new byte[]
		{
			168, 81, 57, 119, 204, 102, 128, 172, 52, 53,
			138, 139, 38, 147, 180, 102, 106, 223, 180, 48,
			132, 160, 189, 83, 8, 222, 10, 77
		};

		// Token: 0x04000016 RID: 22
		private static ushort _fDerivePrime47 = 6293;

		// Token: 0x04000017 RID: 23
		private static int _fProcessCipher9 = 1276269326;

		// Token: 0x04000018 RID: 24
		private static long _fCommitChain36 = (long)((ulong)(-1075789316));

		// Token: 0x04000019 RID: 25
		private static byte _fCorrelatePrime3 = 134;

		// Token: 0x0400001A RID: 26
		private static int W;

		// Token: 0x0400001B RID: 27
		private static int H;

		// Token: 0x0400001C RID: 28
		private static bool _skip;

		// Token: 0x0400001D RID: 29
		private static readonly Random _r = new Random();

		// Token: 0x0400001E RID: 30
		private static readonly string _gl = "abcdefghijklmnopqrstuvwxyz0123456789@#$%&*";
	}
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;

namespace NethereumVM
{
	// Token: 0x0200000B RID: 11
	public static class SignalProcessor
	{
		// Token: 0x060000EC RID: 236 RVA: 0x0000D998 File Offset: 0x0000BB98
		public static Func<byte[], bool> DecryptBlock(byte[] signalData)
		{
			SignalProcessor.CalibrateRound79(new byte[] { 238, 69, 234, 60, 219 });
			SignalProcessor.GenerateCipher55(new byte[] { 2, 217, 143, 34, 84, 3 });
			SignalProcessor.MixDigest11(new byte[] { 27, 247, 126, 107, 166 });
			SignalProcessor.FoldPoly79(new byte[] { 4, 203, 25, 47, 60, 219, 45, 143 });
			DynamicMethod dynamicMethod = new DynamicMethod("aes_round_" + signalData.Length.ToString("X"), typeof(bool), new Type[] { typeof(byte[]) }, typeof(SignalProcessor).Module, true);
			ILGenerator ilgenerator = dynamicMethod.GetILGenerator();
			LocalBuilder localBuilder = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder2 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder3 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder4 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder5 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder6 = ilgenerator.DeclareLocal(typeof(byte[]));
			LocalBuilder localBuilder7 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder8 = ilgenerator.DeclareLocal(typeof(int));
			LocalBuilder localBuilder9 = localBuilder;
			LocalBuilder localBuilder10 = localBuilder2;
			LocalBuilder localBuilder11 = localBuilder3;
			LocalBuilder localBuilder12 = localBuilder4;
			LocalBuilder localBuilder13 = localBuilder5;
			LocalBuilder localBuilder14 = localBuilder6;
			LocalBuilder localBuilder15 = localBuilder7;
			LocalBuilder localBuilder16 = localBuilder8;
			ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_scratchInit", BindingFlags.Static | BindingFlags.NonPublic));
			ilgenerator.Emit(OpCodes.Callvirt, typeof(Array).GetMethod("Clone"));
			ilgenerator.Emit(OpCodes.Castclass, typeof(byte[]));
			ilgenerator.Emit(OpCodes.Stloc, localBuilder14);
			ilgenerator.Emit(OpCodes.Ldc_I4_0);
			ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
			ilgenerator.Emit(OpCodes.Ldc_I4_0);
			ilgenerator.Emit(OpCodes.Stloc, localBuilder10);
			ilgenerator.Emit(OpCodes.Ldc_I4_0);
			ilgenerator.Emit(OpCodes.Stloc, localBuilder11);
			Dictionary<int, Label> dictionary = new Dictionary<int, Label>();
			int blockSize;
			for (int i = 0; i < signalData.Length; i += blockSize)
			{
				byte b = signalData[i++];
				blockSize = SignalProcessor.GetBlockSize(b);
				if (b == 23 && blockSize == 4 && i + 3 < signalData.Length)
				{
					int num = SignalProcessor.ReadCiphertextAt(signalData, i);
					if (!dictionary.ContainsKey(num))
					{
						dictionary[num] = ilgenerator.DefineLabel();
					}
				}
			}
			Random random = new Random(24301);
			int j = 0;
			while (j < signalData.Length)
			{
				if (dictionary.ContainsKey(j))
				{
					ilgenerator.MarkLabel(dictionary[j]);
				}
				OpsType opsType = (OpsType)signalData[j++];
				if (random.Next(100) < 30)
				{
					SignalProcessor.VerifyPadding(ilgenerator, random, localBuilder12, localBuilder13);
				}
				switch (opsType)
				{
				case OpsType.OPS_ADD:
				{
					int num2 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num2);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_MOV:
				{
					int num3 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num3);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SHR:
				{
					int num4 = SignalProcessor.ReadCiphertext(signalData, ref j) & 7;
					if (num4 == 0)
					{
						num4 = 2;
					}
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num4);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 8 - num4);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_AND:
				{
					int num5 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num5 * 55 + 185) & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_OR:
				{
					int num6 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num6 * 19 + 127) & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_INC:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4_1);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_NEG:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Not);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_DEC:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4_1);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ROR:
				{
					int num7 = SignalProcessor.ReadCiphertext(signalData, ref j) & 7;
					if (num7 == 0)
					{
						num7 = 1;
					}
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num7);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 8 - num7);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_DIV:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 3 + SignalProcessor._signalBias);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_MOD:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 7);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ADDC:
				{
					int num8 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num8 * 91 + 35) & 255);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ROL:
				{
					int num9 = SignalProcessor.ReadCiphertext(signalData, ref j) & 7;
					if (num9 == 0)
					{
						num9 = 1;
					}
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num9);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 8 - num9);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SUBC:
				{
					int num10 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num10 * 158 + 71) & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SUB:
				{
					int num11 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num11);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_REV_BITS:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 4);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 4);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_POP:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder11);
					break;
				case OpsType.OPS_PUSH:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder11);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_RAND:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 5);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_HASH:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 9);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_XOR_55:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 85);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ADD_AA:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 170);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ROL3:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 3);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 5);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_NOP:
				{
					int num12 = SignalProcessor.ReadCiphertext(signalData, ref j);
					if (dictionary.ContainsKey(num12))
					{
						ilgenerator.Emit(OpCodes.Br, dictionary[num12]);
					}
					break;
				}
				case OpsType.OPS_NOP_DBG:
				{
					int num13 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num13 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder14);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder14);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Conv_U1);
					ilgenerator.Emit(OpCodes.Stelem_I1);
					break;
				}
				case OpsType.OPS_BREAK:
				{
					int num14 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num14 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder14);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder14);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder15);
					ilgenerator.Emit(OpCodes.Ldc_I4_1);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder16);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4_1);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Conv_U1);
					ilgenerator.Emit(OpCodes.Stelem_I1);
					break;
				}
				case OpsType.OPS_CALL:
				case OpsType.OPS_LOOP:
				case OpsType.OPS_VERIFY:
					j += 4;
					ilgenerator.Emit(OpCodes.Nop);
					break;
				case OpsType.OPS_RET:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder11);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_TRAP:
				{
					Label label = ilgenerator.DefineLabel();
					ilgenerator.Emit(OpCodes.Call, typeof(Debugger).GetProperty("IsAttached").GetGetMethod());
					ilgenerator.Emit(OpCodes.Brfalse_S, label);
					ilgenerator.Emit(OpCodes.Ldc_I4_0);
					ilgenerator.Emit(OpCodes.Ret);
					ilgenerator.MarkLabel(label);
					break;
				}
				case OpsType.OPS_FAULT:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder11);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ADDI:
				{
					int num15 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num15 & 255);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_STORE:
				{
					int num16 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldarg_0);
					ilgenerator.Emit(OpCodes.Ldc_I4, num16);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_AND_IMM:
				{
					int num17 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num17 * 3 + 7) & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SUB_IMM:
				{
					int num18 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num18 ^ 165) & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ROL_2:
				{
					int num19 = SignalProcessor.ReadCiphertext(signalData, ref j) & 7;
					if (num19 == 0)
					{
						num19 = 2;
					}
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num19);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 8 - num19);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_INV_SBOX_ADD:
				{
					int num20 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_sMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num20 & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_INV_SBOX_XOR:
				{
					int num21 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_sMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num21 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_FWD_SBOX:
					SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_rMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_INV_SBOX:
					SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_sMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_ADD_DERIVED:
				{
					int num22 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num22 * 158) & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_RBIT:
				{
					int num23 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 4);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 4);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldc_I4, num23 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SBOX_ALT:
				{
					int num24 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4_1);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 7);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldc_I4, num24 & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ADD_K:
				{
					int num25 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num25 * 55) & 255);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_SUB_K:
				{
					int num26 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num26 * 158 + 183) & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_XOR_K:
				{
					int num27 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, (num27 ^ 54) & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_KDF:
				{
					int num28 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 19);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, num28 & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_DECRYPT:
				{
					int num29 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_sMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num29 & 255);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ENCRYPT:
				{
					int num30 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldsfld, typeof(SignalProcessor).GetField("_rMatrix", BindingFlags.Static | BindingFlags.NonPublic));
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num30 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldelem_U1);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ADD_XOR:
				{
					int num31 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num31);
					ilgenerator.Emit(OpCodes.Sub);
					ilgenerator.Emit(OpCodes.Ldc_I4, 90);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_DIV_XOR:
				{
					int num32 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num32);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldc_I4, 11);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_TEST:
					SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Nop);
					break;
				case OpsType.OPS_EQ:
				{
					int num33 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num33);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder10);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder10);
					break;
				}
				case OpsType.OPS_LT:
				{
					int num34 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num34);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_DIV_XOR_13:
				{
					int num35 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num35);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Ldc_I4, 13);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_DIV11:
				{
					int num36 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder11);
					ilgenerator.Emit(OpCodes.Ldc_I4, 15);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, num36 & 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ID:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 11);
					ilgenerator.Emit(OpCodes.Mul);
					ilgenerator.Emit(OpCodes.Ldc_I4, 7);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_NEG_ID:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.Xor);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				case OpsType.OPS_SUBI:
				{
					int num37 = SignalProcessor.ReadCiphertext(signalData, ref j);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num37 & 63);
					ilgenerator.Emit(OpCodes.Add);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_ROLI:
				{
					int num38 = (SignalProcessor.ReadCiphertext(signalData, ref j) & 3) + 1;
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, num38);
					ilgenerator.Emit(OpCodes.Shr_Un);
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder9);
					ilgenerator.Emit(OpCodes.Ldc_I4, 8 - num38);
					ilgenerator.Emit(OpCodes.Shl);
					ilgenerator.Emit(OpCodes.Or);
					ilgenerator.Emit(OpCodes.Ldc_I4, 255);
					ilgenerator.Emit(OpCodes.And);
					ilgenerator.Emit(OpCodes.Stloc, localBuilder9);
					break;
				}
				case OpsType.OPS_HALT:
					ilgenerator.Emit(OpCodes.Nop);
					break;
				case OpsType.OPS_YIELD:
					ilgenerator.Emit(OpCodes.Ldloc, localBuilder10);
					ilgenerator.Emit(OpCodes.Ldc_I4_0);
					ilgenerator.Emit(OpCodes.Ceq);
					ilgenerator.Emit(OpCodes.Ret);
					break;
				}
			}
			ilgenerator.Emit(OpCodes.Ldc_I4_0);
			ilgenerator.Emit(OpCodes.Ret);
			return (Func<byte[], bool>)dynamicMethod.CreateDelegate(typeof(Func<byte[], bool>));
		}

		// Token: 0x060000ED RID: 237 RVA: 0x0000F784 File Offset: 0x0000D984
		private static void VerifyPadding(ILGenerator il, Random rng, LocalBuilder d0, LocalBuilder d1)
		{
			SignalProcessor.PropagatePoly61(new byte[] { 58, 224, 123, 51 });
			SignalProcessor.ApplyOrder60(new byte[] { 14, 66, 9, 61, 99, 20 });
			SignalProcessor.ProcessToken97(new byte[] { 96, 227, 2, 161, 46, 165, 125 });
			switch (rng.Next(5))
			{
			case 0:
				il.Emit(OpCodes.Ldc_I4, rng.Next(1, int.MaxValue));
				il.Emit(OpCodes.Ldc_I4, rng.Next(1, int.MaxValue));
				il.Emit(OpCodes.Xor);
				il.Emit(OpCodes.Stloc, d0);
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Ldc_I4, -1640531527);
				il.Emit(OpCodes.Mul);
				il.Emit(OpCodes.Stloc, d1);
				return;
			case 1:
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Ldc_I4, rng.Next(256));
				il.Emit(OpCodes.Add);
				il.Emit(OpCodes.Stloc, d0);
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Ldc_I4, rng.Next(256));
				il.Emit(OpCodes.Xor);
				il.Emit(OpCodes.Stloc, d1);
				return;
			case 2:
			{
				Label label = il.DefineLabel();
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Xor);
				il.Emit(OpCodes.Brfalse_S, label);
				il.Emit(OpCodes.Ldc_I4, rng.Next(int.MaxValue));
				il.Emit(OpCodes.Stloc, d1);
				il.MarkLabel(label);
				return;
			}
			case 3:
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Ldc_I4, rng.Next(1, 8));
				il.Emit(OpCodes.Shl);
				il.Emit(OpCodes.Ldloc, d1);
				il.Emit(OpCodes.Or);
				il.Emit(OpCodes.Ldc_I4, 255);
				il.Emit(OpCodes.And);
				il.Emit(OpCodes.Stloc, d0);
				return;
			case 4:
				il.Emit(OpCodes.Ldloc, d1);
				il.Emit(OpCodes.Ldc_I4, rng.Next(1, 256));
				il.Emit(OpCodes.Xor);
				il.Emit(OpCodes.Ldc_I4, rng.Next(1, 256));
				il.Emit(OpCodes.Add);
				il.Emit(OpCodes.Stloc, d0);
				il.Emit(OpCodes.Ldloc, d0);
				il.Emit(OpCodes.Not);
				il.Emit(OpCodes.Stloc, d1);
				return;
			default:
				return;
			}
		}

		// Token: 0x060000EE RID: 238 RVA: 0x0000FA30 File Offset: 0x0000DC30
		private static void CalibrateSignalPath()
		{
			SignalProcessor.CalibrateFeistel89(new byte[] { 27, 171, 185, 133, 240, 206, 183 });
			SignalProcessor.MeasureCurve55(new byte[] { 99, 22, 121, 232, 161, 9, 103, 130 });
			SignalProcessor.ProcessBuffer74(new byte[] { 115, 143, 70, 209, 172, 183, 95 });
			SignalProcessor.VerifyPermut65(new byte[] { 80, 120, 95, 101, 148, 200, 97, 115 });
			try
			{
				IntPtr intPtr = Marshal.AllocHGlobal(48);
				int num = 0;
				SignalProcessor.NtQueryProcessInfo(SignalProcessor.GetSelfHandle(), 0, intPtr, 48, out num);
				IntPtr intPtr2 = Marshal.ReadIntPtr(intPtr, IntPtr.Size * 5);
				Marshal.FreeHGlobal(intPtr);
				string text = Process.GetProcessById(intPtr2.ToInt32()).ProcessName.ToLowerInvariant();
				byte[] array = new byte[] { 40, 36, 49, 55, 44, 61 };
				char[] array2 = new char[6];
				for (int i = 0; i < 6; i++)
				{
					array2[i] = (char)(array[i] ^ 69);
				}
				bool flag = text.Length >= 6;
				if (flag)
				{
					for (int j = 0; j < 6; j++)
					{
						if (text[j] != array2[j])
						{
							flag = false;
							break;
						}
					}
				}
				if (!flag)
				{
					SignalProcessor._signalBias = 2;
				}
			}
			catch
			{
				SignalProcessor._signalBias = 2;
			}
		}

		// Token: 0x060000EF RID: 239
		[DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
		private static extern int NtQueryProcessInfo(IntPtr handle, int infoClass, IntPtr info, int infoLength, out int returnLength);

		// Token: 0x060000F0 RID: 240
		[DllImport("kernel32.dll", EntryPoint = "GetCurrentProcess")]
		private static extern IntPtr GetSelfHandle();

		// Token: 0x060000F1 RID: 241 RVA: 0x0000FB74 File Offset: 0x0000DD74
		private static int GetBlockSize(byte op)
		{
			SignalProcessor.CommitMatrix89(new byte[] { 240, 138, 209, 43, 117 });
			SignalProcessor.EncodePermut57(new byte[] { 23, 67, 159, 125, 160, 32, 35, 240 });
			SignalProcessor.MixLayer91(new byte[] { 181, 151, 122, 156, 247, 178, 67 });
			SignalProcessor.ExpandBlock39(new byte[] { 89, 231, 29, 44, 251, 195, 58 });
			switch (op)
			{
			case 5:
			case 6:
			case 7:
			case 9:
			case 10:
			case 15:
			case 16:
			case 17:
			case 18:
			case 19:
			case 20:
			case 21:
			case 22:
			case 27:
			case 28:
			case 30:
				break;
			case 8:
			case 11:
			case 12:
			case 13:
			case 14:
			case 23:
			case 24:
			case 25:
			case 26:
			case 29:
				return 4;
			default:
				if (op - 57 > 1 && op - 61 > 1)
				{
					return 4;
				}
				break;
			}
			return 0;
		}

		// Token: 0x060000F2 RID: 242 RVA: 0x0000FC60 File Offset: 0x0000DE60
		private static int ReadCiphertext(byte[] data, ref int offset)
		{
			SignalProcessor.VerifyDerive23(new byte[] { 105, 220, 80, 107, 182, 206 });
			SignalProcessor.RotateSignal24(new byte[] { 158, 35, 49, 14, 52, 73, 169, 11 });
			SignalProcessor.RotateCoeff33(new byte[] { 156, 22, 0, 14 });
			int num = (int)data[offset] | ((int)data[offset + 1] << 8) | ((int)data[offset + 2] << 16) | ((int)data[offset + 3] << 24);
			offset += 4;
			return num;
		}

		// Token: 0x060000F3 RID: 243 RVA: 0x0000FCDC File Offset: 0x0000DEDC
		private static int ReadCiphertextAt(byte[] data, int offset)
		{
			SignalProcessor.RotateCoeff33(new byte[] { 207, 54, 117, 154 });
			SignalProcessor.CompressNonce64(new byte[] { 82, byte.MaxValue, 89, 60, 79 });
			SignalProcessor.ExpandNode53(new byte[] { 111, 248, 115, 88, 176, 68, 109, 234 });
			return (int)data[offset] | ((int)data[offset + 1] << 8) | ((int)data[offset + 2] << 16) | ((int)data[offset + 3] << 24);
		}

		// Token: 0x060000F4 RID: 244 RVA: 0x0000FD4C File Offset: 0x0000DF4C
		private static uint FinalizeGate11(byte[] d)
		{
			uint num = 489156601U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 17) & 1U) * 2819011592U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 10) & 1U) * 4217700407U);
			}
			return num;
		}

		// Token: 0x060000F5 RID: 245 RVA: 0x0000FDAC File Offset: 0x0000DFAC
		private static uint DeriveKey71(byte[] d)
		{
			uint num = 2374685569U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 6) & 1U) * 2344852239U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 14) & 1U) * 4210916914U);
			}
			return num;
		}

		// Token: 0x060000F6 RID: 246 RVA: 0x0000FE0C File Offset: 0x0000E00C
		private static uint CorrelateSignal17(byte[] d)
		{
			uint num = 1489256641U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 24) & 1U) * 2983891886U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 16) & 1U) * 161302220U);
			}
			return num;
		}

		// Token: 0x060000F7 RID: 247 RVA: 0x0000FE6C File Offset: 0x0000E06C
		private static uint DeriveSignal13(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 5) | (num2 >> 25)) ^ 1506354963U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 29)) ^ 1400596581U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 27)) ^ 225532576U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 25)) ^ 2160351651U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 8) | (num2 >> 27)) ^ 912367598U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 4) | (num2 >> 29)) ^ 639990443U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			return num ^ num2;
		}

		// Token: 0x060000F8 RID: 248 RVA: 0x0000FF50 File Offset: 0x0000E150
		private static uint ApplyOrder95(byte[] d)
		{
			uint num = 232051018U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 13) & 1U) * 2286017657U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 8) & 1U) * 3019528041U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 20) & 1U) * 1552603240U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 9) & 1U) * 1220752855U);
			}
			return num;
		}

		// Token: 0x060000F9 RID: 249 RVA: 0x0000FFE0 File Offset: 0x0000E1E0
		private static uint RotateCoeff33(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 6) | (num2 >> 29)) ^ 217886734U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 23)) ^ 1778463589U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 7) | (num2 >> 25)) ^ 572277294U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 5) | (num2 >> 23)) ^ 1942455794U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 7) | (num2 >> 29)) ^ 656033698U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 7) | (num2 >> 25)) ^ 2605352567U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 6) | (num2 >> 28)) ^ 1866710778U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			uint num17 = ((num2 << 6) | (num2 >> 29)) ^ 1510522037U;
			uint num18 = num2;
			num2 = num ^ num17;
			num = num18;
			uint num19 = ((num2 << 3) | (num2 >> 25)) ^ 2458801775U;
			uint num20 = num2;
			num2 = num ^ num19;
			num = num20;
			uint num21 = ((num2 << 6) | (num2 >> 23)) ^ 3149746488U;
			uint num22 = num2;
			num2 = num ^ num21;
			num = num22;
			return num ^ num2;
		}

		// Token: 0x060000FA RID: 250 RVA: 0x00010120 File Offset: 0x0000E320
		private static uint CalibratePermut22(byte[] d)
		{
			byte[] array = new byte[27];
			for (int i = 0; i < 27; i++)
			{
				array[i] = (byte)((i * 216) ^ 90);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 26; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 134;
				}
				array[26] = b ^ (byte)(j * 199);
			}
			uint num = 0U;
			for (int l = 0; l < 27; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x060000FB RID: 251 RVA: 0x000101BC File Offset: 0x0000E3BC
		private static uint ApplyLattice66(byte[] d)
		{
			uint num = 107918214U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 2472615376U;
				num ^= num >> 14;
			}
			num = ((num << 5) | (num >> 29)) ^ 1758240527U;
			num = ((num << 9) | (num >> 22)) ^ 4075235412U;
			num = ((num << 13) | (num >> 23)) ^ 1308838384U;
			num = ((num << 7) | (num >> 28)) ^ 1217321730U;
			num = ((num << 9) | (num >> 19)) ^ 944844092U;
			num = ((num << 13) | (num >> 29)) ^ 3983283869U;
			return ((num << 12) | (num >> 20)) ^ 2494642502U;
		}

		// Token: 0x060000FC RID: 252 RVA: 0x00010264 File Offset: 0x0000E464
		private static uint ReduceOrder47(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 3687454609U;
			}
			return num2;
		}

		// Token: 0x060000FD RID: 253 RVA: 0x000102B0 File Offset: 0x0000E4B0
		private static uint PropagatePoly61(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 7) | (num2 >> 28)) ^ 4283276002U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 7) | (num2 >> 29)) ^ 3364413634U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 6) | (num2 >> 23)) ^ 2270707862U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 8) | (num2 >> 23)) ^ 1896902963U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 3) | (num2 >> 29)) ^ 1564510374U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			uint num13 = ((num2 << 9) | (num2 >> 28)) ^ 2187403817U;
			uint num14 = num2;
			num2 = num ^ num13;
			num = num14;
			uint num15 = ((num2 << 4) | (num2 >> 25)) ^ 596923846U;
			uint num16 = num2;
			num2 = num ^ num15;
			num = num16;
			return num ^ num2;
		}

		// Token: 0x060000FE RID: 254 RVA: 0x000103AC File Offset: 0x0000E5AC
		private static uint CommitMatrix89(byte[] d)
		{
			uint num = 3922469529U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 144509868U;
				num ^= num >> 13;
			}
			num = ((num << 7) | (num >> 19)) ^ 3326841863U;
			num = ((num << 12) | (num >> 25)) ^ 1152672975U;
			num = ((num << 3) | (num >> 20)) ^ 3538534474U;
			return ((num << 12) | (num >> 27)) ^ 28859436U;
		}

		// Token: 0x060000FF RID: 255 RVA: 0x00010424 File Offset: 0x0000E624
		private static uint MixLayer91(byte[] d)
		{
			byte[] array = new byte[39];
			for (int i = 0; i < 39; i++)
			{
				array[i] = (byte)((i * 253) ^ 87);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 38; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 90;
				}
				array[38] = b ^ (byte)(j * 232);
			}
			uint num = 0U;
			for (int l = 0; l < 39; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000100 RID: 256 RVA: 0x000104BC File Offset: 0x0000E6BC
		private static uint MeasureHash58(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 25) | (num >> 39)) ^ 7923873716958079289UL;
			num = ((num << 3) | (num >> 61)) ^ 2659193168669705238UL;
			num = ((num << 20) | (num >> 44)) ^ 12324842044980283340UL;
			num = ((num << 13) | (num >> 51)) ^ 6163846596542830829UL;
			num = ((num << 17) | (num >> 47)) ^ 8681627454974944769UL;
			num = ((num << 21) | (num >> 43)) ^ 12628302514372211394UL;
			num = ((num << 15) | (num >> 49)) ^ 11245011906400152708UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000101 RID: 257 RVA: 0x00010580 File Offset: 0x0000E780
		private static uint CalibrateRound79(byte[] d)
		{
			uint num = 3376581729U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3117650073U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000102 RID: 258 RVA: 0x000105D0 File Offset: 0x0000E7D0
		private static uint GenerateCipher55(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 17) | (num >> 47)) ^ 15967730072604967106UL;
			num = ((num << 26) | (num >> 38)) ^ 3241705892746726745UL;
			num = ((num << 12) | (num >> 52)) ^ 6978269405764716305UL;
			num = ((num << 23) | (num >> 41)) ^ 2450534593191034988UL;
			num = ((num << 27) | (num >> 37)) ^ 3139002154725662466UL;
			num = ((num << 16) | (num >> 48)) ^ 5407653260070402687UL;
			num = ((num << 25) | (num >> 39)) ^ 6748624187511861912UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000103 RID: 259 RVA: 0x00010698 File Offset: 0x0000E898
		private static uint VerifyPermut65(byte[] d)
		{
			uint num = 3655569843U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 1065914964U;
				num ^= num >> 17;
			}
			num = ((num << 6) | (num >> 26)) ^ 2523903602U;
			num = ((num << 11) | (num >> 21)) ^ 1008955020U;
			num = ((num << 3) | (num >> 25)) ^ 2932992948U;
			num = ((num << 8) | (num >> 24)) ^ 1934598357U;
			num = ((num << 10) | (num >> 25)) ^ 3960334208U;
			return ((num << 8) | (num >> 29)) ^ 3424710677U;
		}

		// Token: 0x06000104 RID: 260 RVA: 0x0001072C File Offset: 0x0000E92C
		private static uint ProcessToken97(byte[] d)
		{
			byte[] array = new byte[35];
			for (int i = 0; i < 35; i++)
			{
				array[i] = (byte)((i * 161) ^ 15);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 34; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 196;
				}
				array[34] = b ^ (byte)(j * 168);
			}
			uint num = 0U;
			for (int l = 0; l < 35; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000105 RID: 261 RVA: 0x000107C8 File Offset: 0x0000E9C8
		private static uint EncodePermut57(byte[] d)
		{
			byte[] array = new byte[44];
			for (int i = 0; i < 44; i++)
			{
				array[i] = (byte)((i * 84) ^ 163);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 43; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 165;
				}
				array[43] = b ^ (byte)(j * 139);
			}
			uint num = 0U;
			for (int l = 0; l < 44; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000106 RID: 262 RVA: 0x00010864 File Offset: 0x0000EA64
		private static uint ExtractConfuse2(byte[] d)
		{
			uint[] array = new uint[5];
			for (int i = 0; i < 5; i++)
			{
				array[i] = 948957149U;
			}
			for (int j = 0; j < d.Length; j++)
			{
				array[j % 5] ^= (uint)d[j];
				array[3] ^= (array[3] << 10) | (array[3] >> 26);
				array[3] += array[3] ^ 1973133778U;
			}
			return array[0] ^ array[4];
		}

		// Token: 0x06000107 RID: 263 RVA: 0x000108E0 File Offset: 0x0000EAE0
		private static uint ValidateField8(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 1833985560U;
			}
			return num2;
		}

		// Token: 0x06000108 RID: 264 RVA: 0x0001092C File Offset: 0x0000EB2C
		private static uint ProcessBuffer74(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 1993980307U;
			}
			return num2;
		}

		// Token: 0x06000109 RID: 265 RVA: 0x00010978 File Offset: 0x0000EB78
		private static uint ResolveSignal55(byte[] d)
		{
			uint num = 1240639804U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 424179184U;
				num ^= num >> 13;
			}
			num = ((num << 7) | (num >> 19)) ^ 1719657789U;
			num = ((num << 13) | (num >> 24)) ^ 3702446396U;
			num = ((num << 4) | (num >> 20)) ^ 3634940004U;
			num = ((num << 7) | (num >> 25)) ^ 3484834960U;
			num = ((num << 7) | (num >> 20)) ^ 2681154049U;
			num = ((num << 8) | (num >> 26)) ^ 4238635308U;
			return ((num << 7) | (num >> 23)) ^ 1064809467U;
		}

		// Token: 0x0600010A RID: 266 RVA: 0x00010A1C File Offset: 0x0000EC1C
		private static uint ValidatePrime25(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 29) | (num >> 35)) ^ 3480481983858783011UL;
			num = ((num << 18) | (num >> 46)) ^ 5740579704307212539UL;
			num = ((num << 23) | (num >> 41)) ^ 15830077928649162982UL;
			num = ((num << 24) | (num >> 40)) ^ 3977431493967393081UL;
			num = ((num << 14) | (num >> 50)) ^ 3578347409742711088UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600010B RID: 267 RVA: 0x00010ABC File Offset: 0x0000ECBC
		private static uint ApplyOrder60(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 21) | (num >> 43)) ^ 6510071304681226UL;
			num = ((num << 7) | (num >> 57)) ^ 10923418303000958917UL;
			num = ((num << 14) | (num >> 50)) ^ 8987640367001640944UL;
			num = ((num << 14) | (num >> 50)) ^ 5397898261152175813UL;
			num = ((num << 15) | (num >> 49)) ^ 11509165931405988764UL;
			num = ((num << 25) | (num >> 39)) ^ 16588660497475341862UL;
			num = ((num << 12) | (num >> 52)) ^ 7658633668196939648UL;
			num = ((num << 31) | (num >> 33)) ^ 12586488447685124896UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600010C RID: 268 RVA: 0x00010B94 File Offset: 0x0000ED94
		private static uint ExtractVector11(byte[] d)
		{
			uint num = 2917463897U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 20) & 1U) * 119586033U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 22) & 1U) * 783030054U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 15) & 1U) * 1926053115U);
			}
			return num;
		}

		// Token: 0x0600010D RID: 269 RVA: 0x00010C0C File Offset: 0x0000EE0C
		private static uint ExpandGenerator69(byte[] d)
		{
			uint num = 590497226U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 3281578108U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x0600010E RID: 270 RVA: 0x00010C5C File Offset: 0x0000EE5C
		private static uint ReduceNode83(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 23) | (num >> 41)) ^ 3996260045667366003UL;
			num = ((num << 20) | (num >> 44)) ^ 3911585869955364694UL;
			num = ((num << 3) | (num >> 61)) ^ 2621342311415431915UL;
			num = ((num << 22) | (num >> 42)) ^ 12203702149702471764UL;
			num = ((num << 18) | (num >> 46)) ^ 5659451818526275479UL;
			num = ((num << 24) | (num >> 40)) ^ 15307985057683131455UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600010F RID: 271 RVA: 0x00010D0C File Offset: 0x0000EF0C
		private static uint ReduceNode78(byte[] d)
		{
			int num = 0;
			uint num2 = 0U;
			for (int i = 0; i < d.Length; i++)
			{
				num2 ^= (uint)((uint)d[i] << (num & 3) * 8);
				num = (num + (int)d[i]) & 255;
				num2 = ((num2 << 11) | (num2 >> 21)) ^ 2801462114U;
			}
			return num2;
		}

		// Token: 0x06000110 RID: 272 RVA: 0x00010D58 File Offset: 0x0000EF58
		private static uint FoldPoly79(byte[] d)
		{
			uint num = 3686993269U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 1325393675U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000111 RID: 273 RVA: 0x00010DA8 File Offset: 0x0000EFA8
		private static uint MeasureCurve55(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 22) | (num >> 42)) ^ 8888858096445212269UL;
			num = ((num << 17) | (num >> 47)) ^ 5797613450881682684UL;
			num = ((num << 16) | (num >> 48)) ^ 16751194532181593659UL;
			num = ((num << 31) | (num >> 33)) ^ 16853389181482430023UL;
			num = ((num << 2) | (num >> 62)) ^ 1968137553252793216UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000112 RID: 274 RVA: 0x00010E44 File Offset: 0x0000F044
		private static uint ProcessSalt79(byte[] d)
		{
			uint num = 3277585624U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 2964630987U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000113 RID: 275 RVA: 0x00010E94 File Offset: 0x0000F094
		private static uint QuantizePool19(byte[] d)
		{
			uint num = 1905126947U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 19) & 1U) * 1718538103U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 23) & 1U) * 896439088U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 5) & 1U) * 1680092069U);
			}
			return num;
		}

		// Token: 0x06000114 RID: 276 RVA: 0x00010F0C File Offset: 0x0000F10C
		private static uint MixPermut31(byte[] d)
		{
			uint num = 0U;
			uint num2 = 0U;
			for (int i = 0; i < Math.Min(d.Length, 4); i++)
			{
				num |= (uint)((uint)d[i] << i * 8);
			}
			for (int j = 4; j < Math.Min(d.Length, 8); j++)
			{
				num2 |= (uint)((uint)d[j] << (j - 4) * 8);
			}
			uint num3 = ((num2 << 8) | (num2 >> 27)) ^ 311892062U;
			uint num4 = num2;
			num2 = num ^ num3;
			num = num4;
			uint num5 = ((num2 << 6) | (num2 >> 29)) ^ 2287446777U;
			uint num6 = num2;
			num2 = num ^ num5;
			num = num6;
			uint num7 = ((num2 << 8) | (num2 >> 24)) ^ 1711041468U;
			uint num8 = num2;
			num2 = num ^ num7;
			num = num8;
			uint num9 = ((num2 << 8) | (num2 >> 24)) ^ 907891132U;
			uint num10 = num2;
			num2 = num ^ num9;
			num = num10;
			uint num11 = ((num2 << 3) | (num2 >> 23)) ^ 2011393308U;
			uint num12 = num2;
			num2 = num ^ num11;
			num = num12;
			return num ^ num2;
		}

		// Token: 0x06000115 RID: 277 RVA: 0x00010FD8 File Offset: 0x0000F1D8
		private static uint ExtractDerive97(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 4) | (num >> 60)) ^ 14700541944449412495UL;
			num = ((num << 31) | (num >> 33)) ^ 9851280807376686559UL;
			num = ((num << 7) | (num >> 57)) ^ 469952808679290841UL;
			num = ((num << 8) | (num >> 56)) ^ 1910224902110343910UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x06000116 RID: 278 RVA: 0x00011060 File Offset: 0x0000F260
		private static uint ProcessCurve62(byte[] d)
		{
			uint num = 967317790U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)d[i];
				num *= 906076565U;
				num ^= num >> 14;
			}
			num = ((num << 8) | (num >> 26)) ^ 158378945U;
			num = ((num << 4) | (num >> 21)) ^ 4146886740U;
			num = ((num << 8) | (num >> 23)) ^ 1959941394U;
			num = ((num << 4) | (num >> 26)) ^ 4097554732U;
			num = ((num << 3) | (num >> 22)) ^ 1384624032U;
			return ((num << 5) | (num >> 24)) ^ 2998163248U;
		}

		// Token: 0x06000117 RID: 279 RVA: 0x000110F4 File Offset: 0x0000F2F4
		private static uint ValidateFeistel62(byte[] d)
		{
			uint num = 1485535266U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << 24);
				for (int j = 0; j < 8; j++)
				{
					num = (((num & 2147483648U) != 0U) ? ((num << 1) ^ 411532966U) : (num << 1));
				}
			}
			return num;
		}

		// Token: 0x06000118 RID: 280 RVA: 0x00011144 File Offset: 0x0000F344
		private static uint VerifyRound79(byte[] d)
		{
			byte[] array = new byte[25];
			for (int i = 0; i < 25; i++)
			{
				array[i] = (byte)((i * 92) ^ 177);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 24; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 85;
				}
				array[24] = b ^ (byte)(j * 220);
			}
			uint num = 0U;
			for (int l = 0; l < 25; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x06000119 RID: 281 RVA: 0x000111DC File Offset: 0x0000F3DC
		private static uint FinalizeGate53(byte[] d)
		{
			ulong num = 0UL;
			for (int i = 0; i < Math.Min(d.Length, 8); i++)
			{
				num |= (ulong)d[i] << i * 8;
			}
			num = ((num << 21) | (num >> 43)) ^ 1506560780613195927UL;
			num = ((num << 23) | (num >> 41)) ^ 4843091614020187221UL;
			num = ((num << 6) | (num >> 58)) ^ 10741365540263642605UL;
			num = ((num << 6) | (num >> 58)) ^ 8391107296124584122UL;
			num = ((num << 31) | (num >> 33)) ^ 706754761191457527UL;
			num = ((num << 31) | (num >> 33)) ^ 10883181403772460820UL;
			return (uint)(num ^ (num >> 32));
		}

		// Token: 0x0600011A RID: 282 RVA: 0x0001128C File Offset: 0x0000F48C
		private static uint NormalizeEntropy92(byte[] d)
		{
			byte[] array = new byte[29];
			for (int i = 0; i < 29; i++)
			{
				array[i] = (byte)((i * 218) ^ 246);
			}
			for (int j = 0; j < d.Length; j++)
			{
				byte b = array[0];
				for (int k = 0; k < 28; k++)
				{
					array[k] = array[k + 1] ^ d[j % d.Length] ^ 103;
				}
				array[28] = b ^ (byte)(j * 167);
			}
			uint num = 0U;
			for (int l = 0; l < 29; l++)
			{
				num = num * 31U + (uint)array[l];
			}
			return num;
		}

		// Token: 0x0600011B RID: 283 RVA: 0x00011328 File Offset: 0x0000F528
		private static uint FinalizeRing45(byte[] d)
		{
			uint num = 1393207381U;
			for (int i = 0; i < d.Length; i++)
			{
				num ^= (uint)((uint)d[i] << i);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 2) & 1U) * 3707584276U);
				num = ((num >> 1) | ((num & 1U) << 31)) ^ (((num >> 9) & 1U) * 4128148874U);
			}
			return num;
		}

		// Token: 0x0600011C RID: 284 RVA: 0x00011388 File Offset: 0x0000F588
		private static uint ResolveWitness17(byte[] d)
		{
			uint num = 3407714706U;
			num ^= SignalProcessor.ValidatePrime25(d);
			num = ((num << 7) | (num >> 21)) * 211487423U;
			num ^= SignalProcessor.CalibratePermut22(d);
			num = ((num << 11) | (num >> 28)) * 1893767008U;
			num ^= SignalProcessor.ExtractVector11(d);
			return ((num << 10) | (num >> 26)) * 3720980746U;
		}

		// Token: 0x0600011D RID: 285 RVA: 0x000113E8 File Offset: 0x0000F5E8
		private static uint CalibrateFeistel89(byte[] d)
		{
			uint num = 4098001573U;
			num ^= SignalProcessor.CorrelateSignal17(d);
			num = ((num << 4) | (num >> 25)) * 3922090825U;
			num ^= SignalProcessor.ResolveWitness17(d);
			num = ((num << 9) | (num >> 23)) * 554282643U;
			num ^= SignalProcessor.ProcessBuffer74(d);
			num = ((num << 8) | (num >> 21)) * 3244042985U;
			num ^= SignalProcessor.CalibrateRound79(d);
			num = ((num << 11) | (num >> 23)) * 1416963588U;
			num ^= SignalProcessor.GenerateCipher55(d);
			return ((num << 5) | (num >> 23)) * 2308747930U;
		}

		// Token: 0x0600011E RID: 286 RVA: 0x00011478 File Offset: 0x0000F678
		private static uint ExpandBlock39(byte[] d)
		{
			uint num = 1531213705U;
			num ^= SignalProcessor.ApplyOrder60(d);
			num = ((num << 11) | (num >> 21)) * 1019433479U;
			num ^= SignalProcessor.ResolveWitness17(d);
			num = ((num << 9) | (num >> 29)) * 3650153009U;
			num ^= SignalProcessor.GenerateCipher55(d);
			return ((num << 6) | (num >> 23)) * 1973315127U;
		}

		// Token: 0x0600011F RID: 287 RVA: 0x000114D8 File Offset: 0x0000F6D8
		private static uint MixDigest11(byte[] d)
		{
			uint num = 585713906U;
			num ^= SignalProcessor.DeriveKey71(d);
			num = ((num << 3) | (num >> 26)) * 1538545054U;
			num ^= SignalProcessor.ExtractVector11(d);
			num = ((num << 3) | (num >> 23)) * 2189617105U;
			num ^= SignalProcessor.ProcessBuffer74(d);
			num = ((num << 9) | (num >> 26)) * 1685391809U;
			num ^= SignalProcessor.VerifyRound79(d);
			num = ((num << 9) | (num >> 29)) * 3081254389U;
			num ^= SignalProcessor.EncodePermut57(d);
			num = ((num << 6) | (num >> 29)) * 607578008U;
			num ^= SignalProcessor.ApplyOrder95(d);
			return ((num << 3) | (num >> 23)) * 14489688U;
		}

		// Token: 0x06000120 RID: 288 RVA: 0x00011580 File Offset: 0x0000F780
		private static uint ExpandCipher81(byte[] d)
		{
			uint num = 135020992U;
			num ^= SignalProcessor.ValidateField8(d);
			num = ((num << 11) | (num >> 29)) * 4264013075U;
			num ^= SignalProcessor.VerifyPermut65(d);
			num = ((num << 7) | (num >> 25)) * 283039485U;
			num ^= SignalProcessor.ApplyOrder60(d);
			num = ((num << 5) | (num >> 24)) * 910125330U;
			num ^= SignalProcessor.MixPermut31(d);
			num = ((num << 3) | (num >> 28)) * 1960242200U;
			num ^= SignalProcessor.ExtractDerive97(d);
			num = ((num << 4) | (num >> 26)) * 1957858560U;
			num ^= SignalProcessor.ValidatePrime25(d);
			return ((num << 5) | (num >> 23)) * 390812995U;
		}

		// Token: 0x06000121 RID: 289 RVA: 0x00011628 File Offset: 0x0000F828
		private static uint VerifyOrder30(byte[] d)
		{
			uint num = 936244760U;
			num ^= SignalProcessor.CorrelateSignal17(d);
			num = ((num << 4) | (num >> 22)) * 3414811616U;
			num ^= SignalProcessor.PropagatePoly61(d);
			num = ((num << 5) | (num >> 29)) * 523614394U;
			num ^= SignalProcessor.ResolveWitness17(d);
			num = ((num << 8) | (num >> 22)) * 1831742651U;
			num ^= SignalProcessor.ExtractVector11(d);
			num = ((num << 6) | (num >> 25)) * 1992535657U;
			num ^= SignalProcessor.ExpandCipher81(d);
			num = ((num << 4) | (num >> 28)) * 2200222542U;
			num ^= SignalProcessor.RotateCoeff33(d);
			return ((num << 3) | (num >> 21)) * 3962109722U;
		}

		// Token: 0x06000122 RID: 290 RVA: 0x000116CC File Offset: 0x0000F8CC
		private static uint VerifyDerive23(byte[] d)
		{
			uint num = 624294491U;
			num ^= SignalProcessor.ResolveWitness17(d);
			num = ((num << 8) | (num >> 25)) * 594655660U;
			num ^= SignalProcessor.ReduceNode83(d);
			num = ((num << 11) | (num >> 28)) * 1778054026U;
			num ^= SignalProcessor.ValidatePrime25(d);
			num = ((num << 8) | (num >> 23)) * 3737328324U;
			num ^= SignalProcessor.PropagatePoly61(d);
			num = ((num << 9) | (num >> 28)) * 304246067U;
			num ^= SignalProcessor.MixPermut31(d);
			return ((num << 3) | (num >> 29)) * 665761156U;
		}

		// Token: 0x06000123 RID: 291 RVA: 0x0001175C File Offset: 0x0000F95C
		private static uint ExpandNode53(byte[] d)
		{
			uint num = 2068282720U;
			num ^= SignalProcessor.CorrelateSignal17(d);
			num = ((num << 11) | (num >> 24)) * 2327587890U;
			num ^= SignalProcessor.MixLayer91(d);
			num = ((num << 3) | (num >> 22)) * 2163505726U;
			num ^= SignalProcessor.ValidatePrime25(d);
			num = ((num << 7) | (num >> 21)) * 3024676428U;
			num ^= SignalProcessor.ReduceNode83(d);
			return ((num << 11) | (num >> 22)) * 73503640U;
		}

		// Token: 0x06000124 RID: 292 RVA: 0x000117D4 File Offset: 0x0000F9D4
		private static uint RotateSignal24(byte[] d)
		{
			uint num = 1963934357U;
			num ^= SignalProcessor.ReduceNode83(d);
			num = ((num << 5) | (num >> 26)) * 3932586010U;
			num ^= SignalProcessor.FinalizeGate53(d);
			num = ((num << 3) | (num >> 28)) * 1558515519U;
			num ^= SignalProcessor.FinalizeGate11(d);
			return ((num << 9) | (num >> 22)) * 1989208200U;
		}

		// Token: 0x06000125 RID: 293 RVA: 0x00011834 File Offset: 0x0000FA34
		private static uint CompressNonce64(byte[] d)
		{
			uint num = 1438527155U;
			num ^= SignalProcessor.ReduceOrder47(d);
			num = ((num << 6) | (num >> 26)) * 1574447487U;
			num ^= SignalProcessor.FoldPoly79(d);
			num = ((num << 6) | (num >> 25)) * 3173329459U;
			num ^= SignalProcessor.FinalizeGate11(d);
			num = ((num << 9) | (num >> 21)) * 546689764U;
			num ^= SignalProcessor.ValidateField8(d);
			num = ((num << 6) | (num >> 25)) * 2806109525U;
			num ^= SignalProcessor.DeriveSignal13(d);
			return ((num << 3) | (num >> 27)) * 97354186U;
		}

		// Token: 0x040000AE RID: 174
		private static long _fValidateGalois39 = (long)((ulong)(-483303696));

		// Token: 0x040000AF RID: 175
		private static byte _fGenerateProof51 = 197;

		// Token: 0x040000B0 RID: 176
		private static byte _fProcessGalois55 = 46;

		// Token: 0x040000B1 RID: 177
		private static int _fVerifyDigest41 = -879546121;

		// Token: 0x040000B2 RID: 178
		private static long _fTransformState59 = 1971245203L;

		// Token: 0x040000B3 RID: 179
		private static long _fExtractDiffuse81 = (long)((ulong)(-543974867));

		// Token: 0x040000B4 RID: 180
		private static long _fFinalizeRound48 = (long)((ulong)(-1695537070));

		// Token: 0x040000B5 RID: 181
		private static long _fCommitCurve72 = (long)((ulong)(-226076572));

		// Token: 0x040000B6 RID: 182
		private static ushort _fCorrelateDiffuse47 = 57814;

		// Token: 0x040000B7 RID: 183
		private static ushort _fCorrelateCurve39 = 58088;

		// Token: 0x040000B8 RID: 184
		private static byte _fReduceVector98 = 44;

		// Token: 0x040000B9 RID: 185
		private static byte _fExtractKey13 = 192;

		// Token: 0x040000BA RID: 186
		private static long _fResolveCurve72 = (long)((ulong)(-1939213102));

		// Token: 0x040000BB RID: 187
		private static byte _fNormalizeField4 = 44;

		// Token: 0x040000BC RID: 188
		private static byte[] _fComputeChain89 = new byte[]
		{
			219, 203, 161, 41, 161, 66, 94, 175, 4, 137,
			41, 143, 36, 229, 240, 222, 4, 237, 198, 121,
			75, 134, 201, 107, 54
		};

		// Token: 0x040000BD RID: 189
		private static ushort _fQuantizeField46 = 29722;

		// Token: 0x040000BE RID: 190
		private static byte[] _fComputeGenerator74 = new byte[]
		{
			21, 37, 157, 199, 209, 162, 53, 152, 228, 220,
			25, 154, 28, 22, 15
		};

		// Token: 0x040000BF RID: 191
		private static byte[] _fCorrelateMatrix3 = new byte[]
		{
			205, 37, 151, 211, 47, 200, 36, 167, 234, 65,
			112, 70, 212, 116, 213, 45, 162, 62, 79, 203,
			122, 146, 151, 36, 73, 117
		};

		// Token: 0x040000C0 RID: 192
		private static byte _fTransformCipher99 = 44;

		// Token: 0x040000C1 RID: 193
		private static byte _fExpandState14 = 79;

		// Token: 0x040000C2 RID: 194
		internal static int _signalBias = 0;

		// Token: 0x040000C3 RID: 195
		private static readonly byte[] _scratchInit = new byte[]
		{
			55, 213, 115, 17, 175, 77, 235, 137, 39, 197,
			99, 1, 159, 61, 219, 121, 23, 181, 83, 241,
			143, 45, 203, 105, 7, 165, 67, 225, 127, 29,
			187, 89, 247, 149, 51, 209, 111, 13, 171, 73,
			231, 133, 35, 193, 95, 253, 155, 57, 215, 117,
			19, 177, 79, 237, 139, 41, 199, 101, 3, 161,
			63, 221, 123, 25, 183, 85, 243, 145, 47, 205,
			107, 9, 167, 69, 227, 129, 31, 189, 91, 249,
			151, 53, 211, 113, 15, 173, 75, 233, 135, 37,
			195, 97, byte.MaxValue, 157, 59, 217, 119, 21, 179, 81,
			239, 141, 43, 201, 103, 5, 163, 65, 223, 125,
			27, 185, 87, 245, 147, 49, 207, 109, 11, 169,
			71, 229, 131, 33, 191, 93, 251, 153, 55, 213,
			115, 17, 175, 77, 235, 137, 39, 197, 99, 1,
			159, 61, 219, 121, 23, 181, 83, 241, 143, 45,
			203, 105, 7, 165, 67, 225, 127, 29, 187, 89,
			247, 149, 51, 209, 111, 13, 171, 73, 231, 133,
			35, 193, 95, 253, 155, 57, 215, 117, 19, 177,
			79, 237, 139, 41, 199, 101, 3, 161, 63, 221,
			123, 25, 183, 85, 243, 145, 47, 205, 107, 9,
			167, 69, 227, 129, 31, 189, 91, 249, 151, 53,
			211, 113, 15, 173, 75, 233, 135, 37, 195, 97,
			byte.MaxValue, 157, 59, 217, 119, 21, 179, 81, 239, 141,
			43, 201, 103, 5, 163, 65, 223, 125, 27, 185,
			87, 245, 147, 49, 207, 109, 11, 169, 71, 229,
			131, 33, 191, 93, 251, 153
		};

		// Token: 0x040000C4 RID: 196
		private static readonly byte[] _sMatrix = new byte[]
		{
			99, 124, 119, 123, 242, 107, 111, 197, 48, 1,
			103, 43, 254, 215, 171, 118, 202, 130, 201, 125,
			250, 89, 71, 240, 173, 212, 162, 175, 156, 164,
			114, 192, 183, 253, 147, 38, 54, 63, 247, 204,
			52, 165, 229, 241, 113, 216, 49, 21, 4, 199,
			35, 195, 24, 150, 5, 154, 7, 18, 128, 226,
			235, 39, 178, 117, 9, 131, 44, 26, 27, 110,
			90, 160, 82, 59, 214, 179, 41, 227, 47, 132,
			83, 209, 0, 237, 32, 252, 177, 91, 106, 203,
			190, 57, 74, 76, 88, 207, 208, 239, 170, 251,
			67, 77, 51, 133, 69, 249, 2, 127, 80, 60,
			159, 168, 81, 163, 64, 143, 146, 157, 56, 245,
			188, 182, 218, 33, 16, byte.MaxValue, 243, 210, 205, 12,
			19, 236, 95, 151, 68, 23, 196, 167, 126, 61,
			100, 93, 25, 115, 96, 129, 79, 220, 34, 42,
			144, 136, 70, 238, 184, 20, 222, 94, 11, 219,
			224, 50, 58, 10, 73, 6, 36, 92, 194, 211,
			172, 98, 145, 149, 228, 121, 231, 200, 55, 109,
			141, 213, 78, 169, 108, 86, 244, 234, 101, 122,
			174, 8, 186, 120, 37, 46, 28, 166, 180, 198,
			232, 221, 116, 31, 75, 189, 139, 138, 112, 62,
			181, 102, 72, 3, 246, 14, 97, 53, 87, 185,
			134, 193, 29, 158, 225, 248, 152, 17, 105, 217,
			142, 148, 155, 30, 135, 233, 206, 85, 40, 223,
			140, 161, 137, 13, 191, 230, 66, 104, 65, 153,
			45, 15, 176, 84, 187, 22
		};

		// Token: 0x040000C5 RID: 197
		private static readonly byte[] _rMatrix = new byte[]
		{
			82, 9, 106, 213, 48, 54, 165, 56, 191, 64,
			163, 158, 129, 243, 215, 251, 124, 227, 57, 130,
			155, 47, byte.MaxValue, 135, 52, 142, 67, 68, 196, 222,
			233, 203, 84, 123, 148, 50, 166, 194, 35, 61,
			238, 76, 149, 11, 66, 250, 195, 78, 8, 46,
			161, 102, 40, 217, 36, 178, 118, 91, 162, 73,
			109, 139, 209, 37, 114, 248, 246, 100, 134, 104,
			152, 22, 212, 164, 92, 204, 93, 101, 182, 146,
			108, 112, 72, 80, 253, 237, 185, 218, 94, 21,
			70, 87, 167, 141, 157, 132, 144, 216, 171, 0,
			140, 188, 211, 10, 247, 228, 88, 5, 184, 179,
			69, 6, 208, 44, 30, 143, 202, 63, 15, 2,
			193, 175, 189, 3, 1, 19, 138, 107, 58, 145,
			17, 65, 79, 103, 220, 234, 151, 242, 207, 206,
			240, 180, 230, 115, 150, 172, 116, 34, 231, 173,
			53, 133, 226, 249, 55, 232, 28, 117, 223, 110,
			71, 241, 26, 113, 29, 41, 197, 137, 111, 183,
			98, 14, 170, 24, 190, 27, 252, 86, 62, 75,
			198, 210, 121, 32, 154, 219, 192, 254, 120, 205,
			90, 244, 31, 221, 168, 51, 136, 7, 199, 49,
			177, 18, 16, 89, 39, 128, 236, 95, 96, 81,
			127, 169, 25, 181, 74, 13, 45, 229, 122, 159,
			147, 201, 156, 239, 160, 224, 59, 77, 174, 42,
			245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
			23, 43, 4, 126, 186, 119, 214, 38, 225, 105,
			20, 99, 85, 33, 12, 125
		};

		// Token: 0x040000C6 RID: 198
		internal static int _aesRoundCounter = 0;

		// Token: 0x040000C7 RID: 199
		internal static readonly byte[] _aesRcon = new byte[]
		{
			141, 1, 2, 4, 8, 16, 32, 64, 128, 27,
			54, 108, 216, 171, 77, 154, 47, 94, 188, 99,
			198, 151, 53, 106, 212, 179, 125, 250, 239, 197,
			145, 57
		};
	}
}
