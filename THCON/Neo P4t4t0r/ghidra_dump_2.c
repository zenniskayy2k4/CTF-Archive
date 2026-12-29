
// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char cVar2;
  char cVar3;
  char *in_RAX;
  char cVar4;
  char cVar5;
  byte bVar6;
  undefined6 uVar7;
  char unaff_BL;
  longlong unaff_RBP;
  char *unaff_RSI;
  
  bVar6 = (byte)((ulonglong)param_2 >> 8);
  uVar7 = (undefined6)((ulonglong)param_2 >> 0x10);
                    /* .NET CLR Managed Code */
  cVar2 = *unaff_RSI;
  cVar3 = *in_RAX;
  *param_2 = *param_2 + (char)param_1;
  cVar5 = (byte)param_2 - bVar6;
  cVar4 = ((char)param_1 - *(char *)(unaff_RBP + 0x100002a)) - ((byte)param_2 < bVar6);
  *(char *)CONCAT62(uVar7,CONCAT11(bVar6,cVar5)) =
       *(char *)CONCAT62(uVar7,CONCAT11(bVar6,cVar5)) + cVar4;
  pcVar1 = (char *)(CONCAT62((int6)((ulonglong)param_1 >> 0x10),
                             CONCAT11((char)((ulonglong)param_1 >> 8) + cVar3,cVar4)) + 0x26060000);
  *pcVar1 = *pcVar1 - (unaff_BL - cVar2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .ctor

/* WARNING: Control flow encountered bad instruction data */

void _ctor(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char cVar2;
  char *in_RAX;
  char cVar3;
  char cVar4;
  byte bVar5;
  undefined6 uVar6;
  char unaff_BL;
  longlong unaff_RBP;
  
  bVar5 = (byte)((ulonglong)param_2 >> 8);
  uVar6 = (undefined6)((ulonglong)param_2 >> 0x10);
                    /* .NET CLR Managed Code */
  cVar2 = *in_RAX;
  *param_2 = *param_2 + (char)param_1;
  cVar4 = (byte)param_2 - bVar5;
  cVar3 = ((char)param_1 - *(char *)(unaff_RBP + 0x100002a)) - ((byte)param_2 < bVar5);
  *(char *)CONCAT62(uVar6,CONCAT11(bVar5,cVar4)) =
       *(char *)CONCAT62(uVar6,CONCAT11(bVar5,cVar4)) + cVar3;
  pcVar1 = (char *)(CONCAT62((int6)((ulonglong)param_1 >> 0x10),
                             CONCAT11((char)((ulonglong)param_1 >> 8) + cVar2,cVar3)) + 0x26060000);
  *pcVar1 = *pcVar1 - unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: EndEncryption

/* WARNING: Control flow encountered bad instruction data */

void EndEncryption(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char cVar2;
  char unaff_BL;
  longlong unaff_RBP;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  cVar2 = ((char)param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  *param_2 = *param_2 + cVar2;
  pcVar1 = (char *)(CONCAT71((int7)((ulonglong)param_1 >> 8),cVar2) + 0x26060000);
  *pcVar1 = *pcVar1 - unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: get_IsDecrypted

/* WARNING: Control flow encountered bad instruction data */

bool get_IsDecrypted(char param_1,char *param_2)

{
  byte bVar1;
  uint uVar2;
  char *in_RAX;
  longlong unaff_RBP;
  bool in_ZF;
  char in_SF;
  char in_OF;
  
                    /* .NET CLR Managed Code */
  bVar1 = (byte)in_RAX;
  if (!in_ZF && in_OF == in_SF) {
    *in_RAX = *in_RAX + bVar1;
    uVar2 = (uint)CONCAT71((int7)((ulonglong)in_RAX >> 8),bVar1 + 0x2a) & 0x11bd0;
    uVar2 = CONCAT31((int3)(uVar2 >> 8),(char)uVar2 + '(');
    uVar2 = uVar2 ^ *(uint *)(ulonglong)uVar2;
    *param_2 = *param_2 + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - (0xd5 < bVar1));
    *(char *)(ulonglong)uVar2 = *(char *)(ulonglong)uVar2 + (char)uVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  param_2[unaff_RBP] = param_2[unaff_RBP] + bVar1;
  *in_RAX = *in_RAX + bVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateKey

/* WARNING: Control flow encountered bad instruction data */

bool ValidateKey(char param_1,char *param_2)

{
  uint in_EAX;
  uint uVar1;
  longlong unaff_RBP;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar1 = CONCAT31((int3)((in_EAX & 0x11bd0) >> 8),(char)(in_EAX & 0x11bd0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *param_2 = *param_2 + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF);
  *(char *)(ulonglong)uVar1 = *(char *)(ulonglong)uVar1 + (char)uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(longlong param_1,char *param_2)

{
  int *in_RAX;
  char unaff_BL;
  int unaff_ESP;
  bool in_CF;
  
                    /* .NET CLR Managed Code */
  if (in_CF) {
    *in_RAX = *in_RAX + (int)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(char *)in_RAX = (char)*in_RAX + (char)in_RAX;
  CLI_Stream___.Field._1078_4_ = CLI_Stream___.Field._1078_4_ + unaff_ESP;
  *param_2 = *param_2 + (char)param_1;
  *(char *)(param_1 + 0x26060000) = *(char *)(param_1 + 0x26060000) - unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: <EncodePayload>b__33_0

/* WARNING: Control flow encountered bad instruction data */

bool <EncodePayload>b__33_0(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: <PerformCryptoValidation>b__0

/* WARNING: Control flow encountered bad instruction data */

bool <PerformCryptoValidation>b__0(void)

{
  char in_AL;
  undefined7 in_register_00000001;
  
                    /* .NET CLR Managed Code */
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: <PerformCryptoValidation>b__1

/* WARNING: Control flow encountered bad instruction data */

bool <PerformCryptoValidation>b__1(char *_unused)

{
  char *in_RAX;
  
                    /* .NET CLR Managed Code */
  *in_RAX = *in_RAX + (char)in_RAX;
  *_unused = *_unused + '\x01';
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: Le32

/* WARNING: Control flow encountered bad instruction data */

uint Le32(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: Main

/* WARNING: Control flow encountered bad instruction data */

void Main(undefined8 args,char *param_2)

{
  undefined4 uVar1;
  char cVar2;
  char in_AL;
  undefined7 in_register_00000001;
  char cVar3;
  byte bVar4;
  undefined6 uVar5;
  char cVar6;
  undefined1 unaff_BL;
  undefined7 unaff_00000019;
  char *unaff_RSI;
  
  cVar6 = (char)param_2;
  cVar3 = (char)args;
  bVar4 = (byte)((ulonglong)args >> 8);
  uVar5 = (undefined6)((ulonglong)args >> 0x10);
                    /* .NET CLR Managed Code */
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) - cVar6;
  *unaff_RSI = *unaff_RSI + in_AL;
  *(byte *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + bVar4;
  uVar1 = LocalDescriptorTableRegister();
  *(undefined4 *)CONCAT71(in_register_00000001,in_AL) = uVar1;
  bVar4 = bVar4 | *(byte *)CONCAT71(in_register_00000001,in_AL);
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
  *param_2 = *param_2 + cVar3;
  *(char *)CONCAT62(uVar5,CONCAT11(bVar4,cVar3)) =
       *(char *)CONCAT62(uVar5,CONCAT11(bVar4,cVar3)) - cVar6;
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
  cVar2 = in_AL + *(char *)CONCAT71(in_register_00000001,in_AL);
  *param_2 = *param_2 + cVar3;
  *unaff_RSI = *unaff_RSI + cVar6;
  *(char *)CONCAT71(unaff_00000019,unaff_BL) = *(char *)CONCAT71(unaff_00000019,unaff_BL) - cVar6;
  *(char *)CONCAT71(in_register_00000001,cVar2) =
       *(char *)CONCAT71(in_register_00000001,cVar2) + cVar2;
  *param_2 = *param_2 + cVar3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SelfDelete

/* WARNING: Control flow encountered bad instruction data */

void SelfDelete(void)

{
  char in_AL;
  undefined7 in_register_00000001;
  char unaff_BL;
  char *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI - unaff_BL;
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: Intro

/* WARNING: Control flow encountered bad instruction data */

void Intro(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: TypeCursor

/* WARNING: Control flow encountered bad instruction data */

bool TypeCursor(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: BlinkCursor

/* WARNING: Control flow encountered bad instruction data */

void BlinkCursor(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: Rain

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x000140005f10) overlaps instruction at (ram,0x000140005f0c)
    */

void Rain(char *param_1,char *param_2)

{
  char cVar1;
  char cVar2;
  char cVar3;
  uint uVar4;
  char *in_RAX;
  undefined7 uVar6;
  undefined4 *unaff_RSI;
  bool in_ZF;
  char in_SF;
  char in_OF;
  char *pcVar5;
  
  cVar3 = (char)((ulonglong)param_1 >> 8);
                    /* .NET CLR Managed Code */
  if (in_ZF || in_OF != in_SF) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *in_RAX = *in_RAX + (char)in_RAX;
  cVar1 = cRam000000014a0a5f04;
  uVar6 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar2 = (char)in_RAX + ' ';
  pcVar5 = (char *)CONCAT71(uVar6,cVar2);
  cRam000000014a0a5f04 = cRam000000014a0a5f04 - cVar3;
  if (cRam000000014a0a5f04 != '\0' && cVar3 <= cVar1) {
    *pcVar5 = *pcVar5 + cVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *pcVar5 = *pcVar5 - cVar2;
  *param_1 = *param_1 + cVar2;
  uVar4 = (uint)CONCAT71(uVar6,cVar2) | 0x908123f;
  if (0 < (int)uVar4) {
    *(char *)(ulonglong)uVar4 = *(char *)(ulonglong)uVar4 + (char)uVar4;
    cVar3 = (char)uVar4 + '\a';
    uVar4 = CONCAT31((int3)(uVar4 >> 8),cVar3);
    out(*unaff_RSI,(short)param_2);
    *(char *)(ulonglong)uVar4 = *(char *)(ulonglong)uVar4 + cVar3;
    unaff_RSI[1] = unaff_RSI[1] | uVar4;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *param_2 = *param_2 + (char)param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: Fin

/* WARNING: Control flow encountered bad instruction data */

void Fin(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: Tw

/* WARNING: Control flow encountered bad instruction data */

void Tw(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ShowResult

/* WARNING: Control flow encountered bad instruction data */

void ShowResult(undefined8 param_1,char *param_2)

{
  byte bVar1;
  uint uVar2;
  undefined8 in_RAX;
  byte bVar5;
  byte bVar6;
  char unaff_BL;
  uint unaff_EBP;
  undefined4 *unaff_RSI;
  undefined4 *unaff_RDI;
  byte *pbVar3;
  uint *puVar4;
  
  bVar5 = (byte)param_1;
  bVar6 = (byte)((ulonglong)param_1 >> 8);
                    /* .NET CLR Managed Code */
  bVar1 = (byte)in_RAX & bVar5;
  pbVar3 = (byte *)CONCAT71((int7)((ulonglong)in_RAX >> 8),bVar1);
  *pbVar3 = *pbVar3 + bVar1;
  bVar1 = *pbVar3;
  *pbVar3 = *pbVar3 + bVar6;
  uVar2 = ((int)pbVar3 + -0x160a0000) - (uint)CARRY1(bVar1,bVar6);
  puVar4 = (uint *)(ulonglong)uVar2;
  *puVar4 = (*puVar4 - uVar2) - (uint)CARRY4(unaff_EBP,*puVar4);
  *param_2 = *param_2 + bVar5;
  *unaff_RDI = *unaff_RSI;
  *(char *)puVar4 = (char)*puVar4 + (char)uVar2;
  *(char *)(unaff_RDI + 1) = *(char *)(unaff_RDI + 1) + unaff_BL;
  *param_2 = *param_2 + bVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateNonce92

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateNonce92(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SynthesizeVector13

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeVector13(undefined8 param_1,longlong param_2)

{
  byte *pbVar1;
  byte unaff_BH;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(param_2 + -7 + unaff_RBP);
  *pbVar1 = *pbVar1 & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureSignal23

/* WARNING: Control flow encountered bad instruction data */

uint MeasureSignal23(undefined8 param_1,undefined8 param_2)

{
  byte *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *unaff_RDI = *unaff_RDI & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandGenerator83

/* WARNING: Control flow encountered bad instruction data */

uint ExpandGenerator83(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizePermut71

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Removing unreachable block (ram,0x00014000644b) */

uint QuantizePermut71(undefined8 param_1,longlong param_2)

{
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + -0x77) = *(byte *)(param_2 + -0x77) & (byte)param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GeneratePool25

/* WARNING: Control flow encountered bad instruction data */

uint GeneratePool25(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExpandChain97

/* WARNING: Control flow encountered bad instruction data */

uint ExpandChain97(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CorrelateLattice88

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateLattice88(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FinalizeSalt64

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeSalt64(byte param_1,undefined2 param_2)

{
  undefined4 uVar1;
  undefined4 *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  uVar1 = in(CONCAT11((char)((ushort)param_2 >> 8),(byte)param_2 & param_1));
  *unaff_RDI = uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CommitAbsorb30

/* WARNING: Control flow encountered bad instruction data */

uint CommitAbsorb30(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: InitializeCipher67

/* WARNING: Control flow encountered bad instruction data */

uint InitializeCipher67(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CommitConfuse80

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Removing unreachable block (ram,0x0001400068a5) */

uint CommitConfuse80(void)

{
  byte unaff_BL;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0xe) = *(byte *)(unaff_RBP + -0xe) & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturateBuffer93

/* WARNING: Control flow encountered bad instruction data */

uint SaturateBuffer93(byte param_1,undefined1 param_2)

{
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + -0x3c) = *(byte *)(unaff_RSI + -0x3c) & param_1;
  out(10,param_2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturateKey30

/* WARNING: Control flow encountered bad instruction data */

uint SaturateKey30(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SaturateVector96

/* WARNING: Control flow encountered bad instruction data */

uint SaturateVector96(byte param_1,longlong param_2)

{
  uint in_EAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + -0x4a) = *(byte *)(param_2 + -0x4a) & param_1;
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveSignal57

/* WARNING: Control flow encountered bad instruction data */

uint ResolveSignal57(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelatePoly77

/* WARNING: Control flow encountered bad instruction data */

uint CorrelatePoly77(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandMatrix67

uint ExpandMatrix67(void)

{
  byte *pbVar1;
  uint in_EAX;
  undefined4 in_register_00000004;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT44(in_register_00000004,in_EAX) + -0x3b);
  *pbVar1 = *pbVar1 & (byte)in_EAX;
  return in_EAX;
}


// Function: NormalizeHash39

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeHash39(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractNode85

/* WARNING: Control flow encountered bad instruction data */

uint ExtractNode85(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: TransformDiffuse59

/* WARNING: Control flow encountered bad instruction data */

uint TransformDiffuse59(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SynthesizeExpand33

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x000140006dd2) overlaps instruction at (ram,0x000140006dd1)
    */

uint SynthesizeExpand33(longlong d,longlong param_2)

{
  byte *pbVar1;
  uint in_EAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(param_2 + 4);
  *pbVar1 = *pbVar1 & (byte)in_EAX;
  if (d == 1 || *pbVar1 == 0) {
    *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceBuffer56

/* WARNING: Control flow encountered bad instruction data */

uint ReduceBuffer56(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CalibrateConfuse0

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateConfuse0(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CompressAbsorb75

/* WARNING: Control flow encountered bad instruction data */

uint CompressAbsorb75(byte param_1,byte *param_2)

{
  byte *pbVar1;
  byte bVar2;
  undefined1 uVar3;
  undefined8 in_RAX;
  byte unaff_BL;
  undefined1 *unaff_RSI;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & unaff_BL;
  uVar3 = *unaff_RSI;
  pbVar1 = (byte *)(unaff_RDI + 0x2b0b160a);
  bVar2 = *pbVar1;
  *pbVar1 = *pbVar1 + param_1;
  *(uint *)(unaff_RSI + 1) =
       (*(int *)(unaff_RSI + 1) - (int)CONCAT71((int7)((ulonglong)in_RAX >> 8),uVar3)) -
       (uint)CARRY1(bVar2,param_1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FoldProof36

/* WARNING: Control flow encountered bad instruction data */

uint FoldProof36(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateMatrix10

/* WARNING: Control flow encountered bad instruction data */

uint RotateMatrix10(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DeriveGalois57

/* WARNING: Control flow encountered bad instruction data */

uint DeriveGalois57(undefined8 param_1,undefined8 param_2)

{
  byte *in_RAX;
  undefined1 (*unaff_RBX) [16];
  
                    /* .NET CLR Managed Code */
  *in_RAX = *in_RAX & (byte)((ulonglong)param_2 >> 8);
  vmovshdup_avx(*unaff_RBX);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: NormalizeWitness8

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeWitness8(void)

{
  longlong in_RAX;
  byte unaff_BH;
  
                    /* .NET CLR Managed Code */
  *(byte *)(in_RAX + 0xac47a96) = *(byte *)(in_RAX + 0xac47a96) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: QuantizeGalois27

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeGalois27(char *d,char param_2)

{
  uint *in_RAX;
  char *unaff_RBX;
  uint *unaff_RSI;
  
  while( true ) {
                    /* .NET CLR Managed Code */
    *(byte *)((longlong)unaff_RSI + 0x6e) =
         *(byte *)((longlong)unaff_RSI + 0x6e) & (byte)((ulonglong)d >> 8);
    d = d + -1;
    if (d == (char *)0x0) break;
    *unaff_RBX = *unaff_RBX + (char)in_RAX;
    *(char *)in_RAX = (char)*in_RAX + (char)in_RAX;
    *in_RAX = *in_RAX | (uint)in_RAX;
    *d = *d + param_2;
  }
  *unaff_RSI = *unaff_RSI ^ (uint)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CompressDiffuse30

/* WARNING: Control flow encountered bad instruction data */

uint CompressDiffuse30(void)

{
  byte unaff_BL;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + 0xaf2a617) = *(byte *)(unaff_RDI + 0xaf2a617) & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchState28

/* WARNING: Control flow encountered bad instruction data */

uint DispatchState28(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CommitPermut71

/* WARNING: Control flow encountered bad instruction data */

uint CommitPermut71(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: TransformGate22

/* WARNING: Control flow encountered bad instruction data */

uint TransformGate22(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FoldSchedule98

/* WARNING: Control flow encountered bad instruction data */

uint FoldSchedule98(undefined8 param_1,longlong param_2)

{
  undefined8 in_RAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + 0x1d) = *(byte *)(param_2 + 0x1d) & (byte)((ulonglong)in_RAX >> 8);
  *unaff_RSI = *unaff_RSI ^ (uint)&stack0x00000000;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FoldVector46

/* WARNING: Control flow encountered bad instruction data */

uint FoldVector46(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ComputeNonce30

/* WARNING: Control flow encountered bad instruction data */

uint ComputeNonce30(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizeField38

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeField38(undefined8 param_1,byte *param_2)

{
  uint in_EAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & (byte)(in_EAX >> 8);
  *unaff_RSI = *unaff_RSI - (in_EAX | 0x44);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixNonce50

/* WARNING: Control flow encountered bad instruction data */

uint MixNonce50(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceCoeff10

/* WARNING: Control flow encountered bad instruction data */

uint ReduceCoeff10(char *d,byte param_2)

{
  byte *pbVar1;
  int in_EAX;
  undefined4 in_register_00000004;
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RSI + -0x66);
  *pbVar1 = *pbVar1 & param_2;
  if ((char)*pbVar1 < '\0') {
    *(int *)CONCAT44(in_register_00000004,in_EAX) = in_EAX;
    *(char *)CONCAT44(in_register_00000004,in_EAX) =
         *(char *)CONCAT44(in_register_00000004,in_EAX) + (char)in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(int *)CONCAT44(in_register_00000004,in_EAX) =
       *(int *)CONCAT44(in_register_00000004,in_EAX) - in_EAX;
  *d = *d + (char)in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateField60

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateField60(void)

{
  byte unaff_BL;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CompressAbsorb51

/* WARNING: Control flow encountered bad instruction data */

uint CompressAbsorb51(undefined8 d)

{
  byte *pbVar1;
  char in_AL;
  undefined7 in_register_00000001;
  byte unaff_BH;
  longlong unaff_RBP;
  char *unaff_RSI;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0x1a) = *(byte *)(unaff_RBP + -0x1a) & unaff_BH;
  pbVar1 = (byte *)(unaff_RDI + 10);
  *pbVar1 = *pbVar1 >> 6 | *pbVar1 << 2;
  *unaff_RSI = *unaff_RSI +
               (in_AL - CARRY1((byte)((ulonglong)d >> 8),
                               *(byte *)CONCAT71(in_register_00000001,in_AL)));
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceDiffuse49

/* WARNING: Control flow encountered bad instruction data */

uint ReduceDiffuse49(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExtractWitness75

/* WARNING: Control flow encountered bad instruction data */

uint ExtractWitness75(undefined8 param_1,undefined8 param_2)

{
  byte *pbVar1;
  byte in_AL;
  byte bVar2;
  undefined7 in_register_00000001;
  byte *unaff_RSI;
  longlong unaff_RDI;
  undefined8 in_MM0;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RDI + 0x5e);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)param_2 >> 8);
  if ('\0' < (char)*pbVar1) {
    bVar2 = in_AL | *unaff_RSI;
    *(byte *)CONCAT71(in_register_00000001,bVar2) =
         *(char *)CONCAT71(in_register_00000001,bVar2) - bVar2;
    *unaff_RSI = *unaff_RSI + bVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  psllw(in_MM0,*(undefined8 *)CONCAT71(in_register_00000001,in_AL));
  *unaff_RSI = *unaff_RSI +
               ((in_AL | *unaff_RSI) ^ *(byte *)CONCAT71(in_register_00000001,in_AL | *unaff_RSI));
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyDigest52

/* WARNING: Control flow encountered bad instruction data */

uint VerifyDigest52(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateNonce67

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateNonce67(void)

{
  byte in_AH;
  
                    /* .NET CLR Managed Code */
  bRam000000014ad6a4a0 = bRam000000014ad6a4a0 & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolvePermut48

/* WARNING: Control flow encountered bad instruction data */

uint ResolvePermut48(undefined8 d)

{
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0xa451a5e) = *(byte *)(unaff_RBX + 0xa451a5e) & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateConfuse34

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateConfuse34(void)

{
  byte in_AH;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0x7f) = *(byte *)(unaff_RBP + -0x7f) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyConfuse89

/* WARNING: Control flow encountered bad instruction data */

uint VerifyConfuse89(longlong d)

{
  byte unaff_BH;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xacc0247) = *(byte *)(d + 0xacc0247) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandFeistel15

uint ExpandFeistel15(void)

{
  uint in_EAX;
  
                    /* .NET CLR Managed Code */
  return in_EAX;
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: IsClrProfilerAttached

/* WARNING: Control flow encountered bad instruction data */

bool IsClrProfilerAttached(undefined4 param_1,int *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  char *in_RAX;
  byte bVar6;
  char cVar7;
  char cVar8;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined2 unaff_0000001a;
  undefined4 unaff_0000001c;
  int unaff_ESP;
  char *unaff_RSI;
  byte *pbVar9;
  char *unaff_RDI;
  bool bVar10;
  byte *pbVar5;
  
  cVar8 = (char)((ulonglong)param_2 >> 8);
                    /* .NET CLR Managed Code */
  cRam000000014a0a7f42 = cRam000000014a0a7f42 - cVar8;
  *unaff_RSI = *unaff_RSI + (char)in_RAX;
  bVar1 = (char)in_RAX - *in_RAX;
  pbVar5 = (byte *)CONCAT71((int7)((ulonglong)in_RAX >> 8),bVar1);
  *(int *)pbVar5 = *(int *)pbVar5 + (int)param_2;
  *pbVar5 = *pbVar5 + bVar1;
  *pbVar5 = *pbVar5 + bVar1;
  *pbVar5 = *pbVar5 + bVar1;
  bVar6 = (byte)param_1;
  *pbVar5 = *pbVar5 | bVar6;
  bVar10 = CARRY1(bRam0000000141007f5e,bVar1);
  bRam0000000141007f5e = bRam0000000141007f5e + bVar1;
  pbVar9 = (byte *)(ulonglong)(((int)unaff_RSI - *(int *)pbVar5) - (uint)bVar10);
  uVar3 = (int)pbVar5 + 0x30900;
  pbVar5 = (byte *)(ulonglong)uVar3;
  *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) =
       *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) +
       (char)param_2;
  bVar1 = *pbVar5;
  bVar2 = (byte)uVar3;
  *pbVar5 = *pbVar5 + bVar2;
  *param_2 = *param_2 + CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) +
             (uint)CARRY1(bVar1,bVar2);
  *pbVar5 = *pbVar5 + bVar2;
  CLI_Stream__Strings._2083_._12_4_ = CLI_Stream__Strings._2083_._12_4_ + unaff_ESP;
  uVar3 = CONCAT31((int3)(uVar3 >> 8),bVar2 + 0x28);
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *(byte *)param_2 = (char)*param_2 + bVar6;
  *unaff_RDI = *unaff_RDI - (char)((uint)param_1 >> 8);
  bVar1 = *pbVar9;
  bVar2 = (byte)uVar3;
  *pbVar9 = *pbVar9 + bVar2;
  cVar7 = (bVar6 - (char)*(undefined4 *)(((ulonglong)param_2 & 0xffffffff) + 0x100002a)) -
          CARRY1(bVar1,bVar2);
  uVar3 = uVar3 & 0x138d0;
  uVar3 = CONCAT31((int3)(uVar3 >> 8),(char)uVar3 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *(char *)param_2 = (char)*param_2 + cVar7;
  *pbVar9 = *pbVar9 - (char)(uVar3 >> 8);
  bVar1 = *pbVar9;
  *pbVar9 = *pbVar9 + (byte)uVar3;
  iVar4 = (uVar3 - 0x2a8d) - (uint)CARRY1(bVar1,(byte)uVar3);
  CLI_Stream__Blob.LocalVarSig_2536.LocalVarSig._0_4_ =
       CLI_Stream__Blob.LocalVarSig_2536.LocalVarSig._0_4_ + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar4 >> 8),(char)iVar4 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *(char *)param_2 = (char)*param_2 + cVar7;
  *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) =
       *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) -
       unaff_BH;
  *pbVar9 = *pbVar9 + (char)uVar3;
  *pbVar9 = *pbVar9 - cVar8;
  *(char *)(ulonglong)uVar3 = *(char *)(ulonglong)uVar3 + (char)uVar3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateFormat

/* WARNING: Control flow encountered bad instruction data */

bool ValidateFormat(undefined8 param_1,char *param_2)

{
  byte bVar1;
  byte bVar2;
  uint in_EAX;
  uint uVar3;
  int iVar4;
  char cVar5;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined6 unaff_0000001a;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char *unaff_RDI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  cVar5 = ((char)param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  uVar3 = CONCAT31((int3)((in_EAX & 0x131d0) >> 8),(char)(in_EAX & 0x131d0) + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar5;
  *unaff_RDI = *unaff_RDI - (char)((ulonglong)param_1 >> 8);
  bVar1 = *unaff_RSI;
  bVar2 = (byte)uVar3;
  *unaff_RSI = *unaff_RSI + bVar2;
  cVar5 = (cVar5 - (char)*(undefined4 *)(unaff_RBP + 0x100002a)) - CARRY1(bVar1,bVar2);
  uVar3 = uVar3 & 0x138d0;
  uVar3 = CONCAT31((int3)(uVar3 >> 8),(char)uVar3 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar5;
  *unaff_RSI = *unaff_RSI - (char)(uVar3 >> 8);
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar3;
  iVar4 = (uVar3 - 0x2a8d) - (uint)CARRY1(bVar1,(byte)uVar3);
  CLI_Stream__Blob.LocalVarSig_2536.LocalVarSig._0_4_ =
       CLI_Stream__Blob.LocalVarSig_2536.LocalVarSig._0_4_ + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar4 >> 8),(char)iVar4 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar5;
  *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) =
       *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) - unaff_BH;
  *unaff_RSI = *unaff_RSI + (char)uVar3;
  *unaff_RSI = *unaff_RSI - (char)((ulonglong)param_2 >> 8);
  *(char *)(ulonglong)uVar3 = *(char *)(ulonglong)uVar3 + (char)uVar3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: BeginEncryption

/* WARNING: Control flow encountered bad instruction data */

void BeginEncryption(int param_1,char *param_2)

{
  byte *pbVar1;
  byte bVar2;
  undefined3 uVar3;
  char cVar4;
  byte bVar5;
  uint in_EAX;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  char unaff_BL;
  longlong unaff_RBP;
  byte *unaff_RSI;
  byte in_CF;
  char *pcVar9;
  
                    /* .NET CLR Managed Code */
  uVar8 = (param_1 - *(int *)(unaff_RBP + 0x100002a)) - (uint)in_CF;
  pcVar9 = (char *)(ulonglong)uVar8;
  uVar6 = CONCAT31((int3)((in_EAX & 0x15bd0) >> 8),(char)(in_EAX & 0x15bd0) + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  bVar7 = (byte)uVar8;
  *param_2 = *param_2 + bVar7;
  pbVar1 = (byte *)(pcVar9 + 0x26060000);
  bVar2 = *pbVar1;
  *pbVar1 = *pbVar1 - bVar7;
  uVar3 = (undefined3)(uVar6 >> 8);
  cVar4 = ((char)uVar6 + 's') - (bVar2 < bVar7);
  cVar4 = cVar4 - *(char *)(ulonglong)CONCAT31(uVar3,cVar4);
  *pcVar9 = *pcVar9 + cVar4;
  uVar6 = CONCAT31(uVar3,cVar4) & 0x155d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + bVar7;
  *unaff_RSI = *unaff_RSI - (char)((ulonglong)param_2 >> 8);
  bVar2 = *unaff_RSI;
  bVar5 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar5;
  cVar4 = (bVar5 + 0x73) - CARRY1(bVar2,bVar5);
  *pcVar9 = *pcVar9 + (cVar4 - *(char *)(ulonglong)CONCAT31((int3)(uVar6 >> 8),cVar4));
  *param_2 = *param_2 + bVar7;
  param_2[0x26060000] = param_2[0x26060000] - unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: OnDataReceived

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x000140008453) overlaps instruction at (ram,0x000140008452)
    */

int OnDataReceived(int thisPtr,uint *param_2,char *param_3)

{
  undefined3 uVar1;
  undefined3 uVar2;
  byte bVar3;
  byte bVar4;
  char cVar5;
  byte bVar6;
  uint in_EAX;
  uint uVar7;
  int iVar8;
  char *pcVar9;
  uint *puVar11;
  char cVar12;
  uint uVar13;
  byte *pbVar15;
  char cVar16;
  byte unaff_BL;
  byte bVar17;
  char unaff_BH;
  undefined2 unaff_0000001a;
  undefined4 unaff_0000001c;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char *unaff_RDI;
  byte in_CF;
  bool bVar18;
  int *piVar10;
  char *pcVar14;
  
  cVar16 = (char)param_2;
                    /* .NET CLR Managed Code */
  uVar13 = (thisPtr - *(int *)(unaff_RBP + 0x100002a)) - (uint)in_CF;
  uVar7 = CONCAT31((int3)((in_EAX & 0x148d0) >> 8),(char)(in_EAX & 0x148d0) + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *(char *)param_2 = (char)*param_2 + (char)uVar13;
  *(char *)(ulonglong)uVar13 = *(char *)(ulonglong)uVar13 - unaff_BH;
  bVar3 = *unaff_RSI;
  bVar17 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar17;
  uVar1 = (undefined3)(uVar13 >> 8);
  cVar12 = ((char)uVar13 - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar3,bVar17);
  pcVar14 = (char *)(ulonglong)CONCAT31(uVar1,cVar12);
  uVar7 = uVar7 & 0x18ed0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *(char *)param_2 = (char)*param_2 + cVar12;
  pcVar9 = (char *)(CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) +
                   0x26060000);
  cVar5 = *pcVar9;
  bVar3 = (byte)uVar7;
  *pcVar9 = *pcVar9 - bVar3;
  uVar2 = (undefined3)(uVar7 >> 8);
  if (*pcVar9 != '\0' && SBORROW1(cVar5,bVar3) == *pcVar9 < '\0') {
    *(char *)(ulonglong)uVar7 = *(char *)(ulonglong)uVar7 + bVar3;
    pcVar9 = (char *)(ulonglong)CONCAT31(uVar2,bVar3 + 0x2c);
    iVar8 = *(int *)(unaff_RSI + 0x45);
    *pcVar9 = *pcVar9 + bVar3 + 0x2c;
    out(*(undefined4 *)unaff_RSI,(short)param_2);
    unaff_RSI[(ulonglong)((int)unaff_RDI + iVar8 + (uint)(0xd3 < bVar3)) * 2 + 4] =
         unaff_RSI[(ulonglong)((int)unaff_RDI + iVar8 + (uint)(0xd3 < bVar3)) * 2 + 4] +
         (char)uRam004b80172a060000;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  pcVar9 = (char *)(ulonglong)CONCAT31(uVar2,bVar3 + 0x7e);
  *pcVar9 = *pcVar9 + bVar3 + 0x7e;
  bVar3 = bVar3 + 0xb7;
  pbVar15 = (byte *)(ulonglong)CONCAT31(uVar2,bVar3);
  *pcVar14 = *pcVar14 + cVar12;
  unaff_RSI[0x48] = unaff_RSI[0x48] + unaff_BH;
  *pcVar14 = *pcVar14 + cVar12;
  uVar13 = CONCAT31(uVar1,cVar12 + '9');
  LOCK();
  uVar7 = *(uint *)(ulonglong)uVar13;
  *(uint *)(ulonglong)uVar13 = uVar13;
  pcVar9 = (char *)(ulonglong)uVar7;
  UNLOCK();
  cVar5 = (char)uVar7;
  *pcVar9 = *pcVar9 + cVar5;
  *(byte *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) =
       *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL))) -
       bVar3;
  uVar13 = *param_2;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  *(byte *)(param_2 + 10) = ((char)param_2[10] - unaff_BL) - CARRY1((byte)uVar13,bVar3);
  *param_3 = *param_3 + cVar5;
  bVar17 = unaff_BL | pcVar9[0xb];
  uVar1 = (undefined3)(uVar7 >> 8);
  pcVar9 = (char *)(ulonglong)CONCAT31(uVar1,cVar5 + '\a');
  *unaff_RSI = *unaff_RSI - bVar3;
  uVar7 = *param_2;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  if ((char)*param_2 != '\0' && SCARRY1((char)uVar7,bVar3) == (char)*param_2 < '\0') {
    *pcVar9 = *pcVar9 + cVar5 + '\a';
    uVar7 = CONCAT31(uVar1,cVar5 + 'h') + 0xb57fe996;
    *(char *)(ulonglong)uVar7 = *(char *)(ulonglong)uVar7 + (char)uVar7;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(char *)param_2 = (char)*param_2 - cVar16;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  bVar4 = cVar5 + 0x17;
  uVar7 = CONCAT31(uVar1,bVar4);
  pcVar9 = (char *)(ulonglong)uVar7;
  if (bVar4 == 0 || (char)(cVar5 + '\x10') < -7) {
    bVar18 = CARRY1(bVar17,bVar3);
    bVar17 = bVar17 + bVar3;
    *(uint *)pbVar15 = (*(int *)pbVar15 - uVar7) - (uint)bVar18;
    *param_2 = *param_2 | uVar7;
    *pcVar9 = *pcVar9 + bVar4;
    *(int *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,bVar17))) =
         *(int *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,bVar17))) +
         CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,bVar17));
    CLI_Stream__Strings._39a7_[4] = CLI_Stream__Strings._39a7_[4] ^ bVar4;
  }
  else {
    *pcVar9 = *pcVar9 + bVar4;
    cVar5 = cVar5 + -0x5b;
    piVar10 = (int *)(ulonglong)CONCAT31(uVar1,cVar5);
    if (cVar5 != '\0' &&
        ((longlong)(int)((longlong)*piVar10 * 0xa000053) != (longlong)*piVar10 * 0xa000053) ==
        cVar5 < '\0') {
      *(char *)piVar10 = (char)*piVar10 + cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    *(uint *)pbVar15 = *(int *)pbVar15 + CONCAT31(uVar2,bVar3);
    bVar6 = cVar5 + (char)*piVar10;
    bVar4 = *pbVar15;
    *pbVar15 = *pbVar15 + bVar6;
    unaff_RSI = (byte *)(ulonglong)
                        (((int)unaff_RSI - *(int *)(ulonglong)CONCAT31(uVar1,bVar6)) -
                        (uint)CARRY1(bVar4,bVar6));
    pcVar9 = (char *)(ulonglong)(CONCAT31(uVar1,bVar6) + 0x14600);
  }
  cRam000000015a118465 = cRam000000015a118465 + cVar16;
  pcVar14 = (char *)((ulonglong)param_2 & 0xffffffff);
  *pcVar9 = *pcVar9 + (char)pcVar9;
  iRam000000014002193f = iRam000000014002193f + unaff_ESP;
  puVar11 = (uint *)CONCAT71((int7)((ulonglong)pcVar9 >> 8),(char)pcVar9 + '(');
  uVar7 = (uint)puVar11 ^ *puVar11;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  *unaff_RDI = *unaff_RDI - unaff_BH;
  bVar4 = *unaff_RSI;
  bVar6 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar6;
  uVar1 = (undefined3)(uVar7 >> 8);
  cVar5 = (bVar6 + 0x73) - CARRY1(bVar4,bVar6);
  cVar5 = cVar5 - *(char *)(ulonglong)CONCAT31(uVar1,cVar5);
  *pbVar15 = *pbVar15 + cVar5;
  uVar7 = CONCAT31(uVar1,cVar5) & 0x130d0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,bVar17))) =
       *(char *)CONCAT44(unaff_0000001c,CONCAT22(unaff_0000001a,CONCAT11(unaff_BH,bVar17))) -
       (char)(uVar7 >> 8);
  bVar17 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar7;
  iVar8 = (uVar7 - 0x2a8d) - (uint)CARRY1(bVar17,(byte)uVar7);
  CLI_Stream__Strings._13aa_._15_4_ = CLI_Stream__Strings._13aa_._15_4_ + unaff_ESP;
  uVar7 = CONCAT31((int3)((uint)iVar8 >> 8),(char)iVar8 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  pcVar9 = pcVar14 + 0x26060000;
  cVar5 = *pcVar9;
  *pcVar9 = *pcVar9 - cVar16;
  if (*pcVar9 != '\0' && SBORROW1(cVar5,cVar16) == *pcVar9 < '\0') {
    *(char *)(ulonglong)uVar7 = *(char *)(ulonglong)uVar7 + (char)uVar7;
    *param_2 = *param_2 + (int)param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *pbVar15 = *pbVar15 + (char)uVar7;
  uVar7 = CONCAT31((int3)((uVar7 & 0x162d0) >> 8),(char)(uVar7 & 0x162d0) + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  pcVar9 = (char *)(ulonglong)uVar7;
  uVar13 = *param_2;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  cVar5 = (char)uVar7;
  if (CARRY1((byte)uVar13,bVar3)) {
    *pcVar9 = *pcVar9 + cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  bRam0000000168028551 = bRam0000000168028551 << 1 | (char)bRam0000000168028551 < '\0';
  *(byte *)param_2 = (char)*param_2 + bVar3;
  *pcVar14 = *pcVar14 - cVar5;
  *(byte *)param_2 = (char)*param_2 + bVar3;
  if ((char)*param_2 != '\0') {
    *pcVar9 = *pcVar9 + cVar5;
  }
  *pcVar9 = *pcVar9 + cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FlushCache

/* WARNING: Control flow encountered bad instruction data */

void FlushCache(undefined8 param_1,byte *param_2)

{
  byte bVar1;
  undefined3 uVar2;
  byte bVar3;
  char cVar4;
  uint in_EAX;
  uint uVar5;
  int iVar6;
  char *pcVar7;
  byte bVar8;
  undefined1 uVar9;
  undefined6 uVar10;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined6 unaff_0000001a;
  int unaff_ESP;
  int unaff_EBP;
  undefined4 unaff_0000002c;
  byte *unaff_RSI;
  char *unaff_RDI;
  char in_CF;
  
  uVar9 = (undefined1)((ulonglong)param_1 >> 8);
  uVar10 = (undefined6)((ulonglong)param_1 >> 0x10);
                    /* .NET CLR Managed Code */
  bVar8 = ((char)param_1 - *(char *)(CONCAT44(unaff_0000002c,unaff_EBP) + 0x100002a)) - in_CF;
  uVar5 = CONCAT31((int3)((in_EAX & 0x194d0) >> 8),(char)(in_EAX & 0x194d0) + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + bVar8;
  *unaff_RDI = *unaff_RDI - unaff_BH;
  bVar1 = *unaff_RSI;
  bVar3 = (byte)uVar5;
  *unaff_RSI = *unaff_RSI + bVar3;
  uVar2 = (undefined3)(uVar5 >> 8);
  cVar4 = (bVar3 + 0x73) - CARRY1(bVar1,bVar3);
  cVar4 = cVar4 - *(char *)(ulonglong)CONCAT31(uVar2,cVar4);
  *(char *)CONCAT62(uVar10,CONCAT11(uVar9,bVar8)) =
       *(char *)CONCAT62(uVar10,CONCAT11(uVar9,bVar8)) + cVar4;
  uVar5 = CONCAT31(uVar2,cVar4) & 0x130d0;
  uVar5 = CONCAT31((int3)(uVar5 >> 8),(char)uVar5 + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + bVar8;
  *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) =
       *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) - (char)(uVar5 >> 8);
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar5;
  iVar6 = (uVar5 - 0x2a8d) - (uint)CARRY1(bVar1,(byte)uVar5);
  CLI_Stream__Strings._13aa_._15_4_ = CLI_Stream__Strings._13aa_._15_4_ + unaff_ESP;
  uVar5 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + bVar8;
  pcVar7 = (char *)(CONCAT44(unaff_0000002c,unaff_EBP) + 0x26060000);
  cVar4 = *pcVar7;
  *pcVar7 = *pcVar7 - (char)param_2;
  if (*pcVar7 != '\0' && SBORROW1(cVar4,(char)param_2) == *pcVar7 < '\0') {
    *(char *)(ulonglong)uVar5 = *(char *)(ulonglong)uVar5 + (char)uVar5;
    *(int *)param_2 = *(int *)param_2 + unaff_EBP;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(char *)CONCAT62(uVar10,CONCAT11(uVar9,bVar8)) =
       *(char *)CONCAT62(uVar10,CONCAT11(uVar9,bVar8)) + (char)uVar5;
  uVar5 = CONCAT31((int3)((uVar5 & 0x162d0) >> 8),(char)(uVar5 & 0x162d0) + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  pcVar7 = (char *)(ulonglong)uVar5;
  bVar1 = *param_2;
  *param_2 = *param_2 + bVar8;
  cVar4 = (char)uVar5;
  if (CARRY1(bVar1,bVar8)) {
    *pcVar7 = *pcVar7 + cVar4;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  bRam0000000168028551 = bRam0000000168028551 << 1 | (char)bRam0000000168028551 < '\0';
  *param_2 = *param_2 + bVar8;
  *(char *)CONCAT44(unaff_0000002c,unaff_EBP) = *(char *)CONCAT44(unaff_0000002c,unaff_EBP) - cVar4;
  *param_2 = *param_2 + bVar8;
  if (*param_2 != 0) {
    *pcVar7 = *pcVar7 + cVar4;
  }
  *pcVar7 = *pcVar7 + cVar4;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveSessionKey

/* WARNING: Control flow encountered bad instruction data */

byte * DeriveSessionKey(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ComputeState

/* WARNING: Control flow encountered bad instruction data */

uint ComputeState(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ProbeIntegrity

/* WARNING: Control flow encountered bad instruction data */

byte ProbeIntegrity(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureGcmThroughput

/* WARNING: Control flow encountered bad instruction data */

byte MeasureGcmThroughput(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PrefetchRoundKeys

/* WARNING: Control flow encountered bad instruction data */

byte PrefetchRoundKeys(undefined8 param_1,int *param_2,ulonglong param_3)

{
  byte *pbVar1;
  int *piVar2;
  byte bVar3;
  char cVar4;
  byte bVar5;
  int iVar6;
  uint uVar7;
  byte *in_RAX;
  uint uVar8;
  byte bVar10;
  char unaff_BL;
  char cVar11;
  char unaff_BH;
  undefined6 unaff_0000001a;
  int *unaff_RSI;
  int *unaff_RDI;
  ulonglong unaff_R14;
  bool in_CF;
  byte *pbVar9;
  
  bVar10 = (byte)((ulonglong)param_2 >> 8);
                    /* .NET CLR Managed Code */
  if (!in_CF) {
    iVar6 = (int)in_RAX;
    *unaff_RDI = iVar6;
    *param_2 = *param_2 + 0x20c;
    *param_2 = *param_2 + iVar6;
    cVar4 = (char)in_RAX;
    cVar11 = unaff_BH + *(char *)((longlong)param_2 + 0x3b);
    uVar8 = (int)CONCAT71((int7)((ulonglong)param_1 >> 8),(char)param_1 + cVar4) + *unaff_RSI;
    pbVar9 = (byte *)(ulonglong)uVar8;
    *in_RAX = *in_RAX + cVar4;
    *in_RAX = *in_RAX + cVar4;
    *in_RAX = *in_RAX + cVar4;
    *in_RAX = *in_RAX + cVar4;
    *(int *)in_RAX = *(int *)in_RAX + iVar6;
    pbVar1 = (byte *)(CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) + 3);
    bVar3 = *pbVar1;
    *pbVar1 = *pbVar1 + bVar10;
    *(uint *)(in_RAX + CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) + 0x203) =
         (*(int *)(in_RAX + CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) + 0x203) - uVar8) -
         (uint)CARRY1(bVar3,bVar10);
    *param_2 = *param_2 + iVar6;
    in_RAX[3] = in_RAX[3] + (char)((ulonglong)in_RAX >> 8);
    *(char *)CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) =
         *(char *)CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) + '\x01';
    uVar8 = iVar6 + (uint)(((ulonglong)in_RAX & 0x100) != 0);
    *(char *)(ulonglong)uVar8 = *(char *)(ulonglong)uVar8 + (char)uVar8;
    uVar8 = uVar8 + 0x20304 + (uint)CARRY8(param_3,unaff_R14);
    bVar10 = *pbVar9;
    *pbVar9 = *pbVar9 + (byte)uVar8;
    iVar6 = *(int *)(ulonglong)uVar8;
    uVar7 = uVar8 + *(int *)(ulonglong)uVar8;
    in_RAX = (byte *)(ulonglong)uVar7;
    bVar5 = (byte)uVar7;
    *in_RAX = *in_RAX + bVar5;
    *pbVar9 = *pbVar9 + unaff_BL;
    bVar3 = *in_RAX;
    *in_RAX = *in_RAX + bVar5;
    piVar2 = (int *)(CONCAT62(unaff_0000001a,CONCAT11(cVar11,unaff_BL)) + -0x52);
    *piVar2 = *piVar2 + (((int)unaff_RSI - iVar6) - (uint)CARRY1(bVar10,(byte)uVar8)) +
              (uint)CARRY1(bVar3,bVar5);
  }
  *in_RAX = *in_RAX + (char)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: EnableAesNiFastPath

/* WARNING: Control flow encountered bad instruction data */

void EnableAesNiFastPath(void)

{
  char in_AL;
  undefined7 in_register_00000001;
  char unaff_BL;
  char *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) - unaff_BL;
  *unaff_RSI = *unaff_RSI + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: BuildHmacTable

/* WARNING: Control flow encountered bad instruction data */

byte * BuildHmacTable(undefined8 sessionKey,char *param_2)

{
  undefined4 uVar1;
  byte bVar2;
  uint in_EAX;
  char cVar3;
  char cVar4;
  undefined6 uVar5;
  longlong unaff_RBP;
  char *unaff_RSI;
  char in_CF;
  
  cVar4 = (char)((ulonglong)sessionKey >> 8);
  uVar5 = (undefined6)((ulonglong)sessionKey >> 0x10);
                    /* .NET CLR Managed Code */
  cVar3 = ((char)sessionKey - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  bVar2 = (char)(in_EAX & 0xfad0) + 0x28;
  uVar1 = *(undefined4 *)(ulonglong)CONCAT31((int3)((in_EAX & 0xfad0) >> 8),bVar2);
  *param_2 = *param_2 + cVar3;
  *(char *)CONCAT62(uVar5,CONCAT11(cVar4,cVar3)) =
       *(char *)CONCAT62(uVar5,CONCAT11(cVar4,cVar3)) - cVar4;
  *unaff_RSI = *unaff_RSI + (bVar2 ^ (byte)uVar1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyHmac

/* WARNING: Control flow encountered bad instruction data */

bool VerifyHmac(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotateKey

/* WARNING: Control flow encountered bad instruction data */

void RotateKey(undefined8 param_1,int *param_2)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  char cVar5;
  uint in_EAX;
  int iVar6;
  uint uVar7;
  char *pcVar8;
  char cVar9;
  byte unaff_BL;
  int unaff_ESP;
  int unaff_EBP;
  undefined4 unaff_0000002c;
  byte *unaff_RSI;
  char *unaff_RDI;
  char in_CF;
  
  cVar5 = (char)((ulonglong)param_1 >> 8);
                    /* .NET CLR Managed Code */
  cVar9 = ((char)param_1 - *(char *)(CONCAT44(unaff_0000002c,unaff_EBP) + 0x100002a)) - in_CF;
  uVar3 = CONCAT31((int3)((in_EAX & 0x183d0) >> 8),(char)(in_EAX & 0x183d0) + '(');
  uVar7 = *(uint *)(ulonglong)uVar3;
  *(char *)param_2 = (char)*param_2 + cVar9;
  pbVar1 = (byte *)(CONCAT62((int6)((ulonglong)param_1 >> 0x10),CONCAT11(cVar5,cVar9)) + 0x26060000)
  ;
  bVar2 = *pbVar1;
  *pbVar1 = *pbVar1 - unaff_BL;
  iVar6 = ((uVar3 ^ uVar7) - 0x2a8d) - (uint)(bVar2 < unaff_BL);
  iRam00000001400216fe = iRam00000001400216fe + unaff_ESP;
  uVar7 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *(char *)param_2 = (char)*param_2 + cVar9;
  *unaff_RSI = *unaff_RSI - cVar5;
  bVar2 = *unaff_RSI;
  bVar4 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar4;
  iVar6 = (uVar7 - 0x2a8d) - (uint)CARRY1(bVar2,bVar4);
  CLI_Stream__Strings._4861_._0_4_ = CLI_Stream__Strings._4861_._0_4_ + unaff_ESP;
  uVar7 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  pcVar8 = (char *)(ulonglong)uVar7;
  *(char *)param_2 = (char)*param_2 + cVar9;
  *unaff_RDI = *unaff_RDI - cVar5;
  bVar2 = *unaff_RSI;
  cVar5 = (char)uVar7;
  *unaff_RSI = *unaff_RSI + cVar5;
  if (*unaff_RSI != 0 && SCARRY1(bVar2,cVar5) == (char)*unaff_RSI < '\0') {
    *pcVar8 = *pcVar8 + cVar5;
    pcVar8 = (char *)(ulonglong)CONCAT31((int3)(uVar7 >> 8),cVar5 + '-');
    *param_2 = *param_2 + unaff_EBP;
    *unaff_RSI = *unaff_RSI - (char)((ulonglong)param_2 >> 8);
    *pcVar8 = *pcVar8 + cVar5 + '-';
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(char *)param_2 = (char)*param_2 + cVar9;
  *pcVar8 = *pcVar8 + cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateLeft

/* WARNING: Control flow encountered bad instruction data */

uint RotateLeft(char *param_1,char *param_2)

{
  byte *pbVar1;
  undefined4 uVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  int iVar7;
  undefined8 in_RAX;
  undefined7 uVar8;
  char unaff_BH;
  int unaff_ESP;
  longlong unaff_RBP;
  char *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar8 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar3 = ((char)in_RAX + 's') - in_CF;
  cVar3 = cVar3 - *(char *)CONCAT71(uVar8,cVar3);
  *param_1 = *param_1 + cVar3;
  uVar6 = (uint)CONCAT71(uVar8,cVar3) & 0x126d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + (char)param_1;
  pbVar1 = (byte *)(unaff_RBP + 0x26060000);
  bVar5 = *pbVar1;
  bVar4 = (byte)uVar6;
  *pbVar1 = *pbVar1 - bVar4;
  iVar7 = (uVar6 - 0x2a8d) - (uint)(bVar5 < bVar4);
  iRam0000000140022eba = iRam0000000140022eba + unaff_ESP;
  bVar5 = (char)iVar7 + 0x28;
  uVar2 = *(undefined4 *)(ulonglong)CONCAT31((int3)((uint)iVar7 >> 8),bVar5);
  *param_2 = *param_2 + (char)param_1;
  *param_2 = *param_2 - unaff_BH;
  *unaff_RSI = *unaff_RSI + (bVar5 ^ (byte)uVar2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CommitPoly85

/* WARNING: Control flow encountered bad instruction data */

uint CommitPoly85(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CorrelateLattice24

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateLattice24(void)

{
  char cVar1;
  byte in_AL;
  undefined7 in_register_00000001;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  (&stack0x160a1172)[unaff_RBP] = (&stack0x160a1172)[unaff_RBP] & in_AL;
  cVar1 = *(char *)CONCAT71(in_register_00000001,in_AL);
  *(char *)CONCAT71(in_register_00000001,cVar1) =
       *(char *)CONCAT71(in_register_00000001,cVar1) + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: PropagateExpand37

/* WARNING: Control flow encountered bad instruction data */

uint PropagateExpand37(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FoldPermut1

/* WARNING: Control flow encountered bad instruction data */

uint FoldPermut1(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractProof14

/* WARNING: Control flow encountered bad instruction data */

uint ExtractProof14(longlong d)

{
  byte in_AL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa068746) = *(byte *)(d + 0xa068746) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GenerateToken68

/* WARNING: Control flow encountered bad instruction data */

uint GenerateToken68(longlong d)

{
  int in_EAX;
  byte unaff_BL;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + -0x73) = *(byte *)(d + -0x73) & unaff_BL;
  *unaff_RSI = *unaff_RSI - in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateSqueeze73

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateSqueeze73(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureNode53

/* WARNING: Control flow encountered bad instruction data */

uint MeasureNode53(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: InitializeSponge58

/* WARNING: Control flow encountered bad instruction data */

uint InitializeSponge58(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureAbsorb65

/* WARNING: Control flow encountered bad instruction data */

uint MeasureAbsorb65(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CompressConfuse12

/* WARNING: Control flow encountered bad instruction data */

uint CompressConfuse12(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DeriveState61

/* WARNING: Control flow encountered bad instruction data */

uint DeriveState61(void)

{
  int in_EAX;
  longlong unaff_RBP;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0x47) = *(byte *)(unaff_RBP + 0x47) & (byte)in_EAX;
  *unaff_RSI = *unaff_RSI - in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: PropagateNonce51

/* WARNING: Control flow encountered bad instruction data */

uint PropagateNonce51(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ValidatePool12

/* WARNING: Control flow encountered bad instruction data */

uint ValidatePool12(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotateMatrix71

/* WARNING: Control flow encountered bad instruction data */

uint RotateMatrix71(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CorrelateToken44

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateToken44(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ValidatePrime93

/* WARNING: Control flow encountered bad instruction data */

uint ValidatePrime93(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: NormalizeGate74

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeGate74(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandPoly74

/* WARNING: Control flow encountered bad instruction data */

uint ExpandPoly74(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SynthesizeVector67

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeVector67(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CompressNode6

/* WARNING: Control flow encountered bad instruction data */

uint CompressNode6(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: TransformSalt86

/* WARNING: Control flow encountered bad instruction data */

uint TransformSalt86(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DeriveSqueeze37

/* WARNING: Control flow encountered bad instruction data */

uint DeriveSqueeze37(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ValidateSqueeze67

/* WARNING: Control flow encountered bad instruction data */

uint ValidateSqueeze67(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotateCoeff7

/* WARNING: Control flow encountered bad instruction data */

uint RotateCoeff7(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotateResidue17

/* WARNING: Control flow encountered bad instruction data */

uint RotateResidue17(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplySqueeze49

/* WARNING: Control flow encountered bad instruction data */

uint ApplySqueeze49(byte param_1)

{
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0xa52e9f4) = *(byte *)(unaff_RSI + 0xa52e9f4) & param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandNonce94

/* WARNING: Control flow encountered bad instruction data */

uint ExpandNonce94(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyDigest94

/* WARNING: Control flow encountered bad instruction data */

uint ApplyDigest94(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ReduceNonce86

/* WARNING: Control flow encountered bad instruction data */

uint ReduceNonce86(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExtractProof17

/* WARNING: Control flow encountered bad instruction data */

uint ExtractProof17(undefined8 d)

{
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xa5b77fb) = *(byte *)(unaff_RBP + 0xa5b77fb) & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveMatrix57

/* WARNING: Control flow encountered bad instruction data */

uint DeriveMatrix57(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SynthesizeEntropy4

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeEntropy4(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitLayer72

/* WARNING: Control flow encountered bad instruction data */

uint CommitLayer72(void)

{
  byte unaff_BH;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + -0x5b) = *(byte *)(unaff_RDI + -0x5b) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizeAbsorb51

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeAbsorb51(undefined8 param_1,byte param_2)

{
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0x4e) = *(byte *)(unaff_RSI + 0x4e) & param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: NormalizeField13

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeField13(void)

{
  byte unaff_BH;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xa8cc971) = *(byte *)(unaff_RBP + 0xa8cc971) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SynthesizeSqueeze95

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeSqueeze95(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ComputeSchedule81

/* WARNING: Control flow encountered bad instruction data */

uint ComputeSchedule81(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotatePermut3

/* WARNING: Control flow encountered bad instruction data */

uint RotatePermut3(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ResolveProof80

/* WARNING: Control flow encountered bad instruction data */

uint ResolveProof80(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasurePool26

/* WARNING: Control flow encountered bad instruction data */

uint MeasurePool26(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplySponge94

/* WARNING: Control flow encountered bad instruction data */

uint ApplySponge94(undefined8 d)

{
  longlong in_RAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  (&stack0x160aca6f)[in_RAX * 2] = (&stack0x160aca6f)[in_RAX * 2] & (byte)((ulonglong)d >> 8);
  *unaff_RSI = *unaff_RSI - (int)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturateVector85

/* WARNING: Control flow encountered bad instruction data */

uint SaturateVector85(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractPermut48

/* WARNING: Control flow encountered bad instruction data */

uint ExtractPermut48(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateProof77

/* WARNING: Control flow encountered bad instruction data */

uint ValidateProof77(undefined8 param_1,undefined8 param_2)

{
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0x3a) = *(byte *)(unaff_RBP + -0x3a) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixGate77

/* WARNING: Control flow encountered bad instruction data */

uint MixGate77(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SaturateHash80

/* WARNING: Control flow encountered bad instruction data */

uint SaturateHash80(undefined8 param_1,undefined8 param_2)

{
  undefined8 in_RAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI -
               (int)CONCAT62((int6)((ulonglong)in_RAX >> 0x10),
                             CONCAT11((byte)((ulonglong)in_RAX >> 8) &
                                      (byte)((ulonglong)param_2 >> 8),(char)in_RAX));
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceToken45

/* WARNING: Control flow encountered bad instruction data */

uint ReduceToken45(int param_1,int *param_2)

{
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 + param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FoldProof95

/* WARNING: Control flow encountered bad instruction data */

uint FoldProof95(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizeMatrix0

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeMatrix0(void)

{
  byte unaff_BH;
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0xa53e500) = *(byte *)(unaff_RSI + 0xa53e500) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchVector73

/* WARNING: Control flow encountered bad instruction data */

uint DispatchVector73(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceProof81

/* WARNING: Control flow encountered bad instruction data */

uint ReduceProof81(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ValidatePermut92

/* WARNING: Control flow encountered bad instruction data */

uint ValidatePermut92(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PropagateSalt58

/* WARNING: Control flow encountered bad instruction data */

uint PropagateSalt58(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: NormalizeCoeff47

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeCoeff47(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SynthesizePool84

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizePool84(void)

{
  byte *pbVar1;
  undefined4 in_EAX;
  byte unaff_BL;
  undefined7 unaff_00000019;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(unaff_00000019,unaff_BL) + -0x27);
  *pbVar1 = *pbVar1 & unaff_BL;
  out(0x9b,in_EAX);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateChain53

/* WARNING: Control flow encountered bad instruction data */

uint ValidateChain53(undefined8 param_1,byte param_2)

{
  byte *pbVar1;
  byte in_AL;
  undefined7 in_register_00000001;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(in_register_00000001,in_AL) + 0x35);
  *pbVar1 = *pbVar1 & param_2;
  *unaff_RSI = *unaff_RSI + (in_AL | *unaff_RSI);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyAbsorb32

/* WARNING: Control flow encountered bad instruction data */

uint ApplyAbsorb32(uint param_1,uint *param_2)

{
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateGenerator45

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateGenerator45(void)

{
  byte in_AH;
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + -0x1d) = *(byte *)(unaff_RBX + -0x1d) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateState56

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateState56(longlong d)

{
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa97f4b9) = *(byte *)(d + 0xa97f4b9) & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixGenerator2

/* WARNING: Control flow encountered bad instruction data */

uint MixGenerator2(longlong d,longlong param_2)

{
  byte *pbVar1;
  byte unaff_BL;
  undefined7 unaff_00000019;
  int unaff_ESP;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(unaff_00000019,unaff_BL) + 5 + d * 8);
  *pbVar1 = *pbVar1 & unaff_BL;
  if (*pbVar1 != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(int *)(param_2 + 6) = *(int *)(param_2 + 6) - unaff_ESP;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandConfuse95

/* WARNING: Control flow encountered bad instruction data */

uint ExpandConfuse95(undefined8 param_1,longlong param_2)

{
  byte unaff_BH;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + 0xacffa25) = *(byte *)(param_2 + 0xacffa25) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CompressGenerator3

/* WARNING: Control flow encountered bad instruction data */

uint CompressGenerator3(undefined8 param_1,longlong param_2)

{
  byte in_AL;
  byte unaff_BH;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + -0x1b) = *(byte *)(param_2 + -0x1b) & unaff_BH;
  *unaff_RSI = *unaff_RSI + (in_AL | *unaff_RSI);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturateBlock58

/* WARNING: Control flow encountered bad instruction data */

uint SaturateBlock58(void)

{
  char in_AL;
  undefined7 in_register_00000001;
  
                    /* .NET CLR Managed Code */
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureCipher57

/* WARNING: Control flow encountered bad instruction data */

uint MeasureCipher57(void)

{
  byte in_AL;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + -100) = *(byte *)(unaff_RDI + -100) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(void)

{
  byte in_AH;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + -0x7f785d74) = *(byte *)(unaff_RDI + -0x7f785d74) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: <MeasureGcmThroughput>b__0

/* WARNING: Control flow encountered bad instruction data */

bool <MeasureGcmThroughput>b__0(undefined8 param_1,undefined8 param_2)

{
  byte *in_RAX;
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *in_RAX = *in_RAX & (byte)in_RAX;
  *(int *)in_RAX = *(int *)in_RAX + (int)in_RAX;
  *(char *)(unaff_RBX + 0x6b) = *(char *)(unaff_RBX + 0x6b) + (char)((ulonglong)param_2 >> 8);
  *in_RAX = *in_RAX + (byte)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: <PrefetchRoundKeys>b__0

/* WARNING: Control flow encountered bad instruction data */

void <PrefetchRoundKeys>b__0(undefined8 param_1,char *param_2)

{
  char *in_RAX;
  byte *unaff_RSI;
  byte *unaff_RDI;
  bool in_ZF;
  char in_SF;
  char in_OF;
  
                    /* .NET CLR Managed Code */
  if (!in_ZF && in_OF == in_SF) {
    *in_RAX = *in_RAX + (char)in_RAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *unaff_RSI = *unaff_RSI | (byte)param_2;
  *unaff_RDI = *unaff_RDI - (char)((ulonglong)param_1 >> 8);
  *param_2 = *param_2 + (char)param_1;
  *unaff_RDI = *unaff_RDI | (byte)param_2;
  *param_2 = *param_2 + (char)((ulonglong)param_2 >> 8);
  in((short)param_2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyDecryptedHash

/* WARNING: Control flow encountered bad instruction data */

bool VerifyDecryptedHash(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DeriveRoundKeys

/* WARNING: Control flow encountered bad instruction data */

byte * DeriveRoundKeys(char param_1,char *param_2)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  int in_EAX;
  int iVar4;
  uint uVar5;
  byte bVar6;
  int unaff_ESP;
  longlong unaff_RBP;
  longlong unaff_RSI;
  byte in_CF;
  
  bVar6 = (byte)((ulonglong)param_2 >> 8);
                    /* .NET CLR Managed Code */
  iVar4 = (in_EAX + -0x2a8d) - (uint)in_CF;
  Rsrc_Manifest_1_0._15_4_ = Rsrc_Manifest_1_0._15_4_ + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar4 >> 8),(char)iVar4 + '(');
  uVar5 = *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + param_1;
  pbVar1 = (byte *)(unaff_RSI + 0x26060000);
  bVar2 = *pbVar1;
  *pbVar1 = *pbVar1 - bVar6;
  uVar5 = (uVar3 ^ uVar5) & 0x140d0;
  uVar5 = CONCAT31((int3)(uVar5 >> 8),(char)uVar5 + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - (bVar2 < bVar6));
  *(char *)(ulonglong)uVar5 = *(char *)(ulonglong)uVar5 + (char)uVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GFMultiply

/* WARNING: Control flow encountered bad instruction data */

byte GFMultiply(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizeGenerator63

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeGenerator63(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifySchedule85

/* WARNING: Control flow encountered bad instruction data */

uint VerifySchedule85(void)

{
  uint in_EAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: QuantizeChain75

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeChain75(void)

{
  byte in_AH;
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0x14) = *(byte *)(unaff_RBX + 0x14) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixGate41

/* WARNING: Control flow encountered bad instruction data */

uint MixGate41(undefined8 param_1,undefined8 param_2)

{
  longlong in_RAX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(in_RAX + 0x21) = *(byte *)(in_RAX + 0x21) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyPool80

/* WARNING: Control flow encountered bad instruction data */

uint VerifyPool80(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PropagateLayer15

/* WARNING: Control flow encountered bad instruction data */

uint PropagateLayer15(longlong d)

{
  byte *pbVar1;
  int in_EAX;
  byte unaff_BL;
  undefined7 unaff_00000019;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(d + CONCAT71(unaff_00000019,unaff_BL) * 8);
  *pbVar1 = *pbVar1 & unaff_BL;
  *unaff_RSI = *unaff_RSI - in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixNonce77

/* WARNING: Control flow encountered bad instruction data */

uint MixNonce77(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: VerifyNonce50

/* WARNING: Control flow encountered bad instruction data */

uint VerifyNonce50(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizeHash86

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeHash86(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MixCurve42

/* WARNING: Control flow encountered bad instruction data */

uint MixCurve42(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: NormalizeBlock77

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeBlock77(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchState88

/* WARNING: Control flow encountered bad instruction data */

uint DispatchState88(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExpandRound75

/* WARNING: Control flow encountered bad instruction data */

uint ExpandRound75(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandBlock35

/* WARNING: Control flow encountered bad instruction data */

uint ExpandBlock35(longlong d,byte param_2)

{
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa992e44) = *(byte *)(d + 0xa992e44) & param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveOrder36

/* WARNING: Control flow encountered bad instruction data */

uint DeriveOrder36(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureEntropy23

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Removing unreachable block (ram,0x00014000c280) */

uint MeasureEntropy23(byte *d,char param_2)

{
  do {
                    /* .NET CLR Managed Code */
    *d = *d & (byte)d;
    *d = *d + param_2;
  } while( true );
}


// Function: MixSponge85

/* WARNING: Control flow encountered bad instruction data */

uint MixSponge85(longlong d)

{
  byte in_AL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xadd6174) = *(byte *)(d + 0xadd6174) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateRing88

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateRing88(void)

{
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI ^ 0x160afa70;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateSchedule35

/* WARNING: Control flow encountered bad instruction data */

uint ValidateSchedule35(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: InitializeHash8

/* WARNING: Control flow encountered bad instruction data */

uint InitializeHash8(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: EncodeBuffer77

/* WARNING: Control flow encountered bad instruction data */

uint EncodeBuffer77(undefined8 d)

{
  int in_EAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)((longlong)unaff_RSI + 0x5d) =
       *(byte *)((longlong)unaff_RSI + 0x5d) & (byte)((ulonglong)d >> 8);
  *unaff_RSI = *unaff_RSI - in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveGalois10

/* WARNING: Control flow encountered bad instruction data */

uint ResolveGalois10(void)

{
  byte in_AH;
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0xa9ff17b) = *(byte *)(unaff_RBX + 0xa9ff17b) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveField9

/* WARNING: Control flow encountered bad instruction data */

uint ResolveField9(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SaturateNonce94

/* WARNING: Control flow encountered bad instruction data */

uint SaturateNonce94(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: PropagateGate75

/* WARNING: Control flow encountered bad instruction data */

uint PropagateGate75(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: TransformResidue4

/* WARNING: Control flow encountered bad instruction data */

uint TransformResidue4(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixSponge44

/* WARNING: Control flow encountered bad instruction data */

uint MixSponge44(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DispatchState44

/* WARNING: Control flow encountered bad instruction data */

uint DispatchState44(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitLattice72

/* WARNING: Control flow encountered bad instruction data */

uint CommitLattice72(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MixRound36

/* WARNING: Control flow encountered bad instruction data */

uint MixRound36(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: TransformNonce9

/* WARNING: Control flow encountered bad instruction data */

uint TransformNonce9(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: VerifySalt6

/* WARNING: Control flow encountered bad instruction data */

uint VerifySalt6(undefined8 d,undefined2 param_2)

{
  byte *pbVar1;
  undefined1 in_AL;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RBP + -0x2d);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)d >> 8);
  out(param_2,in_AL);
  if ((char)*pbVar1 < '\0') {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureCurve13

/* WARNING: Control flow encountered bad instruction data */

uint MeasureCurve13(void)

{
  byte in_AH;
  
                    /* .NET CLR Managed Code */
  bRam000000014a243c6c = bRam000000014a243c6c & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SynthesizeGate8

uint SynthesizeGate8(undefined8 param_1,longlong param_2)

{
  uint in_EAX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + -0x3e) = *(byte *)(param_2 + -0x3e) & (byte)in_EAX;
  return in_EAX;
}


// Function: FoldMatrix55

/* WARNING: Control flow encountered bad instruction data */

uint FoldMatrix55(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DispatchAbsorb66

/* WARNING: Control flow encountered bad instruction data */

uint DispatchAbsorb66(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FinalizeDerive99

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeDerive99(longlong d)

{
  char cVar1;
  byte in_AL;
  undefined7 in_register_00000001;
  byte unaff_BL;
  byte *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *unaff_RDI = *unaff_RDI & unaff_BL;
  if (d == 1 || in_AL == *unaff_RDI) {
    cVar1 = *(char *)CONCAT71(in_register_00000001,in_AL);
    *(char *)CONCAT71(in_register_00000001,cVar1) =
         *(char *)CONCAT71(in_register_00000001,cVar1) + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizePool39

/* WARNING: Control flow encountered bad instruction data */

uint FinalizePool39(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureLayer46

/* WARNING: Control flow encountered bad instruction data */

uint MeasureLayer46(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitLayer15

/* WARNING: Control flow encountered bad instruction data */

uint CommitLayer15(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyOrder4

/* WARNING: Control flow encountered bad instruction data */

uint ApplyOrder4(void)

{
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI ^ 0x2b0b160a;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeFeistel71

/* WARNING: Control flow encountered bad instruction data */

uint ComputeFeistel71(void)

{
  byte in_AH;
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0xaecf462) = *(byte *)(unaff_RSI + 0xaecf462) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyNonce74

/* WARNING: Control flow encountered bad instruction data */

uint ApplyNonce74(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateAbsorb13

/* WARNING: Control flow encountered bad instruction data */

uint RotateAbsorb13(undefined8 d)

{
  byte *pbVar1;
  uint in_EAX;
  longlong unaff_RBP;
  uint *unaff_RSI;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RDI + 0x160a7061 + unaff_RBP * 4);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)d >> 8);
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: NormalizePermut22

/* WARNING: Control flow encountered bad instruction data */

uint NormalizePermut22(undefined8 d,byte *param_2)

{
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: QuantizeLayer53

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeLayer53(void)

{
  byte in_AL;
  char cVar1;
  undefined7 in_register_00000001;
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  cVar1 = *(char *)(unaff_RBX + (ulonglong)in_AL);
  *(char *)CONCAT71(in_register_00000001,cVar1) =
       *(char *)CONCAT71(in_register_00000001,cVar1) + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceAbsorb41

/* WARNING: Control flow encountered bad instruction data */

uint ReduceAbsorb41(undefined8 param_1,undefined8 param_2)

{
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + 0xa6a627e) =
       *(byte *)(unaff_RDI + 0xa6a627e) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyCurve1

/* WARNING: Control flow encountered bad instruction data */

uint ApplyCurve1(void)

{
  undefined1 unaff_BL;
  byte unaff_BH;
  undefined6 unaff_0000001a;
  
                    /* .NET CLR Managed Code */
  *(byte *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) =
       *(byte *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturatePool41

/* WARNING: Control flow encountered bad instruction data */

uint SaturatePool41(undefined8 param_1,undefined8 param_2)

{
  char in_AL;
  byte in_AH;
  byte bVar1;
  undefined6 in_register_00000002;
  
                    /* .NET CLR Managed Code */
  bVar1 = in_AH & (byte)((ulonglong)param_2 >> 8);
  *(char *)CONCAT62(in_register_00000002,CONCAT11(bVar1,in_AL)) =
       *(char *)CONCAT62(in_register_00000002,CONCAT11(bVar1,in_AL)) + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: EncodeSalt72

uint EncodeSalt72(undefined8 d)

{
  byte *pbVar1;
  uint in_EAX;
  undefined4 in_register_00000004;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT44(in_register_00000004,in_EAX) + -0x10);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)d >> 8);
  return in_EAX;
}


// Function: FoldGate29

/* WARNING: Control flow encountered bad instruction data */

uint FoldGate29(byte param_1,longlong param_2)

{
  byte *pbVar1;
  byte in_AL;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(param_2 * 3 + 2);
  *pbVar1 = *pbVar1 & param_1;
  *unaff_RSI = *unaff_RSI + (in_AL | *unaff_RSI);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExtractStream62

/* WARNING: Control flow encountered bad instruction data */

uint ExtractStream62(void)

{
  char cVar1;
  char in_AL;
  undefined7 in_register_00000001;
  char *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  if (in_AL == '\0') {
    cVar1 = *unaff_RSI;
    *(char *)CONCAT71(in_register_00000001,cVar1) =
         *(char *)CONCAT71(in_register_00000001,cVar1) + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveBlock22

/* WARNING: Control flow encountered bad instruction data */

uint ResolveBlock22(byte param_1,longlong *param_2)

{
  byte *pbVar1;
  longlong unaff_RBX;
  longlong unaff_RSI;
  float10 in_ST0;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RSI + 0x53 + unaff_RBX * 4);
  *pbVar1 = *pbVar1 & param_1;
  *param_2 = (longlong)in_ST0;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateOrder0

uint RotateOrder0(undefined8 param_1,undefined8 param_2)

{
  uint in_EAX;
  byte *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *unaff_RDI = *unaff_RDI & (byte)((ulonglong)param_2 >> 8);
  return in_EAX;
}


// Function: RotateSqueeze11

/* WARNING: Control flow encountered bad instruction data */

uint RotateSqueeze11(undefined8 param_1,undefined2 param_2)

{
  char cVar1;
  undefined1 in_AL;
  byte in_AH;
  undefined8 *puVar2;
  undefined8 *unaff_RBP;
  byte *unaff_RSI;
  undefined8 uStack_10;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI & in_AH;
  out(param_2,in_AL);
  puVar2 = (undefined8 *)&stack0xfffffffffffffff8;
  cVar1 = '\x05';
  do {
    unaff_RBP = unaff_RBP + -1;
    puVar2 = puVar2 + -1;
    *puVar2 = *unaff_RBP;
    cVar1 = cVar1 + -1;
  } while ('\0' < cVar1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(undefined8 param_1,byte *param_2,char *param_3)

{
  byte bVar1;
  int iVar2;
  byte bVar3;
  ulonglong in_RAX;
  undefined1 *puVar4;
  undefined7 uVar5;
  undefined4 unaff_EBX;
  int iVar6;
  longlong unaff_RBP;
  int *unaff_RSI;
  
  uVar5 = (undefined7)((ulonglong)param_1 >> 8);
                    /* .NET CLR Managed Code */
  iVar6 = CONCAT31((int3)((uint)unaff_EBX >> 8),(byte)unaff_EBX & (byte)param_2);
  iVar2 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI - iVar6;
  if (SBORROW4(iVar2,iVar6) == *unaff_RSI < 0) {
    *param_3 = *param_3 + (char)param_3;
    puVar4 = (undefined1 *)(in_RAX & 0xffffffffffffff00);
    *puVar4 = *puVar4;
    *puVar4 = *puVar4;
    bVar3 = (char)param_1 - *(char *)(unaff_RBP + 0x100002a);
    bVar1 = *param_2;
    *param_2 = *param_2 + bVar3;
    *(char *)CONCAT71(uVar5,bVar3) = *(char *)CONCAT71(uVar5,bVar3) + CARRY1(bVar1,bVar3);
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DecryptBlock

/* WARNING: Control flow encountered bad instruction data */

undefined * DecryptBlock(int param_1,char *param_2)

{
  uint in_EAX;
  uint uVar1;
  uint uVar2;
  longlong unaff_RBP;
  byte in_CF;
  
                    /* .NET CLR Managed Code */
  uVar2 = (param_1 - *(int *)(unaff_RBP + 0x100002a)) - (uint)in_CF;
  uVar1 = CONCAT31((int3)((in_EAX & 0x156d0) >> 8),(char)(in_EAX & 0x156d0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *param_2 = *param_2 + (char)uVar2;
  *(char *)(ulonglong)uVar2 = *(char *)(ulonglong)uVar2 - (char)uVar1;
  *(int *)(ulonglong)uVar1 = *(int *)(ulonglong)uVar1 + uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyPadding

/* WARNING: Control flow encountered bad instruction data */

void VerifyPadding(char param_1,char *rng)

{
  uint in_EAX;
  uint uVar1;
  longlong unaff_RBP;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar1 = CONCAT31((int3)((in_EAX & 0x168d0) >> 8),(char)(in_EAX & 0x168d0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *rng = *rng + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF);
  *(char *)(ulonglong)uVar1 = *(char *)(ulonglong)uVar1 + (char)uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateSignalPath

/* WARNING: Control flow encountered bad instruction data */

void CalibrateSignalPath(char param_1,char *param_2)

{
  char unaff_BL;
  int unaff_ESP;
  
                    /* .NET CLR Managed Code */
  iRam0000000140021917 = iRam0000000140021917 + unaff_ESP;
  *param_2 = *param_2 + param_1;
  cRam000000016606fa54 = cRam000000016606fa54 - unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GetBlockSize

/* WARNING: Control flow encountered bad instruction data */

int GetBlockSize(char op,char *param_2)

{
  uint in_EAX;
  uint uVar1;
  longlong unaff_RBP;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar1 = CONCAT31((int3)((in_EAX & 0x159d0) >> 8),(char)(in_EAX & 0x159d0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *param_2 = *param_2 + ((op - (char)*(undefined4 *)(unaff_RBP + 0x100002a)) - in_CF);
  *(char *)(ulonglong)uVar1 = *(char *)(ulonglong)uVar1 + (char)uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReadCiphertext

/* WARNING: Control flow encountered bad instruction data */

int ReadCiphertext(char *data,char *param_2)

{
  char cVar1;
  uint uVar2;
  undefined8 in_RAX;
  undefined7 uVar3;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar3 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar1 = ((char)in_RAX + 's') - in_CF;
  cVar1 = cVar1 - *(char *)CONCAT71(uVar3,cVar1);
  *data = *data + cVar1;
  uVar2 = (uint)CONCAT71(uVar3,cVar1) & 0x10ed0;
  uVar2 = CONCAT31((int3)(uVar2 >> 8),(char)uVar2 + '(');
  uVar2 = uVar2 ^ *(uint *)(ulonglong)uVar2;
  *param_2 = *param_2 + (char)data;
  *param_2 = *param_2 - (char)(uVar2 >> 8);
  *(int *)(ulonglong)uVar2 = *(int *)(ulonglong)uVar2 + uVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReadCiphertextAt

/* WARNING: Control flow encountered bad instruction data */

int ReadCiphertextAt(char param_1,char *param_2)

{
  uint in_EAX;
  uint uVar1;
  longlong unaff_RBP;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar1 = CONCAT31((int3)((in_EAX & 0x1a2d0) >> 8),(char)(in_EAX & 0x1a2d0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *param_2 = *param_2 + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF);
  *(char *)(ulonglong)uVar1 = *(char *)(ulonglong)uVar1 + (char)uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizeGate11

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeGate11(undefined8 param_1,undefined2 param_2)

{
  undefined4 in_EAX;
  
                    /* .NET CLR Managed Code */
  out(param_2,in_EAX);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveKey71

/* WARNING: Control flow encountered bad instruction data */

uint DeriveKey71(longlong d)

{
  byte in_AL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa8d8ad3) = *(byte *)(d + 0xa8d8ad3) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateSignal17

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateSignal17(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveSignal13

/* WARNING: Control flow encountered bad instruction data */

uint DeriveSignal13(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplyOrder95

/* WARNING: Control flow encountered bad instruction data */

uint ApplyOrder95(byte param_1,longlong param_2)

{
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + -0x2f) = *(byte *)(param_2 + -0x2f) & param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateCoeff33

/* WARNING: Control flow encountered bad instruction data */

uint RotateCoeff33(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CalibratePermut22

/* WARNING: Control flow encountered bad instruction data */

uint CalibratePermut22(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplyLattice66

/* WARNING: Control flow encountered bad instruction data */

uint ApplyLattice66(void)

{
  byte in_AL;
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0xa066eb3) = *(byte *)(unaff_RSI + 0xa066eb3) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceOrder47

/* WARNING: Control flow encountered bad instruction data */

uint ReduceOrder47(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PropagatePoly61

/* WARNING: Control flow encountered bad instruction data */

uint PropagatePoly61(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitMatrix89

/* WARNING: Control flow encountered bad instruction data */

uint CommitMatrix89(longlong d)

{
  byte unaff_BL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xae9cc22) = *(byte *)(d + 0xae9cc22) & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixLayer91

/* WARNING: Control flow encountered bad instruction data */

uint MixLayer91(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureHash58

/* WARNING: Control flow encountered bad instruction data */

uint MeasureHash58(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CalibrateRound79

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateRound79(longlong d)

{
  uint in_EAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + -0x74) = *(byte *)(d + -0x74) & (byte)(in_EAX >> 8);
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GenerateCipher55

/* WARNING: Control flow encountered bad instruction data */

uint GenerateCipher55(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: VerifyPermut65

/* WARNING: Control flow encountered bad instruction data */

uint VerifyPermut65(undefined8 param_1,undefined8 param_2)

{
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0xad9e391) =
       *(byte *)(unaff_RBX + 0xad9e391) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ProcessToken97

/* WARNING: Control flow encountered bad instruction data */

uint ProcessToken97(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: EncodePermut57

/* WARNING: Control flow encountered bad instruction data */

uint EncodePermut57(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractConfuse2

/* WARNING: Control flow encountered bad instruction data */

uint ExtractConfuse2(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateField8

/* WARNING: Control flow encountered bad instruction data */

uint ValidateField8(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ProcessBuffer74

/* WARNING: Control flow encountered bad instruction data */

uint ProcessBuffer74(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ResolveSignal55

/* WARNING: Control flow encountered bad instruction data */

uint ResolveSignal55(longlong d)

{
  byte *pbVar1;
  int in_EAX;
  byte unaff_BH;
  longlong unaff_RBP;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(d + unaff_RBP * 4);
  *pbVar1 = *pbVar1 & unaff_BH;
  *unaff_RSI = *unaff_RSI - in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidatePrime25

/* WARNING: Control flow encountered bad instruction data */

uint ValidatePrime25(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplyOrder60

/* WARNING: Control flow encountered bad instruction data */

uint ApplyOrder60(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractVector11

/* WARNING: Control flow encountered bad instruction data */

uint ExtractVector11(longlong d)

{
  byte unaff_BL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + -9) = *(byte *)(d + -9) & unaff_BL;
  in(0xad);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandGenerator69

/* WARNING: Control flow encountered bad instruction data */

uint ExpandGenerator69(void)

{
  uint in_EAX;
  uint *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceNode83

/* WARNING: Control flow encountered bad instruction data */

uint ReduceNode83(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ReduceNode78

/* WARNING: Control flow encountered bad instruction data */

uint ReduceNode78(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FoldPoly79

uint FoldPoly79(undefined8 param_1,undefined8 param_2)

{
  uint in_EAX;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xd) = *(byte *)(unaff_RBP + 0xd) & (byte)((ulonglong)param_2 >> 8);
  return in_EAX;
}


// Function: MeasureCurve55

/* WARNING: Control flow encountered bad instruction data */

uint MeasureCurve55(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ProcessSalt79

byte ProcessSalt79(void)

{
  byte in_AL;
  byte unaff_BL;
  
                    /* .NET CLR Managed Code */
  return in_AL & unaff_BL;
}


// Function: QuantizePool19

/* WARNING: Control flow encountered bad instruction data */

uint QuantizePool19(undefined8 param_1,undefined2 param_2)

{
  undefined1 in_AL;
  byte in_AH;
  byte *unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *unaff_RBX = *unaff_RBX & in_AH;
  out(param_2,in_AL);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixPermut31

/* WARNING: Control flow encountered bad instruction data */

uint MixPermut31(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ExtractDerive97

/* WARNING: Control flow encountered bad instruction data */

uint ExtractDerive97(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ProcessCurve62

/* WARNING: Control flow encountered bad instruction data */

uint ProcessCurve62(void)

{
  longlong in_RAX;
  byte unaff_BL;
  int unaff_EBP;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI & unaff_BL;
  *(int *)(in_RAX + 0xb160a39) = *(int *)(in_RAX + 0xb160a39) - unaff_EBP;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateFeistel62

/* WARNING: Control flow encountered bad instruction data */

uint ValidateFeistel62(undefined8 param_1,byte *param_2)

{
  undefined8 in_RAX;
  uint *unaff_RSI;
  uint unaff_retaddr;
  
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & (byte)((ulonglong)in_RAX >> 8);
  if (-1 < (char)*param_2) {
    *unaff_RSI = *unaff_RSI ^ unaff_retaddr;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyRound79

/* WARNING: Control flow encountered bad instruction data */

uint VerifyRound79(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FinalizeGate53

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeGate53(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: NormalizeEntropy92

/* WARNING: Control flow encountered bad instruction data */

uint NormalizeEntropy92(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FinalizeRing45

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeRing45(undefined8 param_1,byte param_2)

{
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0x58) = *(byte *)(unaff_RBP + -0x58) & param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveWitness17

/* WARNING: Control flow encountered bad instruction data */

uint ResolveWitness17(undefined8 param_1,longlong param_2)

{
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + 0xacb1d99) = *(byte *)(param_2 + 0xacb1d99) & (byte)param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateFeistel89

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateFeistel89(void)

{
  byte in_AH;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xaf4428a) = *(byte *)(unaff_RBP + 0xaf4428a) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandBlock39

/* WARNING: Control flow encountered bad instruction data */

uint ExpandBlock39(longlong d)

{
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa5b4477) = *(byte *)(d + 0xa5b4477) & (byte)d;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixDigest11

/* WARNING: Control flow encountered bad instruction data */

uint MixDigest11(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandCipher81

/* WARNING: Control flow encountered bad instruction data */

uint ExpandCipher81(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyOrder30

/* WARNING: Control flow encountered bad instruction data */

uint VerifyOrder30(void)

{
  undefined1 in_AL;
  undefined7 in_register_00000001;
  byte unaff_BL;
  
                    /* .NET CLR Managed Code */
  *(byte *)CONCAT71(in_register_00000001,in_AL) =
       *(byte *)CONCAT71(in_register_00000001,in_AL) & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyDerive23

/* WARNING: Control flow encountered bad instruction data */

uint VerifyDerive23(longlong d)

{
  byte *pbVar1;
  char *pcVar2;
  uint in_EAX;
  byte unaff_BL;
  undefined7 unaff_00000019;
  char *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(unaff_00000019,unaff_BL) + -6);
  *pbVar1 = *pbVar1 & unaff_BL;
  pcVar2 = (char *)(d + (ulonglong)(in_EAX ^ 0x2060a25));
  *pcVar2 = *pcVar2 - unaff_BL;
  *unaff_RSI = *unaff_RSI + (char)(in_EAX ^ 0x2060a25);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandNode53

/* WARNING: Control flow encountered bad instruction data */

uint ExpandNode53(void)

{
  byte *pbVar1;
  undefined1 in_AL;
  byte in_AH;
  undefined6 in_register_00000002;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT62(in_register_00000002,CONCAT11(in_AH,in_AL)) + 0x7d);
  *pbVar1 = *pbVar1 & in_AH;
  if ((POPCOUNT(*pbVar1) & 1U) == 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateSignal24

/* WARNING: Control flow encountered bad instruction data */

uint RotateSignal24(undefined8 param_1,byte param_2)

{
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xa750f42) = *(byte *)(unaff_RBP + 0xa750f42) & param_2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CompressNonce64

/* WARNING: Control flow encountered bad instruction data */

uint CompressNonce64(undefined8 param_1,undefined8 param_2)

{
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0xa55be2e) =
       *(byte *)(unaff_RBX + 0xa55be2e) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(undefined8 param_1,undefined2 param_2)

{
  char *pcVar1;
  byte in_AL;
  byte bVar2;
  undefined7 in_register_00000001;
  undefined1 *unaff_retaddr;
  
                    /* .NET CLR Managed Code */
  bVar2 = in_AL & (byte)((ushort)param_2 >> 8);
  out(*unaff_retaddr,param_2);
  unaff_retaddr[0x20040001] = unaff_retaddr[0x20040001] + ';';
  *(byte *)CONCAT71(in_register_00000001,bVar2) =
       *(char *)CONCAT71(in_register_00000001,bVar2) + bVar2;
  pcVar1 = (char *)(CONCAT71(in_register_00000001,bVar2) + 0x40000af);
  *pcVar1 = *pcVar1 + bVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: EncodePayload

/* WARNING: Control flow encountered bad instruction data */

bool EncodePayload(char *input,char *param_2)

{
  byte bVar1;
  undefined3 uVar2;
  byte bVar3;
  char cVar4;
  int in_EAX;
  int iVar5;
  uint uVar6;
  char cVar7;
  char cVar8;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined6 unaff_0000001a;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  longlong unaff_RDI;
  byte in_CF;
  
  cVar8 = (char)((ulonglong)param_2 >> 8);
                    /* .NET CLR Managed Code */
  iVar5 = (in_EAX + -0x2a8d) - (uint)in_CF;
  iRam0000000140022a0f = iRam0000000140022a0f + unaff_ESP;
  uVar6 = CONCAT31((int3)((uint)iVar5 >> 8),(char)iVar5 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  cVar7 = (char)input;
  *param_2 = *param_2 + cVar7;
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - unaff_BH;
  bVar1 = *unaff_RSI;
  bVar3 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar3;
  uVar2 = (undefined3)(uVar6 >> 8);
  cVar4 = (bVar3 + 0x73) - CARRY1(bVar1,bVar3);
  cVar4 = cVar4 - *(char *)(ulonglong)CONCAT31(uVar2,cVar4);
  *input = *input + cVar4;
  uVar6 = CONCAT31(uVar2,cVar4) & 0x134d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + cVar7;
  *(char *)((ulonglong)uVar6 + 1) = *(char *)((ulonglong)uVar6 + 1) - cVar8;
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar6;
  cVar4 = (cVar7 - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar1,(byte)uVar6);
  uVar6 = CONCAT31((int3)((uVar6 & 0x128d0) >> 8),(char)(uVar6 & 0x128d0) + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + cVar4;
  bVar3 = (byte)uVar6;
  *(char *)(unaff_RDI + 1) = *(char *)(unaff_RDI + 1) - bVar3;
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + bVar3;
  cVar7 = (cVar4 - (char)*(undefined4 *)(unaff_RBP + 0x100002a)) - CARRY1(bVar1,bVar3);
  uVar6 = uVar6 & 0x143d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + cVar7;
  cVar4 = (char)uVar6;
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - cVar4;
  *unaff_RSI = *unaff_RSI + cVar4;
  *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) =
       *(char *)CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) - cVar8;
  *param_2 = *param_2 + cVar7;
  *(char *)(ulonglong)uVar6 = *(char *)(ulonglong)uVar6 + cVar4;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: PerformCryptoValidation

/* WARNING: Control flow encountered bad instruction data */

bool PerformCryptoValidation(void)

{
  int in_EAX;
  undefined4 in_register_00000004;
  bool in_CF;
  
                    /* .NET CLR Managed Code */
  if (in_CF) {
    *(int *)CONCAT44(in_register_00000004,in_EAX) =
         *(int *)CONCAT44(in_register_00000004,in_EAX) + in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *(int *)CONCAT44(in_register_00000004,in_EAX) =
       *(int *)CONCAT44(in_register_00000004,in_EAX) + in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeKeySchedule

/* WARNING: Control flow encountered bad instruction data */

byte * ComputeKeySchedule(char *input,char *param_2)

{
  undefined4 uVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  undefined8 in_RAX;
  undefined7 uVar5;
  char *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar5 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar2 = ((char)in_RAX + 's') - in_CF;
  cVar2 = cVar2 - *(char *)CONCAT71(uVar5,cVar2);
  *input = *input + cVar2;
  uVar4 = (uint)CONCAT71(uVar5,cVar2) & 0x17ad0;
  bVar3 = (char)uVar4 + 0x28;
  uVar1 = *(undefined4 *)(ulonglong)CONCAT31((int3)(uVar4 >> 8),bVar3);
  *param_2 = *param_2 + (char)input;
  param_2[1] = param_2[1] - (char)((ulonglong)input >> 8);
  *unaff_RSI = *unaff_RSI + (bVar3 ^ (byte)uVar1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SubstituteBytes

/* WARNING: Control flow encountered bad instruction data */

byte * SubstituteBytes(undefined8 state,char *param_2)

{
  byte bVar1;
  byte bVar2;
  uint in_EAX;
  uint uVar3;
  int iVar4;
  char cVar5;
  char cVar6;
  undefined7 uVar7;
  longlong unaff_RBX;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  longlong unaff_RDI;
  char in_CF;
  
  uVar7 = (undefined7)((ulonglong)state >> 8);
                    /* .NET CLR Managed Code */
  cVar5 = ((char)state - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  uVar3 = CONCAT31((int3)((in_EAX & 0x13dd0) >> 8),(char)(in_EAX & 0x13dd0) + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar5;
  *(char *)(unaff_RDI + 1) = *(char *)(unaff_RDI + 1) - (char)((ulonglong)param_2 >> 8);
  bVar1 = *unaff_RSI;
  bVar2 = (byte)uVar3;
  *unaff_RSI = *unaff_RSI + bVar2;
  cVar6 = (cVar5 - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar1,bVar2);
  uVar3 = uVar3 & 0x145d0;
  uVar3 = CONCAT31((int3)(uVar3 >> 8),(char)uVar3 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar6;
  unaff_RSI[1] = unaff_RSI[1] - cVar6;
  bVar1 = *unaff_RSI;
  bVar2 = (byte)uVar3;
  *unaff_RSI = *unaff_RSI + bVar2;
  iVar4 = (uVar3 - 0x2a8d) - (uint)CARRY1(bVar1,bVar2);
  iRam000000014002be91 = iRam000000014002be91 + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar4 >> 8),(char)iVar4 + '(');
  uVar3 = uVar3 ^ *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar6;
  *(char *)(unaff_RBX + 1) = *(char *)(unaff_RBX + 1) - (char)(uVar3 >> 8);
  cVar5 = (char)uVar3;
  *unaff_RSI = *unaff_RSI + cVar5;
  *(char *)CONCAT71(uVar7,cVar6 + unaff_RSI[0x2a8d69]) =
       *(char *)CONCAT71(uVar7,cVar6 + unaff_RSI[0x2a8d69]) + cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ShiftRows

/* WARNING: Control flow encountered bad instruction data */

byte * ShiftRows(char *state,char *param_2)

{
  char *pcVar1;
  undefined3 uVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  undefined8 in_RAX;
  undefined7 uVar7;
  char cVar8;
  undefined7 uVar9;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined6 unaff_0000001a;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char in_CF;
  
  uVar9 = (undefined7)((ulonglong)state >> 8);
                    /* .NET CLR Managed Code */
  uVar7 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar3 = ((char)in_RAX + 's') - in_CF;
  cVar3 = cVar3 - *(char *)CONCAT71(uVar7,cVar3);
  *state = *state + cVar3;
  uVar6 = (uint)CONCAT71(uVar7,cVar3) & 0x132d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + (char)state;
  param_2[1] = param_2[1] - (char)((ulonglong)param_2 >> 8);
  bVar5 = *unaff_RSI;
  bVar4 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar4;
  cVar8 = ((char)state - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar5,bVar4);
  uVar6 = uVar6 & 0x123d0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + cVar8;
  param_2[1] = param_2[1] - cVar8;
  bVar5 = *unaff_RSI;
  bVar4 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar4;
  uVar2 = (undefined3)(uVar6 >> 8);
  cVar3 = (bVar4 + 0x73) - CARRY1(bVar5,bVar4);
  cVar3 = cVar3 - *(char *)(ulonglong)CONCAT31(uVar2,cVar3);
  *(char *)CONCAT71(uVar9,cVar8) = *(char *)CONCAT71(uVar9,cVar8) + cVar3;
  uVar6 = CONCAT31(uVar2,cVar3) & 0x111d0;
  bVar5 = (char)uVar6 + 0x28;
  bVar5 = bVar5 ^ (byte)*(undefined4 *)(ulonglong)CONCAT31((int3)(uVar6 >> 8),bVar5);
  *param_2 = *param_2 + cVar8;
  pcVar1 = (char *)(CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) + 1);
  *pcVar1 = *pcVar1 - unaff_BH;
  *unaff_RSI = *unaff_RSI + bVar5;
  *(byte *)CONCAT71(uVar9,cVar8 + unaff_RSI[0x2a8d69]) =
       *(char *)CONCAT71(uVar9,cVar8 + unaff_RSI[0x2a8d69]) + bVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixColumns

/* WARNING: Control flow encountered bad instruction data */

byte * MixColumns(int param_1,char *param_2)

{
  byte bVar1;
  undefined3 uVar2;
  byte bVar3;
  char cVar4;
  int in_EAX;
  int iVar5;
  uint uVar6;
  char cVar7;
  uint uVar8;
  char *pcVar9;
  uint *unaff_RBX;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  byte in_CF;
  
                    /* .NET CLR Managed Code */
  iVar5 = (in_EAX + -0x2a8d) - (uint)in_CF;
  iRam0000000140024b7f = iRam0000000140024b7f + unaff_ESP;
  uVar6 = CONCAT31((int3)((uint)iVar5 >> 8),(char)iVar5 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + (char)param_1;
  *(char *)((longlong)unaff_RBX + 1) = *(char *)((longlong)unaff_RBX + 1) - (char)param_1;
  bVar1 = *unaff_RSI;
  bVar3 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar3;
  iVar5 = (param_1 - *(int *)(unaff_RBP + 0x100002a)) - (uint)CARRY1(bVar1,bVar3);
  uVar6 = uVar6 & 0x17fd0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  cVar4 = (char)iVar5;
  *param_2 = *param_2 + cVar4;
  *(char *)((ulonglong)uVar6 + 1) = *(char *)((ulonglong)uVar6 + 1) - cVar4;
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar6;
  uVar8 = (iVar5 - *(int *)(unaff_RBP + 0x100002a)) - (uint)CARRY1(bVar1,(byte)uVar6);
  pcVar9 = (char *)(ulonglong)uVar8;
  uVar6 = CONCAT31((int3)((uVar6 & 0x120d0) >> 8),(char)(uVar6 & 0x120d0) + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  cVar7 = (char)uVar8;
  *param_2 = *param_2 + cVar7;
  unaff_RSI[1] = unaff_RSI[1] - (char)((ulonglong)param_2 >> 8);
  bVar1 = *unaff_RSI;
  bVar3 = (byte)uVar6;
  *unaff_RSI = *unaff_RSI + bVar3;
  uVar2 = (undefined3)(uVar6 >> 8);
  cVar4 = (bVar3 + 0x73) - CARRY1(bVar1,bVar3);
  cVar4 = cVar4 - *(char *)(ulonglong)CONCAT31(uVar2,cVar4);
  *pcVar9 = *pcVar9 + cVar4;
  uVar6 = CONCAT31(uVar2,cVar4) & 0x14ed0;
  uVar6 = CONCAT31((int3)(uVar6 >> 8),(char)uVar6 + '(');
  uVar6 = uVar6 ^ *(uint *)(ulonglong)uVar6;
  *param_2 = *param_2 + cVar7;
  pcVar9[1] = pcVar9[1] - (char)(uVar6 >> 8);
  cVar4 = (char)uVar6;
  *unaff_RSI = *unaff_RSI + cVar4;
  pcVar9 = (char *)(ulonglong)CONCAT31((int3)(uVar8 >> 8),cVar7 + unaff_RSI[0x2a8d69]);
  *pcVar9 = *pcVar9 + cVar4;
  if ((POPCOUNT(((uint)unaff_RBP | *unaff_RBX) & 0xff) & 1U) != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: AddRoundKey

/* WARNING: Control flow encountered bad instruction data */

byte * AddRoundKey(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplyFeistelRound

/* WARNING: Control flow encountered bad instruction data */

byte * ApplyFeistelRound(char param_1,char *key)

{
  uint in_EAX;
  uint uVar1;
  longlong unaff_RBX;
  longlong unaff_RBP;
  char *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar1 = CONCAT31((int3)((in_EAX & 0x19cd0) >> 8),(char)(in_EAX & 0x19cd0) + '(');
  uVar1 = uVar1 ^ *(uint *)(ulonglong)uVar1;
  *key = *key + ((param_1 - (char)*(undefined4 *)(unaff_RBP + 0x100002a)) - in_CF);
  *(char *)(unaff_RBX + 1) = *(char *)(unaff_RBX + 1) - (char)(uVar1 >> 8);
  *unaff_RSI = *unaff_RSI + (char)uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DerivePBKDF2

/* WARNING: Control flow encountered bad instruction data */

byte * DerivePBKDF2(char param_1,char *salt)

{
  undefined4 uVar1;
  byte bVar2;
  uint in_EAX;
  longlong unaff_RBP;
  char *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  bVar2 = (char)(in_EAX & 0x157d0) + 0x28;
  uVar1 = *(undefined4 *)(ulonglong)CONCAT31((int3)((in_EAX & 0x157d0) >> 8),bVar2);
  *salt = *salt + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF);
  unaff_RSI[1] = unaff_RSI[1] - (char)((ulonglong)salt >> 8);
  *unaff_RSI = *unaff_RSI + (bVar2 ^ (byte)uVar1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeHMAC

/* WARNING: Control flow encountered bad instruction data */

byte * ComputeHMAC(undefined8 data,char *key)

{
  byte *pbVar1;
  char *pcVar2;
  byte bVar3;
  uint uVar4;
  byte bVar5;
  int in_EAX;
  int iVar6;
  uint uVar7;
  char cVar8;
  char cVar9;
  undefined6 uVar10;
  char unaff_BL;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  longlong unaff_RDI;
  byte in_CF;
  
  cVar9 = (char)((ulonglong)data >> 8);
  uVar10 = (undefined6)((ulonglong)data >> 0x10);
                    /* .NET CLR Managed Code */
  iVar6 = (in_EAX + -0x2a8d) - (uint)in_CF;
  iRam000000014002c04b = iRam000000014002c04b + unaff_ESP;
  uVar7 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *key = *key + (char)data;
  unaff_RSI[1] = unaff_RSI[1] - cVar9;
  bVar3 = *unaff_RSI;
  bVar5 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar5;
  cVar8 = ((char)data - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar3,bVar5);
  uVar7 = uVar7 & 0xf9d0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *key = *key + cVar8;
  *(char *)(unaff_RDI + 1) = *(char *)(unaff_RDI + 1) - unaff_BL;
  bVar3 = *unaff_RSI;
  bVar5 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar5;
  cVar8 = (cVar8 - *(char *)(unaff_RBP + 0x100002a)) - CARRY1(bVar3,bVar5);
  uVar7 = uVar7 & 0x16dd0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *key = *key + cVar8;
  pbVar1 = (byte *)(CONCAT62(uVar10,CONCAT11(cVar9,cVar8)) + 0x26060001);
  bVar3 = *pbVar1;
  bVar5 = (byte)uVar7;
  *pbVar1 = *pbVar1 - bVar5;
  iVar6 = (uVar7 - 0x2a8d) - (uint)(bVar3 < bVar5);
  iRam0000000140025c90 = iRam0000000140025c90 + unaff_ESP;
  uVar4 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar7 = *(uint *)(ulonglong)uVar4;
  *key = *key + cVar8;
  pcVar2 = (char *)(CONCAT62(uVar10,CONCAT11(cVar9,cVar8)) + (ulonglong)(uVar4 ^ uVar7));
  *pcVar2 = *pcVar2 - cVar8;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeCRC32

/* WARNING: Control flow encountered bad instruction data */

uint ComputeCRC32(char *data,char *param_2)

{
  char *pcVar1;
  undefined4 uVar2;
  undefined3 uVar3;
  char cVar4;
  byte bVar5;
  byte bVar6;
  uint uVar7;
  int iVar8;
  undefined8 in_RAX;
  undefined7 uVar9;
  char cVar10;
  undefined1 unaff_BL;
  char unaff_BH;
  undefined6 unaff_0000001a;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  uVar9 = (undefined7)((ulonglong)in_RAX >> 8);
  cVar4 = ((char)in_RAX + 's') - in_CF;
  cVar4 = cVar4 - *(char *)CONCAT71(uVar9,cVar4);
  *data = *data + cVar4;
  uVar7 = (uint)CONCAT71(uVar9,cVar4) & 0x179d0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  cVar10 = (char)data;
  *param_2 = *param_2 + cVar10;
  pcVar1 = (char *)(CONCAT62(unaff_0000001a,CONCAT11(unaff_BH,unaff_BL)) + 1);
  *pcVar1 = *pcVar1 - unaff_BH;
  bVar6 = *unaff_RSI;
  bVar5 = (byte)uVar7;
  *unaff_RSI = *unaff_RSI + bVar5;
  uVar3 = (undefined3)(uVar7 >> 8);
  cVar4 = (bVar5 + 0x73) - CARRY1(bVar6,bVar5);
  cVar4 = cVar4 - *(char *)(ulonglong)CONCAT31(uVar3,cVar4);
  *data = *data + cVar4;
  uVar7 = CONCAT31(uVar3,cVar4) & 0x181d0;
  uVar7 = CONCAT31((int3)(uVar7 >> 8),(char)uVar7 + '(');
  uVar7 = uVar7 ^ *(uint *)(ulonglong)uVar7;
  *param_2 = *param_2 + cVar10;
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - (char)(uVar7 >> 8);
  bVar6 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar7;
  iVar8 = (uVar7 - 0x2a8d) - (uint)CARRY1(bVar6,(byte)uVar7);
  iRam00000001400276e1 = iRam00000001400276e1 + unaff_ESP;
  bVar6 = (char)iVar8 + 0x28;
  uVar2 = *(undefined4 *)(ulonglong)CONCAT31((int3)((uint)iVar8 >> 8),bVar6);
  *param_2 = *param_2 + cVar10;
  unaff_RSI[1] = unaff_RSI[1] - (char)((ulonglong)param_2 >> 8);
  *unaff_RSI = *unaff_RSI + (bVar6 ^ (byte)uVar2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyIntegrity

/* WARNING: Control flow encountered bad instruction data */

bool VerifyIntegrity(char param_1,char *param_2)

{
  byte bVar1;
  undefined4 uVar2;
  byte bVar3;
  uint in_EAX;
  uint uVar4;
  char cVar5;
  char unaff_BL;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  cVar5 = (param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  uVar4 = CONCAT31((int3)((in_EAX & 0x13fd0) >> 8),(char)(in_EAX & 0x13fd0) + '(');
  uVar4 = uVar4 ^ *(uint *)(ulonglong)uVar4;
  *param_2 = *param_2 + cVar5;
  unaff_RSI[1] = unaff_RSI[1] - (char)(uVar4 >> 8);
  bVar1 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar4;
  bVar3 = (char)(uVar4 & 0x144d0) + 0x28;
  uVar2 = *(undefined4 *)(ulonglong)CONCAT31((int3)((uVar4 & 0x144d0) >> 8),bVar3);
  *param_2 = *param_2 +
             ((cVar5 - (char)*(undefined4 *)(unaff_RBP + 0x100002a)) - CARRY1(bVar1,(byte)uVar4));
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - unaff_BL;
  *unaff_RSI = *unaff_RSI + (bVar3 ^ (byte)uVar2);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandKey

/* WARNING: Control flow encountered bad instruction data */

byte * ExpandKey(undefined8 key,char *param_2)

{
  char *pcVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  uint in_EAX;
  uint uVar5;
  int iVar6;
  char cVar7;
  char cVar8;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char in_CF;
  
  cVar8 = (char)((ulonglong)key >> 8);
                    /* .NET CLR Managed Code */
  cVar7 = ((char)key - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  uVar5 = CONCAT31((int3)((in_EAX & 0x171d0) >> 8),(char)(in_EAX & 0x171d0) + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + cVar7;
  param_2[1] = param_2[1] - cVar8;
  bVar2 = *unaff_RSI;
  bVar4 = (byte)uVar5;
  *unaff_RSI = *unaff_RSI + bVar4;
  iVar6 = (uVar5 - 0x2a8d) - (uint)CARRY1(bVar2,bVar4);
  iRam00000001400299ce = iRam00000001400299ce + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar5 = *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + cVar7;
  pcVar1 = (char *)(CONCAT62((int6)((ulonglong)key >> 0x10),CONCAT11(cVar8,cVar7)) +
                   (ulonglong)(uVar3 ^ uVar5));
  *pcVar1 = *pcVar1 - cVar7;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeFNV

/* WARNING: Control flow encountered bad instruction data */

uint ComputeFNV(char param_1,char *param_2)

{
  undefined4 uVar1;
  byte bVar2;
  uint in_EAX;
  char unaff_BH;
  longlong unaff_RBP;
  char *unaff_RSI;
  char in_CF;
  
                    /* .NET CLR Managed Code */
  bVar2 = (char)(in_EAX & 0x13ed0) + 0x28;
  uVar1 = *(undefined4 *)(ulonglong)CONCAT31((int3)((in_EAX & 0x13ed0) >> 8),bVar2);
  *param_2 = *param_2 + ((param_1 - *(char *)(unaff_RBP + 0x100002a)) - in_CF);
  param_2[1] = param_2[1] - unaff_BH;
  *unaff_RSI = *unaff_RSI + (bVar2 ^ (byte)uVar1);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: TransformRounds

/* WARNING: Control flow encountered bad instruction data */

byte * TransformRounds(int param_1,char *param_2)

{
  undefined3 uVar1;
  byte bVar2;
  char cVar3;
  byte bVar4;
  uint in_EAX;
  uint uVar5;
  int iVar6;
  char cVar7;
  uint uVar8;
  char *pcVar9;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  longlong unaff_RDI;
  byte in_CF;
  
                    /* .NET CLR Managed Code */
  uVar8 = (param_1 - *(int *)(unaff_RBP + 0x100002a)) - (uint)in_CF;
  pcVar9 = (char *)(ulonglong)uVar8;
  uVar5 = CONCAT31((int3)((in_EAX & 0x19ad0) >> 8),(char)(in_EAX & 0x19ad0) + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  cVar7 = (char)uVar8;
  *param_2 = *param_2 + cVar7;
  pcVar9[1] = pcVar9[1] - (char)(uVar5 >> 8);
  bVar4 = *unaff_RSI;
  bVar2 = (byte)uVar5;
  *unaff_RSI = *unaff_RSI + bVar2;
  uVar1 = (undefined3)(uVar5 >> 8);
  cVar3 = (bVar2 + 0x73) - CARRY1(bVar4,bVar2);
  cVar3 = cVar3 - *(char *)(ulonglong)CONCAT31(uVar1,cVar3);
  *pcVar9 = *pcVar9 + cVar3;
  uVar5 = CONCAT31(uVar1,cVar3) & 0x109d0;
  uVar5 = CONCAT31((int3)(uVar5 >> 8),(char)uVar5 + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + cVar7;
  unaff_RSI[1] = unaff_RSI[1] - (char)(uVar5 >> 8);
  bVar4 = *unaff_RSI;
  *unaff_RSI = *unaff_RSI + (byte)uVar5;
  iVar6 = (uVar5 - 0x2a8d) - (uint)CARRY1(bVar4,(byte)uVar5);
  iRam000000014002c1d5 = iRam000000014002c1d5 + unaff_ESP;
  uVar5 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *param_2 = *param_2 + cVar7;
  *(char *)(unaff_RDI + 1) = *(char *)(unaff_RDI + 1) - (char)((ulonglong)param_2 >> 8);
  bVar4 = *unaff_RSI;
  bVar2 = (byte)uVar5;
  *unaff_RSI = *unaff_RSI + bVar2;
  uVar1 = (undefined3)(uVar5 >> 8);
  cVar3 = (bVar2 + 0x73) - CARRY1(bVar4,bVar2);
  cVar3 = cVar3 - *(char *)(ulonglong)CONCAT31(uVar1,cVar3);
  *pcVar9 = *pcVar9 + cVar3;
  uVar5 = CONCAT31(uVar1,cVar3) & 0x1a4d0;
  bVar4 = (char)uVar5 + 0x28;
  bVar4 = bVar4 ^ (byte)*(undefined4 *)(ulonglong)CONCAT31((int3)(uVar5 >> 8),bVar4);
  *param_2 = *param_2 + cVar7;
  pcVar9[1] = pcVar9[1] - cVar7;
  *unaff_RSI = *unaff_RSI + bVar4;
  pcVar9 = (char *)(ulonglong)CONCAT31((int3)(uVar8 >> 8),cVar7 + unaff_RSI[0x2a8d69]);
  *pcVar9 = *pcVar9 + bVar4;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DotProduct

/* WARNING: Control flow encountered bad instruction data */

int DotProduct(undefined8 a,char *b)

{
  char *pcVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  uint in_EAX;
  uint uVar5;
  int iVar6;
  char cVar7;
  char cVar8;
  int unaff_ESP;
  longlong unaff_RBP;
  byte *unaff_RSI;
  char in_CF;
  
  cVar8 = (char)((ulonglong)a >> 8);
                    /* .NET CLR Managed Code */
  cVar7 = ((char)a - *(char *)(unaff_RBP + 0x100002a)) - in_CF;
  uVar5 = CONCAT31((int3)((in_EAX & 0x14fd0) >> 8),(char)(in_EAX & 0x14fd0) + '(');
  uVar5 = uVar5 ^ *(uint *)(ulonglong)uVar5;
  *b = *b + cVar7;
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - (char)b;
  bVar2 = *unaff_RSI;
  bVar4 = (byte)uVar5;
  *unaff_RSI = *unaff_RSI + bVar4;
  iVar6 = (uVar5 - 0x2a8d) - (uint)CARRY1(bVar2,bVar4);
  iRam000000014002a27a = iRam000000014002a27a + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar6 >> 8),(char)iVar6 + '(');
  uVar5 = *(uint *)(ulonglong)uVar3;
  *b = *b + cVar7;
  pcVar1 = (char *)(CONCAT62((int6)((ulonglong)a >> 0x10),CONCAT11(cVar8,cVar7)) +
                   (ulonglong)(uVar3 ^ uVar5));
  *pcVar1 = *pcVar1 - cVar8;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: XorShift

/* WARNING: Control flow encountered bad instruction data */

uint XorShift(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ComputeCRC8

/* WARNING: Control flow encountered bad instruction data */

byte ComputeCRC8(char param_1,char *param_2)

{
  char in_AL;
  undefined7 in_register_00000001;
  
                    /* .NET CLR Managed Code */
  *(char *)CONCAT71(in_register_00000001,in_AL) =
       *(char *)CONCAT71(in_register_00000001,in_AL) + in_AL;
  *param_2 = *param_2 + param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GenerateChecksum

/* WARNING: Control flow encountered bad instruction data */

byte * GenerateChecksum(longlong param_1,char *param_2)

{
  char *pcVar1;
  uint uVar2;
  uint uVar3;
  int in_EAX;
  int iVar4;
  int unaff_ESP;
  byte in_CF;
  
                    /* .NET CLR Managed Code */
  iVar4 = (in_EAX + -0x2a8d) - (uint)in_CF;
  iRam0000000140023fab = iRam0000000140023fab + unaff_ESP;
  uVar3 = CONCAT31((int3)((uint)iVar4 >> 8),(char)iVar4 + '(');
  uVar2 = *(uint *)(ulonglong)uVar3;
  *param_2 = *param_2 + (char)param_1;
  pcVar1 = (char *)(param_1 + (ulonglong)(uVar3 ^ uVar2));
  *pcVar1 = *pcVar1 - (char)param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CalibrateEncoder

/* WARNING: Control flow encountered bad instruction data */

byte CalibrateEncoder(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureEntropy

/* WARNING: Control flow encountered bad instruction data */

byte MeasureEntropy(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: AlignBlockBoundary

/* WARNING: Control flow encountered bad instruction data */

byte AlignBlockBoundary(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CalibrateGalois63

/* WARNING: Control flow encountered bad instruction data */

uint CalibrateGalois63(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: EncodeWitness45

/* WARNING: Control flow encountered bad instruction data */

uint EncodeWitness45(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizeGalois49

/* WARNING: Control flow encountered bad instruction data */

uint QuantizeGalois49(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitHash40

/* WARNING: Control flow encountered bad instruction data */

uint CommitHash40(void)

{
  byte in_AH;
  longlong unaff_RBP;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + 0xa29b948) = *(byte *)(unaff_RBP + 0xa29b948) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeSqueeze22

/* WARNING: Control flow encountered bad instruction data */

uint ComputeSqueeze22(void)

{
  byte *in_RAX;
  
                    /* .NET CLR Managed Code */
  *in_RAX = *in_RAX & (byte)((ulonglong)in_RAX >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchPrime66

/* WARNING: Control flow encountered bad instruction data */

uint DispatchPrime66(byte param_1,byte *param_2)

{
  undefined8 in_RAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *param_2 = *param_2 & param_1;
  *unaff_RSI = *unaff_RSI -
               ((uint)CONCAT62((int6)((ulonglong)in_RAX >> 0x10),
                               CONCAT11((char)((ulonglong)in_RAX >> 8) - (char)*unaff_RSI,
                                        (char)in_RAX)) | 0x2b0b160a);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DeriveRing40

/* WARNING: Control flow encountered bad instruction data */

uint DeriveRing40(undefined8 param_1,longlong param_2)

{
  byte *pbVar1;
  uint in_EAX;
  byte unaff_BL;
  undefined7 unaff_00000019;
  uint *unaff_RSI;
  float10 in_ST0;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(unaff_00000019,unaff_BL) + -0x3e);
  *pbVar1 = *pbVar1 & unaff_BL;
  *(short *)(param_2 + 0x2b0b160a) = (short)ROUND(in_ST0);
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ApplyCipher98

/* WARNING: Control flow encountered bad instruction data */

uint ApplyCipher98(longlong d)

{
  byte in_AH;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + 0xa26db3b) = *(byte *)(d + 0xa26db3b) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SynthesizeRound76

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeRound76(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: MeasureBlock2

/* WARNING: Control flow encountered bad instruction data */

uint MeasureBlock2(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DispatchSponge47

/* WARNING: Control flow encountered bad instruction data */

uint DispatchSponge47(void)

{
  byte *in_RAX;
  byte unaff_BH;
  
                    /* .NET CLR Managed Code */
  *in_RAX = *in_RAX & unaff_BH;
  if (*in_RAX != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GenerateGalois1

/* WARNING: Control flow encountered bad instruction data */

uint GenerateGalois1(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PropagateDiffuse75

/* WARNING: Control flow encountered bad instruction data */

uint PropagateDiffuse75(void)

{
  byte unaff_BH;
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + 0xa90d152) = *(byte *)(unaff_RSI + 0xa90d152) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizePool78

/* WARNING: Control flow encountered bad instruction data */

uint FinalizePool78(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CommitWitness51

/* WARNING: Control flow encountered bad instruction data */

uint CommitWitness51(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: InitializeBlock31

/* WARNING: Control flow encountered bad instruction data */

uint InitializeBlock31(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: VerifySchedule35

/* WARNING: Control flow encountered bad instruction data */

uint VerifySchedule35(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: TransformGalois16

/* WARNING: Control flow encountered bad instruction data */

uint TransformGalois16(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DispatchVector46

/* WARNING: Control flow encountered bad instruction data */

uint DispatchVector46(undefined8 param_1,undefined8 param_2)

{
  longlong unaff_RBX;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBX + 0xa8c0e68) =
       *(byte *)(unaff_RBX + 0xa8c0e68) & (byte)((ulonglong)param_2 >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: InitializeMatrix61

/* WARNING: Control flow encountered bad instruction data */

uint InitializeMatrix61(void)

{
  byte in_AH;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + 0xac49423) = *(byte *)(unaff_RDI + 0xac49423) & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ValidateOrder63

/* WARNING: Control flow encountered bad instruction data */

uint ValidateOrder63(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SaturateSchedule93

/* WARNING: Control flow encountered bad instruction data */

uint SaturateSchedule93(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CompressPool32

/* WARNING: Control flow encountered bad instruction data */

uint CompressPool32(void)

{
  undefined2 in_FPUStatusWord;
  
                    /* .NET CLR Managed Code */
  uRam000000014b1742f5 = in_FPUStatusWord;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ResolveFeistel8

/* WARNING: Control flow encountered bad instruction data */

uint ResolveFeistel8(void)

{
  byte *pbVar1;
  byte unaff_BL;
  undefined7 unaff_00000019;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT71(unaff_00000019,unaff_BL) + 0xa5b0b3b);
  *pbVar1 = *pbVar1 & unaff_BL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SynthesizeHash79

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeHash79(longlong d,longlong param_2)

{
  byte *pbVar1;
  uint in_EAX;
  byte unaff_BL;
  undefined1 *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(d + 0x74 + param_2 * 2);
  *pbVar1 = *pbVar1 & unaff_BL;
  out(*unaff_RSI,(short)param_2);
  *(uint *)(unaff_RSI + 1) = *(uint *)(unaff_RSI + 1) ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FoldAbsorb81

uint FoldAbsorb81(undefined8 d)

{
  byte *pbVar1;
  uint in_EAX;
  undefined4 in_register_00000004;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT44(in_register_00000004,in_EAX) + -0x4d);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)d >> 8);
  return in_EAX;
}


// Function: ExtractRound94

/* WARNING: Control flow encountered bad instruction data */

uint ExtractRound94(byte param_1)

{
  longlong unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RSI + -0x21) = *(byte *)(unaff_RSI + -0x21) & param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizeVector79

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeVector79(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: InitializeGenerator51

/* WARNING: Control flow encountered bad instruction data */

uint InitializeGenerator51(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: PropagateCurve33

/* WARNING: Control flow encountered bad instruction data */

uint PropagateCurve33(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: EncodeMatrix43

/* WARNING: Control flow encountered bad instruction data */

uint EncodeMatrix43(undefined8 param_1,longlong param_2)

{
  byte in_AL;
  
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + 0xa422bbb) = *(byte *)(param_2 + 0xa422bbb) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExtractToken88

/* WARNING: Control flow encountered bad instruction data */

uint ExtractToken88(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: VerifyChain18

/* WARNING: Control flow encountered bad instruction data */

uint VerifyChain18(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: QuantizePermut14

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Removing unreachable block (ram,0x000140013e2f) */

uint QuantizePermut14(longlong d)

{
  byte unaff_BH;
  
                    /* .NET CLR Managed Code */
  *(byte *)(d + -0x6e) = *(byte *)(d + -0x6e) & unaff_BH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureField99

/* WARNING: Control flow encountered bad instruction data */

uint MeasureField99(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: CompressCoeff35

/* WARNING: Control flow encountered bad instruction data */

uint CompressCoeff35(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: NormalizePrime58

/* WARNING: Control flow encountered bad instruction data */

uint NormalizePrime58(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: RotateLayer25

uint RotateLayer25(void)

{
  uint in_EAX;
  
                    /* .NET CLR Managed Code */
  return in_EAX;
}


// Function: GeneratePrime65

/* WARNING: Control flow encountered bad instruction data */

uint GeneratePrime65(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: VerifyConfuse96

/* WARNING: Control flow encountered bad instruction data */

uint VerifyConfuse96(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ProcessState7

/* WARNING: Control flow encountered bad instruction data */

uint ProcessState7(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: SaturatePrime23

/* WARNING: Control flow encountered bad instruction data */

uint SaturatePrime23(void)

{
  byte *pbVar1;
  undefined1 in_AL;
  byte in_AH;
  undefined6 in_register_00000002;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(CONCAT62(in_register_00000002,CONCAT11(in_AH,in_AL)) + 0xa6b2268);
  *pbVar1 = *pbVar1 & in_AH;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchPrime82

/* WARNING: Control flow encountered bad instruction data */

uint DispatchPrime82(void)

{
                    /* .NET CLR Managed Code */
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DispatchResidue65

/* WARNING: Control flow encountered bad instruction data */

uint DispatchResidue65(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ResolveVector71

/* WARNING: Control flow encountered bad instruction data */

uint ResolveVector71(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: InitializePermut90

/* WARNING: Control flow encountered bad instruction data */

uint InitializePermut90(void)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  undefined8 in_RAX;
  int *unaff_RSI;
  byte *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  bVar2 = (byte)in_RAX;
  *unaff_RDI = *unaff_RDI & bVar2;
  uVar3 = (uint)CONCAT71((int7)((ulonglong)in_RAX >> 8),bVar2 + 0x5b);
  uVar1 = uVar3 + 0x2b0b160a;
  *unaff_RSI = (*unaff_RSI - (uVar1 + (0xa4 < bVar2))) -
               (uint)(0xd4f4e9f5 < uVar3 || CARRY4(uVar1,(uint)(0xa4 < bVar2)));
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ProcessPermut62

/* WARNING: Control flow encountered bad instruction data */

uint ProcessPermut62(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FoldCipher45

/* WARNING: Control flow encountered bad instruction data */

uint FoldCipher45(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: FinalizeExpand54

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeExpand54(byte param_1,byte *param_2)

{
  undefined1 in_AL;
  byte in_AH;
  undefined6 in_register_00000002;
  
                    /* .NET CLR Managed Code */
  param_2[CONCAT62(in_register_00000002,CONCAT11(in_AH,in_AL)) + 0x3c] =
       param_2[CONCAT62(in_register_00000002,CONCAT11(in_AH,in_AL)) + 0x3c] & in_AH;
  *param_2 = *param_2 & param_1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: GenerateNonce28

/* WARNING: Control flow encountered bad instruction data */

uint GenerateNonce28(longlong d,byte *param_2)

{
  byte bVar1;
  byte in_AH;
  byte unaff_BL;
  undefined1 *unaff_RSI;
  undefined1 *unaff_retaddr;
  
                    /* .NET CLR Managed Code */
  if ((unaff_BL & (byte)d) == 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  *param_2 = *param_2 & in_AH;
  bVar1 = *param_2;
  *unaff_retaddr = *unaff_RSI;
  if (d == 1 || bVar1 != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ExpandMatrix33

/* WARNING: Control flow encountered bad instruction data */

uint ExpandMatrix33(void)

{
  uint in_EAX;
  byte unaff_BL;
  uint *unaff_RSI;
  byte *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *unaff_RDI = *unaff_RDI & unaff_BL;
  *unaff_RSI = *unaff_RSI ^ in_EAX;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizeCipher49

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeCipher49(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: SynthesizeSalt67

/* WARNING: Control flow encountered bad instruction data */

uint SynthesizeSalt67(char *d)

{
  char cVar1;
  undefined4 in_EAX;
  undefined4 in_register_00000004;
  char in_CF;
  int iVar2;
  
                    /* .NET CLR Managed Code */
  cVar1 = ((char)in_EAX + 's') - in_CF;
  iVar2 = CONCAT31((int3)((uint)in_EAX >> 8),cVar1);
  *(int *)CONCAT44(in_register_00000004,iVar2) =
       *(int *)CONCAT44(in_register_00000004,iVar2) - iVar2;
  *d = *d + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MixDigest77

/* WARNING: Control flow encountered bad instruction data */

uint MixDigest77(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: ApplyConfuse71

/* WARNING: Control flow encountered bad instruction data */

uint ApplyConfuse71(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}


// Function: DispatchNonce77

/* WARNING: Control flow encountered bad instruction data */

uint DispatchNonce77(undefined8 d,longlong param_2)

{
                    /* .NET CLR Managed Code */
  *(byte *)(param_2 + 0xa953cdc) = *(byte *)(param_2 + 0xa953cdc) & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureField5

/* WARNING: Control flow encountered bad instruction data */

uint MeasureField5(undefined8 d,undefined8 param_2,longlong *param_3)

{
  byte *pbVar1;
  int *piVar2;
  int iVar3;
  undefined4 in_EAX;
  undefined3 uVar4;
  undefined4 in_register_00000004;
  longlong unaff_RBP;
  byte *unaff_RSI;
  longlong in_FS_OFFSET;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RBP + 0x3c);
  *pbVar1 = *pbVar1 & (byte)((ulonglong)d >> 8);
  uVar4 = (undefined3)((uint)in_EAX >> 8);
  if (*pbVar1 == 0) {
    *param_3 = *param_3 + CONCAT44(in_register_00000004,CONCAT31(uVar4,(byte)in_EAX | *unaff_RSI));
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  iVar3 = CONCAT31(uVar4,(byte)in_EAX | *unaff_RSI);
  piVar2 = (int *)(in_FS_OFFSET + CONCAT44(in_register_00000004,iVar3));
  *piVar2 = *piVar2 + iVar3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateRing2

/* WARNING: Control flow encountered bad instruction data */

uint RotateRing2(undefined8 param_1,undefined2 param_2)

{
  char in_AL;
  byte unaff_BH;
  longlong unaff_RBP;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI & unaff_BH;
  out(*(undefined4 *)unaff_RSI,param_2);
  *(char *)(unaff_RBP + 1) = *(char *)(unaff_RBP + 1) - (in_AL + -3);
  unaff_RSI[4] = unaff_RSI[4] + in_AL + -3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ProcessRing73

/* WARNING: Control flow encountered bad instruction data */

uint ProcessRing73(undefined4 param_1,undefined4 *param_2,int param_3)

{
  code *pcVar1;
  byte bVar2;
  undefined8 uVar3;
  byte unaff_BH;
  byte *unaff_RSI;
  undefined7 uVar4;
  
                    /* .NET CLR Managed Code */
  if ((char)(unaff_BH & (byte)param_2) < '\0') {
    LOCK();
    *param_2 = param_1;
    UNLOCK();
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  pcVar1 = (code *)swi(0x5a);
  uVar3 = (*pcVar1)();
  uVar4 = (undefined7)((ulonglong)uVar3 >> 8);
  bVar2 = (byte)uVar3 | *unaff_RSI;
  *(int *)CONCAT71(uVar4,bVar2) = *(int *)CONCAT71(uVar4,bVar2) + param_3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: TransformGalois70

/* WARNING: Control flow encountered bad instruction data */

uint TransformGalois70(undefined8 param_1,undefined2 param_2)

{
  undefined4 uVar1;
  undefined4 *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  uVar1 = in(param_2);
  *unaff_RDI = uVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: CorrelateCipher73

/* WARNING: Control flow encountered bad instruction data */

uint CorrelateCipher73(void)

{
  byte in_AL;
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + 0xa9bc688) = *(byte *)(unaff_RDI + 0xa9bc688) & in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ComputeSqueeze11

/* WARNING: Control flow encountered bad instruction data */

uint ComputeSqueeze11(undefined8 param_1,byte param_2,longlong *param_3)

{
  byte *unaff_RBX;
  undefined4 *unaff_RSI;
  undefined4 *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *unaff_RBX = *unaff_RBX & param_2;
  *unaff_RDI = *unaff_RSI;
  *param_3 = *param_3 + (longlong)param_3;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FinalizeLattice5

/* WARNING: Control flow encountered bad instruction data */

uint FinalizeLattice5(undefined8 d)

{
  longlong unaff_RDI;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RDI + 0xaa0d5d7) = *(byte *)(unaff_RDI + 0xaa0d5d7) & (byte)((ulonglong)d >> 8);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: ReduceBlock97

/* WARNING: Control flow encountered bad instruction data */

uint ReduceBlock97(void)

{
  uint in_EAX;
  longlong unaff_RBX;
  byte *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  *unaff_RSI = *unaff_RSI & (byte)(in_EAX >> 8);
  *(char *)(unaff_RBX + 1) = *(char *)(unaff_RBX + 1) - (char)((in_EAX ^ 0x2060a5a) >> 8);
  *unaff_RSI = *unaff_RSI + (char)(in_EAX ^ 0x2060a5a);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: RotateAbsorb26

/* WARNING: Control flow encountered bad instruction data */

uint RotateAbsorb26(undefined8 param_1,undefined2 param_2)

{
  byte *pbVar1;
  byte bVar2;
  undefined4 uVar3;
  byte in_AL;
  longlong unaff_RBP;
  undefined4 *unaff_RDI;
  
                    /* .NET CLR Managed Code */
  pbVar1 = (byte *)(unaff_RBP + 0x70);
  *pbVar1 = *pbVar1 & in_AL;
  bVar2 = *pbVar1;
  uVar3 = in(param_2);
  *unaff_RDI = uVar3;
  if ((POPCOUNT(bVar2) & 1U) != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(void)

{
  char cVar1;
  char *in_RAX;
  longlong unaff_RBP;
  undefined8 unaff_RDI;
  char *pcVar2;
  
                    /* .NET CLR Managed Code */
  *(byte *)(unaff_RBP + -0x33) = *(byte *)(unaff_RBP + -0x33) & (byte)in_RAX;
  *in_RAX = *in_RAX + (byte)in_RAX;
  cVar1 = in(0x80fa);
  pcVar2 = (char *)CONCAT71((int7)((ulonglong)unaff_RDI >> 8),cVar1);
  *pcVar2 = *pcVar2 + cVar1;
  *pcVar2 = *pcVar2 + cVar1;
  pcVar2[0x40000ca] = pcVar2[0x40000ca] + cVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: DecodeKey

/* WARNING: Control flow encountered bad instruction data */

char * DecodeKey(undefined8 e)

{
  char in_AL;
  char cVar1;
  undefined7 uVar2;
  longlong unaff_RSI;
  
  uVar2 = (undefined7)((ulonglong)e >> 8);
                    /* .NET CLR Managed Code */
  cVar1 = (char)e + *(char *)(unaff_RSI + 0x3a8d69);
  *(char *)CONCAT71(uVar2,cVar1) = *(char *)CONCAT71(uVar2,cVar1) + in_AL;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: TryParseHex8

/* WARNING: Control flow encountered bad instruction data */

bool TryParseHex8(undefined8 s,int v)

{
  byte bVar1;
  uint uVar2;
  byte *in_RAX;
  int *unaff_RSI;
  
                    /* .NET CLR Managed Code */
  bVar1 = *in_RAX;
  *(char *)(ulonglong)(uint)(v + *unaff_RSI) = *(char *)(ulonglong)(uint)(v + *unaff_RSI) + (char)s;
  uVar2 = (int)CONCAT71((int7)((ulonglong)in_RAX >> 8),
                        (char)in_RAX - CARRY1((byte)((ulonglong)s >> 8),bVar1)) + 0xd390fdf7;
  *(char *)(ulonglong)uVar2 = *(char *)(ulonglong)uVar2 + (char)uVar2;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: MeasureL1DWarmup

/* WARNING: Control flow encountered bad instruction data */

byte MeasureL1DWarmup(undefined8 param_1,longlong param_2)

{
  char *pcVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  byte *in_RAX;
  char cVar5;
  byte bVar6;
  undefined6 uVar7;
  byte *unaff_RBX;
  longlong unaff_RBP;
  longlong unaff_RSI;
  int unaff_EDI;
  bool in_ZF;
  char in_SF;
  char in_OF;
  
  cVar5 = (char)param_1;
  bVar6 = (byte)((ulonglong)param_1 >> 8);
  uVar7 = (undefined6)((ulonglong)param_1 >> 0x10);
                    /* .NET CLR Managed Code */
  bVar3 = (byte)in_RAX;
  if (in_ZF || in_OF != in_SF) {
    bVar6 = bVar6 ^ *(byte *)(unaff_RBP + 0x1b002a17);
    *unaff_RBX = *unaff_RBX ^ bVar3;
    *(char *)(param_2 + 0x39000000) = *(char *)(param_2 + 0x39000000) + bVar6;
    bVar2 = *in_RAX;
    *in_RAX = *in_RAX + bVar3;
    *(int *)(unaff_RSI + -0x13) =
         *(int *)(unaff_RSI + -0x13) + unaff_EDI + (uint)CARRY1(bVar2,bVar3);
  }
  *in_RAX = *in_RAX + bVar3;
  pcVar1 = (char *)(CONCAT62(uVar7,CONCAT11(bVar6,cVar5)) + 0x7e0a0600 +
                   CONCAT71((int7)((ulonglong)in_RAX >> 8),bVar3 + 0x16));
  *pcVar1 = *pcVar1 - cVar5;
  uVar4 = in((short)param_2);
  *(char *)(ulonglong)uVar4 = *(char *)(ulonglong)uVar4 + (char)uVar4;
  pcVar1 = (char *)(CONCAT62(uVar7,CONCAT11(bVar6,cVar5)) + 0x60b0600 +
                   (ulonglong)CONCAT31((int3)(uVar4 >> 8),(char)uVar4 + '\x1a'));
  *pcVar1 = *pcVar1 - cVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: .cctor

/* WARNING: Control flow encountered bad instruction data */

void _cctor(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
                    /* .NET CLR Managed Code */
  halt_baddata();
}

