
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00104fc0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00104fc0)();
  }
  return;
}


// Function: FUN_00101040

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_00101040(int param_1,undefined8 *param_2)

{
  byte *pbVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  undefined8 uVar7;
  long lVar8;
  long lVar9;
  byte *pbVar10;
  ulong uVar11;
  byte bVar12;
  uint uVar13;
  byte *pbVar14;
  ulong uVar15;
  int iVar16;
  ulong uVar17;
  ulong uVar18;
  uint *puVar19;
  long in_FS_OFFSET;
  byte bVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  undefined1 auVar24 [16];
  undefined8 uStack_5d8;
  uint local_5d0;
  uint local_5cc;
  uint local_5c8;
  uint local_5c4;
  uint local_5c0;
  uint local_5bc;
  uint local_5b8;
  uint local_5b4;
  uint local_5b0;
  uint local_5ac;
  byte *local_5a8;
  undefined8 *local_5a0;
  uint local_58c;
  long local_588;
  long local_580;
  long local_578;
  long local_570;
  uint local_568 [4];
  uint local_558;
  uint local_554;
  uint local_550;
  uint local_548 [4];
  uint local_538;
  uint uStack_534;
  uint uStack_530;
  uint uStack_52c;
  uint auStack_50c [25];
  ulong local_4a8;
  ulong uStack_4a0;
  ulong local_498;
  ulong uStack_490;
  undefined8 local_488;
  undefined4 local_480;
  int local_47c;
  int local_478;
  ulong local_470;
  byte abStack_49 [9];
  long local_40;
  
  bVar20 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  (*(code *)PTR_puts_00104f78)("=== TBA-2 :: FINAL BROADCAST ===");
  (*(code *)PTR_puts_00104f78)("Only one signal is true.");
  if (param_1 == 2) {
    lVar8 = (*(code *)PTR_fopen_00104fd8)("/proc/self/status",&DAT_001030f6);
    pbVar14 = (byte *)&local_488;
    if (lVar8 == 0) {
LAB_0010114d:
      iVar4 = (*(code *)PTR_clock_gettime_00104f88)(1,&local_588);
      if (iVar4 != 0) goto LAB_00101dfa;
      local_58c = 0;
      uVar5 = 0;
      do {
        local_58c = local_58c ^ uVar5;
        uVar5 = uVar5 + 0x9e3779b9;
        local_58c = local_58c << 7 | local_58c >> 0x19;
      } while (uVar5 != 0xf173a140);
      iVar4 = (*(code *)PTR_clock_gettime_00104f88)(1,&local_578);
      if (((iVar4 != 0) ||
          (450000000 <
           (ulong)((local_578 * 1000000000 + local_570) - (local_588 * 1000000000 + local_580)))) ||
         (local_58c == 0xffffffff)) goto LAB_00101dfa;
      uVar5 = 0;
    }
    else {
      do {
        lVar9 = (*(code *)PTR_fgets_00104fb0)(pbVar14,0x100,lVar8);
        if (lVar9 == 0) goto LAB_0010114d;
      } while ((local_488 != 0x6950726563617254) || ((short)local_480 != 0x3a64));
      iVar4 = (*(code *)PTR___isoc23_strtol_00104fc8)((long)&local_480 + 2,0,10);
      (*(code *)PTR_fclose_00104f90)(lVar8);
      if (iVar4 == 0) goto LAB_0010114d;
LAB_00101dfa:
      uVar5 = 0x13579bdf;
    }
    lVar8 = (*(code *)PTR_fopen_00104fd8)("challenge_data.bin");
    if (lVar8 == 0) {
LAB_00101de3:
      uVar18 = 0;
LAB_00101de5:
      uVar5 = uVar5 ^ 0x2468ace0;
      iVar4 = 0;
      local_5a8 = (byte *)0x0;
    }
    else {
      lVar9 = (*(code *)PTR_fread_00104f80)(pbVar14,1,0x40,lVar8);
      if (((lVar9 != 0x40) || (local_488 != 0x4154414432414254)) ||
         ((local_47c != 0x600 || local_480 != 1 ||
          ((local_478 != 0x34 ||
           (local_5a8 = (byte *)(*(code *)PTR_malloc_00104fd0)(0x13800), local_5a8 == (byte *)0x0)))
          ))) {
LAB_00101dda:
        (*(code *)PTR_fclose_00104f90)(lVar8);
        goto LAB_00101de3;
      }
      lVar9 = (*(code *)PTR_fread_00104f80)(local_5a8,1,0x13800,lVar8);
      if (lVar9 != 0x13800) {
        (*(code *)PTR_free_00104f60)(local_5a8);
        goto LAB_00101dda;
      }
      uVar18 = 0xcbf29ce484222325;
      (*(code *)PTR_fclose_00104f90)(lVar8);
      pbVar10 = local_5a8;
      do {
        bVar12 = *pbVar10;
        pbVar10 = pbVar10 + 1;
        uVar18 = (uVar18 ^ bVar12) * 0x100000001b3;
      } while (pbVar10 != local_5a8 + 0x13800);
      if ((local_470 != uVar18) || (local_470 != 0x98ba2227b5b10bee)) {
        (*(code *)PTR_free_00104f60)(local_5a8);
        goto LAB_00101de5;
      }
      uVar18 = 0x98ba2227b5b10bee;
      iVar4 = 0x600;
    }
    iVar16 = -0x59;
    lVar8 = 0;
    pbVar10 = pbVar14;
    do {
      pbVar1 = &DAT_001031e0 + lVar8;
      bVar12 = (byte)iVar16;
      iVar16 = (byte)(bVar12 << 1 | (char)bVar12 < '\0') + 0x3d + (int)lVar8;
      lVar8 = lVar8 + 1;
      *pbVar10 = *pbVar1 ^ bVar12;
      pbVar10 = pbVar10 + 1;
    } while (lVar8 != 0x43f);
    uVar17 = 0xcbf29ce484222325;
    do {
      bVar12 = *pbVar14;
      pbVar14 = pbVar14 + 1;
      uVar11 = bVar12 ^ uVar17;
      uVar17 = uVar11 * 0x100000001b3;
    } while (pbVar14 != abStack_49);
    if (uVar11 != 0xb564c57e34604cfa) {
      uVar5 = uVar5 ^ 0x55aa11ee;
    }
    uVar17 = 0;
    puVar19 = local_548;
    for (lVar8 = 0x10; lVar8 != 0; lVar8 = lVar8 + -1) {
      *puVar19 = 0;
      puVar19 = puVar19 + (ulong)bVar20 * -2 + 1;
    }
    puVar19 = local_568;
    for (lVar8 = 8; lVar8 != 0; lVar8 = lVar8 + -1) {
      *puVar19 = 0;
      puVar19 = puVar19 + (ulong)bVar20 * -2 + 1;
    }
    uVar11 = 0;
    do {
      switch(*(char *)((long)&local_488 + uVar11)) {
      default:
        if (*(char *)((long)&local_488 + uVar11) != '\v') goto LAB_001016a0;
        goto LAB_0010166f;
      case '\x01':
        uVar15 = uVar11 + 6;
        if (0x43f < uVar15) goto LAB_001016a0;
        local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] =
             *(uint *)((long)&local_488 + uVar11 + 2);
        break;
      case '\x02':
        uVar15 = uVar11 + 6;
        if (0x43f < uVar15) goto LAB_001016a0;
        local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] =
             local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] +
             *(int *)((long)&local_488 + uVar11 + 2);
        break;
      case '\x03':
        uVar15 = uVar11 + 6;
        if (0x43f < uVar15) goto LAB_001016a0;
        local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] =
             local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] ^
             *(uint *)((long)&local_488 + uVar11 + 2);
        break;
      case '\x04':
        uVar15 = uVar11 + 6;
        if (0x43f < uVar15) goto LAB_001016a0;
        uVar6 = *(byte *)((long)&local_488 + uVar11 + 1) & 0xf;
        local_548[uVar6] = *(int *)((long)&local_488 + uVar11 + 2) * local_548[uVar6];
        break;
      case '\x05':
        uVar15 = uVar11 + 3;
        if (0x43f < uVar15) goto LAB_001016a0;
        puVar19 = local_548 + (*(byte *)((long)&local_488 + uVar11 + 1) & 0xf);
        bVar20 = *(byte *)((long)&local_488 + uVar11 + 2) & 0x1f;
        *puVar19 = *puVar19 << bVar20 | *puVar19 >> 0x20 - bVar20;
        break;
      case '\x06':
        uVar15 = uVar11 + 3;
        if (0x43f < uVar15) goto LAB_001016a0;
        local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] =
             local_548[*(byte *)((long)&local_488 + uVar11 + 2) & 0xf];
        break;
      case '\b':
        uVar15 = uVar11 + 6;
        if ((0x43f < uVar15) || (uVar6 = *(uint *)((long)&local_488 + uVar11 + 2), uVar6 == 0))
        goto LAB_001016a0;
        uVar13 = *(byte *)((long)&local_488 + uVar11 + 1) & 0xf;
        local_548[uVar13] = local_548[uVar13] % uVar6;
        break;
      case '\t':
        uVar15 = uVar11 + 2;
        if ((uVar15 == 0x440) || (0x17 < (uint)uVar17)) goto LAB_001016a0;
        auStack_50c[uVar17 + 1] = local_548[*(byte *)((long)&local_488 + uVar11 + 1) & 0xf] % 0x600;
        uVar17 = (ulong)((uint)uVar17 + 1);
        break;
      case '\n':
        uVar15 = uVar11 + 3;
        if (0x43f < uVar15) goto LAB_001016a0;
        bVar20 = *(byte *)((long)&local_488 + uVar11 + 1);
        if (bVar20 < 8) {
          local_568[bVar20] = local_548[*(byte *)((long)&local_488 + uVar11 + 2) & 0xf];
        }
      }
      uVar11 = uVar15;
    } while (uVar15 != 0x43f);
LAB_0010166f:
    if ((int)uVar17 != 0x18) {
LAB_001016a0:
      uVar5 = uVar5 ^ 0xdeadc0de;
    }
    if ((iVar4 != 0x600) || (local_5a8 == (byte *)0x0)) {
      FUN_00101f60(param_2[1]);
      (*(code *)PTR_free_00104f60)(local_5a8);
      uVar7 = 0;
      goto LAB_001010a9;
    }
    uVar6 = (uint)uVar18;
    auVar24._4_4_ = uVar5;
    auVar24._0_4_ = uVar5;
    auVar24._8_4_ = uVar5;
    auVar24._12_4_ = uVar5;
    uVar23 = (uint)(uVar18 >> 0x20);
    local_5d0 = local_558;
    uVar13 = ~_DAT_00103620 & uVar6 | uVar23 & _DAT_00103620;
    uVar21 = ~_UNK_00103624 & uVar6 | uVar23 & _UNK_00103624;
    uVar22 = ~_UNK_00103628 & uVar6 | uVar23 & _UNK_00103628;
    uVar6 = ~_UNK_0010362c & uVar6 | uVar23 & _UNK_0010362c;
    uVar17 = auVar24._8_8_;
    local_5ac = local_550;
    iVar16 = 0x17156075;
    iVar4 = -0x255992ed;
    uVar18 = 1;
    local_5cc = (uint)((ulong)uVar5 * (_DAT_00103630 & 0xffffffff)) ^ CRYPT_BLAKE2_IV._0_4_ ^ uVar13
    ;
    local_5c4 = (uint)((_DAT_00103630 >> 0x20) * (ulong)uVar5) ^ CRYPT_BLAKE2_IV._4_4_ ^ uVar21;
    local_5c0 = (uint)((uVar17 & 0xffffffff) * (_UNK_00103638 & 0xffffffff)) ^
                CRYPT_BLAKE2_IV._8_4_ ^ uVar22;
    local_5c8 = (uint)((_UNK_00103638 >> 0x20) * (uVar17 >> 0x20)) ^ CRYPT_BLAKE2_IV._12_4_ ^ uVar6;
    local_5bc = uVar13 ^ CRYPT_BLAKE2_IV._16_4_ ^
                (uint)((ulong)uVar5 * (_DAT_00103660 & 0xffffffff));
    local_5b8 = uVar21 ^ CRYPT_BLAKE2_IV._20_4_ ^ (uint)((ulong)uVar5 * (_DAT_00103660 >> 0x20));
    local_5b4 = uVar22 ^ CRYPT_BLAKE2_IV._24_4_ ^
                (uint)((uVar17 & 0xffffffff) * (_UNK_00103668 & 0xffffffff));
    local_5b0 = uVar6 ^ CRYPT_BLAKE2_IV._28_4_ ^ (uint)((uVar17 >> 0x20) * (_UNK_00103668 >> 0x20));
    uVar5 = local_5d0;
    uVar6 = local_5ac;
    do {
      local_5ac = uVar6;
      local_5d0 = uVar5;
      uVar5 = local_554;
      uVar6 = auStack_50c[uVar18] % 0x600;
      iVar2 = *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 4);
      iVar3 = (int)uVar18;
      local_5cc = *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 8) + iVar2 + iVar4 + local_568[0] ^
                  local_5cc;
      uVar13 = (iVar3 - 1U) / 0x11;
      bVar20 = ((char)(iVar3 - 1U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      local_5cc = (local_5cc << bVar20 | local_5cc >> 0x20 - bVar20) + 0x7f4a7c15;
      uVar17 = (uVar18 & 0xffffffff) / 0x11;
      local_5c4 = iVar3 * 0x78dde6c4 + local_568[1] + iVar2 +
                  *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0xc) ^ local_5c4;
      bVar20 = ((char)uVar18 - ((char)uVar17 + (char)((int)uVar17 << 4))) + 3U & 0x1f;
      local_5c4 = (local_5c4 << bVar20 | local_5c4 >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5c0 = iVar16 + local_568[2] + iVar2 + *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x10) ^
                  local_5c0;
      uVar13 = (iVar3 + 1U) / 0x11;
      bVar20 = ((char)(iVar3 + 1U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      local_5c0 = (local_5c0 << bVar20 | local_5c0 >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5c8 = iVar4 * 2 + local_568[3] + iVar2 +
                  *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x14) ^ local_5c8;
      uVar13 = (iVar3 + 2U) / 0x11;
      bVar20 = ((char)(iVar3 + 2U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      local_5c8 = (local_5c8 << bVar20 | local_5c8 >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5bc = iVar3 * 0x538453d7 + local_5d0 + iVar2 +
                  *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x18) ^ local_5bc;
      uVar13 = (iVar3 + 3U) / 0x11;
      bVar20 = ((char)(iVar3 + 3U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      local_5bc = (local_5bc << bVar20 | local_5bc >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5b8 = iVar3 * -0xe443278 + uVar5 + iVar2 +
                  *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x1c) ^ local_5b8;
      uVar13 = (iVar3 + 4U) / 0x11;
      bVar20 = ((char)(iVar3 + 4U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      local_5b8 = (local_5b8 << bVar20 | local_5b8 >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5b4 = iVar4 * 3 + local_5ac + iVar2 + *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x20) ^
                  local_5b4;
      uVar13 = (iVar3 + 5U) / 0x11;
      bVar20 = ((char)(iVar3 + 5U) - ((char)uVar13 + (char)(uVar13 << 4))) + 3U & 0x1f;
      uVar13 = iVar3 + 6;
      local_5b4 = (local_5b4 << bVar20 | local_5b4 >> 0x20 - bVar20) + 0x7f4a7c15;
      local_5b0 = iVar2 + *(int *)(local_5a8 + (ulong)uVar6 * 0x34 + 0x24) + iVar16 * 2 +
                  local_568[uVar13 & 7] ^ local_5b0;
      bVar20 = ((char)uVar13 - ((char)(uVar13 / 0x11) + (char)(uVar13 / 0x11 << 4))) + 3U & 0x1f;
      uVar18 = uVar18 + 1;
      iVar4 = iVar4 + -0x255992ed;
      local_5b0 = (local_5b0 << bVar20 | local_5b0 >> 0x20 - bVar20) + 0x7f4a7c15;
      iVar16 = iVar16 + 0x17156075;
      local_568[0] = local_568[1];
      local_568[1] = local_568[2];
      local_568[2] = local_568[3];
      local_568[3] = local_5d0;
      local_554 = local_5ac;
      uVar6 = local_568[uVar13 & 7];
    } while (uVar18 != 0x19);
    uVar5 = 0xabc98388;
    local_548[0] = local_5cc;
    local_548[3] = local_5c8;
    local_548[1] = local_5c4;
    uStack_534 = local_5b8;
    uStack_530 = local_5b4;
    uStack_52c = local_5b0;
    iVar4 = 5;
    local_548[2] = local_5c0;
    local_538 = local_5bc;
    do {
      iVar16 = iVar4 + 1;
      bVar12 = (byte)iVar4;
      local_548[0] = (local_548[1] << (bVar12 & 0x1f) | local_548[1] >> 0x20 - (bVar12 & 0x1f)) ^
                     uVar5 ^ local_548[0];
      uVar6 = (local_548[0] >> 0x10 ^ local_548[0]) * 0x7feb352d;
      local_548[0] = (uVar6 >> 0xf ^ uVar6) * -0x7b935975;
      local_548[0] = local_548[0] >> 0x10 ^ local_548[0];
      bVar20 = (byte)iVar16 & 0x1f;
      uVar6 = (local_548[2] << bVar20 | local_548[2] >> 0x20 - bVar20) ^
              local_548[1] ^ uVar5 + 0x101;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      local_548[1] = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      local_548[1] = local_548[1] ^ local_548[1] >> 0x10;
      bVar20 = bVar12 + 2 & 0x1f;
      uVar6 = (local_548[3] << bVar20 | local_548[3] >> 0x20 - bVar20) ^
              local_548[2] ^ uVar5 + 0x202;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      local_548[2] = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      local_548[2] = local_548[2] ^ local_548[2] >> 0x10;
      bVar20 = bVar12 + 3 & 0x1f;
      uVar6 = (local_538 << bVar20 | local_538 >> 0x20 - bVar20) ^ local_548[3] ^ uVar5 + 0x303;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      local_548[3] = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      local_548[3] = local_548[3] ^ local_548[3] >> 0x10;
      bVar20 = bVar12 + 4 & 0x1f;
      uVar6 = (uStack_534 << bVar20 | uStack_534 >> 0x20 - bVar20) ^ local_538 ^ uVar5 + 0x404;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      local_538 = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      local_538 = local_538 ^ local_538 >> 0x10;
      bVar20 = bVar12 + 5 & 0x1f;
      uVar6 = (uStack_530 << bVar20 | uStack_530 >> 0x20 - bVar20) ^ uStack_534 ^ uVar5 + 0x505;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      uStack_534 = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      uStack_534 = uStack_534 ^ uStack_534 >> 0x10;
      bVar20 = bVar12 + 6 & 0x1f;
      uVar6 = (uStack_52c << bVar20 | uStack_52c >> 0x20 - bVar20) ^ uStack_530 ^ uVar5 + 0x606;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      uStack_530 = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      uStack_530 = uStack_530 ^ uStack_530 >> 0x10;
      uVar6 = uVar5 + 0x707;
      uVar5 = uVar5 + 0x1337;
      bVar20 = bVar12 + 7 & 0x1f;
      uVar6 = (local_548[0] << bVar20 | local_548[0] >> 0x20 - bVar20) ^ uStack_52c ^ uVar6;
      uVar6 = (uVar6 >> 0x10 ^ uVar6) * 0x7feb352d;
      uStack_52c = (uVar6 ^ uVar6 >> 0xf) * -0x7b935975;
      uStack_52c = uStack_52c ^ uStack_52c >> 0x10;
      iVar4 = iVar16;
    } while (iVar16 != 0xb);
    local_4a8 = CONCAT44(local_548[1],local_548[0]);
    uStack_4a0 = CONCAT44(local_548[3],local_548[2]);
    local_498 = CONCAT44(uStack_534,local_538);
    uStack_490 = CONCAT44(uStack_52c,uStack_530);
    local_5a0 = param_2;
    lVar8 = (*(code *)PTR_calloc_00104fb8)(0x4b);
    if (lVar8 != 0) {
      bVar20 = 0x13;
      lVar9 = 0;
      uVar18 = uStack_4a0 ^ uStack_490 ^ 0x9e3779b97f4a7c15;
      uVar17 = local_4a8 ^ local_498;
      do {
        uVar11 = uVar18;
        uVar17 = uVar17 << 0x17 ^ uVar17;
        uVar18 = uVar11 >> 0x1a ^ uVar11 ^ uVar17 ^ uVar17 >> 0x11;
        bVar12 = (&DAT_00103180)[lVar9] ^ bVar20;
        bVar20 = bVar20 + 0x25;
        *(byte *)(lVar8 + lVar9) =
             bVar12 ^ (byte)(uVar11 + uVar18 >> (sbyte)(((uint)lVar9 & 7) << 3));
        lVar9 = lVar9 + 1;
        uVar17 = uVar11;
      } while (lVar9 != 0x4a);
      uVar7 = param_2[1];
      lVar9 = (*(code *)PTR_strlen_00104f98)(uVar7);
      if ((lVar9 == 0x4a) && (iVar4 = (*(code *)PTR_memcmp_00104fa8)(uVar7,lVar8,0x4a), iVar4 == 0))
      {
        (*(code *)PTR_puts_00104f78)("[broadcast] channel stabilized");
        (*(code *)PTR_puts_00104f78)(param_2[1]);
      }
      else {
        FUN_00101f60(uVar7);
      }
      (*(code *)PTR_free_00104f60)(lVar8);
      (*(code *)PTR_free_00104f60)(local_5a8);
      uVar7 = 0;
      goto LAB_001010a9;
    }
    (*(code *)PTR_free_00104f60)(local_5a8);
  }
  else {
    (*(code *)PTR___fprintf_chk_00104fe0)(stderr,1,"Usage: %s <candidate_flag>\n",*param_2);
  }
  uVar7 = 1;
LAB_001010a9:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar7;
  }
  auVar24 = (*(code *)PTR___stack_chk_fail_00104fa0)();
  uVar7 = uStack_5d8;
  uStack_5d8 = auVar24._0_8_;
  (*(code *)PTR___libc_start_main_00104f68)
            (FUN_00101040,uVar7,&local_5d0,0,0,auVar24._8_8_,&uStack_5d8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104f68)
            (FUN_00101040,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101e80

/* WARNING: Removing unreachable block (ram,0x00101e93) */
/* WARNING: Removing unreachable block (ram,0x00101e9f) */

void FUN_00101e80(void)

{
  return;
}


// Function: FUN_00101eb0

/* WARNING: Removing unreachable block (ram,0x00101ed4) */
/* WARNING: Removing unreachable block (ram,0x00101ee0) */

void FUN_00101eb0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00105028 == '\0') {
    if (PTR___cxa_finalize_00104ff0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00104ff0)(PTR_LOOP_00105008);
    }
    FUN_00101e80();
    DAT_00105028 = 1;
    return;
  }
  return;
}


// Function: FUN_00101f60

void FUN_00101f60(byte *param_1)

{
  byte bVar1;
  undefined1 auVar2 [16];
  long lVar3;
  byte *pbVar4;
  ulong uVar5;
  
  lVar3 = (*(code *)PTR_strlen_00104f98)();
  if (lVar3 == 0) {
    uVar5 = 0xcbf29ce484222325;
  }
  else {
    uVar5 = 0xcbf29ce484222325;
    pbVar4 = param_1 + lVar3;
    do {
      bVar1 = *param_1;
      param_1 = param_1 + 1;
      uVar5 = (uVar5 ^ bVar1) * 0x100000001b3;
    } while (pbVar4 != param_1);
  }
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar5;
  (*(code *)PTR_puts_00104f78)
            ((&PTR_s_kashiCTF_TBA2_false_broadcast_A__00104d80)
             [uVar5 - ((SUB168(ZEXT816(0xaaaaaaaaaaaaaaab) * auVar2,8) & 0xfffffffffffffffe) +
                      uVar5 / 3)]);
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

