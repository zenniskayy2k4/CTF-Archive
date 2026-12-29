
/* WARNING: Removing unreachable block (ram,0x001012d8) */
/* WARNING: Removing unreachable block (ram,0x00101302) */
/* WARNING: Removing unreachable block (ram,0x00101320) */
/* WARNING: Removing unreachable block (ram,0x00101339) */

void UndefinedFunction_001011c0(void)

{
  code cVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  code *pcVar5;
  long in_FS_OFFSET;
  undefined8 extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qb;
  undefined1 auVar6 [16];
  uint auStack_58 [4];
  ulong uStack_48;
  undefined8 uStack_40;
  
  uVar2 = 0xc0def1ab;
  uStack_40 = *(undefined8 *)(in_FS_OFFSET + 0x28);
  pcVar5 = FUN_00104340;
  do {
    cVar1 = *pcVar5;
    pcVar5 = pcVar5 + 1;
    uVar2 = ((byte)cVar1 ^ uVar2) * 0x5bd1e995;
    uVar2 = uVar2 >> 0xf ^ uVar2;
  } while (pcVar5 != (code *)&DAT_0010457e);
  iVar3 = FUN_00104370();
  auVar6._8_8_ = extraout_XMM0_Qb;
  auVar6._0_8_ = extraout_XMM0_Qa;
  lVar4 = 0;
  do {
    auStack_58[lVar4] = (&DAT_00107000)[lVar4] ^ uVar2 ^ (&DAT_00107010)[(int)lVar4];
    lVar4 = lVar4 + 1;
  } while (lVar4 != 4);
  if (iVar3 != 0) {
    auStack_58[0] = auStack_58[0] ^ 0xdeadbeef;
  }
  auVar6 = pshuflw(auVar6,ZEXT216(0x5a5a),0);
  uStack_48 = auVar6._0_8_ ^ 0x2d3c0f1e69784b5a;
  sysconf(0x1e);
  syscall();
                    /* WARNING: Subroutine does not return */
  _exit(3);
}

// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00108fd0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00108fd0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00108ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00108fc0)
            (&LAB_001011c0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101370

/* WARNING: Removing unreachable block (ram,0x00101383) */
/* WARNING: Removing unreachable block (ram,0x0010138f) */

void FUN_00101370(void)

{
  return;
}


// Function: FUN_001013a0

/* WARNING: Removing unreachable block (ram,0x001013c4) */
/* WARNING: Removing unreachable block (ram,0x001013d0) */

void FUN_001013a0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_001090e8 == '\0') {
    if (PTR___cxa_finalize_00108fe0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00108fe0)(PTR_LOOP_001090b0);
    }
    FUN_00101370();
    DAT_001090e8 = 1;
    return;
  }
  return;
}


// Function: FUN_00101570

void FUN_00101570(undefined8 *param_1,uint *param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  long lVar6;
  
  uVar1 = param_1[1];
  uVar2 = *param_1;
  *(undefined8 *)(param_2 + 2) = uVar1;
  *(undefined8 *)param_2 = uVar2;
  uVar3 = (uint)((ulong)uVar1 >> 0x20);
  iVar5 = 1;
  uVar4 = 0x10;
  uVar3 = (((uint)(byte)((ulong)uVar1 >> 0x38) << 8 | (ushort)((ulong)uVar1 >> 0x30) & 0xff) << 8 |
          uVar3 >> 8 & 0xff) << 8 | uVar3 & 0xff;
  while( true ) {
    for (; (uVar4 & 0xf) == 0; uVar4 = uVar4 + 4) {
      lVar6 = (long)iVar5;
      iVar5 = iVar5 + 1;
      uVar3 = CONCAT31(CONCAT21(CONCAT11(CRYPT_AES_Encryption_SBox[uVar3 & 0xff],
                                         CRYPT_AES_Encryption_SBox[uVar3 >> 0x18]),
                                CRYPT_AES_Encryption_SBox[uVar3 >> 0x10 & 0xff]),
                       CRYPT_AES_Encryption_SBox[uVar3 >> 8 & 0xff] ^ (&DAT_00107148)[lVar6]) ^
              *param_2;
      param_2[4] = uVar3;
      param_2 = param_2 + 1;
    }
    uVar4 = uVar4 + 4;
    uVar3 = uVar3 ^ *param_2;
    param_2[4] = uVar3;
    if (uVar4 == 0xb0) break;
    param_2 = param_2 + 1;
  }
  return;
}


// Function: FUN_00101680

void FUN_00101680(ulong *param_1,ulong *param_2,ulong *param_3)

{
  byte bVar1;
  uint6 uVar2;
  undefined2 uVar3;
  undefined8 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined6 uVar7;
  undefined8 uVar8;
  undefined1 uVar9;
  byte bVar10;
  byte *pbVar11;
  byte *pbVar12;
  byte bVar13;
  uint uVar14;
  uint uVar15;
  ulong *puVar16;
  uint uVar17;
  ulong uVar18;
  byte bVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  ulong uVar24;
  uint uVar25;
  int iVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  long in_FS_OFFSET;
  undefined8 local_58;
  undefined8 uStack_50;
  byte local_48 [8];
  long local_40;
  
  puVar16 = param_1 + 0x12;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = *param_2 ^ param_1[0x14];
  uStack_50 = param_2[1] ^ param_1[0x15];
  do {
    uVar18 = uStack_50;
    uVar24 = local_58;
    uVar5 = uStack_50._1_1_;
    uVar6 = uStack_50._5_1_;
    uStack_50._0_6_ = CONCAT15(uVar5,(undefined5)uStack_50);
    uVar7 = (undefined6)uStack_50;
    uStack_50._0_1_ = (undefined1)uVar18;
    uStack_50._0_2_ = CONCAT11(local_58._5_1_,(undefined1)uStack_50);
    uVar5 = local_58._1_1_;
    local_58._0_2_ = CONCAT11(uVar6,(byte)local_58);
    uVar3 = (undefined2)local_58;
    uVar4 = local_58;
    local_58._2_1_ = SUB81(uVar24,2);
    uVar6 = local_58._2_1_;
    local_58._0_5_ = (undefined5)uVar4;
    local_58._0_6_ = CONCAT15(uVar5,(undefined5)local_58);
    uStack_50._2_1_ = SUB81(uVar18,2);
    uVar5 = uStack_50._2_1_;
    uStack_50._0_3_ = CONCAT12(uVar6,(undefined2)uStack_50);
    local_58._6_1_ = SUB81(uVar24,6);
    uVar2 = (uint6)(undefined6)local_58 >> 0x18;
    local_58._0_3_ = CONCAT12(uVar5,uVar3);
    uStack_50._6_1_ = SUB81(uVar18,6);
    uVar5 = uStack_50._6_1_;
    uStack_50._7_1_ = SUB81(uVar18,7);
    uVar9 = uStack_50._7_1_;
    uStack_50._0_7_ =
         CONCAT16(local_58._6_1_,CONCAT33((int3)((uint6)uVar7 >> 0x18),(undefined3)uStack_50));
    uVar8 = uStack_50;
    local_58._7_1_ = SUB81(uVar24,7);
    uVar6 = local_58._7_1_;
    local_58._0_7_ = CONCAT16(uVar5,CONCAT33((int3)uVar2,(undefined3)local_58));
    uStack_50._3_1_ = SUB81(uVar18,3);
    local_58 = CONCAT17(uStack_50._3_1_,(undefined7)local_58);
    uVar4 = local_58;
    uStack_50._4_4_ = SUB84(uVar8,4);
    uStack_50._0_4_ = CONCAT13(uVar9,(undefined3)uStack_50);
    local_58._3_1_ = SUB81(uVar24,3);
    uVar5 = local_58._3_1_;
    local_58._4_4_ = SUB84(uVar4,4);
    local_58._0_4_ = CONCAT13(uVar6,(undefined3)local_58);
    uStack_50 = CONCAT17(uVar5,(undefined7)uStack_50);
    pbVar11 = (byte *)&local_58;
    do {
      pbVar12 = pbVar11 + 1;
      *pbVar11 = CRYPT_AES_Decryption_SBox_Inverse[*pbVar11];
      pbVar11 = pbVar12;
    } while (pbVar12 != local_48);
    local_58 = *puVar16 ^ local_58;
    uStack_50 = puVar16[1] ^ uStack_50;
    pbVar11 = (byte *)&local_58;
    do {
      bVar13 = *pbVar11;
      uVar17 = (uint)bVar13;
      bVar19 = pbVar11[1];
      uVar14 = (uint)bVar19;
      uVar25 = 0;
      iVar26 = 8;
      bVar1 = pbVar11[2];
      uVar15 = (uint)bVar1;
      bVar10 = pbVar11[3];
      uVar21 = (uint)bVar13;
      uVar24 = 0xe;
      uVar20 = uVar21;
      do {
        uVar25 = uVar25 ^ -((uint)uVar24 & 1) & uVar20;
        uVar20 = uVar20 * 2 ^ (byte)((char)uVar20 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar24 = uVar24 >> 1;
      } while (iVar26 != 0);
      uVar22 = (uint)bVar19;
      iVar26 = 8;
      uVar27 = 0;
      uVar24 = 0xb;
      uVar20 = uVar22;
      do {
        uVar27 = uVar27 ^ -((uint)uVar24 & 1) & uVar20;
        uVar20 = uVar20 * 2 ^ (byte)((char)uVar20 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar24 = uVar24 >> 1;
      } while (iVar26 != 0);
      uVar23 = (uint)bVar1;
      iVar26 = 8;
      uVar28 = 0;
      uVar24 = 0xd;
      uVar20 = uVar23;
      do {
        uVar28 = uVar28 ^ -((uint)uVar24 & 1) & uVar20;
        uVar20 = uVar20 * 2 ^ (byte)((char)uVar20 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar24 = uVar24 >> 1;
      } while (iVar26 != 0);
      uVar20 = (uint)bVar10;
      iVar26 = 8;
      uVar29 = 0;
      uVar24 = 9;
      do {
        uVar29 = uVar29 ^ -((uint)uVar24 & 1) & uVar20;
        uVar20 = uVar20 * 2 ^ (byte)((char)uVar20 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar24 = uVar24 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      *pbVar11 = (byte)uVar25 ^ (byte)uVar27 ^ (byte)uVar28 ^ (byte)uVar29;
      uVar24 = local_58;
      uVar20 = 0;
      uVar18 = 9;
      do {
        uVar20 = uVar20 ^ -((uint)uVar18 & 1) & uVar21;
        uVar21 = uVar21 * 2 ^ (byte)((char)uVar21 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      uVar21 = 0;
      uVar18 = 0xe;
      do {
        uVar21 = uVar21 ^ -((uint)uVar18 & 1) & uVar22;
        uVar22 = uVar22 * 2 ^ (byte)((char)uVar22 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      uVar25 = 0;
      uVar18 = 0xb;
      do {
        uVar25 = uVar25 ^ -((uint)uVar18 & 1) & uVar23;
        uVar23 = uVar23 * 2 ^ (byte)((char)uVar23 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      uVar27 = (uint)bVar10;
      iVar26 = 8;
      uVar23 = 0;
      uVar18 = 0xd;
      uVar22 = uVar27;
      do {
        uVar23 = uVar23 ^ -((uint)uVar18 & 1) & uVar22;
        uVar22 = uVar22 * 2 ^ (byte)((char)uVar22 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      uVar22 = (uint)bVar13;
      iVar26 = 8;
      pbVar11[1] = (byte)uVar20 ^ (byte)uVar21 ^ (byte)uVar25 ^ (byte)uVar23;
      uVar20 = 0;
      uVar18 = 0xd;
      do {
        uVar20 = uVar20 ^ -((uint)uVar18 & 1) & uVar22;
        uVar22 = uVar22 * 2 ^ (byte)((char)uVar22 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      uVar21 = (uint)bVar19;
      iVar26 = 8;
      uVar25 = 0;
      uVar18 = 9;
      do {
        uVar25 = uVar25 ^ -((uint)uVar18 & 1) & uVar21;
        uVar21 = uVar21 * 2 ^ (byte)((char)uVar21 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      uVar21 = (uint)bVar1;
      iVar26 = 8;
      uVar22 = 0;
      uVar18 = 0xe;
      do {
        uVar22 = uVar22 ^ -((uint)uVar18 & 1) & uVar21;
        uVar21 = uVar21 * 2 ^ (byte)((char)uVar21 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      uVar21 = 0;
      uVar18 = 0xb;
      do {
        uVar21 = uVar21 ^ -((uint)uVar18 & 1) & uVar27;
        uVar27 = uVar27 * 2 ^ (byte)((char)uVar27 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      uVar27 = 0;
      pbVar11[2] = (byte)uVar20 ^ (byte)uVar25 ^ (byte)uVar22 ^ (byte)uVar21;
      iVar26 = 8;
      uVar18 = 0xb;
      do {
        uVar27 = uVar27 ^ -((uint)uVar18 & 1) & uVar17;
        uVar17 = uVar17 * 2 ^ (byte)((char)uVar17 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      uVar20 = 0;
      uVar18 = 0xd;
      do {
        uVar20 = uVar20 ^ -((uint)uVar18 & 1) & uVar14;
        uVar14 = uVar14 * 2 ^ (byte)((char)uVar14 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      uVar14 = 0;
      uVar18 = 9;
      do {
        uVar14 = uVar14 ^ -((uint)uVar18 & 1) & uVar15;
        uVar15 = uVar15 * 2 ^ (byte)((char)uVar15 >> 7) & 0x1b;
        iVar26 = iVar26 + -1;
        uVar18 = uVar18 >> 1;
      } while (iVar26 != 0);
      iVar26 = 8;
      bVar19 = 0;
      bVar13 = 0xe;
      do {
        bVar19 = bVar19 ^ -(bVar13 & 1) & bVar10;
        bVar10 = bVar10 * '\x02' ^ (char)bVar10 >> 7 & 0x1bU;
        iVar26 = iVar26 + -1;
        bVar13 = bVar13 >> 1;
      } while (iVar26 != 0);
      pbVar12 = pbVar11 + 4;
      pbVar11[3] = (byte)uVar14 ^ (byte)uVar27 ^ (byte)uVar20 ^ bVar19;
      uVar18 = uStack_50;
      pbVar11 = pbVar12;
    } while (pbVar12 != local_48);
    puVar16 = puVar16 + -2;
  } while (puVar16 != param_1);
  uVar5 = uStack_50._1_1_;
  uVar6 = uStack_50._5_1_;
  uStack_50._0_6_ = CONCAT15(uVar5,(undefined5)uStack_50);
  uVar7 = (undefined6)uStack_50;
  uStack_50._0_1_ = (undefined1)uVar18;
  uStack_50._0_2_ = CONCAT11(local_58._5_1_,(undefined1)uStack_50);
  uVar5 = local_58._1_1_;
  local_58._0_2_ = CONCAT11(uVar6,(byte)local_58);
  uVar3 = (undefined2)local_58;
  uVar4 = local_58;
  local_58._2_1_ = SUB81(uVar24,2);
  uVar6 = local_58._2_1_;
  local_58._0_5_ = (undefined5)uVar4;
  local_58._0_6_ = CONCAT15(uVar5,(undefined5)local_58);
  uStack_50._2_1_ = SUB81(uVar18,2);
  uVar5 = uStack_50._2_1_;
  uStack_50._0_3_ = CONCAT12(uVar6,(undefined2)uStack_50);
  local_58._6_1_ = SUB81(uVar24,6);
  uVar2 = (uint6)(undefined6)local_58 >> 0x18;
  local_58._0_3_ = CONCAT12(uVar5,uVar3);
  uStack_50._6_1_ = SUB81(uVar18,6);
  uVar5 = uStack_50._6_1_;
  uStack_50._7_1_ = SUB81(uVar18,7);
  uVar9 = uStack_50._7_1_;
  uStack_50._0_7_ =
       CONCAT16(local_58._6_1_,CONCAT33((int3)((uint6)uVar7 >> 0x18),(undefined3)uStack_50));
  uVar8 = uStack_50;
  local_58._7_1_ = SUB81(uVar24,7);
  uVar6 = local_58._7_1_;
  local_58._0_7_ = CONCAT16(uVar5,CONCAT33((int3)uVar2,(undefined3)local_58));
  uStack_50._3_1_ = SUB81(uVar18,3);
  local_58 = CONCAT17(uStack_50._3_1_,(undefined7)local_58);
  uVar4 = local_58;
  uStack_50._4_4_ = SUB84(uVar8,4);
  uStack_50._0_4_ = CONCAT13(uVar9,(undefined3)uStack_50);
  local_58._3_1_ = SUB81(uVar24,3);
  uVar5 = local_58._3_1_;
  local_58._4_4_ = SUB84(uVar4,4);
  local_58._0_4_ = CONCAT13(uVar6,(undefined3)local_58);
  uStack_50 = CONCAT17(uVar5,(undefined7)uStack_50);
  pbVar11 = (byte *)&local_58;
  do {
    pbVar12 = pbVar11 + 1;
    *pbVar11 = CRYPT_AES_Decryption_SBox_Inverse[*pbVar11];
    pbVar11 = pbVar12;
  } while (local_48 != pbVar12);
  uVar24 = param_1[1];
  *param_3 = *param_1 ^ local_58;
  param_3[1] = uVar24 ^ uStack_50;
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00101f10

ulong FUN_00101f10(undefined8 param_1,ulong *param_2,long param_3,ulong param_4,int param_5)

{
  byte bVar1;
  ulong uVar2;
  ulong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  ulong uVar7;
  ulong uVar8;
  ulong local_118;
  ulong uStack_110;
  ulong local_108;
  ulong local_100;
  undefined1 local_f8 [184];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_4 != 0) {
    uVar6 = (ulong)((uint)param_4 & 0xf);
    if ((param_4 & 0xf) == 0) {
      FUN_00101570(param_1,local_f8);
      uVar7 = *param_2;
      uVar8 = param_2[1];
      do {
        uVar2 = *(ulong *)(param_3 + uVar6);
        uVar3 = *(ulong *)(param_3 + 8 + uVar6);
        local_108 = uVar2;
        local_100 = uVar3;
        FUN_00101680(local_f8,&local_108,&local_118);
        *(ulong *)(param_3 + uVar6) = uVar7 ^ local_118;
        ((ulong *)(param_3 + uVar6))[1] = uVar8 ^ uStack_110;
        uVar6 = uVar6 + 0x10;
        uVar7 = uVar2;
        uVar8 = uVar3;
      } while (uVar6 < param_4);
      uVar6 = param_4 & 0xffffffff;
      if (param_5 == 0) goto LAB_00102011;
      bVar1 = *(byte *)(param_3 + -1 + param_4);
      if ((byte)(bVar1 - 1) < 0x10) {
        pbVar4 = (byte *)(param_3 + -1 + param_4);
        pbVar5 = pbVar4 + -(ulong)bVar1;
        do {
          if (*pbVar4 != bVar1) goto LAB_00102036;
          pbVar4 = pbVar4 + -1;
        } while (pbVar5 != pbVar4);
        uVar6 = (ulong)((uint)param_4 - (uint)bVar1);
        goto LAB_00102011;
      }
    }
  }
LAB_00102036:
  uVar6 = 0xffffffff;
LAB_00102011:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar6;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00102050

void FUN_00102050(uint *param_1,undefined1 (*param_2) [16])

{
  short sVar1;
  short sVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  short sVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  short sVar11;
  short sVar12;
  byte bVar13;
  byte bVar21;
  byte bVar29;
  char cVar31;
  byte bVar36;
  char cVar44;
  char cVar50;
  uint uVar56;
  undefined1 auVar57 [15];
  undefined1 auVar58 [15];
  undefined1 auVar59 [15];
  undefined1 auVar60 [14];
  undefined1 auVar61 [14];
  undefined1 auVar62 [14];
  undefined1 auVar63 [14];
  undefined1 auVar64 [14];
  undefined1 auVar65 [15];
  undefined1 auVar66 [14];
  undefined1 auVar67 [14];
  uint uVar68;
  undefined1 auVar69 [15];
  undefined1 auVar70 [15];
  undefined1 auVar71 [15];
  ulong uVar72;
  undefined1 auVar73 [15];
  undefined1 auVar74 [13];
  undefined1 auVar75 [13];
  undefined1 auVar76 [13];
  undefined1 auVar77 [13];
  undefined1 auVar78 [13];
  undefined1 auVar79 [14];
  undefined1 auVar80 [14];
  undefined1 auVar81 [14];
  undefined1 auVar82 [13];
  undefined1 auVar83 [13];
  undefined1 auVar84 [13];
  undefined1 auVar85 [14];
  undefined1 auVar86 [15];
  undefined1 auVar87 [15];
  undefined1 auVar88 [15];
  undefined1 auVar89 [13];
  undefined1 auVar90 [14];
  undefined1 auVar91 [14];
  undefined1 auVar92 [14];
  undefined1 auVar93 [14];
  undefined1 auVar94 [15];
  undefined1 auVar95 [16];
  undefined1 auVar96 [16];
  undefined1 auVar97 [15];
  undefined1 auVar98 [15];
  undefined1 auVar99 [15];
  undefined1 auVar100 [15];
  unkuint9 Var101;
  undefined1 auVar102 [11];
  undefined1 auVar103 [13];
  undefined1 auVar104 [15];
  unkuint9 Var105;
  undefined1 auVar106 [11];
  undefined1 auVar107 [13];
  undefined1 auVar108 [15];
  unkuint9 Var109;
  undefined1 auVar110 [11];
  undefined1 auVar111 [15];
  undefined1 auVar112 [13];
  undefined1 auVar113 [15];
  undefined1 auVar114 [13];
  undefined1 auVar115 [13];
  undefined1 auVar116 [14];
  undefined1 auVar117 [14];
  undefined1 auVar118 [14];
  undefined1 auVar119 [14];
  undefined1 auVar120 [13];
  undefined1 auVar121 [14];
  undefined3 uVar122;
  undefined3 uVar123;
  undefined3 uVar124;
  undefined3 uVar125;
  undefined1 auVar126 [15];
  undefined1 auVar127 [15];
  undefined1 auVar128 [15];
  undefined1 auVar129 [15];
  undefined8 uVar130;
  undefined1 auVar131 [15];
  undefined1 auVar132 [15];
  undefined1 auVar133 [15];
  undefined5 uVar134;
  undefined5 uVar135;
  undefined5 uVar136;
  undefined5 uVar137;
  undefined1 auVar138 [12];
  undefined8 uVar139;
  undefined1 auVar140 [12];
  undefined8 uVar141;
  undefined1 auVar142 [12];
  undefined8 uVar143;
  undefined1 auVar144 [12];
  undefined1 auVar145 [14];
  undefined8 uVar146;
  undefined1 auVar147 [14];
  undefined1 auVar148 [14];
  undefined1 auVar149 [14];
  uint6 uVar150;
  uint6 uVar151;
  int iVar152;
  uint uVar153;
  undefined8 *puVar154;
  undefined8 *puVar155;
  uint uVar156;
  int *piVar157;
  uint uVar158;
  uint uVar159;
  int *piVar160;
  int *piVar161;
  uint uVar162;
  long in_FS_OFFSET;
  ushort uVar163;
  ushort uVar167;
  ushort uVar168;
  ushort uVar169;
  ushort uVar170;
  ushort uVar171;
  ushort uVar172;
  ushort uVar173;
  undefined1 auVar164 [16];
  undefined1 auVar165 [16];
  undefined1 auVar166 [16];
  ushort uVar174;
  ushort uVar184;
  undefined4 uVar175;
  uint uVar176;
  ushort uVar185;
  ushort uVar186;
  ushort uVar187;
  ushort uVar188;
  ushort uVar189;
  ushort uVar190;
  undefined1 auVar183 [16];
  undefined1 auVar191 [12];
  ushort uVar197;
  ushort uVar198;
  ushort uVar199;
  ushort uVar200;
  ushort uVar202;
  undefined1 auVar194 [16];
  ushort uVar201;
  ushort uVar203;
  undefined1 auVar196 [16];
  ushort uVar204;
  undefined4 uVar205;
  ushort uVar214;
  uint uVar206;
  ushort uVar215;
  ushort uVar217;
  uint uVar216;
  ushort uVar218;
  ushort uVar220;
  uint uVar219;
  ushort uVar221;
  undefined1 auVar212 [16];
  ushort uVar222;
  uint uVar223;
  undefined1 auVar224 [12];
  ushort uVar228;
  ushort uVar230;
  ushort uVar231;
  ushort uVar232;
  ushort uVar233;
  ushort uVar234;
  ushort uVar235;
  undefined1 auVar229 [16];
  undefined1 auVar236 [16];
  undefined1 auVar237 [16];
  undefined1 auVar238 [14];
  undefined1 auVar239 [16];
  undefined1 auVar240 [16];
  undefined1 auVar241 [16];
  undefined1 auVar242 [14];
  undefined1 auVar243 [16];
  undefined1 auVar244 [14];
  undefined1 auVar245 [16];
  undefined1 auVar246 [14];
  undefined1 auVar247 [16];
  undefined1 auVar248 [16];
  undefined1 local_148 [16];
  undefined1 local_138 [16];
  undefined1 local_128 [16];
  undefined1 local_118 [16];
  undefined8 local_108 [24];
  undefined8 local_48;
  long local_40;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar18;
  char cVar19;
  char cVar20;
  char cVar22;
  char cVar23;
  char cVar24;
  char cVar25;
  char cVar26;
  char cVar27;
  char cVar28;
  byte bVar30;
  char cVar32;
  char cVar33;
  char cVar34;
  char cVar35;
  char cVar37;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  char cVar43;
  byte bVar45;
  char cVar46;
  byte bVar47;
  char cVar48;
  byte bVar49;
  byte bVar51;
  char cVar52;
  byte bVar53;
  char cVar54;
  byte bVar55;
  undefined6 uVar177;
  undefined8 uVar178;
  undefined1 auVar179 [12];
  undefined1 auVar180 [14];
  undefined1 auVar181 [15];
  undefined1 auVar182 [16];
  undefined1 auVar192 [14];
  undefined1 auVar193 [15];
  undefined1 auVar195 [16];
  undefined6 uVar207;
  undefined8 uVar208;
  undefined1 auVar209 [12];
  undefined1 auVar210 [14];
  undefined1 auVar211 [15];
  undefined1 auVar213 [16];
  undefined1 auVar225 [14];
  undefined1 auVar226 [15];
  undefined1 auVar227 [16];
  
  auVar194 = *param_2;
  auVar240 = param_2[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  auVar212 = param_2[2];
  auVar236 = param_2[3];
  uVar163 = auVar240._0_2_ >> 8;
  uVar167 = auVar240._2_2_ >> 8;
  uVar168 = auVar240._4_2_ >> 8;
  uVar169 = auVar240._6_2_ >> 8;
  uVar170 = auVar240._8_2_ >> 8;
  uVar171 = auVar240._10_2_ >> 8;
  uVar172 = auVar240._12_2_ >> 8;
  uVar173 = auVar240._14_2_ >> 8;
  uVar174 = auVar194._0_2_ >> 8;
  uVar184 = auVar194._2_2_ >> 8;
  uVar185 = auVar194._4_2_ >> 8;
  uVar186 = auVar194._6_2_ >> 8;
  uVar187 = auVar194._8_2_ >> 8;
  uVar188 = auVar194._10_2_ >> 8;
  uVar189 = auVar194._12_2_ >> 8;
  uVar190 = auVar194._14_2_ >> 8;
  bVar13 = (uVar184 != 0) * (uVar184 < 0x100) * auVar194[3] - (0xff < uVar184);
  cVar14 = (uVar186 != 0) * (uVar186 < 0x100) * auVar194[7] - (0xff < uVar186);
  uVar175 = CONCAT13(cVar14,CONCAT12((uVar185 != 0) * (uVar185 < 0x100) * auVar194[5] -
                                     (0xff < uVar185),
                                     CONCAT11(bVar13,(uVar174 != 0) * (uVar174 < 0x100) *
                                                     auVar194[1] - (0xff < uVar174))));
  cVar15 = (uVar188 != 0) * (uVar188 < 0x100) * auVar194[0xb] - (0xff < uVar188);
  uVar177 = CONCAT15(cVar15,CONCAT14((uVar187 != 0) * (uVar187 < 0x100) * auVar194[9] -
                                     (0xff < uVar187),uVar175));
  cVar16 = (uVar190 != 0) * (uVar190 < 0x100) * auVar194[0xf] - (0xff < uVar190);
  uVar178 = CONCAT17(cVar16,CONCAT16((uVar189 != 0) * (uVar189 < 0x100) * auVar194[0xd] -
                                     (0xff < uVar189),uVar177));
  cVar17 = (uVar167 != 0) * (uVar167 < 0x100) * auVar240[3] - (0xff < uVar167);
  auVar179._0_10_ =
       CONCAT19(cVar17,CONCAT18((uVar163 != 0) * (uVar163 < 0x100) * auVar240[1] - (0xff < uVar163),
                                uVar178));
  auVar179[10] = (uVar168 != 0) * (uVar168 < 0x100) * auVar240[5] - (0xff < uVar168);
  cVar18 = (uVar169 != 0) * (uVar169 < 0x100) * auVar240[7] - (0xff < uVar169);
  auVar179[0xb] = cVar18;
  auVar180[0xc] = (uVar170 != 0) * (uVar170 < 0x100) * auVar240[9] - (0xff < uVar170);
  auVar180._0_12_ = auVar179;
  cVar19 = (uVar171 != 0) * (uVar171 < 0x100) * auVar240[0xb] - (0xff < uVar171);
  auVar180[0xd] = cVar19;
  auVar181[0xe] = (uVar172 != 0) * (uVar172 < 0x100) * auVar240[0xd] - (0xff < uVar172);
  auVar181._0_14_ = auVar180;
  cVar20 = (uVar173 != 0) * (uVar173 < 0x100) * auVar240[0xf] - (0xff < uVar173);
  auVar182[0xf] = cVar20;
  auVar182._0_15_ = auVar181;
  uVar163 = auVar236._0_2_ >> 8;
  uVar167 = auVar236._2_2_ >> 8;
  uVar168 = auVar236._4_2_ >> 8;
  uVar169 = auVar236._6_2_ >> 8;
  uVar170 = auVar236._8_2_ >> 8;
  uVar171 = auVar236._10_2_ >> 8;
  uVar172 = auVar236._12_2_ >> 8;
  uVar173 = auVar236._14_2_ >> 8;
  uVar174 = auVar212._0_2_ >> 8;
  uVar184 = auVar212._2_2_ >> 8;
  uVar185 = auVar212._4_2_ >> 8;
  uVar186 = auVar212._6_2_ >> 8;
  uVar187 = auVar212._8_2_ >> 8;
  uVar188 = auVar212._10_2_ >> 8;
  uVar189 = auVar212._12_2_ >> 8;
  uVar190 = auVar212._14_2_ >> 8;
  bVar21 = (uVar184 != 0) * (uVar184 < 0x100) * auVar212[3] - (0xff < uVar184);
  cVar22 = (uVar186 != 0) * (uVar186 < 0x100) * auVar212[7] - (0xff < uVar186);
  uVar205 = CONCAT13(cVar22,CONCAT12((uVar185 != 0) * (uVar185 < 0x100) * auVar212[5] -
                                     (0xff < uVar185),
                                     CONCAT11(bVar21,(uVar174 != 0) * (uVar174 < 0x100) *
                                                     auVar212[1] - (0xff < uVar174))));
  cVar23 = (uVar188 != 0) * (uVar188 < 0x100) * auVar212[0xb] - (0xff < uVar188);
  uVar207 = CONCAT15(cVar23,CONCAT14((uVar187 != 0) * (uVar187 < 0x100) * auVar212[9] -
                                     (0xff < uVar187),uVar205));
  cVar24 = (uVar190 != 0) * (uVar190 < 0x100) * auVar212[0xf] - (0xff < uVar190);
  uVar208 = CONCAT17(cVar24,CONCAT16((uVar189 != 0) * (uVar189 < 0x100) * auVar212[0xd] -
                                     (0xff < uVar189),uVar207));
  cVar25 = (uVar167 != 0) * (uVar167 < 0x100) * auVar236[3] - (0xff < uVar167);
  auVar224._0_10_ =
       CONCAT19(cVar25,CONCAT18((uVar163 != 0) * (uVar163 < 0x100) * auVar236[1] - (0xff < uVar163),
                                uVar208));
  auVar224[10] = (uVar168 != 0) * (uVar168 < 0x100) * auVar236[5] - (0xff < uVar168);
  cVar26 = (uVar169 != 0) * (uVar169 < 0x100) * auVar236[7] - (0xff < uVar169);
  auVar224[0xb] = cVar26;
  auVar225[0xc] = (uVar170 != 0) * (uVar170 < 0x100) * auVar236[9] - (0xff < uVar170);
  auVar225._0_12_ = auVar224;
  cVar27 = (uVar171 != 0) * (uVar171 < 0x100) * auVar236[0xb] - (0xff < uVar171);
  auVar225[0xd] = cVar27;
  auVar226[0xe] = (uVar172 != 0) * (uVar172 < 0x100) * auVar236[0xd] - (0xff < uVar172);
  auVar226._0_14_ = auVar225;
  cVar28 = (uVar173 != 0) * (uVar173 < 0x100) * auVar236[0xf] - (0xff < uVar173);
  auVar227[0xf] = cVar28;
  auVar227._0_15_ = auVar226;
  uVar228 = (ushort)bVar13;
  uVar230 = (ushort)((uint)uVar175 >> 0x18);
  uVar231 = (ushort)((uint6)uVar177 >> 0x28);
  uVar232 = (ushort)((ulong)uVar178 >> 0x38);
  uVar233 = (ushort)((unkuint10)auVar179._0_10_ >> 0x48);
  uVar234 = auVar179._10_2_ >> 8;
  uVar235 = auVar180._12_2_ >> 8;
  uVar171 = auVar182._14_2_ >> 8;
  uVar163 = (ushort)bVar21;
  uVar167 = (ushort)((uint)uVar205 >> 0x18);
  uVar168 = (ushort)((uint6)uVar207 >> 0x28);
  uVar169 = (ushort)((ulong)uVar208 >> 0x38);
  uVar170 = (ushort)((unkuint10)auVar224._0_10_ >> 0x48);
  uVar187 = auVar224._10_2_ >> 8;
  uVar188 = auVar225._12_2_ >> 8;
  uVar189 = auVar227._14_2_ >> 8;
  cVar20 = (uVar171 != 0) * (uVar171 < 0x100) * cVar20 - (0xff < uVar171);
  bVar21 = (uVar163 != 0) * (uVar163 < 0x100) * bVar21 - (0xff < uVar163);
  uVar184 = CONCAT11(bVar21,cVar20);
  cVar22 = (uVar167 != 0) * (uVar167 < 0x100) * cVar22 - (0xff < uVar167);
  uVar122 = CONCAT12(cVar22,uVar184);
  bVar29 = (uVar168 != 0) * (uVar168 < 0x100) * cVar23 - (0xff < uVar168);
  uVar56 = CONCAT13(bVar29,uVar122);
  cVar23 = (uVar169 != 0) * (uVar169 < 0x100) * cVar24 - (0xff < uVar169);
  uVar134 = CONCAT14(cVar23,uVar56);
  bVar30 = (uVar170 != 0) * (uVar170 < 0x100) * cVar25 - (0xff < uVar170);
  auVar145[5] = bVar30;
  auVar145._0_5_ = uVar134;
  auVar164._8_2_ = 0xff;
  auVar164._0_8_ = 0xff00ff00ff00ff;
  auVar164._10_2_ = 0xff;
  auVar164._12_2_ = 0xff;
  auVar164._14_2_ = 0xff;
  uVar223 = CONCAT13(0,CONCAT12(cVar22,(ushort)bVar21));
  auVar240 = auVar240 & auVar164;
  auVar236 = auVar236 & auVar164;
  auVar194 = auVar194 & auVar164;
  auVar212 = auVar212 & auVar164;
  uVar163 = auVar194._0_2_;
  uVar167 = auVar194._2_2_;
  bVar21 = (uVar167 != 0) * (uVar167 < 0x100) * auVar194[2] - (0xff < uVar167);
  uVar167 = auVar194._4_2_;
  uVar168 = auVar194._6_2_;
  cVar24 = (uVar168 != 0) * (uVar168 < 0x100) * auVar194[6] - (0xff < uVar168);
  uVar175 = CONCAT13(cVar24,CONCAT12((uVar167 != 0) * (uVar167 < 0x100) * auVar194[4] -
                                     (0xff < uVar167),
                                     CONCAT11(bVar21,(uVar163 != 0) * (uVar163 < 0x100) *
                                                     auVar194[0] - (0xff < uVar163))));
  sVar1 = auVar194._8_2_;
  sVar2 = auVar194._10_2_;
  cVar25 = (0 < sVar2) * (sVar2 < 0x100) * auVar194[10] - (0xff < sVar2);
  uVar177 = CONCAT15(cVar25,CONCAT14((0 < sVar1) * (sVar1 < 0x100) * auVar194[8] - (0xff < sVar1),
                                     uVar175));
  sVar1 = auVar194._12_2_;
  sVar2 = auVar194._14_2_;
  cVar31 = (0 < sVar2) * (sVar2 < 0x100) * auVar194[0xe] - (0xff < sVar2);
  uVar178 = CONCAT17(cVar31,CONCAT16((0 < sVar1) * (sVar1 < 0x100) * auVar194[0xc] - (0xff < sVar1),
                                     uVar177));
  uVar163 = auVar240._0_2_;
  uVar167 = auVar240._2_2_;
  cVar32 = (uVar167 != 0) * (uVar167 < 0x100) * auVar240[2] - (0xff < uVar167);
  auVar191._0_10_ =
       CONCAT19(cVar32,CONCAT18((uVar163 != 0) * (uVar163 < 0x100) * auVar240[0] - (0xff < uVar163),
                                uVar178));
  uVar163 = auVar240._4_2_;
  auVar191[10] = (uVar163 != 0) * (uVar163 < 0x100) * auVar240[4] - (0xff < uVar163);
  uVar163 = auVar240._6_2_;
  cVar33 = (uVar163 != 0) * (uVar163 < 0x100) * auVar240[6] - (0xff < uVar163);
  auVar191[0xb] = cVar33;
  sVar1 = auVar240._8_2_;
  auVar192[0xc] = (0 < sVar1) * (sVar1 < 0x100) * auVar240[8] - (0xff < sVar1);
  auVar192._0_12_ = auVar191;
  sVar1 = auVar240._10_2_;
  cVar34 = (0 < sVar1) * (sVar1 < 0x100) * auVar240[10] - (0xff < sVar1);
  auVar192[0xd] = cVar34;
  sVar1 = auVar240._12_2_;
  auVar193[0xe] = (0 < sVar1) * (sVar1 < 0x100) * auVar240[0xc] - (0xff < sVar1);
  auVar193._0_14_ = auVar192;
  sVar1 = auVar240._14_2_;
  cVar35 = (0 < sVar1) * (sVar1 < 0x100) * auVar240[0xe] - (0xff < sVar1);
  auVar195[0xf] = cVar35;
  auVar195._0_15_ = auVar193;
  auVar194[0xf] = 0;
  auVar194._0_15_ = auVar226;
  auVar194 = auVar194 & auVar164;
  uVar163 = auVar212._0_2_;
  uVar167 = auVar212._2_2_;
  bVar36 = (uVar167 != 0) * (uVar167 < 0x100) * auVar212[2] - (0xff < uVar167);
  uVar167 = auVar212._4_2_;
  uVar168 = auVar212._6_2_;
  cVar37 = (uVar168 != 0) * (uVar168 < 0x100) * auVar212[6] - (0xff < uVar168);
  uVar205 = CONCAT13(cVar37,CONCAT12((uVar167 != 0) * (uVar167 < 0x100) * auVar212[4] -
                                     (0xff < uVar167),
                                     CONCAT11(bVar36,(uVar163 != 0) * (uVar163 < 0x100) *
                                                     auVar212[0] - (0xff < uVar163))));
  sVar1 = auVar212._8_2_;
  sVar2 = auVar212._10_2_;
  cVar38 = (0 < sVar2) * (sVar2 < 0x100) * auVar212[10] - (0xff < sVar2);
  uVar207 = CONCAT15(cVar38,CONCAT14((0 < sVar1) * (sVar1 < 0x100) * auVar212[8] - (0xff < sVar1),
                                     uVar205));
  sVar1 = auVar212._12_2_;
  sVar2 = auVar212._14_2_;
  cVar39 = (0 < sVar2) * (sVar2 < 0x100) * auVar212[0xe] - (0xff < sVar2);
  uVar208 = CONCAT17(cVar39,CONCAT16((0 < sVar1) * (sVar1 < 0x100) * auVar212[0xc] - (0xff < sVar1),
                                     uVar207));
  uVar163 = auVar236._0_2_;
  uVar167 = auVar236._2_2_;
  cVar40 = (uVar167 != 0) * (uVar167 < 0x100) * auVar236[2] - (0xff < uVar167);
  auVar209._0_10_ =
       CONCAT19(cVar40,CONCAT18((uVar163 != 0) * (uVar163 < 0x100) * auVar236[0] - (0xff < uVar163),
                                uVar208));
  uVar163 = auVar236._4_2_;
  auVar209[10] = (uVar163 != 0) * (uVar163 < 0x100) * auVar236[4] - (0xff < uVar163);
  uVar163 = auVar236._6_2_;
  cVar41 = (uVar163 != 0) * (uVar163 < 0x100) * auVar236[6] - (0xff < uVar163);
  auVar209[0xb] = cVar41;
  sVar1 = auVar236._8_2_;
  auVar210[0xc] = (0 < sVar1) * (sVar1 < 0x100) * auVar236[8] - (0xff < sVar1);
  auVar210._0_12_ = auVar209;
  sVar1 = auVar236._10_2_;
  cVar42 = (0 < sVar1) * (sVar1 < 0x100) * auVar236[10] - (0xff < sVar1);
  auVar210[0xd] = cVar42;
  sVar1 = auVar236._12_2_;
  auVar211[0xe] = (0 < sVar1) * (sVar1 < 0x100) * auVar236[0xc] - (0xff < sVar1);
  auVar211._0_14_ = auVar210;
  sVar1 = auVar236._14_2_;
  cVar43 = (0 < sVar1) * (sVar1 < 0x100) * auVar236[0xe] - (0xff < sVar1);
  auVar213[0xf] = cVar43;
  auVar213._0_15_ = auVar211;
  auVar240[0xf] = 0;
  auVar240._0_15_ = auVar181;
  auVar240 = auVar240 & auVar164;
  auVar212[0xf] = 0;
  auVar212._0_15_ = auVar193;
  auVar212 = auVar164 & auVar212;
  auVar236[0xf] = 0;
  auVar236._0_15_ = auVar211;
  auVar164 = auVar164 & auVar236;
  uVar163 = auVar240._0_2_;
  uVar168 = auVar240._2_2_;
  uVar170 = auVar240._4_2_;
  uVar172 = auVar240._6_2_;
  sVar1 = auVar240._8_2_;
  sVar3 = auVar240._10_2_;
  sVar5 = auVar240._12_2_;
  sVar2 = auVar240._14_2_;
  cVar44 = (0 < sVar2) * (sVar2 < 0x100) * auVar240[0xe] - (0xff < sVar2);
  uVar167 = auVar194._0_2_;
  bVar45 = (uVar167 != 0) * (uVar167 < 0x100) * auVar194[0] - (0xff < uVar167);
  uVar185 = CONCAT11(bVar45,cVar44);
  uVar167 = auVar194._2_2_;
  cVar46 = (uVar167 != 0) * (uVar167 < 0x100) * auVar194[2] - (0xff < uVar167);
  uVar123 = CONCAT12(cVar46,uVar185);
  uVar167 = auVar194._4_2_;
  bVar47 = (uVar167 != 0) * (uVar167 < 0x100) * auVar194[4] - (0xff < uVar167);
  uVar206 = CONCAT13(bVar47,uVar123);
  uVar167 = auVar194._6_2_;
  cVar48 = (uVar167 != 0) * (uVar167 < 0x100) * auVar194[6] - (0xff < uVar167);
  uVar135 = CONCAT14(cVar48,uVar206);
  sVar2 = auVar194._8_2_;
  bVar49 = (0 < sVar2) * (sVar2 < 0x100) * auVar194[8] - (0xff < sVar2);
  auVar147[5] = bVar49;
  auVar147._0_5_ = uVar135;
  sVar8 = auVar194._10_2_;
  sVar9 = auVar194._12_2_;
  sVar11 = auVar194._14_2_;
  uVar204 = (ushort)bVar36;
  uVar214 = (ushort)((uint)uVar205 >> 0x18);
  uVar215 = (ushort)((uint6)uVar207 >> 0x28);
  uVar217 = (ushort)((ulong)uVar208 >> 0x38);
  uVar218 = (ushort)((unkuint10)auVar209._0_10_ >> 0x48);
  uVar220 = auVar209._10_2_ >> 8;
  uVar221 = auVar210._12_2_ >> 8;
  uVar222 = auVar213._14_2_ >> 8;
  uVar190 = (ushort)bVar21;
  uVar197 = (ushort)((uint)uVar175 >> 0x18);
  uVar198 = (ushort)((uint6)uVar177 >> 0x28);
  uVar199 = (ushort)((ulong)uVar178 >> 0x38);
  uVar200 = (ushort)((unkuint10)auVar191._0_10_ >> 0x48);
  uVar201 = auVar191._10_2_ >> 8;
  uVar202 = auVar192._12_2_ >> 8;
  uVar203 = auVar195._14_2_ >> 8;
  uVar167 = auVar212._0_2_;
  uVar169 = auVar212._2_2_;
  uVar171 = auVar212._4_2_;
  uVar173 = auVar212._6_2_;
  sVar2 = auVar212._8_2_;
  sVar4 = auVar212._10_2_;
  sVar6 = auVar212._12_2_;
  sVar7 = auVar212._14_2_;
  cVar50 = (0 < sVar7) * (sVar7 < 0x100) * auVar212[0xe] - (0xff < sVar7);
  uVar174 = auVar164._0_2_;
  bVar51 = (uVar174 != 0) * (uVar174 < 0x100) * auVar164[0] - (0xff < uVar174);
  uVar186 = CONCAT11(bVar51,cVar50);
  uVar174 = auVar164._2_2_;
  cVar52 = (uVar174 != 0) * (uVar174 < 0x100) * auVar164[2] - (0xff < uVar174);
  uVar124 = CONCAT12(cVar52,uVar186);
  uVar174 = auVar164._4_2_;
  bVar53 = (uVar174 != 0) * (uVar174 < 0x100) * auVar164[4] - (0xff < uVar174);
  uVar216 = CONCAT13(bVar53,uVar124);
  uVar174 = auVar164._6_2_;
  cVar54 = (uVar174 != 0) * (uVar174 < 0x100) * auVar164[6] - (0xff < uVar174);
  uVar136 = CONCAT14(cVar54,uVar216);
  sVar7 = auVar164._8_2_;
  bVar55 = (0 < sVar7) * (sVar7 < 0x100) * auVar164[8] - (0xff < sVar7);
  auVar148[5] = bVar55;
  auVar148._0_5_ = uVar136;
  sVar7 = auVar164._10_2_;
  sVar10 = auVar164._12_2_;
  sVar12 = auVar164._14_2_;
  cVar35 = (uVar203 != 0) * (uVar203 < 0x100) * cVar35 - (0xff < uVar203);
  bVar36 = (uVar204 != 0) * (uVar204 < 0x100) * bVar36 - (0xff < uVar204);
  uVar174 = CONCAT11(bVar36,cVar35);
  cVar37 = (uVar214 != 0) * (uVar214 < 0x100) * cVar37 - (0xff < uVar214);
  uVar125 = CONCAT12(cVar37,uVar174);
  cVar38 = (uVar215 != 0) * (uVar215 < 0x100) * cVar38 - (0xff < uVar215);
  uVar219 = CONCAT13(cVar38,uVar125);
  cVar39 = (uVar217 != 0) * (uVar217 < 0x100) * cVar39 - (0xff < uVar217);
  uVar137 = CONCAT14(cVar39,uVar219);
  cVar40 = (uVar218 != 0) * (uVar218 < 0x100) * cVar40 - (0xff < uVar218);
  auVar149[5] = cVar40;
  auVar149._0_5_ = uVar137;
  uVar176 = CONCAT13(0,CONCAT12(cVar46,(ushort)bVar45));
  uVar153 = CONCAT13(0,CONCAT12(cVar52,(ushort)bVar51));
  auVar145._6_8_ = 0;
  auVar65[0xe] = cVar20;
  auVar65._0_14_ = auVar145 << 0x38;
  uVar146 = CONCAT26(auVar65._13_2_,
                     CONCAT15((uVar235 != 0) * (uVar235 < 0x100) * cVar19 - (0xff < uVar235),uVar134
                             ));
  auVar138._4_8_ = 0;
  auVar138._0_4_ = uVar56;
  auVar73._12_3_ = (int3)((ulong)uVar146 >> 0x28);
  auVar73._0_12_ = auVar138 << 0x38;
  uVar139 = CONCAT44(auVar73._11_4_,
                     CONCAT13((uVar234 != 0) * (uVar234 < 0x100) * cVar18 - (0xff < uVar234),uVar122
                             ));
  auVar94._10_5_ = (int5)((ulong)uVar139 >> 0x18);
  auVar94._0_10_ = (unkuint10)uVar184 << 0x38;
  uVar178 = CONCAT62(auVar94._9_6_,
                     CONCAT11((uVar233 != 0) * (uVar233 < 0x100) * cVar17 - (0xff < uVar233),cVar20)
                    );
  auVar100._7_8_ = 0;
  auVar100._0_7_ = (uint7)((ulong)uVar178 >> 8);
  Var101 = CONCAT81(SUB158(auVar100 << 0x40,7),
                    (uVar232 != 0) * (uVar232 < 0x100) * cVar16 - (0xff < uVar232));
  auVar126._9_6_ = 0;
  auVar126._0_9_ = Var101;
  auVar102._1_10_ = SUB1510(auVar126 << 0x30,5);
  auVar102[0] = (uVar231 != 0) * (uVar231 < 0x100) * cVar15 - (0xff < uVar231);
  auVar127._11_4_ = 0;
  auVar127._0_11_ = auVar102;
  auVar103._1_12_ = SUB1512(auVar127 << 0x20,3);
  auVar103[0] = (uVar230 != 0) * (uVar230 < 0x100) * cVar14 - (0xff < uVar230);
  auVar99[1] = 0;
  auVar99[0] = (uVar228 != 0) * (uVar228 < 0x100) * bVar13 - (0xff < uVar228);
  auVar99._2_13_ = auVar103;
  auVar147._6_8_ = 0;
  auVar57[0xe] = cVar44;
  auVar57._0_14_ = auVar147 << 0x38;
  auVar140._4_8_ = 0;
  auVar140._0_4_ = uVar206;
  auVar69._12_3_ =
       (int3)(CONCAT26(auVar57._13_2_,
                       CONCAT15((0 < sVar5) * (sVar5 < 0x100) * auVar240[0xc] - (0xff < sVar5),
                                uVar135)) >> 0x28);
  auVar69._0_12_ = auVar140 << 0x38;
  uVar56 = auVar69._11_4_;
  uVar141 = CONCAT44(uVar56,CONCAT13((0 < sVar3) * (sVar3 < 0x100) * auVar240[10] - (0xff < sVar3),
                                     uVar123));
  auVar86._10_5_ = (int5)((ulong)uVar141 >> 0x18);
  auVar86._0_10_ = (unkuint10)uVar185 << 0x38;
  uVar208 = CONCAT62(auVar86._9_6_,
                     CONCAT11((0 < sVar1) * (sVar1 < 0x100) * auVar240[8] - (0xff < sVar1),cVar44));
  auVar104._7_8_ = 0;
  auVar104._0_7_ = (uint7)((ulong)uVar208 >> 8);
  Var105 = CONCAT81(SUB158(auVar104 << 0x40,7),
                    (uVar172 != 0) * (uVar172 < 0x100) * auVar240[6] - (0xff < uVar172));
  auVar128._9_6_ = 0;
  auVar128._0_9_ = Var105;
  auVar106._1_10_ = SUB1510(auVar128 << 0x30,5);
  auVar106[0] = (uVar170 != 0) * (uVar170 < 0x100) * auVar240[4] - (0xff < uVar170);
  auVar129._11_4_ = 0;
  auVar129._0_11_ = auVar106;
  auVar107._1_12_ = SUB1512(auVar129 << 0x20,3);
  auVar107[0] = (uVar168 != 0) * (uVar168 < 0x100) * auVar240[2] - (0xff < uVar168);
  auVar97[1] = 0;
  auVar97[0] = (uVar163 != 0) * (uVar163 < 0x100) * auVar240[0] - (0xff < uVar163);
  auVar97._2_13_ = auVar107;
  auVar148._6_8_ = 0;
  auVar58[0xe] = cVar50;
  auVar58._0_14_ = auVar148 << 0x38;
  auVar142._4_8_ = 0;
  auVar142._0_4_ = uVar216;
  auVar70._12_3_ =
       (int3)(CONCAT26(auVar58._13_2_,
                       CONCAT15((0 < sVar6) * (sVar6 < 0x100) * auVar212[0xc] - (0xff < sVar6),
                                uVar136)) >> 0x28);
  auVar70._0_12_ = auVar142 << 0x38;
  uVar206 = auVar70._11_4_;
  uVar143 = CONCAT44(uVar206,CONCAT13((0 < sVar4) * (sVar4 < 0x100) * auVar212[10] - (0xff < sVar4),
                                      uVar124));
  auVar87._10_5_ = (int5)((ulong)uVar143 >> 0x18);
  auVar87._0_10_ = (unkuint10)uVar186 << 0x38;
  uVar130 = CONCAT62(auVar87._9_6_,
                     CONCAT11((0 < sVar2) * (sVar2 < 0x100) * auVar212[8] - (0xff < sVar2),cVar50));
  auVar108._7_8_ = 0;
  auVar108._0_7_ = (uint7)((ulong)uVar130 >> 8);
  Var109 = CONCAT81(SUB158(auVar108 << 0x40,7),
                    (uVar173 != 0) * (uVar173 < 0x100) * auVar212[6] - (0xff < uVar173));
  auVar131._9_6_ = 0;
  auVar131._0_9_ = Var109;
  auVar110._1_10_ = SUB1510(auVar131 << 0x30,5);
  auVar110[0] = (uVar171 != 0) * (uVar171 < 0x100) * auVar212[4] - (0xff < uVar171);
  auVar111._11_4_ = 0;
  auVar111._0_11_ = auVar110;
  auVar112._1_12_ = SUB1512(auVar111 << 0x20,3);
  auVar112[0] = (uVar169 != 0) * (uVar169 < 0x100) * auVar212[2] - (0xff < uVar169);
  auVar98[1] = 0;
  auVar98[0] = (uVar167 != 0) * (uVar167 < 0x100) * auVar212[0] - (0xff < uVar167);
  auVar98._2_13_ = auVar112;
  auVar149._6_8_ = 0;
  auVar59[0xe] = cVar35;
  auVar59._0_14_ = auVar149 << 0x38;
  auVar144._4_8_ = 0;
  auVar144._0_4_ = uVar219;
  auVar71._12_3_ =
       (int3)(CONCAT26(auVar59._13_2_,
                       CONCAT15((uVar202 != 0) * (uVar202 < 0x100) * cVar34 - (0xff < uVar202),
                                uVar137)) >> 0x28);
  auVar71._0_12_ = auVar144 << 0x38;
  auVar88._10_5_ =
       (int5)(CONCAT44(auVar71._11_4_,
                       CONCAT13((uVar201 != 0) * (uVar201 < 0x100) * cVar33 - (0xff < uVar201),
                                uVar125)) >> 0x18);
  auVar88._0_10_ = (unkuint10)uVar174 << 0x38;
  auVar113._7_8_ = 0;
  auVar113._0_7_ =
       (uint7)(CONCAT62(auVar88._9_6_,
                        CONCAT11((uVar200 != 0) * (uVar200 < 0x100) * cVar32 - (0xff < uVar200),
                                 cVar35)) >> 8);
  auVar132._1_8_ = SUB158(auVar113 << 0x40,7);
  auVar132[0] = (uVar199 != 0) * (uVar199 < 0x100) * cVar31 - (0xff < uVar199);
  auVar132._9_6_ = 0;
  auVar133._1_10_ = SUB1510(auVar132 << 0x30,5);
  auVar133[0] = (uVar198 != 0) * (uVar198 < 0x100) * cVar25 - (0xff < uVar198);
  auVar133._11_4_ = 0;
  auVar245._3_12_ = SUB1512(auVar133 << 0x20,3);
  auVar245[2] = (uVar197 != 0) * (uVar197 < 0x100) * cVar24 - (0xff < uVar197);
  auVar245[1] = 0;
  auVar245[0] = (uVar190 != 0) * (uVar190 < 0x100) * bVar21 - (0xff < uVar190);
  auVar245[0xf] = 0;
  auVar196[1] = 0;
  auVar196[0] = bVar36;
  auVar196[2] = cVar37;
  auVar196[3] = 0;
  auVar196[4] = cVar38;
  auVar196[5] = 0;
  auVar196[6] = cVar39;
  auVar196[7] = 0;
  auVar196[8] = cVar40;
  auVar196[9] = 0;
  auVar196[10] = (uVar220 != 0) * (uVar220 < 0x100) * cVar41 - (0xff < uVar220);
  auVar196[0xb] = 0;
  auVar196[0xc] = (uVar221 != 0) * (uVar221 < 0x100) * cVar42 - (0xff < uVar221);
  auVar196[0xd] = 0;
  auVar196[0xe] = (uVar222 != 0) * (uVar222 < 0x100) * cVar43 - (0xff < uVar222);
  auVar196[0xf] = 0;
  auVar74[0xc] = cVar48;
  auVar74._0_12_ = ZEXT112(bVar49) << 0x40;
  auVar75._10_3_ = auVar74._10_3_;
  auVar75._0_10_ = (unkuint10)bVar47 << 0x40;
  auVar114._5_8_ = 0;
  auVar114._0_5_ = auVar75._8_5_;
  auVar89[4] = cVar46;
  auVar89._0_4_ = uVar176;
  auVar89[5] = 0;
  auVar89._6_7_ = SUB137(auVar114 << 0x40,6);
  auVar76[0xc] = cVar54;
  auVar76._0_12_ = ZEXT112(bVar55) << 0x40;
  auVar77._10_3_ = auVar76._10_3_;
  auVar77._0_10_ = (unkuint10)bVar53 << 0x40;
  auVar115._5_8_ = 0;
  auVar115._0_5_ = auVar77._8_5_;
  auVar78[4] = cVar52;
  auVar78._0_4_ = uVar153;
  auVar78[5] = 0;
  auVar78._6_7_ = SUB137(auVar115 << 0x40,6);
  auVar240 = psllw(auVar196,8);
  auVar95._1_4_ =
       (uint)(byte)((0 < sVar7) * (sVar7 < 0x100) * auVar164[10] - (0xff < sVar7)) << 0x18;
  auVar95[0] = bVar55;
  auVar95._5_4_ =
       (uint)(byte)((0 < sVar10) * (sVar10 < 0x100) * auVar164[0xc] - (0xff < sVar10)) << 0x18;
  auVar95._9_4_ =
       (uint)(byte)((0 < sVar12) * (sVar12 < 0x100) * auVar164[0xe] - (0xff < sVar12)) << 0x18;
  auVar95._13_3_ = 0;
  auVar165._0_4_ = (uint)bVar49 << 0x10;
  auVar165._4_4_ =
       (uint)(byte)((0 < sVar8) * (sVar8 < 0x100) * auVar194[10] - (0xff < sVar8)) << 0x10;
  auVar165._8_4_ =
       (uint)(byte)((0 < sVar9) * (sVar9 < 0x100) * auVar194[0xc] - (0xff < sVar9)) << 0x10;
  auVar165._12_4_ =
       (uint)(byte)((0 < sVar11) * (sVar11 < 0x100) * auVar194[0xe] - (0xff < sVar11)) << 0x10;
  auVar194 = psllw(auVar245,8);
  auVar246._2_2_ = 0;
  auVar246._0_2_ = auVar240._8_2_;
  auVar246._4_2_ = auVar240._10_2_;
  auVar246._6_2_ = 0;
  auVar246._8_2_ = auVar240._12_2_;
  auVar246._10_2_ = 0;
  auVar246._12_2_ = auVar240._14_2_;
  auVar242._1_3_ = 0;
  auVar242[0] = bVar30;
  auVar242[4] = (uVar187 != 0) * (uVar187 < 0x100) * cVar26 - (0xff < uVar187);
  auVar242._5_3_ = 0;
  auVar242[8] = (uVar188 != 0) * (uVar188 < 0x100) * cVar27 - (0xff < uVar188);
  auVar242._9_3_ = 0;
  auVar242[0xc] = (uVar189 != 0) * (uVar189 < 0x100) * cVar28 - (0xff < uVar189);
  auVar242[0xd] = 0;
  auVar60._10_2_ = 0;
  auVar60._0_10_ = auVar240._0_10_;
  auVar60._12_2_ = auVar240._6_2_;
  auVar66._8_2_ = auVar240._4_2_;
  auVar66._0_8_ = auVar240._0_8_;
  auVar66._10_4_ = auVar60._10_4_;
  auVar116._6_8_ = 0;
  auVar116._0_6_ = auVar66._8_6_;
  auVar90._6_8_ = SUB148(auVar116 << 0x40,6);
  auVar90._4_2_ = auVar240._2_2_;
  auVar90._2_2_ = 0;
  auVar90._0_2_ = auVar240._0_2_;
  local_118._14_2_ = 0;
  local_118._0_14_ = auVar242 | auVar246;
  local_118 = auVar165 | auVar95 << 0x18 | local_118;
  auVar61._10_2_ = 0;
  auVar61._0_10_ = auVar97._0_10_;
  auVar61._12_2_ = (short)Var105;
  uVar150 = CONCAT42(auVar61._10_4_,auVar106._0_2_);
  auVar117._6_8_ = 0;
  auVar117._0_6_ = uVar150;
  auVar79._4_2_ = auVar107._0_2_;
  auVar79._0_4_ = auVar97._0_4_;
  auVar79._6_8_ = SUB148(auVar117 << 0x40,6);
  auVar62._10_2_ = 0;
  auVar62._0_10_ = auVar98._0_10_;
  auVar62._12_2_ = (short)Var109;
  uVar151 = CONCAT42(auVar62._10_4_,auVar110._0_2_);
  auVar118._6_8_ = 0;
  auVar118._0_6_ = uVar151;
  auVar80._4_2_ = auVar112._0_2_;
  auVar80._0_4_ = auVar98._0_4_;
  auVar80._6_8_ = SUB148(auVar118 << 0x40,6);
  auVar63._10_2_ = 0;
  auVar63._0_10_ = auVar194._0_10_;
  auVar63._12_2_ = auVar194._6_2_;
  auVar67._8_2_ = auVar194._4_2_;
  auVar67._0_8_ = auVar194._0_8_;
  auVar67._10_4_ = auVar63._10_4_;
  auVar119._6_8_ = 0;
  auVar119._0_6_ = auVar67._8_6_;
  auVar81._4_2_ = auVar194._2_2_;
  auVar81._0_4_ = auVar194._0_4_;
  auVar81._6_8_ = SUB148(auVar119 << 0x40,6);
  auVar91._4_10_ = auVar81._4_10_;
  auVar91._0_4_ = auVar194._0_4_ & 0xffff;
  auVar247._0_4_ = auVar98._0_4_ << 0x18;
  auVar247._4_4_ = auVar80._4_4_ << 0x18;
  auVar247._8_4_ = (int)uVar151 << 0x18;
  auVar247._12_4_ = (auVar62._10_4_ >> 0x10) << 0x18;
  auVar243._0_4_ = auVar97._0_4_ << 0x10;
  auVar243._4_4_ = auVar79._4_4_ << 0x10;
  auVar243._8_4_ = (int)uVar150 << 0x10;
  auVar243._12_4_ = auVar61._10_4_ & 0xffff0000;
  auVar244._2_2_ = 0;
  auVar244._0_2_ = auVar194._8_2_;
  auVar244._4_2_ = auVar194._10_2_;
  auVar244._6_2_ = 0;
  auVar244._8_2_ = auVar194._12_2_;
  auVar244._10_2_ = 0;
  auVar244._12_2_ = auVar194._14_2_;
  auVar166 = local_118 >> 0x40;
  auVar82[0xc] = cVar23;
  auVar82._0_12_ = ZEXT112(bVar30) << 0x40;
  auVar83._10_3_ = auVar82._10_3_;
  auVar83._0_10_ = (unkuint10)bVar29 << 0x40;
  auVar120._5_8_ = 0;
  auVar120._0_5_ = auVar83._8_5_;
  auVar84[4] = cVar22;
  auVar84._0_4_ = uVar223;
  auVar84[5] = 0;
  auVar84._6_7_ = SUB137(auVar120 << 0x40,6);
  auVar92._4_9_ = auVar84._4_9_;
  auVar92._0_4_ = uVar223 & 0xffff;
  auVar92[0xd] = 0;
  auVar64._10_2_ = 0;
  auVar64._0_10_ = auVar99._0_10_;
  auVar64._12_2_ = (short)Var101;
  auVar121._2_4_ = auVar64._10_4_;
  auVar121._0_2_ = auVar102._0_2_;
  auVar121._6_8_ = 0;
  auVar85._4_2_ = auVar103._0_2_;
  auVar85._0_4_ = auVar99._0_4_;
  auVar85._6_8_ = SUB148(auVar121 << 0x40,6);
  auVar93._4_10_ = auVar85._4_10_;
  auVar93._0_4_ = auVar99._0_4_ & 0xffff;
  auVar96._2_4_ = (uint)(ushort)((ulong)uVar141 >> 0x18) << 0x10;
  auVar96._0_2_ = (short)((ulong)uVar208 >> 8);
  auVar96._6_4_ = (uVar56 >> 8) << 0x10;
  auVar96._10_4_ = (uVar56 >> 0x18) << 0x10;
  auVar96._14_2_ = 0;
  auVar238._2_2_ = 0;
  auVar238._0_2_ = (ushort)((ulong)uVar178 >> 8);
  auVar238._4_2_ = (short)((ulong)uVar139 >> 0x18);
  auVar238._6_2_ = 0;
  auVar238._8_2_ = (short)((ulong)uVar146 >> 0x28);
  auVar238._10_2_ = 0;
  auVar238[0xc] = cVar20;
  auVar238[0xd] = 0;
  auVar241._0_4_ = (uint)(ushort)((ulong)uVar130 >> 8) << 0x18;
  auVar241._4_4_ = (uint)(ushort)((ulong)uVar143 >> 0x18) << 0x18;
  auVar241._8_4_ = (uVar206 >> 8) << 0x18;
  auVar241._12_4_ = uVar206 & 0xff000000;
  auVar183._0_4_ = uVar176 << 0x10;
  auVar183._4_4_ = auVar89._4_4_ << 0x10;
  auVar183._8_4_ = auVar75._8_4_ << 0x10;
  auVar183._12_4_ = (uint)(uint3)(auVar74._10_3_ >> 0x10) << 0x10;
  auVar248._14_2_ = 0;
  auVar248._0_14_ = auVar93 | auVar91;
  auVar237._0_4_ = uVar153 << 0x18;
  auVar237._4_4_ = auVar78._4_4_ << 0x18;
  auVar237._8_4_ = auVar77._8_4_ << 0x18;
  auVar237._12_4_ = (uint)(uint3)(auVar76._10_3_ >> 0x10) << 0x18;
  auVar239._14_2_ = 0;
  auVar239._0_14_ = auVar238 | auVar244;
  auVar229._14_2_ = 0;
  auVar229._0_14_ = auVar92 | auVar90;
  local_148 = auVar243 | auVar247 | auVar248;
  local_138 = auVar96 << 0x10 | auVar241 | auVar239;
  local_128 = auVar183 | auVar237 | auVar229;
  puVar154 = local_108;
  do {
    puVar155 = puVar154 + 1;
    uVar206 = auVar166._0_4_;
    uVar216 = auVar166._4_4_;
    uVar219 = auVar166._8_4_;
    uVar176 = auVar166._12_4_;
    uVar223 = (uint)*(undefined8 *)((long)puVar154 + -0x3c);
    uVar56 = (uint)((ulong)*(undefined8 *)((long)puVar154 + -0x3c) >> 0x20);
    uVar72 = (CONCAT44(uVar56 << 0xe,uVar223 << 0xe) | CONCAT44(uVar56 >> 0x12,uVar223 >> 0x12)) ^
             (CONCAT44(uVar56 << 0x19,uVar223 << 0x19) | CONCAT44(uVar56 >> 7,uVar223 >> 7)) ^
             CONCAT44(uVar56 >> 3,uVar223 >> 3);
    auVar166._0_8_ =
         CONCAT44((int)((ulong)*(undefined8 *)((long)puVar154 + -0x1c) >> 0x20) +
                  (int)((ulong)puVar154[-8] >> 0x20) +
                  ((uVar216 << 0xd | uVar216 >> 0x13) ^ (uVar216 << 0xf | uVar216 >> 0x11) ^
                  uVar216 >> 10) + (int)(uVar72 >> 0x20),
                  (int)*(undefined8 *)((long)puVar154 + -0x1c) + (int)puVar154[-8] +
                  ((uVar206 << 0xd | uVar206 >> 0x13) ^ (uVar206 << 0xf | uVar206 >> 0x11) ^
                  uVar206 >> 10) + (int)uVar72);
    auVar166._8_4_ =
         (uVar219 << 0xd | uVar219 >> 0x13) ^ (uVar219 << 0xf | uVar219 >> 0x11) ^ uVar219 >> 10;
    auVar166._12_4_ =
         (uVar176 << 0xd | uVar176 >> 0x13) ^ (uVar176 << 0xf | uVar176 >> 0x11) ^ uVar176 >> 10;
    *puVar154 = auVar166._0_8_;
    puVar154 = puVar155;
  } while (&local_48 != puVar155);
  auVar194 = *(undefined1 (*) [16])(param_1 + 4);
  piVar157 = (int *)local_148;
  piVar160 = &DAT_00107360;
  uVar216 = param_1[3];
  uVar219 = param_1[2];
  uVar176 = param_1[5];
  uVar223 = param_1[6];
  uVar56 = param_1[4];
  uVar153 = *param_1;
  uVar158 = param_1[7];
  uVar206 = param_1[1];
  do {
    uVar159 = uVar206;
    uVar206 = uVar153;
    uVar68 = uVar56;
    uVar156 = uVar223;
    uVar223 = uVar176;
    uVar162 = uVar219;
    piVar161 = piVar160 + 1;
    iVar152 = ((uVar68 >> 6 | uVar68 << 0x1a) ^ (uVar68 >> 0xb | uVar68 << 0x15) ^
              (uVar68 << 7 | uVar68 >> 0x19)) + *piVar157 + *piVar160 +
              (~uVar68 & uVar156 ^ uVar68 & uVar223) + uVar158;
    uVar56 = iVar152 + uVar216;
    uVar153 = iVar152 + ((uVar206 >> 2 | uVar206 << 0x1e) ^ (uVar206 >> 0xd | uVar206 << 0x13) ^
                        (uVar206 << 10 | uVar206 >> 0x16)) +
                        ((uVar159 ^ uVar162) & uVar206 ^ uVar159 & uVar162);
    piVar157 = piVar157 + 1;
    piVar160 = piVar161;
    uVar216 = uVar162;
    uVar219 = uVar159;
    uVar176 = uVar68;
    uVar158 = uVar156;
  } while (piVar161 != (int *)&DAT_00107460);
  *param_1 = uVar153 + *param_1;
  param_1[1] = uVar206 + param_1[1];
  param_1[2] = uVar159 + param_1[2];
  param_1[3] = uVar162 + param_1[3];
  param_1[4] = uVar56 + auVar194._0_4_;
  param_1[5] = uVar68 + auVar194._4_4_;
  param_1[6] = uVar223 + auVar194._8_4_;
  param_1[7] = uVar156 + auVar194._12_4_;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00102460

/* WARNING: Type propagation algorithm not settling */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00102460(undefined4 *param_1,ulong param_2,undefined8 *param_3)

{
  ulong uVar1;
  short sVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  char cVar7;
  char cVar11;
  char cVar18;
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  unkbyte10 Var23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  unkbyte10 Var27;
  uint uVar28;
  long lVar29;
  undefined1 *puVar30;
  ulong uVar31;
  byte bVar33;
  int iVar34;
  long lVar35;
  undefined4 *puVar36;
  undefined4 *puVar37;
  long in_FS_OFFSET;
  undefined4 uVar38;
  undefined8 uVar39;
  undefined1 auVar40 [12];
  undefined1 auVar41 [12];
  undefined1 auVar43 [16];
  undefined1 auVar53 [16];
  undefined1 auVar56 [16];
  undefined1 auVar59 [16];
  undefined1 auVar62 [16];
  undefined1 auVar66 [16];
  undefined8 uVar70;
  undefined1 auVar71 [16];
  undefined1 auVar82 [16];
  undefined3 uVar86;
  undefined1 auVar87 [12];
  ushort uVar98;
  ushort uVar99;
  ushort uVar100;
  undefined1 auVar88 [16];
  undefined1 auVar89 [16];
  undefined1 auVar91 [16];
  undefined1 auVar101 [16];
  ushort uVar102;
  ushort uVar103;
  ushort uVar104;
  undefined1 auVar105 [16];
  undefined1 auVar109 [16];
  undefined1 auVar113 [16];
  ushort uVar117;
  ushort uVar118;
  ushort uVar119;
  undefined1 auVar120 [16];
  undefined2 uVar131;
  undefined1 auVar121 [16];
  ulong local_e8;
  undefined8 uStack_e0;
  ulong local_d8;
  undefined8 uStack_d0;
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  undefined1 local_a8 [16];
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  long local_40;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar12;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar19;
  char cVar20;
  ulong uVar32;
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar54 [16];
  undefined1 auVar49 [16];
  undefined1 auVar42 [16];
  undefined1 auVar50 [16];
  undefined1 auVar55 [16];
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar57 [16];
  undefined1 auVar58 [16];
  undefined1 auVar63 [16];
  undefined1 auVar67 [16];
  undefined1 auVar60 [16];
  undefined1 auVar64 [16];
  undefined1 auVar68 [16];
  undefined1 auVar61 [16];
  undefined1 auVar65 [16];
  undefined1 auVar69 [16];
  undefined1 auVar72 [16];
  undefined1 auVar73 [16];
  undefined1 auVar74 [16];
  undefined1 auVar75 [16];
  undefined1 auVar76 [16];
  undefined1 auVar77 [16];
  undefined1 auVar83 [16];
  undefined1 auVar78 [16];
  undefined1 auVar79 [16];
  undefined1 auVar84 [16];
  undefined1 auVar80 [16];
  undefined1 auVar81 [16];
  undefined2 uVar85;
  undefined1 auVar92 [16];
  undefined1 auVar93 [16];
  undefined1 auVar94 [16];
  undefined1 auVar90 [16];
  undefined1 auVar95 [16];
  undefined1 auVar96 [16];
  undefined1 auVar97 [16];
  undefined1 auVar106 [16];
  undefined1 auVar107 [16];
  undefined1 auVar108 [16];
  undefined1 auVar110 [16];
  undefined1 auVar111 [16];
  undefined1 auVar112 [16];
  ushort uVar114;
  ushort uVar115;
  ushort uVar116;
  undefined1 auVar122 [16];
  undefined1 auVar123 [16];
  undefined1 auVar124 [16];
  undefined1 auVar125 [16];
  undefined1 auVar126 [16];
  undefined1 auVar127 [16];
  undefined1 auVar128 [16];
  undefined1 auVar129 [16];
  undefined1 auVar130 [16];
  
  uVar1 = param_2 * 8;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_e8 = _DAT_00107050;
  uStack_e0 = _UNK_00107058;
  local_d8 = _DAT_00107060;
  uStack_d0 = _UNK_00107068;
  if (0x3f < param_2) {
    puVar36 = param_1;
    do {
      puVar37 = puVar36 + 0x10;
      FUN_00102050(&local_e8,puVar36);
      puVar36 = puVar37;
    } while (0x3f < (long)param_1 + (param_2 - (long)puVar37));
    uVar31 = param_2 - 0x40;
    param_2 = (ulong)((uint)param_2 & 0x3f);
    param_1 = (undefined4 *)((long)param_1 + (uVar31 & 0xffffffffffffffc0) + 0x40);
  }
  local_c8 = (undefined1  [16])0x0;
  local_b8 = (undefined1  [16])0x0;
  local_a8 = (undefined1  [16])0x0;
  local_98 = (undefined1  [16])0x0;
  local_88 = (undefined1  [16])0x0;
  local_78 = (undefined1  [16])0x0;
  local_68 = (undefined1  [16])0x0;
  local_58 = (undefined1  [16])0x0;
  puVar36 = (undefined4 *)local_c8;
  if (7 < (uint)param_2) {
    uVar31 = 0;
    do {
      uVar28 = (int)uVar31 + 8;
      uVar32 = (ulong)uVar28;
      *(undefined8 *)((long)local_c8 + uVar31) = *(undefined8 *)((long)param_1 + uVar31);
      uVar31 = uVar32;
    } while (uVar28 < ((uint)param_2 & 0xfffffff8));
    puVar36 = (undefined4 *)((long)local_c8 + uVar32);
    param_1 = (undefined4 *)(uVar32 + (long)param_1);
  }
  lVar29 = 0;
  if ((param_2 & 4) != 0) {
    *puVar36 = *param_1;
    lVar29 = 4;
  }
  if ((param_2 & 2) != 0) {
    *(undefined2 *)((long)puVar36 + lVar29) = *(undefined2 *)((long)param_1 + lVar29);
    lVar29 = lVar29 + 2;
  }
  if ((param_2 & 1) == 0) {
    local_c8[param_2] = 0x80;
  }
  else {
    *(undefined1 *)((long)puVar36 + lVar29) = *(undefined1 *)((long)param_1 + lVar29);
    local_c8[param_2] = 0x80;
  }
  if (param_2 < 0x38) {
    lVar29 = 0x3f;
    lVar35 = 0x40;
  }
  else {
    lVar29 = 0x7f;
    lVar35 = 0x80;
  }
  iVar34 = 0;
  puVar30 = (undefined1 *)(lVar29 + (long)local_c8);
  do {
    bVar33 = (byte)iVar34;
    iVar34 = iVar34 + 8;
    *puVar30 = (char)(uVar1 >> (bVar33 & 0x3f));
    puVar30 = puVar30 + -1;
  } while (iVar34 != 0x40);
  FUN_00102050(&local_e8);
  if (lVar35 == 0x80) {
    FUN_00102050(&local_e8,local_88);
  }
  auVar101._8_8_ = 0;
  auVar101._0_8_ = DAT_00107030;
  uVar119 = (ushort)((ulong)uStack_e0 >> 0x30);
  uVar100 = (ushort)(local_e8 >> 0x30);
  uVar118 = (ushort)((ulong)uStack_e0 >> 0x20);
  uVar99 = (ushort)(local_e8 >> 0x20);
  uVar117 = (ushort)((ulong)uStack_e0 >> 0x10);
  uVar98 = (ushort)(local_e8 >> 0x10);
  auVar58._8_4_ = 0;
  auVar58._0_8_ = local_e8;
  auVar58._12_2_ = uVar100;
  auVar58._14_2_ = uVar119;
  auVar57._12_4_ = auVar58._12_4_;
  auVar57._8_2_ = 0;
  auVar57._0_8_ = local_e8;
  auVar57._10_2_ = uVar118;
  auVar56._10_6_ = auVar57._10_6_;
  auVar56._8_2_ = uVar99;
  auVar56._0_8_ = local_e8;
  auVar21._2_8_ = auVar56._8_8_;
  auVar21._0_2_ = uVar117;
  auVar21._10_6_ = 0;
  auVar88._12_4_ = 0;
  auVar88._0_12_ = SUB1612(auVar21 << 0x30,4);
  auVar88 = auVar88 << 0x20;
  uVar104 = (ushort)((ulong)uStack_d0 >> 0x30);
  uVar116 = (ushort)(local_d8 >> 0x30);
  auVar108._8_4_ = 0;
  auVar108._0_8_ = local_d8;
  auVar108._12_2_ = uVar116;
  auVar108._14_2_ = uVar104;
  uVar103 = (ushort)((ulong)uStack_d0 >> 0x20);
  auVar107._12_4_ = auVar108._12_4_;
  auVar107._8_2_ = 0;
  auVar107._0_8_ = local_d8;
  auVar107._10_2_ = uVar103;
  uVar115 = (ushort)(local_d8 >> 0x20);
  auVar106._10_6_ = auVar107._10_6_;
  auVar106._8_2_ = uVar115;
  auVar106._0_8_ = local_d8;
  uVar102 = (ushort)((ulong)uStack_d0 >> 0x10);
  auVar22._2_8_ = auVar106._8_8_;
  auVar22._0_2_ = uVar102;
  uVar114 = (ushort)(local_d8 >> 0x10);
  auVar22._10_6_ = 0;
  auVar109._0_2_ = (ushort)local_d8;
  auVar105._12_4_ = 0;
  auVar105._0_12_ = SUB1612(auVar22 << 0x30,4);
  auVar105 = auVar105 << 0x20;
  auVar61._0_12_ = auVar88._0_12_;
  auVar61._12_2_ = uVar117;
  auVar61._14_2_ = uVar119;
  auVar60._12_4_ = auVar61._12_4_;
  auVar60._0_10_ = auVar88._0_10_;
  auVar60._10_2_ = uVar100;
  auVar59._10_6_ = auVar60._10_6_;
  auVar59._0_8_ = auVar88._0_8_;
  auVar59._8_2_ = uVar98;
  auVar120._8_8_ = auVar59._8_8_;
  auVar120._6_2_ = uVar118;
  auVar120._4_2_ = (ushort)uStack_e0;
  auVar120._2_2_ = uVar99;
  auVar120._0_2_ = (ushort)local_e8;
  auVar120 = auVar101 & auVar120;
  auVar89._0_2_ = (ushort)local_e8 >> 8;
  auVar89._2_2_ = uVar99 >> 8;
  auVar89._4_2_ = (ushort)uStack_e0 >> 8;
  auVar89._6_2_ = uVar118 >> 8;
  auVar89._8_2_ = uVar98 >> 8;
  auVar89._10_2_ = uVar100 >> 8;
  auVar89._12_2_ = uVar117 >> 8;
  auVar89._14_2_ = uVar119 >> 8;
  auVar112._0_12_ = auVar105._0_12_;
  auVar112._12_2_ = uVar102;
  auVar112._14_2_ = uVar104;
  auVar111._12_4_ = auVar112._12_4_;
  auVar111._0_10_ = auVar105._0_10_;
  auVar111._10_2_ = uVar116;
  auVar110._10_6_ = auVar111._10_6_;
  auVar110._0_8_ = auVar105._0_8_;
  auVar110._8_2_ = uVar114;
  auVar109._8_8_ = auVar110._8_8_;
  auVar109._6_2_ = uVar103;
  auVar109._4_2_ = (ushort)uStack_d0;
  auVar109._2_2_ = uVar115;
  auVar88 = auVar101 & auVar109;
  auVar113._0_2_ = auVar109._0_2_ >> 8;
  auVar113._2_2_ = uVar115 >> 8;
  auVar113._4_2_ = (ushort)uStack_d0 >> 8;
  auVar113._6_2_ = uVar103 >> 8;
  auVar113._8_2_ = uVar114 >> 8;
  auVar113._10_2_ = uVar116 >> 8;
  auVar113._12_2_ = uVar102 >> 8;
  auVar113._14_2_ = uVar104 >> 8;
  sVar2 = auVar120._0_2_;
  sVar3 = auVar120._2_2_;
  sVar4 = auVar120._4_2_;
  sVar5 = auVar120._6_2_;
  sVar6 = auVar88._0_2_;
  cVar7 = (0 < sVar6) * (sVar6 < 0x100) * auVar88[0] - (0xff < sVar6);
  sVar6 = auVar88._2_2_;
  cVar8 = (0 < sVar6) * (sVar6 < 0x100) * auVar88[2] - (0xff < sVar6);
  sVar6 = auVar88._4_2_;
  cVar9 = (0 < sVar6) * (sVar6 < 0x100) * auVar88[4] - (0xff < sVar6);
  sVar6 = auVar88._6_2_;
  cVar10 = (0 < sVar6) * (sVar6 < 0x100) * auVar88[6] - (0xff < sVar6);
  auVar113 = auVar113 & auVar101;
  auVar89 = auVar89 & auVar101;
  uVar99 = auVar89._0_2_;
  cVar11 = (uVar99 != 0) * (uVar99 < 0x100) * auVar89[0] - (0xff < uVar99);
  uVar99 = auVar89._2_2_;
  cVar12 = (uVar99 != 0) * (uVar99 < 0x100) * auVar89[2] - (0xff < uVar99);
  uVar85 = CONCAT11(cVar12,cVar11);
  uVar99 = auVar89._4_2_;
  cVar13 = (uVar99 != 0) * (uVar99 < 0x100) * auVar89[4] - (0xff < uVar99);
  uVar86 = CONCAT12(cVar13,uVar85);
  uVar99 = auVar89._6_2_;
  cVar14 = (uVar99 != 0) * (uVar99 < 0x100) * auVar89[6] - (0xff < uVar99);
  uVar38 = CONCAT13(cVar14,uVar86);
  uVar99 = auVar113._0_2_;
  cVar15 = (uVar99 != 0) * (uVar99 < 0x100) * auVar113[0] - (0xff < uVar99);
  uVar99 = auVar113._2_2_;
  cVar16 = (uVar99 != 0) * (uVar99 < 0x100) * auVar113[2] - (0xff < uVar99);
  uVar99 = auVar113._4_2_;
  cVar17 = (uVar99 != 0) * (uVar99 < 0x100) * auVar113[4] - (0xff < uVar99);
  uVar99 = auVar113._6_2_;
  bVar33 = (uVar99 != 0) * (uVar99 < 0x100) * auVar113[6] - (0xff < uVar99);
  auVar87._0_8_ = CONCAT44((int)(((uint5)bVar33 << 0x20) >> 8),uVar38);
  auVar87._8_4_ = uVar38;
  auVar90._12_4_ = uVar38;
  auVar90._0_12_ = auVar87;
  auVar130._0_14_ = auVar90._0_14_;
  auVar130[0xe] = bVar33;
  auVar130[0xf] = cVar10;
  auVar129._14_2_ = auVar130._14_2_;
  auVar129._0_13_ = auVar90._0_13_;
  auVar129[0xd] = cVar9;
  auVar128._13_3_ = auVar129._13_3_;
  auVar128[0xc] = cVar17;
  auVar128._0_12_ = auVar87;
  auVar127._12_4_ = auVar128._12_4_;
  auVar127._0_11_ = auVar87._0_11_;
  auVar127[0xb] = cVar8;
  auVar126._11_5_ = auVar127._11_5_;
  auVar126._0_10_ = auVar87._0_10_;
  auVar126[10] = cVar16;
  auVar125._10_6_ = auVar126._10_6_;
  auVar125._0_9_ = auVar87._0_9_;
  auVar125[9] = cVar7;
  auVar124._9_7_ = auVar125._9_7_;
  auVar124[8] = cVar15;
  auVar124._0_8_ = auVar87._0_8_;
  Var23 = CONCAT91(CONCAT81(auVar124._8_8_,
                            (0 < sVar5) * (sVar5 < 0x100) * auVar120[6] - (0xff < sVar5)),cVar14);
  auVar123._6_10_ = Var23;
  auVar123[5] = (0 < sVar4) * (sVar4 < 0x100) * auVar120[4] - (0xff < sVar4);
  auVar123[4] = cVar13;
  auVar123._0_4_ = uVar38;
  auVar122._4_12_ = auVar123._4_12_;
  auVar122[3] = (0 < sVar3) * (sVar3 < 0x100) * auVar120[2] - (0xff < sVar3);
  auVar122._0_3_ = uVar86;
  auVar121._3_13_ = auVar122._3_13_;
  auVar121[2] = cVar12;
  auVar121._0_2_ = uVar85;
  auVar62[3] = (0 < sVar2) * (sVar2 < 0x100) * auVar120[0] - (0xff < sVar2);
  auVar62[2] = cVar11;
  auVar97[0xe] = bVar33;
  auVar97._0_14_ = auVar130._0_14_;
  auVar97[0xf] = cVar10;
  auVar96._14_2_ = auVar97._14_2_;
  auVar96[0xd] = cVar9;
  auVar96._0_13_ = auVar129._0_13_;
  auVar95._13_3_ = auVar96._13_3_;
  auVar95[0xc] = cVar17;
  auVar95._0_12_ = auVar87;
  auVar94._12_4_ = auVar95._12_4_;
  auVar94[0xb] = cVar8;
  auVar94._0_11_ = auVar127._0_11_;
  auVar93._11_5_ = auVar94._11_5_;
  auVar93[10] = cVar16;
  auVar93._0_10_ = auVar126._0_10_;
  auVar92._10_6_ = auVar93._10_6_;
  auVar92[9] = cVar7;
  auVar92._0_9_ = auVar125._0_9_;
  auVar91._9_7_ = auVar92._9_7_;
  auVar91[8] = cVar15;
  auVar91._0_8_ = auVar87._0_8_;
  uVar1 = CONCAT44(CONCAT22(uVar119,uVar117),CONCAT22(uVar100,uVar98)) & DAT_00107030;
  uVar31 = CONCAT44(CONCAT22(uVar104,uVar102),CONCAT22(uVar116,uVar114)) & DAT_00107030;
  sVar2 = (short)uVar1;
  cVar7 = (0 < sVar2) * (sVar2 < 0x100) * (char)uVar1 - (0xff < sVar2);
  sVar2 = (short)(uVar1 >> 0x10);
  cVar8 = (0 < sVar2) * (sVar2 < 0x100) * (char)(uVar1 >> 0x10) - (0xff < sVar2);
  sVar2 = (short)(uVar1 >> 0x20);
  sVar3 = (short)(uVar1 >> 0x30);
  cVar9 = (0 < sVar3) * (sVar3 < 0x100) * (char)(uVar1 >> 0x30) - (0xff < sVar3);
  sVar3 = (short)uVar31;
  cVar10 = (0 < sVar3) * (sVar3 < 0x100) * (char)uVar31 - (0xff < sVar3);
  sVar3 = (short)(uVar31 >> 0x10);
  cVar11 = (0 < sVar3) * (sVar3 < 0x100) * (char)(uVar31 >> 0x10) - (0xff < sVar3);
  sVar3 = (short)(uVar31 >> 0x20);
  cVar12 = (0 < sVar3) * (sVar3 < 0x100) * (char)(uVar31 >> 0x20) - (0xff < sVar3);
  sVar3 = (short)(uVar31 >> 0x30);
  cVar13 = (0 < sVar3) * (sVar3 < 0x100) * (char)(uVar31 >> 0x30) - (0xff < sVar3);
  auVar88 = ZEXT716(CONCAT34((int3)(CONCAT16((char)((ulong)uStack_e0 >> 0x38),
                                             (uint6)(byte)((ulong)uStack_e0 >> 0x18) << 0x20) >>
                                   0x20),
                             (uint)CONCAT12((char)(local_e8 >> 0x38),
                                            (ushort)(byte)(local_e8 >> 0x18)))) & auVar101;
  auVar101 = auVar101 &
             ZEXT716(CONCAT34((int3)(CONCAT16((char)((ulong)uStack_d0 >> 0x38),
                                              (uint6)(byte)((ulong)uStack_d0 >> 0x18) << 0x20) >>
                                    0x20),
                              (uint)CONCAT12((char)(local_d8 >> 0x38),
                                             (ushort)(byte)(local_d8 >> 0x18))));
  uVar99 = auVar88._0_2_;
  cVar14 = (uVar99 != 0) * (uVar99 < 0x100) * auVar88[0] - (0xff < uVar99);
  uVar99 = auVar88._2_2_;
  cVar15 = (uVar99 != 0) * (uVar99 < 0x100) * auVar88[2] - (0xff < uVar99);
  auVar44._0_2_ = CONCAT11(cVar15,cVar14);
  uVar99 = auVar88._4_2_;
  cVar16 = (uVar99 != 0) * (uVar99 < 0x100) * auVar88[4] - (0xff < uVar99);
  auVar45._0_3_ = CONCAT12(cVar16,auVar44._0_2_);
  uVar99 = auVar88._6_2_;
  cVar17 = (uVar99 != 0) * (uVar99 < 0x100) * auVar88[6] - (0xff < uVar99);
  uVar38 = CONCAT13(cVar17,auVar45._0_3_);
  uVar99 = auVar101._0_2_;
  cVar18 = (uVar99 != 0) * (uVar99 < 0x100) * auVar101[0] - (0xff < uVar99);
  uVar99 = auVar101._2_2_;
  cVar19 = (uVar99 != 0) * (uVar99 < 0x100) * auVar101[2] - (0xff < uVar99);
  uVar99 = auVar101._4_2_;
  cVar20 = (uVar99 != 0) * (uVar99 < 0x100) * auVar101[4] - (0xff < uVar99);
  uVar99 = auVar101._6_2_;
  bVar33 = (uVar99 != 0) * (uVar99 < 0x100) * auVar101[6] - (0xff < uVar99);
  auVar40._0_8_ = CONCAT44((int)(((uint5)bVar33 << 0x20) >> 8),uVar38);
  auVar40._8_4_ = uVar38;
  auVar42._12_4_ = uVar38;
  auVar42._0_12_ = auVar40;
  auVar52._0_14_ = auVar42._0_14_;
  auVar52[0xe] = bVar33;
  auVar52[0xf] = cVar13;
  auVar51._14_2_ = auVar52._14_2_;
  auVar51._0_13_ = auVar42._0_13_;
  auVar51[0xd] = cVar12;
  auVar50._13_3_ = auVar51._13_3_;
  auVar50[0xc] = cVar20;
  auVar50._0_12_ = auVar40;
  auVar49._12_4_ = auVar50._12_4_;
  auVar49._0_11_ = auVar40._0_11_;
  auVar49[0xb] = cVar11;
  auVar48._11_5_ = auVar49._11_5_;
  auVar48._0_10_ = auVar40._0_10_;
  auVar48[10] = cVar19;
  auVar47._10_6_ = auVar48._10_6_;
  auVar47._0_9_ = auVar40._0_9_;
  auVar47[9] = cVar10;
  auVar46._9_7_ = auVar47._9_7_;
  auVar46[8] = cVar18;
  auVar46._0_8_ = auVar40._0_8_;
  uVar39 = auVar46._8_8_;
  auVar26._1_8_ = uVar39;
  auVar26[0] = cVar9;
  auVar26._9_7_ = 0;
  auVar25._10_6_ = 0;
  auVar25._0_10_ = SUB1610(auVar26 << 0x38,6);
  auVar24._11_5_ = 0;
  auVar24._0_11_ = SUB1611(auVar25 << 0x30,5);
  auVar45._4_12_ = SUB1612(auVar24 << 0x28,4);
  auVar45[3] = cVar8;
  auVar44._3_13_ = auVar45._3_13_;
  auVar44[2] = cVar15;
  auVar43._2_14_ = auVar44._2_14_;
  auVar43[1] = cVar7;
  auVar43[0] = cVar14;
  auVar81[0xe] = bVar33;
  auVar81._0_14_ = auVar52._0_14_;
  auVar81[0xf] = cVar13;
  auVar80._14_2_ = auVar81._14_2_;
  auVar80[0xd] = cVar12;
  auVar80._0_13_ = auVar51._0_13_;
  auVar79._13_3_ = auVar80._13_3_;
  auVar79[0xc] = cVar20;
  auVar79._0_12_ = auVar40;
  auVar78._12_4_ = auVar79._12_4_;
  auVar78[0xb] = cVar11;
  auVar78._0_11_ = auVar49._0_11_;
  auVar77._11_5_ = auVar78._11_5_;
  auVar77[10] = cVar19;
  auVar77._0_10_ = auVar48._0_10_;
  auVar76._10_6_ = auVar77._10_6_;
  auVar76[9] = cVar10;
  auVar76._0_9_ = auVar47._0_9_;
  auVar75._9_7_ = auVar76._9_7_;
  auVar75[8] = cVar18;
  auVar75._0_8_ = auVar40._0_8_;
  Var27 = CONCAT91(CONCAT81(auVar75._8_8_,cVar9),cVar17);
  auVar74._6_10_ = Var27;
  auVar74[5] = (0 < sVar2) * (sVar2 < 0x100) * (char)(uVar1 >> 0x20) - (0xff < sVar2);
  auVar74[4] = cVar16;
  auVar74._0_4_ = uVar38;
  auVar73._4_12_ = auVar74._4_12_;
  auVar73[3] = cVar8;
  auVar73._0_3_ = auVar45._0_3_;
  auVar72._3_13_ = auVar73._3_13_;
  auVar72[2] = cVar15;
  auVar72._0_2_ = auVar44._0_2_;
  auVar71._2_14_ = auVar72._2_14_;
  auVar71._0_2_ = CONCAT11(cVar7,cVar14);
  auVar41._8_4_ = auVar43._0_4_;
  auVar41._0_8_ = uVar39;
  uVar131 = (undefined2)Var23;
  uVar85 = (undefined2)Var27;
  auVar84._0_12_ = auVar71._0_12_;
  auVar84._12_2_ = uVar85;
  auVar84._14_2_ = uVar131;
  auVar83._12_4_ = auVar84._12_4_;
  auVar83._0_10_ = auVar71._0_10_;
  auVar83._10_2_ = auVar123._4_2_;
  auVar82._10_6_ = auVar83._10_6_;
  auVar82._0_8_ = auVar71._0_8_;
  auVar82._8_2_ = auVar74._4_2_;
  auVar65._12_2_ = uVar85;
  auVar65._0_12_ = auVar84._0_12_;
  auVar65._14_2_ = uVar131;
  auVar64._12_4_ = auVar65._12_4_;
  auVar64._10_2_ = auVar123._4_2_;
  auVar64._0_10_ = auVar83._0_10_;
  auVar63._10_6_ = auVar64._10_6_;
  auVar63._8_2_ = auVar74._4_2_;
  auVar63._0_8_ = auVar82._0_8_;
  auVar62._8_8_ = auVar63._8_8_;
  auVar62._6_2_ = auVar121._2_2_;
  auVar62._4_2_ = auVar72._2_2_;
  auVar62._0_2_ = auVar71._0_2_;
  uVar70 = CONCAT44(auVar83._12_4_,auVar82._8_4_);
  *param_3 = auVar62._0_8_;
  auVar55._12_2_ = auVar51._14_2_;
  auVar55._0_12_ = auVar41;
  auVar55._14_2_ = auVar96._14_2_;
  auVar54._12_4_ = auVar55._12_4_;
  auVar54._0_10_ = auVar41._0_10_;
  auVar54._10_2_ = auVar95._12_2_;
  auVar53._10_6_ = auVar54._10_6_;
  auVar53._8_2_ = auVar50._12_2_;
  auVar53._0_8_ = uVar39;
  auVar69._12_2_ = auVar51._14_2_;
  auVar69._0_12_ = auVar41;
  auVar69._14_2_ = auVar96._14_2_;
  auVar68._12_4_ = auVar69._12_4_;
  auVar68._10_2_ = auVar95._12_2_;
  auVar68._0_10_ = auVar54._0_10_;
  auVar67._10_6_ = auVar68._10_6_;
  auVar67._8_2_ = auVar50._12_2_;
  auVar67._0_8_ = uVar39;
  auVar66._8_8_ = auVar67._8_8_;
  auVar66._6_2_ = auVar93._10_2_;
  auVar66._4_2_ = auVar48._10_2_;
  auVar66._2_2_ = auVar91._8_2_;
  auVar66._0_2_ = auVar46._8_2_;
  uVar39 = CONCAT44(auVar54._12_4_,auVar53._8_4_);
  param_3[1] = uVar70;
  param_3[2] = auVar66._0_8_;
  param_3[3] = uVar39;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00102880

void FUN_00102880(int *param_1,uint *param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  
  uVar1 = *param_2;
  uVar2 = param_2[1];
  iVar3 = 0;
  do {
    iVar3 = iVar3 + -0x61c88647;
    uVar1 = uVar1 + (uVar2 * 0x10 + *param_1 ^ (uVar2 >> 5) + param_1[1] ^ iVar3 + uVar2);
    uVar2 = uVar2 + (uVar1 * 0x10 + param_1[2] ^ (uVar1 >> 5) + param_1[3] ^ iVar3 + uVar1);
  } while (iVar3 != -0x3910c8e0);
  *param_2 = uVar1;
  param_2[1] = uVar2;
  return;
}


// Function: FUN_00102940

void FUN_00102940(undefined8 param_1,undefined8 *param_2,undefined8 *param_3,ulong param_4)

{
  long lVar1;
  ulong uVar2;
  byte *pbVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  undefined8 local_50;
  undefined8 local_48;
  long local_40;
  
  uVar4 = *param_2;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_4 < 8) {
    uVar6 = 0;
  }
  else {
    puVar5 = param_3;
    uVar2 = 8;
    do {
      uVar6 = uVar2;
      local_50 = uVar4;
      FUN_00102880(param_1,&local_50);
      uVar4 = *puVar5;
      lVar1 = 0;
      local_48 = uVar4;
      pbVar3 = (byte *)&local_48;
      do {
        *(byte *)((long)puVar5 + lVar1) =
             (byte)(*(uint *)((long)&local_50 + (long)((int)(uint)lVar1 >> 2) * 4) >>
                   (sbyte)(((uint)lVar1 & 3) << 3)) ^ *pbVar3;
        lVar1 = lVar1 + 1;
        pbVar3 = pbVar3 + 1;
      } while (lVar1 != 8);
      puVar5 = puVar5 + 1;
      uVar2 = uVar6 + 8;
    } while (uVar6 + 8 <= param_4);
  }
  if (uVar6 < param_4) {
    local_50 = uVar4;
    FUN_00102880(param_1,&local_50);
    uVar2 = 0;
    do {
      pbVar3 = (byte *)((long)param_3 + uVar2 + uVar6);
      *pbVar3 = *pbVar3 ^ (byte)(*(uint *)((long)&local_50 + (uVar2 & 0xfffffffffffffffc)) >>
                                (sbyte)(((uint)uVar2 & 3) << 3));
      uVar2 = uVar2 + 1;
    } while (uVar2 != param_4 - uVar6);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00102a70

ulong FUN_00102a70(void *param_1,ulong param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  ulong uVar4;
  ulong uVar5;
  uint uVar6;
  long in_FS_OFFSET;
  undefined1 local_138 [16];
  undefined1 local_128 [16];
  undefined1 local_118 [16];
  undefined1 local_108 [16];
  undefined1 local_f8 [184];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_2 < 0x50) || (uVar4 = (ulong)((uint)param_2 & 0xf), (param_2 & 0xf) != 0)) {
    param_2 = 0xffffffff;
  }
  else {
    param_2 = param_2 - 0x40;
    uVar6 = 0;
    do {
      uVar5 = param_2 - uVar4;
      if (0x40 < uVar5) {
        uVar5 = 0x40;
      }
      bVar1 = *(byte *)((long)param_1 + (ulong)(uVar6 + 0xb & 0x3f));
      bVar2 = *(byte *)((long)param_1 + (ulong)(uVar6 + 0x11 & 0x3f));
      FUN_00102e90(*(byte *)((long)param_1 + (ulong)(uVar6 & 0x3f)) & 0x1f,local_138);
      FUN_00102e90(bVar1 & 0x1f,local_128);
      FUN_00102e90(bVar2 & 0x1f,local_118);
      FUN_00101570(local_138,local_f8);
      FUN_00101680(local_f8,local_128,local_108);
      iVar3 = FUN_00101f10(local_108,local_118,(long)param_1 + 0x40 + uVar4,uVar5,0);
      if (iVar3 < 0) {
        param_2 = 0xfffffffd;
        goto LAB_00102bd5;
      }
      uVar4 = uVar4 + uVar5;
      uVar6 = uVar6 + 1;
    } while (uVar4 < param_2);
    memmove(param_1,(void *)((long)param_1 + 0x40),param_2);
    param_2 = param_2 & 0xffffffff;
  }
LAB_00102bd5:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return param_2;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00102e90

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00102e90(uint param_1,uint *param_2)

{
  long lVar1;
  char cVar2;
  undefined2 uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  cVar2 = ((char)param_1 + '\x01') * -0x62;
  lVar1 = (ulong)param_1 * 0x10;
  uVar3 = CONCAT11(cVar2,cVar2);
  uVar4 = CONCAT22(uVar3,uVar3);
  uVar5 = uVar4 ^ *(uint *)(&UNK_00107464 + lVar1) ^ _UNK_00107074;
  uVar6 = uVar4 ^ *(uint *)(&UNK_00107468 + lVar1) ^ _UNK_00107078;
  uVar7 = uVar4 ^ *(uint *)(&UNK_0010746c + lVar1) ^ _UNK_0010707c;
  *param_2 = uVar4 ^ *(uint *)(&DAT_00107460 + lVar1) ^ _DAT_00107070;
  param_2[1] = uVar5;
  param_2[2] = uVar6;
  param_2[3] = uVar7;
  return;
}


// Function: FUN_00102f00

undefined8
FUN_00102f00(long *param_1,long param_2,undefined8 *param_3,int param_4,undefined8 *param_5,
            int param_6)

{
  undefined1 uVar1;
  ulong uVar2;
  void *__src;
  byte bVar3;
  undefined8 uVar4;
  int iVar5;
  uint uVar6;
  undefined8 uVar7;
  ulong uVar8;
  ulong uVar9;
  byte bVar10;
  uint uVar11;
  int iVar12;
  uint *puVar13;
  undefined4 *puVar14;
  ulong uVar15;
  uint uVar16;
  int iVar17;
  long lVar18;
  void *__dest;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  ulong local_1088 [2];
  int *local_1078;
  uint local_1070;
  uint local_106c;
  undefined8 local_1068;
  ulong auStack_1060 [3];
  uint local_1048 [2];
  ulong auStack_1040 [2];
  uint auStack_1030 [4];
  ulong auStack_1020 [2];
  uint auStack_1010 [1012];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_6 == 0x11) {
    uVar7 = 0xffffff9b;
    goto LAB_00103005;
  }
  if (param_4 != 0) {
    puVar13 = local_1048;
    iVar17 = 0;
    do {
      uVar7 = param_3[1];
      iVar5 = iVar17 + 1;
      *(undefined8 *)puVar13 = *param_3;
      *(undefined8 *)(puVar13 + 2) = uVar7;
      uVar7 = param_3[3];
      *(undefined8 *)(puVar13 + 4) = param_3[2];
      *(undefined8 *)(puVar13 + 6) = uVar7;
      if (param_4 == iVar5) {
        uVar16 = *(uint *)(param_2 + 0x48);
        if (uVar16 == 0) goto LAB_00103ae3;
        lVar18 = *(long *)(param_2 + 0x40);
        goto LAB_00102fbe;
      }
      param_3 = param_3 + 4;
      puVar13 = puVar13 + 8;
      iVar17 = iVar5;
    } while (iVar5 != 0x80);
    uVar7 = 0xffffff9a;
    goto LAB_00103005;
  }
  uVar16 = *(uint *)(param_2 + 0x48);
  if (uVar16 != 0) {
    lVar18 = *(long *)(param_2 + 0x40);
    iVar5 = 0;
LAB_00102fbe:
    uVar15 = 0;
LAB_00102fd7:
    iVar17 = (int)uVar15;
    uVar8 = uVar15 & 0xffffffff;
    uVar15 = (ulong)(iVar17 + 1);
    bVar10 = *(byte *)(lVar18 + uVar8);
    switch(bVar10) {
    case 0xb:
    case 0x1f:
    case 0x24:
    case 0x34:
    case 0x43:
      if ((iVar5 < 1) || (iVar17 = iVar5 + -1, iVar17 == 0)) break;
      lVar20 = (long)iVar17;
      if (*(int *)(&local_1068 + lVar20 * 4) == 0 && local_1048[lVar20 * 8] == 0) {
        lVar19 = (long)(iVar5 + -2);
        uVar11 = (uint)auStack_1040[lVar19 * 4];
        if (bVar10 == 0x24) {
          uVar8 = (ulong)((int)auStack_1040[lVar20 * 4] * uVar11);
        }
        else {
          bVar3 = (byte)auStack_1040[lVar20 * 4];
          if (bVar10 < 0x25) {
            uVar8 = (ulong)(uVar11 << (bVar3 & 0x1f));
            if (bVar10 != 0xb) {
              uVar8 = (ulong)(uVar11 >> (bVar3 & 0x1f));
            }
          }
          else {
            uVar6 = uVar11 << (bVar3 & 0x1f) | uVar11 >> 0x20 - (bVar3 & 0x1f);
            if (bVar10 != 0x34) {
              uVar6 = uVar11 >> (bVar3 & 0x1f) | uVar11 << 0x20 - (bVar3 & 0x1f);
            }
            uVar8 = (ulong)uVar6;
          }
        }
        if (0x7f < iVar5 + -2) goto LAB_00103165;
        auStack_1040[lVar19 * 4] = uVar8;
        auStack_1040[lVar19 * 4 + 1] = 0;
        auStack_1030[lVar19 * 8] = 0;
        iVar5 = iVar17;
        goto LAB_00103090;
      }
      uVar7 = 0xffffff60;
      goto LAB_00103005;
    default:
      uVar7 = 0xffffff6a;
      goto LAB_00103005;
    case 0x15:
      if (0 < iVar5) {
        iVar5 = iVar5 + -1;
        goto LAB_00103090;
      }
      break;
    case 0x1d:
      if (iVar5 < 1) goto LAB_001030a5;
      lVar18 = (long)(iVar5 + -1);
      uVar15 = auStack_1040[lVar18 * 4];
      *param_5 = *(undefined8 *)(local_1048 + lVar18 * 8);
      param_5[1] = uVar15;
      uVar4 = *(undefined8 *)(auStack_1030 + lVar18 * 8);
      uVar7 = 0;
      param_5[2] = auStack_1040[lVar18 * 4 + 1];
      param_5[3] = uVar4;
      goto LAB_00103005;
    case 0x28:
      if (iVar5 < 1) {
        uVar7 = 0xffffff93;
      }
      else {
        if (iVar5 < 0x80) {
          iVar17 = iVar5 + -1;
          iVar5 = iVar5 + 1;
          lVar20 = (long)iVar17;
          uVar8 = auStack_1040[lVar20 * 4];
          uVar2 = auStack_1040[lVar20 * 4 + 1];
          uVar11 = auStack_1030[lVar20 * 8];
          auStack_1030[lVar20 * 8 + 2] = local_1048[lVar20 * 8];
          auStack_1020[lVar20 * 4] = uVar8;
          auStack_1020[lVar20 * 4 + 1] = uVar2;
          auStack_1010[lVar20 * 8] = uVar11;
          goto LAB_00103090;
        }
LAB_00103165:
        uVar7 = 0xffffff98;
      }
      goto LAB_00103005;
    case 0x2a:
      if (0 < iVar5) {
        lVar20 = (long)(iVar5 + -1);
        if (local_1048[lVar20 * 8] == 1) {
          if (0x7f < iVar5 + -1) goto LAB_00103165;
          uVar11 = auStack_1030[lVar20 * 8];
          local_1048[lVar20 * 8] = 0;
          auStack_1040[lVar20 * 4 + 1] = 0;
          auStack_1040[lVar20 * 4] = (ulong)uVar11;
          auStack_1030[lVar20 * 8] = 0;
          goto switchD_00102ff6_caseD_8a;
        }
        uVar7 = 0xffffff89;
        goto LAB_00103005;
      }
      break;
    case 0x37:
      if (iVar17 + 5U <= uVar16) {
        if (0x7f < iVar5) goto LAB_00103165;
        lVar20 = (long)iVar5;
        iVar5 = iVar5 + 1;
        auStack_1040[lVar20 * 4] =
             (long)(int)((uint)*(byte *)(lVar18 + (ulong)(iVar17 + 4)) << 0x18 |
                        (uint)*(byte *)(lVar18 + (ulong)(iVar17 + 2)) << 8 |
                        (uint)*(byte *)(lVar18 + (ulong)(iVar17 + 3)) << 0x10 |
                        (uint)*(byte *)(lVar18 + uVar15));
        uVar15 = (ulong)(iVar17 + 5U);
        local_1048[lVar20 * 8] = 0;
        auStack_1040[lVar20 * 4 + 1] = 0;
        auStack_1030[lVar20 * 8] = 0;
        goto LAB_00103090;
      }
      goto LAB_00103b4a;
    case 0x3c:
    case 0x52:
    case 0x5e:
    case 0x71:
    case 0x79:
    case 0x89:
    case 0xb1:
    case 0xc6:
    case 0xd7:
      if ((0 < iVar5) && (iVar17 = iVar5 + -1, iVar17 != 0)) {
        lVar20 = (long)iVar17;
        uVar11 = iVar5 - 2;
        lVar19 = (long)(int)uVar11;
        uVar6 = local_1048[lVar20 * 8];
        uVar8 = auStack_1040[lVar20 * 4];
        iVar5 = *(int *)(&local_1068 + lVar20 * 4);
        uVar2 = auStack_1040[lVar19 * 4];
        if ((bVar10 == 0x3c) || (bVar10 == 0x89)) {
          if (iVar5 == 1) {
            if (uVar6 != 1) goto LAB_00103b0e;
            uVar6 = 0;
            if (auStack_1030[lVar19 * 8] == auStack_1030[lVar20 * 8]) {
              local_1070 = uVar11;
              iVar5 = memcmp((void *)auStack_1040[lVar19 * 4 + 1],
                             (void *)auStack_1040[lVar20 * 4 + 1],(ulong)auStack_1030[lVar19 * 8]);
              uVar6 = (uint)(iVar5 == 0);
              uVar11 = local_1070;
            }
          }
          else {
            if (iVar5 != 0 || uVar6 != 0) {
LAB_00103b0e:
              uVar7 = 0xffffff91;
              goto LAB_00103005;
            }
            uVar6 = (uint)(uVar2 == uVar8);
          }
          if (bVar10 != 0x3c) {
            uVar6 = uVar6 ^ 1;
          }
          if (0x7f < (int)uVar11) goto LAB_00103165;
          *(int *)(&local_1068 + lVar20 * 4) = 0;
          uVar9 = (ulong)(int)uVar6;
        }
        else {
          if (iVar5 != 0 || uVar6 != 0) {
            uVar7 = 0xffffff90;
            goto LAB_00103005;
          }
          if (bVar10 == 0x79) {
            uVar9 = uVar2 - uVar8;
          }
          else if (bVar10 < 0x7a) {
            if (bVar10 == 0x5e) {
              uVar9 = (ulong)((long)uVar2 < (long)uVar8);
            }
            else {
              uVar9 = uVar2 + uVar8;
              if (bVar10 == 0x71) {
                uVar9 = (ulong)((long)uVar8 < (long)uVar2);
              }
            }
          }
          else {
            uVar9 = uVar2 & uVar8;
            if (bVar10 != 0xc6) {
              uVar9 = uVar2 | uVar8;
              if (bVar10 != 0xd7) {
                uVar9 = uVar2 ^ uVar8;
              }
            }
          }
          if (0x7f < (int)uVar11) goto LAB_00103165;
        }
        auStack_1040[lVar19 * 4] = uVar9;
        auStack_1040[lVar19 * 4 + 1] = 0;
        auStack_1030[lVar19 * 8] = 0;
        iVar5 = iVar17;
        goto LAB_00103090;
      }
      break;
    case 0x47:
      if (((0 < iVar5) && (iVar5 + -1 != 0)) && (iVar17 = iVar5 + -2, iVar17 != 0)) {
        lVar20 = (long)(iVar5 + -1);
        if ((*(int *)(&local_1068 + lVar20 * 4) == 0 && local_1048[lVar20 * 8] == 0) &&
           ((int)local_1088[lVar20 * 4] == 1)) {
          uVar8 = auStack_1040[lVar20 * 4];
          uVar2 = auStack_1040[(long)iVar17 * 4];
          if (-1 < (long)(uVar8 | uVar2)) {
            lVar20 = (long)(iVar5 + -3);
            if ((long)(uVar8 + uVar2) <= (long)(ulong)auStack_1030[lVar20 * 8]) {
              if (0x7f < iVar5 + -3) goto LAB_00103165;
              auStack_1040[lVar20 * 4 + 1] = auStack_1040[lVar20 * 4 + 1] + uVar2;
              auStack_1040[lVar20 * 4] = 0;
              auStack_1030[lVar20 * 8] = (uint)uVar8;
              iVar5 = iVar17;
              goto LAB_00103090;
            }
          }
          uVar7 = 0xffffff8a;
        }
        else {
          uVar7 = 0xffffff8b;
        }
        goto LAB_00103005;
      }
      break;
    case 0x4d:
      if (1 < iVar5) {
        lVar19 = (long)(iVar5 + -1);
        uVar11 = local_1048[lVar19 * 8];
        uVar8 = auStack_1040[lVar19 * 4];
        uVar2 = auStack_1040[lVar19 * 4 + 1];
        uVar6 = auStack_1030[lVar19 * 8];
        lVar20 = (long)(iVar5 + -2);
        uVar9 = auStack_1040[lVar20 * 4];
        *(undefined8 *)(local_1048 + lVar19 * 8) = *(undefined8 *)(local_1048 + lVar20 * 8);
        auStack_1040[lVar19 * 4] = uVar9;
        uVar9 = auStack_1040[lVar20 * 4 + 1];
        uVar7 = *(undefined8 *)(auStack_1030 + lVar20 * 8);
        *(uint *)(&local_1068 + lVar19 * 4) = uVar11;
        auStack_1060[lVar19 * 4] = uVar8;
        auStack_1060[lVar19 * 4 + 1] = uVar2;
        local_1048[lVar19 * 8 + -2] = uVar6;
        auStack_1040[lVar19 * 4 + 1] = uVar9;
        *(undefined8 *)(auStack_1030 + lVar19 * 8) = uVar7;
        goto switchD_00102ff6_caseD_8a;
      }
      uVar7 = 0xffffff92;
      goto LAB_00103005;
    case 0x58:
      if (uVar16 < iVar17 + 3U) goto LAB_00103b4a;
      bVar10 = *(byte *)(lVar18 + (ulong)(iVar17 + 2));
      if (iVar5 < (int)(uint)bVar10) {
        uVar7 = 0xffffff88;
      }
      else if (*(char *)(lVar18 + uVar15) == '\x02') {
        if (bVar10 == 1) {
          lVar20 = (long)(iVar5 + -1);
          if (local_1048[lVar20 * 8] == 1) {
            lVar19 = param_1[6];
            uVar15 = lVar19 + 0x20;
            if (uVar15 <= (ulong)param_1[5]) {
              param_1[6] = uVar15;
              uVar15 = lVar19 + param_1[4];
              if (uVar15 != 0) {
                local_1070 = iVar17 + 3U;
                FUN_00102460(auStack_1040[lVar20 * 4 + 1],auStack_1030[lVar20 * 8]);
                if (0x7f < iVar5 + -1) goto LAB_00103165;
                local_1048[lVar20 * 8] = 1;
                auStack_1040[lVar20 * 4] = 0;
                auStack_1040[lVar20 * 4 + 1] = uVar15;
                uVar15 = (ulong)local_1070;
                auStack_1030[lVar20 * 8] = 0x20;
                goto LAB_00103090;
              }
            }
            uVar7 = 0xffffff81;
            goto LAB_00103005;
          }
        }
        uVar7 = 0xffffff82;
      }
      else {
        uVar7 = 0xffffff79;
      }
      goto LAB_00103005;
    case 0x5a:
      if (uVar16 < iVar17 + 2U) goto LAB_00103b4a;
      if (*(byte *)(lVar18 + uVar15) < 0x10) {
        if (0x7f < iVar5) goto LAB_00103165;
        lVar20 = (long)iVar5;
        uVar11 = *(uint *)((long)param_1 + (ulong)*(byte *)(lVar18 + uVar15) * 4 + 0x38);
        local_1048[lVar20 * 8] = 0;
        auStack_1040[lVar20 * 4] = (ulong)uVar11;
        auStack_1040[lVar20 * 4 + 1] = 0;
        auStack_1030[lVar20 * 8] = 0;
        uVar15 = (ulong)(iVar17 + 2U);
        iVar5 = iVar5 + 1;
        goto LAB_00103090;
      }
      uVar7 = 0xffffff5f;
      goto LAB_00103005;
    case 0x62:
    case 0xab:
    case 0xdc:
      uVar11 = iVar17 + 3;
      if (uVar16 < uVar11) goto LAB_00103b4a;
      if (bVar10 != 0x62) {
        if (iVar5 < 1) break;
        iVar5 = iVar5 + -1;
        if (local_1048[(long)iVar5 * 8] != 0) {
          uVar7 = 0xffffff8f;
          goto LAB_00103005;
        }
        if ((auStack_1040[(long)iVar5 * 4] != 0) == (bVar10 == 0xab)) {
          uVar15 = (ulong)uVar11;
          goto LAB_00103090;
        }
      }
      uVar15 = (long)CONCAT11(*(undefined1 *)(lVar18 + (ulong)(iVar17 + 2)),
                              *(undefined1 *)(lVar18 + uVar15)) + (ulong)uVar11;
      if (uVar15 <= uVar16) goto LAB_00103090;
      uVar7 = 0xffffff8e;
      goto LAB_00103005;
    case 0x66:
      if (uVar16 < iVar17 + 2U) goto LAB_00103b4a;
      if (0xf < *(byte *)(lVar18 + uVar15)) {
        uVar7 = 0xffffff5e;
        goto LAB_00103005;
      }
      if (0 < iVar5) {
        iVar5 = iVar5 + -1;
        if (local_1048[(long)iVar5 * 8] == 0) {
          *(int *)((long)param_1 + (ulong)*(byte *)(lVar18 + uVar15) * 4 + 0x38) =
               (int)auStack_1040[(long)iVar5 * 4];
          uVar15 = (ulong)(iVar17 + 2U);
          goto LAB_00103090;
        }
        uVar7 = 0xffffff5d;
        goto LAB_00103005;
      }
      break;
    case 0x6b:
      if (iVar17 + 9U <= uVar16) {
        iVar12 = 0;
        uVar8 = 0;
        do {
          bVar10 = (byte)iVar12;
          iVar12 = iVar12 + 8;
          uVar8 = uVar8 | (ulong)*(byte *)(lVar18 + uVar15) << (bVar10 & 0x3f);
          uVar15 = (ulong)((int)uVar15 + 1);
        } while (iVar12 != 0x40);
        if (0x7f < iVar5) goto LAB_00103165;
        lVar20 = (long)iVar5;
        local_1048[lVar20 * 8] = 0;
        auStack_1040[lVar20 * 4] = uVar8;
        auStack_1040[lVar20 * 4 + 1] = 0;
        auStack_1030[lVar20 * 8] = 0;
        uVar15 = (ulong)(iVar17 + 9U);
        iVar5 = iVar5 + 1;
        goto LAB_00103090;
      }
      goto LAB_00103b4a;
    case 0x7e:
      if ((0 < iVar5) && (iVar17 = iVar5 + -1, iVar17 != 0)) {
        lVar20 = (long)iVar17;
        if ((local_1048[lVar20 * 8] == 0) && (*(int *)(&local_1068 + lVar20 * 4) == 1)) {
          uVar8 = auStack_1040[lVar20 * 4];
          if (-1 < (long)uVar8) {
            lVar19 = (long)(iVar5 + -2);
            if ((long)(uVar8 + 3) < (long)(ulong)auStack_1030[lVar19 * 8]) {
              if (0x7f < iVar5 + -2) goto LAB_00103165;
              uVar2 = auStack_1040[lVar19 * 4 + 1];
              *(int *)(&local_1068 + lVar20 * 4) = 0;
              auStack_1040[lVar19 * 4 + 1] = 0;
              auStack_1030[lVar19 * 8] = 0;
              auStack_1040[lVar19 * 4] = (ulong)*(uint *)(uVar2 + uVar8);
              iVar5 = iVar17;
              goto LAB_00103090;
            }
          }
          uVar7 = 0xffffff5b;
        }
        else {
          uVar7 = 0xffffff5c;
        }
        goto LAB_00103005;
      }
      break;
    case 0x8a:
switchD_00102ff6_caseD_8a:
LAB_00103090:
      if (uVar16 <= (uint)uVar15) goto code_r0x00103098;
      goto LAB_00102fd7;
    case 0x8c:
      if (0 < iVar5) {
        lVar20 = (long)(iVar5 + -1);
        if (local_1048[lVar20 * 8] == 0) {
          lVar19 = param_1[6];
          uVar8 = lVar19 + 4;
          if (uVar8 <= (ulong)param_1[5]) {
            uVar2 = auStack_1040[lVar20 * 4];
            param_1[6] = uVar8;
            puVar14 = (undefined4 *)(lVar19 + param_1[4]);
            if (puVar14 != (undefined4 *)0x0) {
              *puVar14 = (int)uVar2;
              if (0x7f < iVar5 + -1) goto LAB_00103165;
              local_1048[lVar20 * 8] = 1;
              auStack_1040[lVar20 * 4] = 0;
              auStack_1040[lVar20 * 4 + 1] = (ulong)puVar14;
              auStack_1030[lVar20 * 8] = 4;
              goto switchD_00102ff6_caseD_8a;
            }
          }
          uVar7 = 0xffffff59;
        }
        else {
          uVar7 = 0xffffff5a;
        }
        goto LAB_00103005;
      }
      break;
    case 0x93:
      if ((0 < iVar5) && (iVar17 = iVar5 + -1, iVar17 != 0)) {
        lVar20 = (long)iVar17;
        if ((local_1048[lVar20 * 8] == 1) && (*(int *)(&local_1068 + lVar20 * 4) == 1)) {
          uVar11 = auStack_1030[lVar20 * 8];
          lVar19 = (long)(iVar5 + -2);
          uVar6 = auStack_1030[lVar19 * 8];
          local_1070 = uVar11 + uVar6;
          uVar8 = (ulong)local_1070 + param_1[6];
          if (uVar8 <= (ulong)param_1[5]) {
            __src = (void *)auStack_1040[lVar20 * 4 + 1];
            __dest = (void *)(param_1[6] + param_1[4]);
            param_1[6] = uVar8;
            if (__dest != (void *)0x0) {
              local_1088[0] = (ulong)uVar6;
              local_1088[1] = lVar19 * 0x20;
              local_1078 = (int *)(&local_1068 + lVar20 * 4);
              local_106c = uVar11;
              memcpy(__dest,(void *)auStack_1040[lVar19 * 4 + 1],local_1088[0]);
              memcpy((void *)((long)__dest + local_1088[0]),__src,(ulong)local_106c);
              if (0x7f < iVar5 + -2) goto LAB_00103165;
              *local_1078 = 1;
              *(undefined8 *)((long)auStack_1040 + local_1088[1]) = 0;
              *(void **)(local_1078 + 4) = __dest;
              *(uint *)((long)auStack_1030 + local_1088[1]) = local_1070;
              iVar5 = iVar17;
              goto LAB_00103090;
            }
          }
          uVar7 = 0xffffff8c;
        }
        else {
          uVar7 = 0xffffff8d;
        }
        goto LAB_00103005;
      }
      break;
    case 0x9f:
      if (uVar16 < iVar17 + 3U) goto LAB_00103b4a;
      uVar1 = *(undefined1 *)(lVar18 + (ulong)(iVar17 + 2));
      if ((uint)CONCAT11(uVar1,*(undefined1 *)(lVar18 + uVar15)) < *(uint *)(param_2 + 0x28)) {
        if (0x7f < iVar5) goto LAB_00103165;
        uVar8 = (ulong)CONCAT11(uVar1,*(undefined1 *)(lVar18 + uVar15));
        uVar15 = *(ulong *)(*(long *)(param_2 + 0x30) + uVar8 * 8);
        uVar11 = *(uint *)(*(long *)(param_2 + 0x38) + uVar8 * 4);
        lVar20 = (long)iVar5;
        local_1048[lVar20 * 8] = 1;
        auStack_1040[lVar20 * 4] = 0;
        auStack_1040[lVar20 * 4 + 1] = uVar15;
        auStack_1030[lVar20 * 8] = uVar11;
        uVar15 = (ulong)(iVar17 + 3U);
        iVar5 = iVar5 + 1;
        goto LAB_00103090;
      }
      uVar7 = 0xffffff96;
      goto LAB_00103005;
    case 0xa2:
      if (uVar16 < iVar17 + 2U) goto LAB_00103b4a;
      if (iVar5 < 0x80) {
        if (*(char *)(lVar18 + uVar15) == '\0') {
          lVar20 = (long)iVar5;
          auStack_1040[lVar20 * 4 + 1] = param_1[2];
          uVar11 = *(uint *)(param_1 + 3);
          local_1048[lVar20 * 8] = 1;
          auStack_1030[lVar20 * 8] = uVar11;
          uVar15 = (ulong)(iVar17 + 2U);
          iVar5 = iVar5 + 1;
          goto LAB_00103090;
        }
        uVar7 = 0xffffff94;
      }
      else {
        uVar7 = 0xffffff95;
      }
      goto LAB_00103005;
    case 0xe4:
      if (uVar16 < iVar17 + 3U) {
LAB_00103b4a:
        uVar7 = 0xffffff97;
      }
      else if ((uint)*(byte *)(lVar18 + uVar15) < *(uint *)(param_1 + 1)) {
        bVar10 = *(byte *)(lVar18 + (ulong)(iVar17 + 2));
        if (iVar5 < (int)(uint)bVar10) {
          uVar7 = 0xffffff73;
        }
        else {
          iVar5 = iVar5 - (uint)bVar10;
          lVar20 = (long)iVar5;
          uVar7 = FUN_00102f00(param_1,(ulong)(uint)*(byte *)(lVar18 + uVar15) * 0x50 + *param_1,
                               local_1048 + lVar20 * 8,bVar10,&local_1068,param_6 + 1);
          if ((int)uVar7 == 0) {
            if (0x7f < iVar5) goto LAB_00103165;
            *(undefined8 *)(local_1048 + lVar20 * 8) = local_1068;
            auStack_1040[lVar20 * 4] = auStack_1060[0];
            auStack_1040[lVar20 * 4 + 1] = auStack_1060[1];
            *(ulong *)(auStack_1030 + lVar20 * 8) = auStack_1060[2];
            uVar15 = (ulong)(iVar17 + 3U);
            iVar5 = iVar5 + 1;
            goto LAB_00103090;
          }
        }
      }
      else {
        uVar7 = 0xffffff74;
      }
      goto LAB_00103005;
    case 0xfe:
      uVar7 = 0xffffff39;
      goto LAB_00103005;
    }
    uVar7 = 0xffffff99;
    goto LAB_00103005;
  }
  goto LAB_001030a5;
code_r0x00103098:
  if (0 < iVar5) {
    iVar17 = iVar5 + -1;
LAB_00103ae3:
    lVar18 = (long)iVar17;
    uVar7 = 0;
    uVar15 = auStack_1040[lVar18 * 4];
    *param_5 = *(undefined8 *)(local_1048 + lVar18 * 8);
    param_5[1] = uVar15;
    uVar4 = *(undefined8 *)(auStack_1030 + lVar18 * 8);
    param_5[2] = auStack_1040[lVar18 * 4 + 1];
    param_5[3] = uVar4;
    goto LAB_00103005;
  }
LAB_001030a5:
  *(undefined4 *)param_5 = 0;
  uVar7 = 0;
  param_5[1] = 0;
  param_5[2] = 0;
  *(undefined4 *)(param_5 + 3) = 0;
LAB_00103005:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar7;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00104120

void FUN_00104120(undefined8 *param_1,size_t param_2)

{
  void *pvVar1;
  ulong uVar2;
  undefined8 *puVar3;
  
  *param_1 = 0;
  param_1[0xe] = 0;
  puVar3 = (undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8);
  for (uVar2 = (ulong)(((int)param_1 -
                       (int)(undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8)) + 0x78U >> 3)
      ; uVar2 != 0; uVar2 = uVar2 - 1) {
    *puVar3 = 0;
    puVar3 = puVar3 + 1;
  }
  param_1[5] = param_2;
  pvVar1 = malloc(param_2);
  param_1[4] = pvVar1;
  return;
}


// Function: FUN_00104160

void FUN_00104160(long *param_1)

{
  ulong uVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  byte bVar5;
  
  bVar5 = 0;
  if ((int)param_1[1] != 0) {
    lVar2 = 0;
    do {
      lVar3 = lVar2 + 1;
      free(*(void **)(*param_1 + 0x30 + lVar2 * 0x50));
      free(*(void **)(*param_1 + 0x38 + lVar2 * 0x50));
      lVar2 = lVar3;
    } while ((uint)lVar3 < *(uint *)(param_1 + 1));
  }
  free((void *)*param_1);
  free((void *)param_1[4]);
  *param_1 = 0;
  param_1[0xe] = 0;
  puVar4 = (undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8);
  for (uVar1 = (ulong)(((int)param_1 -
                       (int)(undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8)) + 0x78U >> 3)
      ; uVar1 != 0; uVar1 = uVar1 - 1) {
    *puVar4 = 0;
    puVar4 = puVar4 + (ulong)bVar5 * -2 + 1;
  }
  return;
}


// Function: FUN_00104340

undefined1  [16]
FUN_00104340(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 auVar1 [16];
  
  syscall();
  auVar1._8_8_ = param_4;
  auVar1._0_8_ = param_1;
  return auVar1;
}


// Function: FUN_00104350

undefined1  [16] FUN_00104350(void)

{
  syscall();
  return ZEXT816(0x65);
}


// Function: FUN_00104370

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

bool FUN_00104370(void)

{
  long lVar1;
  long lVar2;
  char *pcVar3;
  int iVar4;
  ulong *puVar5;
  char cVar6;
  char *pcVar7;
  byte bVar8;
  long in_FS_OFFSET;
  bool bVar9;
  undefined8 extraout_XMM0_Qb;
  undefined1 auVar10 [16];
  ulong local_1048;
  byte local_1040;
  byte local_103f;
  undefined1 local_1038 [16];
  undefined1 local_1028;
  undefined1 local_1027;
  char local_1018 [4104];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  bVar8 = 0x5a;
  local_1028 = 0x73;
  local_1038._8_4_ = 0x5a5a5a5a;
  local_1038._0_8_ = 0x5a5a5a5a5a5a5a5a;
  local_1038._12_4_ = 0x5a5a5a5a;
  local_1038 = local_1038 ^ _DAT_00107040;
  local_1027 = 0;
  lVar1 = FUN_00104340(2,local_1038,0,0);
  if (-1 < lVar1) {
    lVar2 = FUN_00104340(0,lVar1,local_1018,0xfff);
    auVar10._0_8_ = FUN_00104340(3,lVar1,0,0);
    auVar10._8_8_ = extraout_XMM0_Qb;
    if (0 < lVar2) {
      local_1018[lVar2] = '\0';
      pcVar7 = local_1018;
      auVar10 = pshuflw(auVar10,ZEXT216(CONCAT11(bVar8,bVar8)),0);
      local_103f = bVar8 ^ 0x60;
      local_1040 = bVar8 ^ 0x3e;
      local_1048 = auVar10._0_8_ ^ DAT_00107028;
      for (; cVar6 = *pcVar7, cVar6 != '\0'; pcVar7 = pcVar7 + 1) {
        puVar5 = &local_1048;
        pcVar3 = pcVar7;
        while (*pcVar3 == (char)*puVar5) {
          pcVar3 = pcVar3 + 1;
          puVar5 = (ulong *)((long)puVar5 + 1);
          if (pcVar3 == pcVar7 + 10) {
            cVar6 = pcVar7[10];
            if (cVar6 != ' ') goto LAB_001044bd;
            do {
              do {
                cVar6 = pcVar3[1];
                pcVar3 = pcVar3 + 1;
              } while (cVar6 == ' ');
LAB_001044bd:
            } while (cVar6 == '\t');
            if ((byte)(cVar6 - 0x30U) < 10) {
              iVar4 = 0;
              do {
                pcVar3 = pcVar3 + 1;
                iVar4 = (int)(char)(cVar6 + -0x30) + iVar4 * 10;
                cVar6 = *pcVar3;
              } while ((byte)(cVar6 - 0x30U) < 10);
              bVar9 = true;
              if (iVar4 != 0) goto LAB_0010451f;
            }
            goto LAB_00104510;
          }
        }
        while (cVar6 != '\n') {
          cVar6 = pcVar7[1];
          pcVar7 = pcVar7 + 1;
          if (cVar6 == '\0') goto LAB_00104510;
        }
      }
    }
  }
LAB_00104510:
  lVar1 = FUN_00104350();
  bVar9 = lVar1 == -1;
LAB_0010451f:
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return bVar9;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00105220

undefined4 FUN_00105220(undefined4 param_1,undefined4 *param_2,undefined2 param_3)

{
  in(param_3);
  out(*param_2,param_3);
  in(param_3);
  return param_1;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

