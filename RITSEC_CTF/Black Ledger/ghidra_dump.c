
// Function: _DT_INIT

void _DT_INIT(void)

{
  FUN_00400e8c();
  return;
}


// Function: FUN_004006d0

void FUN_004006d0(void)

{
  (*(code *)PTR_0041fff8)();
  return;
}


// Function: FUN_00400780

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_00400780(void)

{
  uint uVar1;
  undefined1 auVar2 [16];
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  ulong uVar18;
  ulong uVar19;
  ulong uVar20;
  ulong uVar21;
  undefined4 uVar22;
  int iVar23;
  char *pcVar24;
  size_t sVar25;
  undefined8 *puVar26;
  long lVar27;
  ulong uVar28;
  undefined *puVar29;
  undefined *extraout_x1;
  ulong uVar30;
  uint uVar31;
  undefined *puVar32;
  uint uVar33;
  uint uVar34;
  undefined4 *puVar35;
  long extraout_x8;
  long extraout_x8_00;
  long extraout_x8_01;
  long extraout_x8_02;
  uint *puVar36;
  uint *extraout_x8_03;
  uint extraout_w9;
  undefined8 *extraout_x9;
  undefined8 *extraout_x9_00;
  undefined8 extraout_x9_01;
  long extraout_x10;
  long extraout_x10_00;
  undefined8 uVar37;
  undefined8 extraout_x10_01;
  undefined8 extraout_x10_02;
  undefined *puVar38;
  undefined *extraout_x10_03;
  ulong extraout_x11;
  byte *pbVar39;
  byte *extraout_x11_00;
  byte *extraout_x11_01;
  uint uVar40;
  uint extraout_w12;
  uint extraout_w12_00;
  uint extraout_w13;
  uint uVar41;
  uint extraout_w13_00;
  uint extraout_w13_01;
  ulong uVar42;
  long extraout_x14;
  uint uVar43;
  byte bVar44;
  byte bVar45;
  byte bVar46;
  byte bVar47;
  byte bVar48;
  byte bVar49;
  byte bVar50;
  byte bVar51;
  byte bVar52;
  byte bVar53;
  byte bVar54;
  byte bVar55;
  byte bVar56;
  byte bVar57;
  byte bVar58;
  byte bVar59;
  byte bVar60;
  byte bVar61;
  byte bVar62;
  byte bVar63;
  byte bVar64;
  byte bVar65;
  byte bVar66;
  byte bVar67;
  byte bVar68;
  byte bVar69;
  byte bVar70;
  byte bVar71;
  byte bVar72;
  byte bVar73;
  byte bVar74;
  undefined8 uVar75;
  undefined1 auVar76 [16];
  undefined1 auVar77 [16];
  undefined1 auVar78 [16];
  undefined8 uVar79;
  undefined1 auVar80 [16];
  undefined8 uVar81;
  undefined1 auVar82 [16];
  uint3 uVar83;
  undefined8 uVar84;
  undefined8 uVar85;
  uint local_f0;
  uint uStack_ec;
  uint uStack_e8;
  uint uStack_e4;
  byte local_e0;
  byte bStack_df;
  byte bStack_de;
  byte bStack_dd;
  byte bStack_dc;
  byte bStack_db;
  byte bStack_da;
  byte bStack_d9;
  byte bStack_d8;
  byte bStack_d7;
  byte bStack_d6;
  byte bStack_d5;
  byte bStack_d4;
  byte bStack_d3;
  byte bStack_d2;
  byte bStack_d1;
  byte bStack_d0;
  byte bStack_cf;
  byte bStack_ce;
  byte bStack_cd;
  byte bStack_cc;
  byte bStack_cb;
  byte bStack_ca;
  byte bStack_c9;
  uint local_c8;
  int local_c4;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  uint local_a0 [4];
  undefined4 local_90;
  uint uStack_8c;
  undefined4 uStack_88;
  int local_84;
  byte bVar86;
  
  puts("The Black Ledger waits below deck.");
  puts("Speak the captain\'s 32-rune course.");
  fwrite(&DAT_00401330,1,2,stdout);
  pcVar24 = fgets((char *)local_a0,0xa0,stdin);
  if (pcVar24 != (char *)0x0) {
    sVar25 = strcspn((char *)local_a0,"\r\n");
    *(char *)((long)local_a0 + sVar25) = '\0';
    lVar27 = 0;
    auVar82 = ZEXT816(0);
    if (sVar25 == 0x20) {
      do {
        auVar76 = *(undefined1 (*) [16])((long)local_a0 + lVar27);
        pbVar39 = (byte *)(
                          "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                          + lVar27);
        lVar3 = lVar27 + 1;
        lVar4 = lVar27 + 2;
        lVar5 = lVar27 + 3;
        lVar6 = lVar27 + 4;
        lVar7 = lVar27 + 5;
        lVar8 = lVar27 + 6;
        lVar9 = lVar27 + 7;
        lVar10 = lVar27 + 8;
        lVar11 = lVar27 + 9;
        lVar12 = lVar27 + 10;
        lVar13 = lVar27 + 0xb;
        lVar14 = lVar27 + 0xc;
        lVar15 = lVar27 + 0xd;
        lVar16 = lVar27 + 0xe;
        lVar17 = lVar27 + 0xf;
        lVar27 = lVar27 + 0x10;
        auVar78[0] = auVar82[0] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar14] ^ auVar76[0xc] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar10] ^ auVar76[8] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar6] ^ auVar76[4] | *pbVar39 ^ auVar76[0];
        auVar78._1_3_ = 0;
        auVar78[4] = auVar82[4] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar15] ^ auVar76[0xd] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar11] ^ auVar76[9] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar7] ^ auVar76[5] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar3] ^ auVar76[1];
        auVar78._5_3_ = 0;
        auVar78[8] = auVar82[8] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar16] ^ auVar76[0xe] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar12] ^ auVar76[10] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar8] ^ auVar76[6] |
                     "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                     [lVar4] ^ auVar76[2];
        auVar78[9] = auVar82[9];
        auVar78[10] = auVar82[10];
        auVar78[0xb] = auVar82[0xb];
        auVar78[0xc] = auVar82[0xc] |
                       "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                       [lVar17] ^ auVar76[0xf] |
                       "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                       [lVar13] ^ auVar76[0xb] |
                       "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                       [lVar9] ^ auVar76[7] |
                       "zo21_parrot_loot_fake_way_out_xxA painted chest clicks open, but there is only dust."
                       [lVar5] ^ auVar76[3];
        auVar78[0xd] = auVar82[0xd];
        auVar78[0xe] = auVar82[0xe];
        auVar78[0xf] = auVar82[0xf];
        auVar82 = auVar78;
      } while (lVar27 != 0x20);
      auVar82 = NEON_ext(auVar78,ZEXT816(0),8,1);
      auVar76[0] = auVar82[0] | auVar78[0];
      auVar76[1] = auVar82[1];
      auVar76[2] = auVar82[2];
      auVar76[3] = auVar82[3];
      auVar76[4] = auVar82[4] | auVar78[4];
      auVar76[5] = auVar82[5];
      auVar76[6] = auVar82[6];
      auVar76[7] = auVar82[7];
      auVar76[8] = auVar82[8] | auVar78[8];
      auVar76[9] = auVar82[9] | auVar78[9];
      auVar76[10] = auVar82[10] | auVar78[10];
      auVar76[0xb] = auVar82[0xb] | auVar78[0xb];
      auVar76[0xc] = auVar82[0xc] | auVar78[0xc];
      auVar76[0xd] = auVar82[0xd] | auVar78[0xd];
      auVar76[0xe] = auVar82[0xe] | auVar78[0xe];
      auVar76[0xf] = auVar82[0xf] | auVar78[0xf];
      auVar82 = NEON_ext(auVar76,ZEXT816(0),4,1);
      if (CONCAT13(auVar82[3] | auVar76[3],
                   CONCAT12(auVar82[2] | auVar76[2],
                            CONCAT11(auVar82[1] | auVar76[1],auVar82[0] | auVar76[0]))) == 0) {
        puts("A painted chest clicks open, but there is only dust.");
      }
      else {
        puVar35 = &DAT_004013c0;
        puVar32 = &DAT_00401460;
        uVar43 = local_a0[2];
        uVar33 = local_a0[3];
        while( true ) {
          while( true ) {
            FUN_00400f80(uVar43,*puVar35,puVar35[2],puVar32);
            uStack_e8 = FUN_00400f80(uVar33,*(undefined4 *)(extraout_x8 + 4),
                                     *(undefined4 *)(extraout_x8 + 0xc),extraout_x10 + 5);
            uStack_e8 = uStack_e8 ^ extraout_w13;
            if ((extraout_x11 & 1) != 0) break;
            puVar35 = (undefined4 *)(extraout_x8_00 + 0x10);
            puVar32 = (undefined *)(extraout_x10_00 + 10);
            uVar43 = extraout_w9;
            uVar33 = uStack_e8;
          }
          if (extraout_x11 == 9) break;
          puVar35 = (undefined4 *)(extraout_x8_00 + 0x10);
          puVar32 = (undefined *)(extraout_x10_00 + 10);
          uVar43 = uStack_e8;
          uVar33 = extraout_w9;
        }
        uStack_e4 = extraout_w9;
        local_c0 = CONCAT44(uStack_8c,local_90);
        uStack_b8 = CONCAT44(local_84,uStack_88);
        pbVar39 = &switchD_00400a00::switchdataD_004010d0;
        puVar26 = &DAT_004016d0;
        uVar40 = 0x25390348;
        lVar27 = 0;
        uVar37 = 0x6d2b79f5;
        local_f0 = uVar33;
        uStack_ec = uVar43;
        local_b0 = 0;
        uStack_a8 = 0;
        uVar75 = DAT_004026f0;
        uVar79 = DAT_004026f8;
        bVar44 = (byte)DAT_00402700;
        bVar45 = DAT_00402700._1_1_;
        bVar46 = DAT_00402700._2_1_;
        bVar47 = DAT_00402700._3_1_;
        bVar48 = DAT_00402700._4_1_;
        bVar49 = DAT_00402700._5_1_;
        bVar50 = DAT_00402700._6_1_;
        bVar51 = DAT_00402700._7_1_;
        do {
          uVar81 = NEON_ushl(CONCAT44(uVar40,uVar40),uVar75,4);
          uVar84 = NEON_ushl(CONCAT44(uVar40,uVar40),uVar79,4);
          uVar85 = *(undefined8 *)(lVar27 + (long)puVar26);
          bVar52 = (byte)((ulong)uVar81 >> 0x20);
          bVar53 = (byte)((ulong)uVar84 >> 0x20);
          bVar86 = (byte)((ulong)uVar85 >> 0x10) ^ bVar46 ^ (byte)uVar84;
          uVar83 = CONCAT12(bVar86,CONCAT11((byte)((ulong)uVar85 >> 8) ^ bVar45 ^ bVar52,
                                            (byte)uVar85 ^ bVar44 ^ (byte)uVar81));
          uVar34 = CONCAT13((byte)((ulong)uVar85 >> 0x38) ^ bVar51 ^ bVar53,
                            CONCAT12((byte)((ulong)uVar85 >> 0x30) ^ bVar50 ^ (byte)uVar84,
                                     CONCAT11((byte)((ulong)uVar85 >> 0x28) ^ bVar49 ^ bVar52,
                                              (byte)((ulong)uVar85 >> 0x20) ^ bVar48 ^ (byte)uVar81)
                                    ));
          uVar41 = uVar83 & 0xff;
          if (uVar41 < 0xc) {
            uVar28 = (ulong)((uVar83 & 0xff00) >> 8 & 7);
            uVar42 = (ulong)(bVar86 & 7);
            uVar31 = (byte)((byte)((ulong)uVar85 >> 0x18) ^ bVar47 ^ bVar53) & 0x1f;
            uVar1 = (uVar83 & 0xff) - 1;
            if (uVar1 < 0xb) {
              switch((long)(char)pbVar39[uVar1] * 4 + 0x400a04) {
              case 0x400a04:
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     *(int *)((long)&local_c0 + uVar28 * 4) * (uVar34 | 1);
                break;
              case 0x400a1c:
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     *(int *)((long)&local_c0 + uVar28 * 4) + uVar34;
                break;
              case 0x400a30:
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     *(uint *)((long)&local_c0 + uVar28 * 4) ^ uVar34;
                break;
              case 0x400a44:
                uVar22 = *(undefined4 *)((long)&local_c0 + uVar28 * 4);
                *(undefined4 *)((long)&local_c0 + uVar28 * 4) =
                     *(undefined4 *)((long)&local_c0 + uVar42 * 4);
                *(undefined4 *)((long)&local_c0 + uVar42 * 4) = uVar22;
                break;
              case 0x400a60:
                uVar1 = *(uint *)((long)&local_c0 + uVar42 * 4);
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     ((uVar1 >> (-uVar31 & 0x1f) | uVar1 << 0x20 - (-uVar31 & 0x1f)) ^
                     *(uint *)((long)&local_c0 + uVar28 * 4)) + uVar34;
                break;
              case 0x400a88:
                lVar27 = uVar28 * 4;
                uVar22 = FUN_00400f40(uVar34 ^ *(uint *)((long)&local_c0 + lVar27),&DAT_004014d0);
                *(undefined4 *)((long)&local_c0 + lVar27) = uVar22;
                lVar27 = extraout_x8_01;
                puVar26 = extraout_x9;
                uVar37 = extraout_x10_01;
                pbVar39 = extraout_x11_00;
                uVar40 = extraout_w12;
                uVar41 = extraout_w13_00;
                break;
              case 0x400aa4:
                uVar1 = *(uint *)((long)&local_c0 + uVar28 * 4);
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     uVar1 >> (-uVar31 & 0x1f) | uVar1 << 0x20 - (-uVar31 & 0x1f);
                break;
              case 0x400abc:
                *(int *)((long)&local_c0 + uVar28 * 4) =
                     *(int *)((long)&local_c0 + uVar28 * 4) + *(int *)((long)&local_c0 + uVar42 * 4)
                ;
                break;
              case 0x400ad8:
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     *(uint *)((long)&local_c0 + uVar28 * 4) ^
                     *(uint *)((long)&local_c0 + uVar42 * 4);
                break;
              case 0x400af4:
                uVar1 = *(int *)((long)&local_c0 + uVar28 * 4) +
                        *(int *)((long)&local_c0 + uVar42 * 4);
                *(uint *)((long)&local_c0 + uVar28 * 4) =
                     (uVar1 >> (-uVar31 & 0x1f) | uVar1 << 0x20 - (-uVar31 & 0x1f)) ^ uVar34;
                break;
              case 0x400b1c:
                lVar27 = uVar28 * 4;
                uVar31 = -uVar31;
                iVar23 = FUN_00400f40(*(undefined4 *)((long)&local_c0 + lVar27),&DAT_004015d0);
                *(uint *)((long)&local_c0 + lVar27) =
                     (*(uint *)((long)&local_c0 + extraout_x14) >> (uVar31 & 0x1f) |
                     *(uint *)((long)&local_c0 + extraout_x14) << 0x20 - (uVar31 & 0x1f)) + iVar23 ^
                     uVar34;
                lVar27 = extraout_x8_02;
                puVar26 = extraout_x9_00;
                uVar37 = extraout_x10_02;
                pbVar39 = extraout_x11_01;
                uVar40 = extraout_w12_00;
                uVar41 = extraout_w13_01;
              }
            }
            else {
              *(uint *)((long)&local_c0 + uVar28 * 4) = uVar34;
            }
          }
          else {
            if ((uVar83 & 0xff) == 0xff) break;
            local_c0 = CONCAT44(local_c0._4_4_ + 0x2468ace0,(int)local_c0) ^ 0x13579bdf;
          }
          uVar40 = uVar34 ^ uVar41 << 0x18 ^ uVar40 ^ (uint)lVar27;
          lVar27 = lVar27 + 8;
          uVar40 = (uVar40 >> 0x19 | uVar40 << 7) + (int)uVar37;
        } while (lVar27 != 0xfc8);
        auVar78 = ZEXT816(0);
        local_e0 = (byte)local_c0;
        bStack_df = local_c0._1_1_;
        bStack_de = local_c0._2_1_;
        bStack_dd = local_c0._3_1_;
        bStack_dc = local_c0._4_1_;
        bStack_db = local_c0._5_1_;
        bStack_da = local_c0._6_1_;
        bStack_d9 = local_c0._7_1_;
        bStack_d8 = (byte)uStack_b8;
        bStack_d7 = uStack_b8._1_1_;
        bStack_d6 = uStack_b8._2_1_;
        bStack_d5 = uStack_b8._3_1_;
        bStack_d4 = uStack_b8._4_1_;
        bStack_d3 = uStack_b8._5_1_;
        bStack_d2 = uStack_b8._6_1_;
        bStack_d1 = uStack_b8._7_1_;
        local_c8 = (uint)uStack_a8;
        local_c4 = (int)((ulong)uStack_a8 >> 0x20);
        bStack_d0 = (byte)local_b0;
        bStack_cf = local_b0._1_1_;
        bStack_ce = local_b0._2_1_;
        bStack_cd = local_b0._3_1_;
        bStack_cc = local_b0._4_1_;
        bStack_cb = local_b0._5_1_;
        bStack_ca = local_b0._6_1_;
        bStack_c9 = local_b0._7_1_;
        bVar59 = (byte)local_f0 ^ (byte)_DAT_00402710;
        bVar60 = (byte)(local_f0 >> 8) ^ (byte)((ulong)_DAT_00402710 >> 8);
        bVar61 = (byte)(local_f0 >> 0x10) ^ (byte)((ulong)_DAT_00402710 >> 0x10);
        bVar62 = (byte)(local_f0 >> 0x18) ^ (byte)((ulong)_DAT_00402710 >> 0x18);
        bVar63 = (byte)uStack_ec ^ (byte)((ulong)_DAT_00402710 >> 0x20);
        bVar64 = (byte)(uStack_ec >> 8) ^ (byte)((ulong)_DAT_00402710 >> 0x28);
        bVar65 = (byte)(uStack_ec >> 0x10) ^ (byte)((ulong)_DAT_00402710 >> 0x30);
        bVar66 = (byte)(uStack_ec >> 0x18) ^ (byte)((ulong)_DAT_00402710 >> 0x38);
        bVar67 = (byte)uStack_e8 ^ (byte)_UNK_00402718;
        bVar68 = (byte)(uStack_e8 >> 8) ^ (byte)((ulong)_UNK_00402718 >> 8);
        bVar69 = (byte)(uStack_e8 >> 0x10) ^ (byte)((ulong)_UNK_00402718 >> 0x10);
        bVar70 = (byte)(uStack_e8 >> 0x18) ^ (byte)((ulong)_UNK_00402718 >> 0x18);
        bVar71 = (byte)uStack_e4 ^ (byte)((ulong)_UNK_00402718 >> 0x20);
        bVar72 = (byte)(uStack_e4 >> 8) ^ (byte)((ulong)_UNK_00402718 >> 0x28);
        bVar73 = (byte)(uStack_e4 >> 0x10) ^ (byte)((ulong)_UNK_00402718 >> 0x30);
        bVar74 = (byte)(uStack_e4 >> 0x18) ^ (byte)((ulong)_UNK_00402718 >> 0x38);
        bVar44 = (byte)local_c0 ^ (byte)_DAT_00402720 | (byte)local_b0 ^ (byte)_DAT_00402730;
        bVar45 = local_c0._1_1_ ^ (byte)((ulong)_DAT_00402720 >> 8) |
                 local_b0._1_1_ ^ (byte)((ulong)_DAT_00402730 >> 8);
        bVar46 = local_c0._2_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x10) |
                 local_b0._2_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x10);
        bVar47 = local_c0._3_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x18) |
                 local_b0._3_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x18);
        bVar48 = local_c0._4_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x20) |
                 local_b0._4_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x20);
        bVar49 = local_c0._5_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x28) |
                 local_b0._5_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x28);
        bVar50 = local_c0._6_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x30) |
                 local_b0._6_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x30);
        bVar51 = local_c0._7_1_ ^ (byte)((ulong)_DAT_00402720 >> 0x38) |
                 local_b0._7_1_ ^ (byte)((ulong)_DAT_00402730 >> 0x38);
        bVar52 = (byte)uStack_b8 ^ (byte)_UNK_00402728 | (byte)uStack_a8 ^ (byte)_UNK_00402738;
        bVar53 = uStack_b8._1_1_ ^ (byte)((ulong)_UNK_00402728 >> 8) |
                 uStack_a8._1_1_ ^ (byte)((ulong)_UNK_00402738 >> 8);
        bVar86 = uStack_b8._2_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x10) |
                 uStack_a8._2_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x10);
        bVar54 = uStack_b8._3_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x18) |
                 uStack_a8._3_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x18);
        bVar55 = uStack_b8._4_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x20) |
                 uStack_a8._4_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x20);
        bVar56 = uStack_b8._5_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x28) |
                 uStack_a8._5_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x28);
        bVar57 = uStack_b8._6_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x30) |
                 uStack_a8._6_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x30);
        bVar58 = uStack_b8._7_1_ ^ (byte)((ulong)_UNK_00402728 >> 0x38) |
                 uStack_a8._7_1_ ^ (byte)((ulong)_UNK_00402738 >> 0x38);
        auVar2[1] = bVar60;
        auVar2[0] = bVar59;
        auVar2[2] = bVar61;
        auVar2[3] = bVar62;
        auVar2[4] = bVar63;
        auVar2[5] = bVar64;
        auVar2[6] = bVar65;
        auVar2[7] = bVar66;
        auVar2[8] = bVar67;
        auVar2[9] = bVar68;
        auVar2[10] = bVar69;
        auVar2[0xb] = bVar70;
        auVar2[0xc] = bVar71;
        auVar2[0xd] = bVar72;
        auVar2[0xe] = bVar73;
        auVar2[0xf] = bVar74;
        auVar76 = NEON_ext(auVar2,auVar78,8,1);
        auVar82[1] = bVar45;
        auVar82[0] = bVar44;
        auVar82[2] = bVar46;
        auVar82[3] = bVar47;
        auVar82[4] = bVar48;
        auVar82[5] = bVar49;
        auVar82[6] = bVar50;
        auVar82[7] = bVar51;
        auVar82[8] = bVar52;
        auVar82[9] = bVar53;
        auVar82[10] = bVar86;
        auVar82[0xb] = bVar54;
        auVar82[0xc] = bVar55;
        auVar82[0xd] = bVar56;
        auVar82[0xe] = bVar57;
        auVar82[0xf] = bVar58;
        auVar82 = NEON_ext(auVar82,auVar78,8,1);
        auVar77[0] = auVar76[0] | bVar59;
        auVar77[1] = auVar76[1] | bVar60;
        auVar77[2] = auVar76[2] | bVar61;
        auVar77[3] = auVar76[3] | bVar62;
        auVar77[4] = auVar76[4] | bVar63;
        auVar77[5] = auVar76[5] | bVar64;
        auVar77[6] = auVar76[6] | bVar65;
        auVar77[7] = auVar76[7] | bVar66;
        auVar77[8] = auVar76[8] | bVar67;
        auVar77[9] = auVar76[9] | bVar68;
        auVar77[10] = auVar76[10] | bVar69;
        auVar77[0xb] = auVar76[0xb] | bVar70;
        auVar77[0xc] = auVar76[0xc] | bVar71;
        auVar77[0xd] = auVar76[0xd] | bVar72;
        auVar77[0xe] = auVar76[0xe] | bVar73;
        auVar77[0xf] = auVar76[0xf] | bVar74;
        auVar80[0] = auVar82[0] | bVar44;
        auVar80[1] = auVar82[1] | bVar45;
        auVar80[2] = auVar82[2] | bVar46;
        auVar80[3] = auVar82[3] | bVar47;
        auVar80[4] = auVar82[4] | bVar48;
        auVar80[5] = auVar82[5] | bVar49;
        auVar80[6] = auVar82[6] | bVar50;
        auVar80[7] = auVar82[7] | bVar51;
        auVar80[8] = auVar82[8] | bVar52;
        auVar80[9] = auVar82[9] | bVar53;
        auVar80[10] = auVar82[10] | bVar86;
        auVar80[0xb] = auVar82[0xb] | bVar54;
        auVar80[0xc] = auVar82[0xc] | bVar55;
        auVar80[0xd] = auVar82[0xd] | bVar56;
        auVar80[0xe] = auVar82[0xe] | bVar57;
        auVar80[0xf] = auVar82[0xf] | bVar58;
        auVar76 = NEON_ext(auVar80,auVar78,4,1);
        auVar82 = NEON_ext(auVar77,auVar78,4,1);
        if (CONCAT13(auVar82[3] | auVar77[3] | auVar76[3] | auVar80[3],
                     CONCAT12(auVar82[2] | auVar77[2] | auVar76[2] | auVar80[2],
                              CONCAT11(auVar82[1] | auVar77[1] | auVar76[1] | auVar80[1],
                                       auVar82[0] | auVar77[0] | auVar76[0] | auVar80[0]))) == 0) {
          puVar26 = malloc(0x1b);
          pcVar24 = malloc(0x1b);
          if (puVar26 != (undefined8 *)0x0 && pcVar24 != (char *)0x0) {
            local_c0._0_4_ = local_a0[0] ^ uVar33 ^ 0x5b36c144;
            local_c0._4_4_ = local_a0[1] + 0x538a3ad4 + uVar43;
            puVar32 = &DAT_004021e0;
            puVar36 = &local_f0;
            puVar38 = &UNK_004025e0;
            uVar37 = 7;
            uVar28 = 0;
            puVar29 = &DAT_004015d0;
            uStack_b8._0_4_ = local_c8 ^ uStack_8c ^ 0xcad5668f;
            uStack_b8._4_4_ = local_c4 + local_84 + 0x1b4770af;
            do {
              uVar33 = (uint)uVar28;
              uVar42 = uVar28 & 3;
              lVar27 = uVar42 * 4;
              uVar30 = uVar28 & 3;
              uVar43 = uVar33 & 3;
              uVar28 = (ulong)(uVar33 + 1);
              uVar33 = *(uint *)(&local_e0 + (uVar28 & 7) * 4) ^
                       *(uint *)(puVar38 + ((ulong)(uVar33 + 2) & 3) * 4 + 0xe0) ^
                       puVar36[uVar42] ^ *(uint *)((long)&local_c0 + lVar27);
              uVar40 = -(int)uVar37 & 0x1f;
              uVar33 = uVar33 >> uVar40 | uVar33 << 0x20 - uVar40;
              *(uint *)((long)&local_c0 + lVar27) = uVar33;
              iVar23 = FUN_00400f40(uVar33 ^ *(uint *)(puVar38 + uVar30 * 4 + 0xe0),puVar29);
              lVar27 = ((ulong)(uVar43 + 1) & 3) * 4;
              *(int *)((long)&local_c0 + lVar27) = *(int *)((long)&local_c0 + lVar27) + iVar23;
              puVar29 = extraout_x1;
              puVar36 = extraout_x8_03;
              uVar37 = extraout_x9_01;
              puVar38 = extraout_x10_03;
            } while ((int)uVar28 != 0xc);
            uVar28 = 0;
            uVar43 = (uint)local_c0;
            uVar40 = local_c0._4_4_;
            uVar33 = (uint)uStack_b8;
            uVar34 = uStack_b8._4_4_;
            do {
              iVar23 = uVar43 + uVar34;
              *(byte *)((long)puVar26 + uVar28) =
                   (byte)((uint)iVar23 >> 0x10) ^ (byte)((uint)iVar23 >> 8) ^
                   (byte)iVar23 ^ (byte)((uint)iVar23 >> 0x18);
              uVar41 = uVar34 ^ uVar40;
              uVar31 = uVar43 ^ uVar33;
              uVar33 = uVar31 ^ uVar40 << 9;
              uVar34 = uVar41 >> 0x15 | uVar41 << 0xb;
              uVar43 = (uVar41 ^ uVar43) + *(int *)(puVar32 + (uVar28 & 3) * 4 + 0x4e0) +
                       extraout_x8_03[uVar28 & 3];
              uVar42 = uVar28 + 2;
              uVar28 = uVar28 + 1;
              uVar40 = uVar31 ^ uVar40 ^ *(uint *)(&local_e0 + (uVar42 & 7) * 4);
            } while (uVar28 != 0x1b);
            uVar75 = puVar26[1];
            uVar37 = *puVar26;
            lVar27 = 0x10;
            bVar44 = (byte)_DAT_00402740;
            uVar28 = (ulong)_DAT_00402740 >> 8;
            uVar42 = (ulong)_DAT_00402740 >> 0x10;
            uVar30 = (ulong)_DAT_00402740 >> 0x18;
            uVar18 = (ulong)_DAT_00402740 >> 0x20;
            uVar19 = (ulong)_DAT_00402740 >> 0x28;
            uVar20 = (ulong)_DAT_00402740 >> 0x30;
            uVar21 = (ulong)_DAT_00402740 >> 0x38;
            *(ulong *)(pcVar24 + 8) =
                 CONCAT17((byte)((ulong)uVar75 >> 0x38) ^ (byte)((ulong)_UNK_00402748 >> 0x38),
                          CONCAT16((byte)((ulong)uVar75 >> 0x30) ^
                                   (byte)((ulong)_UNK_00402748 >> 0x30),
                                   CONCAT15((byte)((ulong)uVar75 >> 0x28) ^
                                            (byte)((ulong)_UNK_00402748 >> 0x28),
                                            CONCAT14((byte)((ulong)uVar75 >> 0x20) ^
                                                     (byte)((ulong)_UNK_00402748 >> 0x20),
                                                     CONCAT13((byte)((ulong)uVar75 >> 0x18) ^
                                                              (byte)((ulong)_UNK_00402748 >> 0x18),
                                                              CONCAT12((byte)((ulong)uVar75 >> 0x10)
                                                                       ^ (byte)((ulong)_UNK_00402748
                                                                               >> 0x10),
                                                                       CONCAT11((byte)((ulong)uVar75
                                                                                      >> 8) ^
                                                                                (byte)((ulong)
                                                  _UNK_00402748 >> 8),
                                                  (byte)uVar75 ^ (byte)_UNK_00402748)))))));
            *(ulong *)pcVar24 =
                 CONCAT17((byte)((ulong)uVar37 >> 0x38) ^ (byte)uVar21,
                          CONCAT16((byte)((ulong)uVar37 >> 0x30) ^ (byte)uVar20,
                                   CONCAT15((byte)((ulong)uVar37 >> 0x28) ^ (byte)uVar19,
                                            CONCAT14((byte)((ulong)uVar37 >> 0x20) ^ (byte)uVar18,
                                                     CONCAT13((byte)((ulong)uVar37 >> 0x18) ^
                                                              (byte)uVar30,
                                                              CONCAT12((byte)((ulong)uVar37 >> 0x10)
                                                                       ^ (byte)uVar42,
                                                                       CONCAT11((byte)((ulong)uVar37
                                                                                      >> 8) ^
                                                                                (byte)uVar28,
                                                                                (byte)uVar37 ^
                                                                                bVar44)))))));
            do {
              pcVar24[lVar27] = *(byte *)((long)puVar26 + lVar27) ^ puVar32[lVar27 + 0x4f0];
              lVar27 = lVar27 + 1;
            } while (lVar27 != 0x1b);
            pcVar24[0x1a] = '\0';
            puts(pcVar24);
            free(puVar26);
            free(pcVar24);
            return 0;
          }
          free(puVar26);
          free(pcVar24);
        }
        else {
          puts("The ledger stays locked.");
        }
      }
    }
    else {
      puts("The tide rejects that course.");
    }
  }
  return 1;
}


// Function: entry

void entry(undefined8 param_1)

{
  undefined8 in_stack_00000000;
  
  __libc_start_main(FUN_00400780,in_stack_00000000,&stack0x00000008,FUN_00401020,FUN_004010a0,
                    param_1);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_00400e8c

void FUN_00400e8c(void)

{
  if (PTR___gmon_start___0041ffd8 != (undefined *)0x0) {
    __gmon_start__();
    return;
  }
  return;
}


// Function: FUN_00400ea0

/* WARNING: Removing unreachable block (ram,0x00400eb8) */
/* WARNING: Removing unreachable block (ram,0x00400ec4) */

void FUN_00400ea0(void)

{
  return;
}


// Function: FUN_00400ed0

/* WARNING: Removing unreachable block (ram,0x00400ef4) */
/* WARNING: Removing unreachable block (ram,0x00400f00) */

void FUN_00400ed0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if ((DAT_00420078 & 1) == 0) {
    FUN_00400ea0();
    DAT_00420078 = 1;
  }
  return;
}


// Function: FUN_00400f40

uint FUN_00400f40(ulong param_1,long param_2)

{
  return (uint)*(byte *)(param_2 + (param_1 >> 0x10 & 0xff)) << 0x10 |
         (uint)*(byte *)(param_2 + (param_1 >> 8 & 0xff)) << 8 |
         (uint)*(byte *)(param_2 + (ulong)((uint)param_1 & 0xff)) |
         (uint)*(byte *)(param_2 + (param_1 >> 0x18 & 0xff)) << 0x18;
}


// Function: FUN_00400f80

uint FUN_00400f80(uint param_1,uint param_2,uint param_3,byte *param_4)

{
  uint uVar1;
  int iVar2;
  long extraout_x1;
  
  iVar2 = FUN_00400f40((param_1 ^ param_2) >> (-(uint)*param_4 & 0x1f) |
                       (param_1 ^ param_2) << 0x20 - (-(uint)*param_4 & 0x1f),&DAT_004010e0);
  uVar1 = iVar2 + param_3;
  iVar2 = FUN_00400f40((param_2 >> (-(uint)param_4[2] & 0x1f) |
                       param_2 << 0x20 - (-(uint)param_4[2] & 0x1f)) ^ uVar1 ^
                       (uVar1 >> (-(uint)param_4[1] & 0x1f) |
                       uVar1 << 0x20 - (-(uint)param_4[1] & 0x1f)),extraout_x1 + 0x100);
  uVar1 = (param_3 >> (-(uint)param_4[3] & 0x1f) | param_3 << 0x20 - (-(uint)param_4[3] & 0x1f)) +
          iVar2;
  return (uVar1 >> (-(uint)param_4[4] & 0x1f) | uVar1 << 0x20 - (-(uint)param_4[4] & 0x1f)) ^ uVar1;
}


// Function: FUN_00401020

void FUN_00401020(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  _DT_INIT();
  (*(code *)__DT_INIT_ARRAY)(param_1,param_2,param_3);
  return;
}


// Function: FUN_004010a0

void FUN_004010a0(void)

{
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

