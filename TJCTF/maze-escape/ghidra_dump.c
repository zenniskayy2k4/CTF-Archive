
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00104fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00104fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00104f68)();
  return;
}


// Function: FUN_001011e0

undefined4 FUN_001011e0(void)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  byte bVar10;
  byte bVar11;
  undefined1 uVar12;
  ushort uVar13;
  undefined2 uVar14;
  byte bVar15;
  int iVar16;
  int iVar17;
  char cVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  undefined4 uVar23;
  byte bVar28;
  char *pcVar24;
  size_t sVar25;
  ulong uVar26;
  ulong uVar27;
  sbyte sVar29;
  byte bVar30;
  uint uVar31;
  ulong uVar32;
  long lVar33;
  long lVar34;
  char extraout_DL;
  char extraout_DL_00;
  uint uVar35;
  int extraout_EDX;
  uint uVar36;
  long lVar37;
  ulong uVar38;
  long lVar39;
  byte bVar40;
  ushort uVar41;
  int *piVar42;
  byte *pbVar43;
  ulong uVar44;
  ulong uVar45;
  undefined1 *puVar46;
  byte *pbVar47;
  undefined8 *puVar48;
  long lVar49;
  short sVar50;
  uint uVar51;
  uint uVar52;
  void *__ptr;
  ulong uVar53;
  int *__ptr_00;
  ulong uVar54;
  int iVar55;
  ulong uVar56;
  long in_FS_OFFSET;
  undefined1 auVar57 [16];
  unkbyte10 Var58;
  int *local_448;
  ulong local_440;
  void *local_438;
  undefined8 local_430;
  undefined1 local_428 [16];
  undefined1 local_418 [16];
  undefined1 local_408 [16];
  undefined1 local_3f8 [16];
  undefined1 local_3e8 [16];
  undefined1 local_3d8 [16];
  undefined1 local_3c8 [16];
  undefined1 local_3b8 [16];
  undefined8 local_3a8;
  ulong local_3a0;
  ulong local_398;
  undefined1 local_390 [37];
  byte local_36b [35];
  long local_348;
  long local_340;
  long local_338;
  long local_330;
  long local_328;
  long local_320;
  long local_318;
  long local_310;
  long local_308;
  long local_300;
  long local_2f8;
  long local_2f0;
  long local_2e8;
  long local_2e0;
  uint local_2d8;
  undefined1 local_2c8 [16];
  undefined1 local_2b8 [16];
  undefined8 local_2a8;
  undefined8 uStack_2a0;
  undefined8 local_298;
  undefined8 uStack_290;
  undefined1 local_288 [16];
  undefined1 local_278 [16];
  undefined1 local_268 [16];
  undefined1 local_258 [16];
  byte local_248 [6];
  byte local_242 [250];
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  long local_40;
  
  bVar28 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puts("maze telemetry r11.0");
  puts("enter route:");
  pcVar24 = fgets((char *)local_248,0x100,stdin);
  if (pcVar24 != (char *)0x0) {
    uVar22 = 0xc0dec0de;
    sVar25 = strcspn((char *)local_248,"\n");
    iVar55 = 0;
    uVar36 = 0x91e10da5;
    uVar35 = 0x1f123bb5;
    local_248[sVar25] = 0;
    uVar21 = 0xa3c59ac3;
    local_448 = (int *)0x0;
    local_440 = 0;
    local_288 = (undefined1  [16])0x0;
    local_278 = (undefined1  [16])0x0;
    local_268 = (undefined1  [16])0x0;
    local_258 = (undefined1  [16])0x0;
    local_428 = (undefined1  [16])0x0;
    local_418 = (undefined1  [16])0x0;
    local_408 = (undefined1  [16])0x0;
    local_3f8 = (undefined1  [16])0x0;
    local_3e8 = (undefined1  [16])0x0;
    local_3d8 = (undefined1  [16])0x0;
    local_3c8 = (undefined1  [16])0x0;
    local_3b8 = (undefined1  [16])0x0;
    local_2c8 = (undefined1  [16])0x0;
    local_2b8 = (undefined1  [16])0x0;
    uVar51 = 0;
    do {
      local_438 = (void *)0x0;
      local_430 = 0;
      __snprintf_chk(&local_148,0x40,2,0x40,"breadcrumbs/breadcrumb_%02d.bin");
      iVar19 = FUN_00102310(&local_148,&local_438,&local_430);
      if (iVar19 == 0) goto LAB_0010217d;
      uVar56 = (ulong)uVar51;
      uVar26 = 0;
      iVar19 = uVar51 * 0x83;
      uVar20 = uVar51 + 1;
      uVar53 = (ulong)(uVar20 * 0x10101);
      __ptr = local_438;
      while( true ) {
        auVar57 = FUN_001022b0(uVar26 & 0xffffffff);
        uVar26 = auVar57._0_8_;
        if (auVar57[0] == '\0') break;
        uVar31 = (uint)*(byte *)((long)__ptr + auVar57._8_8_) + iVar19;
        iVar19 = iVar19 + 0x11;
        uVar52 = uVar31 & 0xff;
        sVar29 = ((byte)uVar31 & 7) + 1;
        uVar21 = uVar52 + uVar22 ^ uVar21;
        uVar21 = (uVar21 << sVar29 | uVar21 >> 0x20 - sVar29) + 0x9e3779b9;
        uVar35 = (uVar52 ^ uVar21) + uVar35;
        sVar29 = ((byte)(uVar21 >> 0x1b) & 0xf) + 1;
        uVar35 = (uVar35 >> sVar29 | uVar35 << 0x20 - sVar29) ^ 0x85ebca6b;
        uVar36 = uVar36 * 0x45d9f3b + (int)uVar53 + uVar52 + uVar35;
        uVar22 = uVar52 * 0x101 ^ uVar22 ^ uVar36;
        bVar10 = (char)uVar56 + auVar57[8] & 0x1f;
        uVar22 = uVar22 << bVar10 | uVar22 >> 0x20 - bVar10;
        uVar26 = auVar57._8_8_ + 1;
        local_2c8[iVar55 + auVar57._8_4_ & 0x1f] =
             local_2c8[iVar55 + auVar57._8_4_ & 0x1f] ^
             (byte)uVar21 ^ (byte)uVar35 ^ (byte)uVar36 ^ (byte)uVar22;
      }
      lVar37 = 0;
      iVar19 = (uVar51 & 0xff) * 0xb;
      do {
        bVar11 = (byte)lVar37;
        cVar18 = (char)uVar26;
        uVar26 = (ulong)((int)uVar26 + (uVar51 & 0xff));
        bVar10 = (byte)iVar19;
        iVar19 = iVar19 + 0x1d;
        local_2c8[lVar37] =
             local_2c8[lVar37] + cVar18 + 'I' +
             ((byte)(uVar35 >> (bVar11 + 3 & 7)) ^ (byte)(uVar21 >> (bVar11 & 7)) ^
              (byte)(uVar36 >> (bVar11 + 5 & 7)) ^ (byte)(uVar22 >> (bVar11 + 1 & 7))) ^ bVar10;
        lVar37 = lVar37 + 1;
      } while (lVar37 != 0x20);
      iVar55 = iVar55 + 0x11;
      free(__ptr);
      uVar51 = uVar20;
    } while (uVar20 != 0xb);
    local_2a8 = local_2c8._0_8_;
    uStack_2a0 = local_2c8._8_8_;
    local_298 = local_2b8._0_8_;
    uStack_290 = local_2b8._8_8_;
    iVar55 = FUN_00102310("maze_core.bin",&local_448,&local_440);
    if (iVar55 != 0) {
      local_148 = local_2c8._0_8_;
      uStack_140 = local_2c8._8_8_;
      local_138 = local_2b8._0_8_;
      uStack_130 = local_2b8._8_8_;
      uVar56 = local_440;
      __ptr_00 = local_448;
      uVar21 = FUN_001022c0(&local_148,0x20);
      uVar21 = uVar21 ^ 0xa5f19d27;
      if (uVar56 != 0) {
        uVar51 = 0x25;
        uVar26 = 0;
        do {
          uVar22 = (uint)uVar26;
          bVar15 = (byte)uVar26;
          bVar10 = *(byte *)((long)&local_148 + (ulong)(uVar22 & 0x1f));
          bVar11 = *(byte *)((long)&local_148 + (ulong)(uVar22 + 7 & 0x1f));
          uVar35 = uVar21 >> 0x18 ^ (uint)bVar10 ^ uVar51;
          uVar51 = uVar51 + 0x71;
          bVar40 = *(byte *)((long)&local_148 + (ulong)(uVar22 + 0x13 & 0x1f));
          bVar30 = (byte)(uVar26 >> 1) & 7;
          uVar35 = (byte)(bVar11 << (bVar15 & 7) | bVar11 >> 8 - (bVar15 & 7)) ^ uVar35 ^
                   (uint)(byte)(bVar40 << bVar30 | bVar40 >> 8 - bVar30);
          bVar40 = (byte)uVar35;
          *(byte *)((long)__ptr_00 + uVar26) = *(byte *)((long)__ptr_00 + uVar26) ^ bVar40;
          uVar21 = *(byte *)((long)&local_148 + (ulong)(uVar22 + 3 & 0x1f)) ^ uVar21 ^ uVar35 & 0xff
          ;
          sVar29 = ((bVar40 ^ bVar15) & 0xf) + 1;
          uVar21 = (uVar21 << sVar29 | uVar21 >> 0x20 - sVar29) + 0x9e3779b9 + uVar22;
          bVar11 = (byte)uVar21;
          *(byte *)((long)&local_148 + (ulong)(uVar22 & 0x1f)) =
               bVar10 + (char)(uVar26 >> 2) + bVar40 + bVar11;
          uVar26 = uVar26 + 1;
          pbVar43 = (byte *)((long)&local_148 + (ulong)(uVar22 + 0xb & 0x1f));
          *pbVar43 = *pbVar43 ^ (bVar11 << (bVar15 & 7) | bVar11 >> 8 - (bVar15 & 7));
        } while (uVar56 != uVar26);
        if (0x2f < uVar56) {
          uVar45 = (ulong)*(ushort *)(__ptr_00 + 5);
          iVar19 = __ptr_00[3];
          sVar50 = *(short *)((long)__ptr_00 + 10);
          uVar13 = *(ushort *)(__ptr_00 + 2);
          uVar54 = (ulong)uVar13;
          uVar14 = *(undefined2 *)((long)__ptr_00 + 6);
          iVar16 = __ptr_00[4];
          iVar55 = *__ptr_00;
          iVar17 = __ptr_00[1];
          bVar10 = *(byte *)((long)__ptr_00 + 0xe);
          uVar12 = *(undefined1 *)((long)__ptr_00 + 0xf);
          uVar41 = *(ushort *)((long)__ptr_00 + 0x12);
          bVar11 = *(byte *)((long)__ptr_00 + 0x16);
          local_3a8 = CONCAT62(CONCAT42(CONCAT22(*(ushort *)(__ptr_00 + 5),sVar50),uVar13),uVar14);
          cVar18 = *(char *)((long)__ptr_00 + 0x17);
          uVar26 = FUN_00102300(__ptr_00 + 6,uVar41,uVar45);
          local_3a0 = uVar26;
          Var58 = FUN_00102300(__ptr_00 + 8);
          uVar53 = (ulong)Var58;
          local_398 = uVar53;
          if (((((iVar55 == 0x38565a4d) && ((short)iVar17 == 3)) &&
               ((short)iVar19 == 0xb && (cVar18 == '\0' && CONCAT11(uVar12,bVar10 | bVar11) == 0)))
              && ((sVar50 == 0xfb && ((ushort)(uVar13 - 1) < 0x20)))) &&
             (((short)iVar16 == 0x25 &&
              ((uVar21 = (uint)uVar13, uVar41 == (ushort)((uVar13 - 1) * uVar21 >> 1) &&
               ((ushort)((short)((unkuint10)Var58 >> 0x40) - 1U) < uVar13)))))) {
            uVar27 = (ulong)uVar41;
            if (uVar54 * 9 + 0x55 + uVar27 * 3 + uVar54 * uVar54 + uVar45 * 4 <= uVar56) {
              piVar42 = __ptr_00 + 10;
              puVar46 = local_390;
              for (lVar37 = 0x25; lVar37 != 0; lVar37 = lVar37 + -1) {
                *puVar46 = (char)*piVar42;
                piVar42 = (int *)((long)piVar42 + (ulong)bVar28 * -2 + 1);
                puVar46 = puVar46 + (ulong)bVar28 * -2 + 1;
              }
              lVar37 = (long)__ptr_00 + uVar54 + 0x4d;
              pbVar43 = (byte *)((long)__ptr_00 + 0x4d);
              pbVar47 = local_36b;
              for (uVar32 = uVar54; uVar32 != 0; uVar32 = uVar32 - 1) {
                *pbVar47 = *pbVar43;
                pbVar43 = pbVar43 + (ulong)bVar28 * -2 + 1;
                pbVar47 = pbVar47 + (ulong)bVar28 * -2 + 1;
              }
              lVar33 = uVar54 + uVar54 + 0x4d;
              lVar49 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar54;
              lVar1 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar54;
              lVar2 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar54;
              lVar3 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar54;
              lVar4 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar54;
              lVar5 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar27;
              lVar6 = (long)__ptr_00 + lVar33;
              lVar33 = lVar33 + uVar27;
              local_2e8 = uVar27 + lVar33;
              lVar7 = (long)__ptr_00 + local_2e8;
              local_2e8 = local_2e8 + uVar54 * uVar54;
              lVar33 = (long)__ptr_00 + lVar33;
              lVar8 = (long)__ptr_00 + local_2e8;
              local_2e8 = local_2e8 + uVar54;
              lVar9 = (long)__ptr_00 + local_2e8;
              local_2e8 = local_2e8 + uVar54;
              lVar39 = uVar45 * 4 + local_2e8;
              local_2e8 = (long)__ptr_00 + local_2e8;
              uVar51 = *(uint *)((long)__ptr_00 + lVar39);
              uVar45 = (ulong)uVar51;
              local_348 = lVar37;
              local_340 = lVar49;
              local_338 = lVar1;
              local_330 = lVar2;
              local_328 = lVar3;
              local_320 = lVar4;
              local_318 = lVar5;
              local_310 = lVar6;
              local_308 = lVar33;
              local_300 = lVar7;
              local_2f8 = lVar8;
              local_2f0 = lVar9;
              if (0x7ff < uVar51) {
                lVar39 = lVar39 + 4;
                lVar34 = lVar39 + uVar45;
                if (uVar56 == lVar34 + 4U) {
                  lVar39 = lVar39 + (long)__ptr_00;
                  uVar56 = (ulong)*(uint *)((long)__ptr_00 + lVar34);
                  local_2e0 = lVar39;
                  local_2d8 = uVar51;
                  uVar22 = FUN_001022c0(__ptr_00);
                  cVar18 = FUN_001022b0(uVar56 & 0xffffffff,uVar22 ^ 0x6a0f5b1d);
                  if (cVar18 == '\0') {
                    cVar18 = FUN_001022b0(sVar25 & 0xffffffff,uVar14);
                    if (cVar18 == '\0') {
                      puVar48 = &local_148;
                      for (lVar34 = 0x20; lVar34 != 0; lVar34 = lVar34 + -1) {
                        *puVar48 = 0xffffffffffffffff;
                        puVar48 = puVar48 + (ulong)bVar28 * -2 + 1;
                      }
                      lVar34 = 0;
                      do {
                        *(char *)((long)&local_148 +
                                 (ulong)(byte)"abcdefghijklmnopqrstuvwxyz0123456789_"[lVar34]) =
                             (char)lVar34;
                        lVar34 = lVar34 + 1;
                      } while (lVar34 != 0x25);
                      iVar55 = memcmp(local_248,"tjctf{",6);
                      if ((iVar55 == 0) && (local_258[sVar25 + 0xf] == '}')) {
                        cVar18 = FUN_001022b0(uVar21,(int)sVar25 + -7);
                        if (cVar18 == '\0') {
                          for (uVar56 = 0; uVar56 < uVar54; uVar56 = uVar56 + 1) {
                            if (*(byte *)((long)&local_148 + (ulong)local_242[uVar56]) == 0xff)
                            goto LAB_00102175;
                            local_288[uVar56] =
                                 local_390[*(byte *)((long)&local_148 + (ulong)local_242[uVar56])];
                          }
                          uVar56 = 0;
                          uVar22 = FUN_001022c0(&local_2a8,0x20);
                          do {
                            uVar52 = 0;
                            uVar27 = (ulong)((uint)(((int)uVar56 + -1) * (int)uVar56) >> 1);
                            bVar28 = local_288[local_36b[uVar56]];
                            local_268[uVar56] = bVar28;
                            uVar36 = (uint)(*(byte *)(lVar37 + uVar56) % 0x25);
                            uVar35 = (uint)(*(byte *)(lVar49 + uVar56) % 0x25);
                            uVar20 = (uint)(*(byte *)(lVar1 + uVar56) % 0x25);
                            while( true ) {
                              cVar18 = FUN_001022b0(uVar52 & 0xffff,uVar56 & 0xffffffff);
                              if (cVar18 == '\0') break;
                              bVar10 = local_268[uVar52 & 0xffff];
                              uVar32 = (ulong)(uVar52 + (int)uVar27 & 0xffff);
                              iVar55 = extraout_EDX + (uint)bVar10;
                              uVar52 = uVar52 + 1;
                              uVar36 = (int)(((uint)*(byte *)(lVar5 + uVar32) * (uint)bVar10) % 0x25
                                            + uVar36) % 0x25;
                              uVar35 = (int)(((((uint)bVar10 * (uint)bVar10) % 0x25) *
                                             (uint)*(byte *)(lVar6 + uVar32)) % 0x25 + uVar35) %
                                       0x25;
                              uVar20 = (int)((int)((iVar55 + (iVar55 / 0x25 + (iVar55 >> 0x1f)) *
                                                             -0x25) *
                                                  (uint)*(byte *)(lVar33 + uVar32)) % 0x25 + uVar20)
                                       % 0x25;
                            }
                            bVar28 = bVar28 % 0x25;
                            uVar36 = (bVar28 + uVar36) % 0x25;
                            uVar35 = ((*(byte *)(lVar2 + uVar56) % 0x25) * uVar36 +
                                     (uint)bVar28 * (uint)bVar28 + uVar35) % 0x25;
                            *(short *)(local_428 + uVar56 * 2) =
                                 (short)((ulong)(uVar36 * 0x11 + (uint)*(byte *)(lVar4 + uVar56) +
                                                 ((uVar36 * uVar36) % 0x25) * 0x47 + uVar35 * 0x1f +
                                                 ((bVar28 * uVar35) % 0x25) * 0x3b +
                                                ((*(byte *)(lVar3 + uVar56) % 0x25 + uVar20 +
                                                 uVar36 * uVar35) % 0x25) * 0x2b) % 0xfb);
                            uVar56 = uVar56 + 1;
                          } while ((ushort)uVar56 < uVar13);
                          lVar49 = 0;
                          lVar37 = 0;
                          do {
                            uVar35 = (uint)*(byte *)(lVar8 + lVar37);
                            uVar56 = 0;
                            do {
                              pbVar43 = (byte *)(lVar7 + lVar49 + uVar56);
                              lVar1 = uVar56 * 2;
                              uVar56 = uVar56 + 1;
                              uVar35 = uVar35 + (uint)*pbVar43 *
                                                (uint)*(ushort *)(local_428 + lVar1);
                            } while (uVar54 != uVar56);
                            lVar49 = lVar49 + uVar54;
                            *(short *)(local_3e8 + lVar37 * 2) = (short)((ulong)uVar35 % 0xfb);
                            lVar37 = lVar37 + 1;
                          } while ((ushort)lVar37 < uVar13);
                          lVar37 = -0x61c8864680b583eb;
                          uVar56 = (ulong)uVar22 ^ 0x243f6a8885a308d3;
                          uVar22 = FUN_001022c0(local_248);
                          uVar27 = sVar25 << 0x20 ^ (ulong)uVar22 ^ 0x13198a2e03707344;
                          for (uVar32 = 0; sVar25 != uVar32; uVar32 = uVar32 + 1) {
                            uVar38 = uVar32 % uVar54;
                            uVar44 = (ulong)*(ushort *)(local_428 + uVar38 * 2) << 0x10 |
                                     (ulong)(byte)local_288[uVar38] |
                                     (ulong)(byte)local_268[(uVar32 * 3 + 1) % uVar54] << 8 |
                                     (ulong)*(byte *)(lVar9 + (uVar32 * 7 + 3) % uVar54) << 0x38 |
                                     (ulong)*(ushort *)(local_3e8 + ((uVar32 * 5 + 2) % uVar54) * 2)
                                     << 0x20;
                            uVar56 = ((ulong)*(byte *)(lVar39 + ((uVar27 & 0xffff) + uVar32 * 0x71)
                                                                % uVar45) ^
                                     (ulong)local_248[uVar32] << (sbyte)(((uint)uVar32 & 7) << 3) ^
                                     uVar56) + lVar37 + uVar44;
                            sVar29 = (local_248[uVar32] & 0x1f) + 1;
                            uVar56 = uVar56 << sVar29 | uVar56 >> 0x40 - sVar29;
                            uVar38 = ((ulong)*(byte *)(lVar8 + uVar38) << 0x28) + uVar44 + uVar56;
                            sVar29 = (byte)(uVar56 >> 0x3b) + 1;
                            uVar27 = ((ulong)*(byte *)(lVar7 + uVar32 % (uVar54 * uVar54)) << 0x18 ^
                                     0xd1b54a32d192ed03) +
                                     ((uVar38 << sVar29 | uVar38 >> 0x40 - sVar29) ^ uVar27);
                          }
                          lVar37 = 0;
                          do {
                            bVar28 = *(byte *)(lVar39 + ((ulong)(ushort)((ushort)uVar56 ^
                                                                        (ushort)uVar27) +
                                                        lVar37 * 0x11) % uVar45);
                            sVar29 = ((bVar28 ^ (byte)lVar37) & 0x1f) + 1;
                            bVar10 = *(byte *)(lVar7 + (lVar37 * 0x13 + 7U) % (uVar54 * uVar54));
                            uVar56 = ((ulong)*(byte *)(lVar5 + (lVar37 * 0x17 + 5U) %
                                                               (ulong)((uVar21 - 1) * uVar21 >> 1))
                                     << 0x20) + (ulong)CONCAT11(bVar10,bVar28) + lVar37 ^ uVar56;
                            uVar56 = uVar56 << sVar29 | uVar56 >> 0x40 - sVar29;
                            sVar29 = (byte)(uVar56 >> 0x3d) + 1;
                            uVar27 = (ulong)*(byte *)(lVar39 + (lVar37 + (ulong)bVar10) % uVar45) *
                                     0x10000 + uVar27 + 0x94d049bb133111eb + uVar56;
                            uVar27 = uVar27 << sVar29 | uVar27 >> 0x40 - sVar29;
                            lVar37 = lVar37 + 1;
                          } while (lVar37 != 0x1000);
                          if (uVar32 != 0) {
                            uVar21 = 0;
                            uVar45 = uVar26 ^ 0xdeadbeefcafebabe;
                            do {
                              bVar28 = *(byte *)(lVar39 + (ulong)(((uint)uVar45 & 0x3f) + uVar21 * 7
                                                                 ) % (ulong)uVar51);
                              bVar10 = local_248[(ulong)(((uint)uVar45 & 0xf) + uVar21) % uVar32];
                              bVar40 = bVar28 ^ bVar10;
                              bVar30 = (byte)uVar21;
                              bVar11 = bVar30 & 7;
                              uVar21 = uVar21 + 1;
                              uVar45 = (long)(int)((uint)(byte)(bVar10 << bVar11 |
                                                               bVar10 >> 8 - bVar11) + (uint)bVar28)
                                       ^ uVar45;
                              sVar29 = ((bVar40 ^ bVar30) & 0x1f) + 1;
                              uVar45 = (ulong)bVar40 + 0x9e3779b97f4a7c15 +
                                       (uVar45 << sVar29 | uVar45 >> 0x40 - sVar29);
                            } while (uVar51 != uVar21);
                            DAT_00105020 = uVar45 ^ DAT_00105020;
                          }
                          free(__ptr_00);
                          uVar23 = FUN_001022b0(uVar56 & 0xffffffff,uVar26 & 0xffffffff);
                          cVar18 = FUN_001022b0(uVar56 >> 0x20,uVar26 >> 0x20,uVar23);
                          if (extraout_DL == '\0' && cVar18 == '\0') {
                            uVar23 = FUN_001022b0(uVar27 & 0xffffffff,uVar53 & 0xffffffff);
                            cVar18 = FUN_001022b0(uVar27 >> 0x20,uVar53 >> 0x20,uVar23);
                            if (extraout_DL_00 == '\0' && cVar18 == '\0') {
                              puts("accepted");
                              uVar23 = 0;
                              goto LAB_00102191;
                            }
                          }
                          goto LAB_0010217d;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
LAB_00102175:
      free(__ptr_00);
    }
LAB_0010217d:
    puts("rejected");
  }
  uVar23 = 1;
LAB_00102191:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar23;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fd8)
            (FUN_001011e0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_001021f0

/* WARNING: Removing unreachable block (ram,0x00102203) */
/* WARNING: Removing unreachable block (ram,0x0010220f) */

void FUN_001021f0(void)

{
  return;
}


// Function: FUN_00102220

/* WARNING: Removing unreachable block (ram,0x00102244) */
/* WARNING: Removing unreachable block (ram,0x00102250) */

void FUN_00102220(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00105018 == '\0') {
    if (PTR___cxa_finalize_00104ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00105008);
    }
    FUN_001021f0();
    DAT_00105018 = 1;
    return;
  }
  return;
}


// Function: FUN_001022b0

bool FUN_001022b0(int param_1,int param_2)

{
  char in_AF;
  
  return ((((param_1 == param_2) << 6 | in_AF << 4) ^ 0x40U) & 0x40) != 0;
}


// Function: FUN_001022c0

ulong FUN_001022c0(long param_1,uint param_2)

{
  char cVar1;
  uint uVar2;
  ulong uVar3;
  ulong uVar4;
  long extraout_RDX;
  ulong uVar5;
  
  uVar5 = (ulong)param_2;
  uVar4 = 0;
  uVar3 = 0x6d2b79f5;
  while( true ) {
    cVar1 = FUN_001022b0(uVar4 & 0xffffffff,uVar5 & 0xffffffff,uVar4,uVar3);
    if (cVar1 == '\0') break;
    uVar4 = extraout_RDX + 1;
    uVar2 = ((int)extraout_RDX * 0x13 & 0xffU) + (uint)*(byte *)(param_1 + extraout_RDX) ^
            (uint)uVar3;
    uVar3 = (ulong)(uVar2 * -0x58a69800 | uVar2 * 0x27d4eb2d >> 0x15);
  }
  return uVar3 & 0xffffffff;
}


// Function: FUN_00102300

undefined8 FUN_00102300(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_00102310

undefined8 FUN_00102310(char *param_1,undefined8 *param_2,size_t *param_3)

{
  int iVar1;
  FILE *__stream;
  size_t __size;
  void *__ptr;
  size_t sVar2;
  
  __stream = fopen(param_1,"rb");
  if (__stream != (FILE *)0x0) {
    iVar1 = fseek(__stream,0,2);
    if (iVar1 == 0) {
      __size = ftell(__stream);
      iVar1 = fseek(__stream,0,0);
      if (iVar1 == 0) {
        __ptr = malloc(__size);
        if (__ptr != (void *)0x0) {
          if (__size == 0) {
LAB_00102395:
            fclose(__stream);
            *param_2 = __ptr;
            *param_3 = __size;
            return 1;
          }
          sVar2 = fread(__ptr,1,__size,__stream);
          if (__size == sVar2) goto LAB_00102395;
          free(__ptr);
        }
      }
      fclose(__stream);
    }
    else {
      fclose(__stream);
    }
  }
  return 0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

