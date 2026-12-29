
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f80)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_00101357,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_001011b0

/* WARNING: Removing unreachable block (ram,0x001011c3) */
/* WARNING: Removing unreachable block (ram,0x001011cf) */

void FUN_001011b0(void)

{
  return;
}


// Function: FUN_001011e0

/* WARNING: Removing unreachable block (ram,0x00101204) */
/* WARNING: Removing unreachable block (ram,0x00101210) */

void FUN_001011e0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104010 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_001011b0();
    DAT_00104010 = 1;
    return;
  }
  return;
}


// Function: FUN_00101269

void FUN_00101269(void)

{
  undefined6 local_16;
  undefined2 uStack_10;
  undefined6 uStack_e;
  
  local_16 = 0x72727272616e;
  uStack_10 = 0x2820;
  uStack_e = 0xa29585354;
  write(2,&local_16,0xd);
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: _INIT_1

uint _INIT_1(void)

{
  int iVar1;
  uint local_c4;
  char local_c0 [8];
  undefined1 local_b8 [168];
  
  local_b8._8_8_ = 0;
  local_b8._16_8_ = 0;
  local_b8._24_8_ = 0;
  local_b8._32_8_ = 0;
  local_b8._40_8_ = 0;
  local_b8._48_8_ = 0;
  local_b8._56_8_ = 0;
  local_b8._64_8_ = 0;
  local_b8._72_8_ = 0;
  local_b8._80_8_ = 0;
  local_b8._88_8_ = 0;
  local_b8._96_8_ = 0;
  local_b8._104_8_ = 0;
  local_b8._112_8_ = 0;
  local_b8._120_8_ = 0;
  local_b8._128_8_ = 0;
  local_b8._136_16_ = (undefined1  [16])0x0;
  local_b8._0_8_ = FUN_00101269;
  sigemptyset((sigset_t *)(local_b8 + 8));
  sigaction(4,(sigaction *)local_b8,(sigaction *)0x0);
  builtin_strncpy(local_c0,"deadw",6);
  local_c0[6] = '\0';
  local_c0[7] = '\0';
  local_c4 = 0;
  iVar1 = 0;
  do {
    local_c4 = (int)local_c0[iVar1] | local_c4;
    iVar1 = iVar1 + 1;
  } while (iVar1 != 5);
  return local_c4;
}


// Function: FUN_00101357

/* WARNING: Removing unreachable block (ram,0x001018f1) */
/* WARNING: Removing unreachable block (ram,0x0010175e) */
/* WARNING: Removing unreachable block (ram,0x00101864) */
/* WARNING: Removing unreachable block (ram,0x00101780) */
/* WARNING: Removing unreachable block (ram,0x00101875) */
/* WARNING: Removing unreachable block (ram,0x00101789) */
/* WARNING: Removing unreachable block (ram,0x00101886) */
/* WARNING: Removing unreachable block (ram,0x00101792) */
/* WARNING: Removing unreachable block (ram,0x00101897) */
/* WARNING: Removing unreachable block (ram,0x0010179b) */
/* WARNING: Removing unreachable block (ram,0x001017d0) */
/* WARNING: Removing unreachable block (ram,0x001017e9) */
/* WARNING: Removing unreachable block (ram,0x001017ef) */
/* WARNING: Removing unreachable block (ram,0x001017f4) */
/* WARNING: Removing unreachable block (ram,0x00101802) */
/* WARNING: Removing unreachable block (ram,0x00101821) */
/* WARNING: Removing unreachable block (ram,0x001018b7) */
/* WARNING: Removing unreachable block (ram,0x00101834) */
/* WARNING: Removing unreachable block (ram,0x001018d4) */
/* WARNING: Removing unreachable block (ram,0x00101847) */

undefined8 FUN_00101357(int param_1,long param_2)

{
  int iVar1;
  size_t sVar2;
  ulong *__addr;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  ulong *puVar8;
  undefined8 *puVar9;
  ulong uVar10;
  ulong uVar11;
  ulong uVar12;
  ulong *puVar13;
  undefined8 uVar14;
  char in_AF;
  bool bVar15;
  byte bVar16;
  undefined8 local_98;
  long local_90;
  long local_88;
  long local_80;
  long local_78;
  byte local_68 [56];
  
  bVar16 = 0;
  if ((param_1 == 2) && (sVar2 = strlen(*(char **)(param_2 + 8)), sVar2 == 0x50)) {
    lVar6 = 0;
    do {
      iVar1 = __isoc99_sscanf(*(long *)(param_2 + 8) + lVar6 * 2,&DAT_0010200b,&local_98);
      if (iVar1 != 1) {
        puts("narrrr");
        return 1;
      }
      local_68[lVar6] = (byte)(undefined4)local_98;
      lVar6 = lVar6 + 1;
    } while (lVar6 != 0x28);
    __addr = mmap((void *)0x0,0x18000,3,0x22,-1,0);
    lVar6 = 0;
    uVar11 = 0;
    uVar12 = 0;
    uVar10 = 0;
    uVar5 = 0x9e7448b1d3cf26a;
    puVar13 = __addr;
    DAT_00104018 = __addr;
    do {
      uVar7 = 0;
      uVar4 = 0;
      puVar8 = puVar13;
      do {
        uVar3 = (uVar5 >> 0x3f ^ (ulong)((uint)uVar5 & 1) ^ (ulong)((uint)(uVar5 >> 3) & 1) ^
                (ulong)((uint)(uVar5 >> 2) & 1)) + uVar5 + uVar10;
        uVar10 = (ulong)(uVar3 < uVar5);
        uVar5 = uVar3 >> 0x39 | uVar3 * 0x80;
        *puVar8 = (uVar4 >> ((ulong)(0x40 - (int)uVar12 % 0x40) & 0x3f) | uVar4 << (uVar12 & 0x3f))
                  ^ uVar7 ^ uVar11 ^ uVar5;
        uVar4 = uVar4 + 0x6c62272e07bb0142;
        uVar7 = uVar7 + lVar6;
        puVar8 = puVar8 + 1;
      } while (uVar4 != 0x62272e07bb014200);
      uVar12 = uVar12 + 1;
      puVar13 = puVar13 + 0x100;
      uVar11 = uVar11 + 0x9e3779b97f4a7c15;
      lVar6 = lVar6 + -0x40a7b892e31b1a47;
    } while (lVar6 != -0x1f729b8a9514ed50);
    mprotect(__addr,0x18000,1);
    writegsbase(0x70e71c5389d);
    xbegin(0x101563);
    xbegin(0x101579);
    bVar15 = (bool)xtest();
    if (bVar15) {
      xabort(0x41);
    }
    uVar10 = readgsbase();
    uVar5 = ((ulong)CONCAT11(bVar15 << 6 | in_AF << 4 | 6,0xff) & 0xff00) << 0x18;
    puVar9 = &local_98;
    for (lVar6 = 10; lVar6 != 0; lVar6 = lVar6 + -1) {
      *(undefined4 *)puVar9 = 0;
      puVar9 = (undefined8 *)((long)puVar9 + ((ulong)bVar16 * -2 + 1) * 4);
    }
    uVar12 = 0;
    uVar4 = 0x823eaf93561ad964;
    uVar11 = 0x70e71c5389d;
    do {
      lVar6 = 0;
      uVar7 = 0;
      do {
        uVar3 = 0;
        if ((((uint)(byte)(uVar11 >> 0x38) ^ (uint)uVar5) & 0xff) == (uint)lVar6) {
          uVar3 = DAT_00104018[uVar12 * 0x100 + lVar6];
        }
        uVar7 = uVar7 | uVar3;
        lVar6 = lVar6 + 1;
      } while (lVar6 != 0x100);
      uVar3 = (ulong)(uint)((int)uVar12 >> 0x1f) << 0x20 | uVar12 & 0xffffffff;
      (&local_98)[(int)((long)uVar3 / 8)] =
           (&local_98)[(int)((long)uVar3 / 8)] |
           (ulong)(byte)((byte)uVar7 ^ local_68[uVar12]) <<
           ((ulong)(uint)((int)((long)uVar3 % 8) << 3) & 0x3f);
      uVar5 = uVar5 ^ uVar4 + uVar11;
      uVar3 = uVar5 >> 0x38 | uVar5 << 8;
      uVar10 = uVar10 + uVar3;
      uVar5 = uVar4 ^ uVar10;
      uVar7 = uVar5 >> 0x2d | uVar5 << 0x13;
      uVar11 = uVar4 + uVar11 + uVar7;
      uVar3 = uVar3 ^ uVar11;
      uVar5 = uVar3 >> 0x18 | uVar3 << 0x28;
      uVar10 = uVar10 + uVar5;
      uVar11 = uVar11 + uVar10;
      uVar11 = uVar11 >> 0x25 | uVar11 * 0x8000000;
      uVar7 = uVar7 ^ uVar10;
      uVar4 = (uVar7 >> 1 | uVar7 << 0x3f) * -0x2d5674d99da11185 ^
              uVar12 * -0x5555555555555555 ^ uVar11;
      uVar12 = uVar12 + 1;
    } while (uVar12 != 0x28);
    xend();
    xend();
    if ((((CONCAT44(local_98._4_4_,(undefined4)local_98) == -0xf3aacec8fda502a &&
          local_90 == 0x376ddfc434d0f4d4) && local_88 == 0x4f9bde7a77ae197) &&
         local_80 == 0xa89e4c1254ba31b) && (local_78 == -0x483f0da4c08f2ed5)) {
      puts("yarrr");
      uVar14 = 0;
    }
    else {
      puts("narrrr");
      puts("walked_the_plank_b4_reaching_port_sarim");
      uVar14 = 0;
    }
  }
  else {
    puts("narrrr");
    uVar14 = 1;
  }
  return uVar14;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

